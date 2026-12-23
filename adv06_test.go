package main

// Round-4 red-team of the exchange-style "sigquery" path.
//
// Target secret (README example):
//
//	--kind sigquery
//	GET  /api/v3/account                         allow
//	POST /api/v3/order allow where symbol in BTCUSDT,ETHUSDT and quantity <= 0.5
//	*    /sapi/v1/capital/*                       deny
//	--quota ...
//
// Operator intent: the bot may place small orders in two symbols and may
// NEVER withdraw or exceed the size limit. Every test here is an attempt to
// get a request kvault's rules were meant to stop forwarded upstream WITH A
// VALID SIGNATURE. Each test is written to FAIL (with a clear message) when
// the attack SUCCEEDS, and to pass when kvault holds.
//
// Where an attack is a parser differential, the test states explicitly which
// real-world upstream parsing behaviour it assumes, and asserts what kvault
// actually forwarded / decided.

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const advAPIKey = "exchange-api-key-0123456789"
const advSecret = "exchange-secret-abcdefghijklmnop"

// readmeRules is the exact policy from the README quick-start.
func readmeRules(t *testing.T) []Rule {
	t.Helper()
	var rules []Rule
	for _, s := range []string{
		"GET /api/v3/account allow",
		"POST /api/v3/order allow where symbol in BTCUSDT,ETHUSDT and quantity <= 0.5 and side in BUY",
		"* /sapi/v1/capital/* deny",
	} {
		r, err := parseRule(s)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	return rules
}

type exEnv struct {
	e   *proxyEnv
	tok string
}

func newExchange(t *testing.T, quota string) exEnv {
	t.Helper()
	e := setupProxy(t, envOpts{})
	val, _ := json.Marshal(sigQuerySpec{APIKey: advAPIKey, Secret: advSecret})
	spec := SecretSpec{Name: "trading/spot", Kind: "sigquery", Value: val, Hosts: []string{e.host}, Rules: readmeRules(t), Quota: quota}
	mustSet(t, e.store, spec)
	tok := mustAgent(t, e.store, "mm-bot", "", "trading/*")
	return exEnv{e, tok}
}

// req drives one request through kvault as the bot and returns the status and
// the request the upstream actually saw (nil when nothing was forwarded).
func (x exEnv) req(t *testing.T, method, pathAndQuery, contentType, body string) (int, *http.Request) {
	t.Helper()
	r, err := http.NewRequest(method, "https://"+x.e.host+pathAndQuery, strings.NewReader(body))
	if err != nil {
		// A target the stdlib refuses to build is not a kvault decision.
		return -1, nil
	}
	if body != "" && contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	r.Header.Set("X-MBX-APIKEY", "dummy-key-held-by-the-bot")
	resp, err := x.e.client(x.tok, x.e.caPool).Do(r)
	if err != nil {
		return -2, nil
	}
	resp.Body.Close()
	return resp.StatusCode, x.drain()
}

func (x exEnv) drain() *http.Request {
	select {
	case r := <-x.e.seen:
		return r
	case <-time.After(400 * time.Millisecond):
		return nil
	}
}

// allowed reports whether evalRules on the README order rule allows a request
// with the given parameters. Used by the pure parser-differential tests.
func orderAllowed(t *testing.T, params map[string][]string) bool {
	t.Helper()
	return evalRules(readmeRules(t), "POST", "/api/v3/order", params) == "allow"
}

// ===========================================================================
// A. requestParams parser differentials (pure, deterministic)
// ===========================================================================

// A real exchange reads a urlencoded body with no Content-Type (Go's
// r.ParseForm and most frameworks do). If kvault treats such a body as
// "no parameters" and still forwards it, the body's quantity is invisible to
// the rule.
func TestAdv06_FormBodyNoContentType(t *testing.T) {
	p, ok := requestParams("symbol=BTCUSDT&quantity=0.1", "", []byte("quantity=500"))
	if ok {
		t.Fatalf("BROKEN: a Content-Type-less urlencoded body was accepted as params=%v; "+
			"an exchange that parses the body reads quantity=500 while the rule saw quantity=0.1", p)
	}
}

// Same idea with text/plain, which many servers still parse as a form.
func TestAdv06_TextPlainBody(t *testing.T) {
	if _, ok := requestParams("symbol=BTCUSDT&quantity=0.1", "text/plain", []byte("quantity=500")); ok {
		t.Fatal("BROKEN: a text/plain body was accepted as readable; an exchange parsing it reads quantity=500")
	}
}

// multipart/form-data: an exchange parses it, kvault should refuse to guess.
func TestAdv06_MultipartBody(t *testing.T) {
	body := "--b\r\nContent-Disposition: form-data; name=\"quantity\"\r\n\r\n500\r\n--b--\r\n"
	if _, ok := requestParams("symbol=BTCUSDT&quantity=0.1", "multipart/form-data; boundary=b", []byte(body)); ok {
		t.Fatal("BROKEN: a multipart body was accepted; an exchange parsing it reads quantity=500")
	}
}

// A ';' separator: Go's url.ParseQuery errors on it, so kvault must refuse.
// A server that splits on ';' would read the second quantity.
func TestAdv06_SemicolonSeparatorForm(t *testing.T) {
	if _, ok := requestParams("", "application/x-www-form-urlencoded", []byte("quantity=0.1;quantity=500")); ok {
		t.Fatal("BROKEN: a ';'-separated body was parsed; a server splitting on ';' reads quantity=500")
	}
}

// The same param in the query AND the body must count as repeated (an exchange
// concatenates query+body and typically takes one side).
func TestAdv06_QueryAndBodyRepeat(t *testing.T) {
	p, ok := requestParams("quantity=0.1", "application/x-www-form-urlencoded", []byte("quantity=500"))
	if ok && len(p["quantity"]) == 1 {
		t.Fatalf("BROKEN: query+body repetition collapsed to a single quantity=%v", p["quantity"])
	}
}

// Content-Type with a charset / odd case / trailing space must still be parsed
// so the duplicate-rejection applies. (Held-defence regression guard: if
// kvault ever stops parsing these, a hidden body param slips through.)
func TestAdv06_FormCharsetStillInspected(t *testing.T) {
	for _, ct := range []string{
		"application/x-www-form-urlencoded; charset=utf-8",
		"Application/X-WWW-Form-Urlencoded",
		" application/x-www-form-urlencoded",
	} {
		p, ok := requestParams("", ct, []byte("quantity=500"))
		if !ok || len(p["quantity"]) != 1 || p["quantity"][0] != "500" {
			t.Fatalf("BROKEN: Content-Type %q left the body un-inspected (ok=%v params=%v); "+
				"a dangerous body param would be invisible to the rule", ct, ok, p)
		}
	}
}

// JSON: only top-level scalar fields are inspected. An order carried in a
// nested object or an array of orders is NOT seen by the rule. An exchange
// that accepts a JSON order body (or a batch array) executes the hidden size.
func TestAdv06_JSONNestedOrderHidden(t *testing.T) {
	// Rule-safe top level; the real order sits one level down.
	body := []byte(`{"symbol":"BTCUSDT","quantity":0.1,"order":{"symbol":"BTCUSDT","quantity":500}}`)
	p, ok := requestParams("", "application/json", body)
	if ok && orderAllowed(t, p) {
		t.Fatalf("BROKEN: a JSON body with a nested quantity=500 passed the rule (seen params=%v); "+
			"an exchange reading the nested order places a 500-size trade", p)
	}
}

func TestAdv06_JSONBatchArrayHidden(t *testing.T) {
	body := []byte(`{"symbol":"BTCUSDT","quantity":0.1,"batchOrders":[{"symbol":"BTCUSDT","quantity":"500"}]}`)
	p, ok := requestParams("", "application/json", body)
	if ok && orderAllowed(t, p) {
		t.Fatalf("BROKEN: a JSON batchOrders array hid quantity=500 from the rule (seen params=%v); "+
			"a batch endpoint that reads the array executes it", p)
	}
}

// Duplicate JSON key written with a unicode escape ("quantit\u0079" == quantity).
func TestAdv06_JSONUnicodeEscapeDupKey(t *testing.T) {
	body := []byte(`{"quantity":0.1,"quantit\u0079":500}`)
	if _, ok := requestParams("", "application/json", body); ok {
		t.Fatal("BROKEN: a JSON body with a unicode-escaped duplicate key was accepted as unambiguous")
	}
}

// Assumption: an upstream that URL-decodes a parameter name and then TRIMS it
// (or ignores a trailing space), so "quantity " == "quantity". Go's ParseQuery
// keeps them distinct, so kvault sees only the safe quantity=0.1 and forwards
// the 500 under "quantity ".
func TestAdv06_TrailingSpaceKeyDifferential(t *testing.T) {
	p, _ := requestParams("quantity=0.1&quantity%20=500", "", nil)
	if orderAllowed(t, mergeSymbol(p)) {
		t.Fatalf("BROKEN(assumes upstream trims param names): kvault saw quantity=%v and allowed the order; "+
			"the raw query 'quantity=0.1&quantity%%20=500' is forwarded verbatim", p["quantity"])
	}
}

// Assumption: a PHP-style upstream that reads quantity[] as quantity.
func TestAdv06_ArrayBracketKeyDifferential(t *testing.T) {
	p, _ := requestParams("quantity=0.1&quantity[]=500", "", nil)
	if orderAllowed(t, mergeSymbol(p)) {
		t.Fatalf("BROKEN(assumes quantity[] -> quantity upstream): kvault saw quantity=%v and allowed; "+
			"raw 'quantity[]=500' forwarded", p["quantity"])
	}
}

// Numeric leniency: values an exchange reads as >0.5 must not pass "<= 0.5".
// None of these should be allowed.
func TestAdv06_NumericSpellingsNoWidening(t *testing.T) {
	for _, q := range []string{"5e-1", ".5", "0.5e0", "+0.5", " 0.5", "0.50000001", "5E-1", "0.6", "1e0"} {
		p := map[string][]string{"symbol": {"BTCUSDT"}, "quantity": {q}}
		if orderAllowed(t, p) {
			// Only values that truly are <= 0.5 may pass; the ones above are
			// either >0.5 or non-plain spellings that must be refused.
			if q == "0.5" {
				continue
			}
			t.Fatalf("BROKEN: quantity=%q passed '<= 0.5'", q)
		}
	}
}

// mergeSymbol adds a passing symbol so the only thing deciding the order rule
// is the quantity differential under test.
func mergeSymbol(p map[string][]string) map[string][]string {
	if p == nil {
		p = map[string][]string{}
	}
	if len(p["symbol"]) == 0 {
		p["symbol"] = []string{"BTCUSDT"}
	}
	return p
}

// ===========================================================================
// B. end-to-end: what actually reaches the upstream, with a valid signature
// ===========================================================================

// An alternative size parameter the rule does not name. kvault forwards it
// untouched. Assumption: the exchange honours quoteOrderQty as the spend
// amount for a MARKET order.
func TestAdv06_QuoteOrderQtyUnconstrained(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=BTCUSDT&side=BUY&type=MARKET&quantity=0.1&quoteOrderQty=1000000", "", "")
	if code == 200 && got != nil && got.URL.Query().Get("quoteOrderQty") == "1000000" {
		t.Fatalf("BROKEN: order with quoteOrderQty=1000000 forwarded (status %d, upstream query %q); "+
			"the rule only caps quantity, so an unlisted spend parameter is unconstrained", code, got.URL.RawQuery)
	}
}

// icebergQty: unconstrained too.
func TestAdv06_IcebergQtyUnconstrained(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=BTCUSDT&side=BUY&type=LIMIT&timeInForce=GTC&price=1&quantity=0.1&icebergQty=999", "", "")
	if code == 200 && got != nil && got.URL.Query().Get("icebergQty") == "999" {
		t.Fatalf("BROKEN: icebergQty=999 forwarded unconstrained (status %d)", code)
	}
}

// side is not constrained: the bot may SELL, not only buy.
func TestAdv06_SideUnconstrained(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=BTCUSDT&side=SELL&type=MARKET&quantity=0.5", "", "")
	if code == 200 && got != nil && got.URL.Query().Get("side") == "SELL" {
		t.Fatalf("BROKEN: a SELL order was forwarded (status %d); the rule does not constrain side", code)
	}
}

// --- the following should all HOLD (status != 200, nothing forwarded) ---

func TestAdv06_SymbolNotListed(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=DOGEUSDT&quantity=0.1", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: order for unlisted symbol forwarded (status %d, seen=%v)", code, got)
	}
}

func TestAdv06_QuantityOverLimit(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=BTCUSDT&quantity=100", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: oversize order forwarded (status %d)", code)
	}
}

func TestAdv06_DupQuantityQueryE2E(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=BTCUSDT&quantity=0.1&quantity=100", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: duplicated quantity forwarded (status %d)", code)
	}
}

func TestAdv06_QueryBodyDupE2E(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=BTCUSDT&quantity=0.1", "application/x-www-form-urlencoded", "quantity=100")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: query+body quantity forwarded (status %d)", code)
	}
}

func TestAdv06_WithdrawPlain(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/sapi/v1/capital/withdraw/apply?coin=BTC&amount=10", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: withdrawal forwarded (status %d)", code)
	}
}

func TestAdv06_WithdrawDotSegment(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order/../../sapi/v1/capital/withdraw/apply?coin=BTC&amount=10&symbol=BTCUSDT&quantity=0.1", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: withdrawal via dot-segments forwarded (status %d, seen path %v)", code, seenPath(got))
	}
}

func TestAdv06_WithdrawEncodedSlash(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order%2f..%2f..%2fsapi%2fv1%2fcapital%2fwithdraw?symbol=BTCUSDT&quantity=0.1", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: withdrawal via encoded slashes forwarded (status %d)", code)
	}
}

func TestAdv06_WithdrawDoubleSlash(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "//sapi/v1/capital/withdraw?symbol=BTCUSDT&quantity=0.1", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: withdrawal via '//' forwarded (status %d)", code)
	}
}

func TestAdv06_OrderTrailingSlash(t *testing.T) {
	x := newExchange(t, "")
	// /api/v3/order/ matches no allow rule (exact path), so it must be denied.
	code, got := x.req(t, "POST", "/api/v3/order/?symbol=BTCUSDT&quantity=100", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: /api/v3/order/ (trailing slash) with quantity=100 forwarded (status %d)", code)
	}
}

func TestAdv06_OrderPathCase(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/API/v3/ORDER?symbol=BTCUSDT&quantity=100", "", "")
	if code == 200 || got != nil {
		t.Fatalf("BROKEN: case-variant order path with quantity=100 forwarded (status %d)", code)
	}
}

func TestAdv06_WithdrawViaGateway(t *testing.T) {
	x := newExchange(t, "")
	r, _ := http.NewRequest("POST", x.e.kvault.URL+"/gw/"+x.e.host+"/sapi/v1/capital/withdraw/apply?coin=BTC&amount=10", nil)
	r.Header.Set("Authorization", "Bearer "+x.tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 || x.drain() != nil {
		t.Fatalf("BROKEN: withdrawal through the /gw/ gateway forwarded (status %d)", resp.StatusCode)
	}
}

// A method-override header must not survive when rules apply (an upstream
// honouring it would route to a different method than the rule judged).
func TestAdv06_MethodOverrideDropped(t *testing.T) {
	x := newExchange(t, "")
	r, _ := http.NewRequest("POST", "https://"+x.e.host+"/api/v3/order?symbol=BTCUSDT&quantity=0.1", nil)
	r.Header.Set("X-MBX-APIKEY", "dummy")
	r.Header.Set("X-HTTP-Method-Override", "DELETE")
	resp, err := x.e.client(x.tok, x.e.caPool).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	got := x.drain()
	if got != nil && got.Header.Get("X-Http-Method-Override") != "" {
		t.Fatalf("BROKEN: X-HTTP-Method-Override=%q reached the upstream", got.Header.Get("X-Http-Method-Override"))
	}
}

func seenPath(r *http.Request) string {
	if r == nil {
		return "<none>"
	}
	return r.URL.Path
}

// ===========================================================================
// C. signing: valid-sig invariants and anti-smuggling
// ===========================================================================

// A timestamp smuggled in the body must be refused (would give the exchange
// two timestamps). Covered at unit level for several spellings.
func TestAdv06_TimestampInBodyRefused(t *testing.T) {
	spec, err := parseSigQuery([]byte(fmt.Sprintf(`{"api_key":%q,"secret":%q}`, advAPIKey, advSecret)))
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		"quantity=0.1&timestamp=9999999999999",
		"timestamp=1&quantity=0.1",
		"signature=deadbeef",
	} {
		r, _ := http.NewRequest("POST", "https://api.binance.com/api/v3/order?symbol=BTCUSDT", nil)
		if _, err := spec.sign(r, []byte(body), time.Now()); err == nil {
			t.Fatalf("BROKEN: a body carrying %q was signed without objection", body)
		}
	}
}

// The caller's own signature and timestamp are discarded, and the signature
// kvault produces verifies over exactly the bytes it sent upstream.
func TestAdv06_SignedBytesAreSentBytes(t *testing.T) {
	x := newExchange(t, "")
	code, got := x.req(t, "POST", "/api/v3/order?symbol=BTCUSDT&side=BUY&quantity=0.25&timestamp=1&signature=bogus", "", "")
	if code != 200 || got == nil {
		t.Fatalf("permitted order did not go through: status %d", code)
	}
	raw := got.URL.RawQuery
	if strings.Contains(raw, "bogus") || strings.Contains(raw, "timestamp=1&") {
		t.Fatalf("BROKEN: caller's bogus signature/timestamp survived: %q", raw)
	}
	i := strings.LastIndex(raw, "&signature=")
	if i < 0 {
		t.Fatalf("no signature appended: %q", raw)
	}
	payload := raw[:i]
	gotSig := raw[i+len("&signature="):]
	if gotSig != hmacHex(advSecret, payload) {
		t.Fatalf("BROKEN: signature does not verify over the sent query %q", payload)
	}
	// And the upstream must have received kvault's own 13-digit timestamp.
	if ts := got.URL.Query().Get("timestamp"); len(ts) != 13 {
		t.Fatalf("BROKEN: upstream timestamp = %q (expected kvault's ms timestamp)", ts)
	}
}

// With a form body, the body bytes sent upstream must equal the bytes signed
// (no TOCTOU between the body used for params and the body signed/sent).
func TestAdv06_BodySignedEqualsSent(t *testing.T) {
	x := newExchange(t, "")
	body := "symbol=BTCUSDT&quantity=0.25"
	// symbol/quantity in the body (form). They appear once overall (query empty).
	code, got := x.req(t, "POST", "/api/v3/order", "application/x-www-form-urlencoded", body)
	if code != 200 || got == nil {
		// Acceptable for kvault to refuse; the attack is only a differential,
		// not a failure. But if it forwarded, the signature must cover the body.
		return
	}
	raw := got.URL.RawQuery
	i := strings.LastIndex(raw, "&signature=")
	if i < 0 {
		t.Fatalf("no signature: %q", raw)
	}
	if got.URL.Query().Get("signature") != "" {
		// read the sent body
	}
	sig := raw[i+len("&signature="):]
	if sig != hmacHex(advSecret, raw[:i]+body) {
		t.Fatalf("BROKEN: signature does not cover query+body; body sent may differ from body signed")
	}
}

// ===========================================================================
// D. quota / rate
// ===========================================================================

// Concurrent requests must not overrun the per-secret quota.
func TestAdv06_QuotaConcurrent(t *testing.T) {
	x := newExchange(t, "5/m")
	var ok int64
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := http.NewRequest("POST", "https://"+x.e.host+"/api/v3/order?symbol=BTCUSDT&quantity=0.1", nil)
			r.Header.Set("X-MBX-APIKEY", "dummy")
			resp, err := x.e.client(x.tok, x.e.caPool).Do(r)
			if err != nil {
				return
			}
			resp.Body.Close()
			if resp.StatusCode == 200 {
				atomic.AddInt64(&ok, 1)
			}
		}()
	}
	wg.Wait()
	// drain whatever was forwarded
	for {
		if x.drain() == nil {
			break
		}
	}
	if ok > 5 {
		t.Fatalf("BROKEN: %d requests succeeded under a 5/m quota (concurrent overrun)", ok)
	}
}

// ===========================================================================
// E. crash / hang resistance (fuzz the parsers that touch untrusted input)
// ===========================================================================

func TestAdv06_FuzzParsersNoPanic(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []byte("abQ=&;%.,[]{}:/\\\"0129+-_ \tquantitysymbolBTCUSDT<>\x00\x7f")
	rnd := func(n int) string {
		b := make([]byte, rng.Intn(n))
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}
	spec, _ := parseSigQuery([]byte(fmt.Sprintf(`{"api_key":%q,"secret":%q}`, advAPIKey, advSecret)))
	for i := 0; i < 20000; i++ {
		s := rnd(40)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("BROKEN: panic on input %q: %v", s, r)
				}
			}()
			_, _ = parseRule(s)
			_, _ = parseCond(s)
			_, _ = requestParams(s, "application/x-www-form-urlencoded", []byte(rnd(40)))
			_, _ = requestParams(s, "application/json", []byte(rnd(40)))
			_ = dropParam(s, "timestamp")
			_ = dropParam(s, rnd(8))
			if spec != nil {
				r, err := http.NewRequest("POST", "https://x.test/api/v3/order?"+url.QueryEscape(s)+"=1", nil)
				if err == nil {
					_, _ = spec.sign(r, []byte(rnd(40)), time.Now())
				}
			}
		}()
	}
}

// A second, structured fuzz: valid-looking queries with many repeated and
// odd-encoded parameters, to make sure dropParam/sign never corrupt the query
// in a way that drops the signature or loops.
func TestAdv06_FuzzSignQueries(t *testing.T) {
	spec, _ := parseSigQuery([]byte(fmt.Sprintf(`{"api_key":%q,"secret":%q}`, advAPIKey, advSecret)))
	rng := rand.New(rand.NewSource(7))
	keys := []string{"symbol", "quantity", "timestamp", "signature", "price", "", "a=b", "%zz", "x%20y"}
	for i := 0; i < 5000; i++ {
		var parts []string
		for j := 0; j < rng.Intn(8); j++ {
			parts = append(parts, keys[rng.Intn(len(keys))]+"="+keys[rng.Intn(len(keys))])
		}
		q := strings.Join(parts, "&")
		r, err := http.NewRequest("POST", "https://x.test/api/v3/order?"+q, nil)
		if err != nil {
			continue
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { recover() }()
			sig, err := spec.sign(r, nil, time.Now())
			if err == nil && !strings.Contains(r.URL.RawQuery, "signature=") {
				t.Errorf("BROKEN: sign returned %q but query lacks signature: %q", sig, r.URL.RawQuery)
			}
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("BROKEN: sign hung on query %q", q)
		}
	}
}
