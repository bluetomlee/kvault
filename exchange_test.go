package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The example from Binance's public API documentation ("SIGNED endpoint
// examples for POST /api/v3/order", query-string variant).
func TestSigQueryMatchesDocumentedExample(t *testing.T) {
	spec, err := parseSigQuery([]byte(`{"api_key":"vmPUZE6mv9SD5VNHk4HlWFsOr6aKE2zvsw0MuIgwCIPy6utIco14y7Ju91duEh8A","secret":"NhqPtmdSJYdKjVHjA7PZj4Mge3R5YNiP1e3UZjInClVN65XAbvqqM6A7H5fATj0j"}`))
	if err != nil {
		t.Fatal(err)
	}
	// The caller sends a stale timestamp and a bogus signature; both go.
	r, _ := http.NewRequest("POST", "https://api.binance.com/api/v3/order?symbol=LTCBTC&side=BUY&type=LIMIT&timeInForce=GTC&quantity=1&price=0.1&recvWindow=5000&timestamp=1&signature=deadbeef", nil)
	sig, err := spec.sign(r, nil, time.UnixMilli(1499827319559))
	if err != nil {
		t.Fatal(err)
	}
	const want = "c8db56825ae71d6d79447849e617115f4a920fa2acdcab2b053c4b2838bd6b71"
	if sig != want {
		t.Fatalf("signature = %s, want %s", sig, want)
	}
	if r.URL.RawQuery != "symbol=LTCBTC&side=BUY&type=LIMIT&timeInForce=GTC&quantity=1&price=0.1&recvWindow=5000&timestamp=1499827319559&signature="+want {
		t.Errorf("query = %s", r.URL.RawQuery)
	}
	if r.Header.Get("X-MBX-APIKEY") == "" {
		t.Error("API key header not set")
	}
	// A timestamp smuggled into the body would give the exchange a second one to read.
	r2, _ := http.NewRequest("POST", "https://api.binance.com/api/v3/order?symbol=LTCBTC", nil)
	if _, err := spec.sign(r2, []byte("quantity=1&timestamp=9999999999999"), time.Now()); err == nil {
		t.Error("a timestamp in the body was accepted")
	}
}

func TestConditions(t *testing.T) {
	r, err := parseRule("POST /api/v3/order allow where symbol in BTCUSDT,ETHUSDT and quantity <= 0.5 and side = BUY")
	if err != nil {
		t.Fatal(err)
	}
	if r.String() != "POST /api/v3/order allow where symbol in BTCUSDT,ETHUSDT and quantity <= 0.5 and side = BUY" {
		t.Errorf("round trip: %s", r.String())
	}
	ok := func(q string) bool {
		p, _ := url.ParseQuery(q)
		return r.matches("POST", "/api/v3/order", p)
	}
	for _, q := range []string{"symbol=BTCUSDT&quantity=0.5&side=BUY", "symbol=ETHUSDT&quantity=0.001&side=BUY"} {
		if !ok(q) {
			t.Errorf("%s should match", q)
		}
	}
	for _, q := range []string{
		"symbol=DOGEUSDT&quantity=0.1&side=BUY", // symbol not listed
		"symbol=BTCUSDT&quantity=0.51&side=BUY", // over the limit
		"symbol=BTCUSDT&quantity=5e-1&side=BUY", // exponent spelling
		"symbol=BTCUSDT&quantity=-1&side=BUY",   // sign
		"symbol=BTCUSDT&quantity=0x1&side=BUY",  // hex
		"symbol=BTCUSDT&quantity=0.1&side=SELL",
		"symbol=BTCUSDT&side=BUY",                                   // parameter missing
		"symbol=BTCUSDT&symbol=DOGEUSDT&quantity=0.1&side=BUY",      // repeated
		"symbol=BTCUSDT&quantity=0.1&quantity=100000&side=BUY",      // repeated
		"symbol=BTCUSDT&quantity=0.1&side=BUY&Symbol=x&symbol=BTCU", // repeated
	} {
		if ok(q) {
			t.Errorf("%s should NOT match", q)
		}
	}
	for _, bad := range []string{"GET /x allow where", "GET /x allow where q <= abc", "GET /x allow where =1"} {
		if _, err := parseRule(bad); err == nil {
			t.Errorf("parseRule(%q) accepted", bad)
		}
	}
	// JSON bodies: scalars are readable, duplicate keys and trailing data are not.
	if p, ok := requestParams("", "application/json", []byte(`{"symbol":"BTCUSDT","quantity":0.25,"reduceOnly":true}`)); !ok || p["quantity"][0] != "0.25" || p["symbol"][0] != "BTCUSDT" {
		t.Errorf("JSON params: %v %v", p, ok)
	}
	// A nested object or a list could carry a second order the rules never see.
	for _, body := range []string{`{"quantity":0.1,"order":{"quantity":500}}`, `{"batchOrders":[{"quantity":"500"}]}`, `{"quantity":null}`} {
		if _, ok := requestParams("", "application/json", []byte(body)); ok {
			t.Errorf("a JSON body that is not flat was accepted: %s", body)
		}
	}
	// A rule with conditions covers the whole request: unnamed parameters disqualify it.
	strict, _ := parseRule("POST /o allow where quantity <= 0.5 and price any")
	for q, want := range map[string]bool{"quantity=0.1": true, "quantity=0.1&price=7": true, "quantity=0.1&quoteOrderQty=1000000": false, "quantity=0.1&quantity%20=9": false} {
		p, ok := requestParams(q, "", nil)
		if got := ok && strict.matches("POST", "/o", p); got != want {
			t.Errorf("%s: matched=%v, want %v", q, got, want)
		}
	}
	for _, body := range []string{`{"quantity":0.1,"quantity":100}`, `{"quantity":0.1}{"quantity":100}`, `[1]`, `not json`} {
		if _, ok := requestParams("", "application/json", []byte(body)); ok {
			t.Errorf("ambiguous JSON body accepted: %s", body)
		}
	}
	// The same parameter in query and body counts as repeated.
	p, _ := requestParams("quantity=0.1", "application/x-www-form-urlencoded", []byte("quantity=100"))
	if len(p["quantity"]) != 2 {
		t.Errorf("query+body repetition not visible: %v", p)
	}
	if _, ok := requestParams("", "text/plain", []byte("quantity=1")); ok {
		t.Error("a body of an unreadable type was treated as having no parameters")
	}
}

func TestExchangeEndToEnd(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		const apiKey, secret = "exchange-api-key-0123456789", "exchange-secret-abcdefghijklmnop"
		e := setupProxy(t, envOpts{split: split})
		val, _ := json.Marshal(sigQuerySpec{APIKey: apiKey, Secret: secret})
		spec := SecretSpec{Name: "trading/mm/spot", Kind: "sigquery", Value: val, Hosts: []string{e.host}, Quota: "3/m"}
		for _, s := range []string{
			"GET /api/v3/account allow",
			"POST /api/v3/order allow where symbol in BTCUSDT,ETHUSDT and quantity <= 0.5 and side in BUY,SELL",
			"* /sapi/v1/capital/* deny",
		} {
			r, err := parseRule(s)
			if err != nil {
				t.Fatal(err)
			}
			spec.Rules = append(spec.Rules, r)
		}
		mustSet(t, e.store, spec)
		tok := mustAgent(t, e.store, "mm-bot", "", "trading/*")

		order := func(query, body string) int {
			req, _ := http.NewRequest("POST", "https://"+e.host+"/api/v3/order?"+query, strings.NewReader(body))
			if body != "" {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			req.Header.Set("X-MBX-APIKEY", "dummy-key-held-by-the-bot")
			resp, err := e.client(tok, e.caPool).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		// Refused by the parameter rules; none of these may reach the exchange.
		for _, c := range []struct{ q, body string }{
			{"symbol=DOGEUSDT&quantity=0.1", ""},
			{"symbol=BTCUSDT&quantity=100", ""},
			{"symbol=BTCUSDT&quantity=0.1&quantity=100", ""},
			{"symbol=BTCUSDT&quantity=0.1", "quantity=100"},
			{"symbol=BTCUSDT", "quantity=0.1&timestamp=9999999999999"},
		} {
			if code := order(c.q, c.body); code == 200 {
				t.Errorf("order %q body %q was accepted", c.q, c.body)
			}
		}
		if code, _, _ := e.do(t, tok, "POST", "/sapi/v1/capital/withdraw/apply?coin=BTC&amount=10", nil); code != 403 {
			t.Errorf("withdrawal: status %d", code)
		}
		e.noUpstreamCall(t, "a refused order or withdrawal")

		// A permitted order: signed by kvault, with kvault's timestamp.
		if code := order("symbol=BTCUSDT&side=BUY&quantity=0.25&timestamp=1&signature=bogus", ""); code != 200 {
			t.Fatalf("permitted order: status %d", code)
		}
		got := <-e.seen
		if got.Header.Get("X-MBX-APIKEY") != apiKey {
			t.Errorf("API key header = %q", got.Header.Get("X-MBX-APIKEY"))
		}
		raw := got.URL.RawQuery
		i := strings.LastIndex(raw, "&signature=")
		if i < 0 || strings.Contains(raw, "bogus") || strings.Contains(raw, "timestamp=1&") {
			t.Fatalf("query as seen upstream: %s", raw)
		}
		if want := hmacHex(secret, raw[:i]); raw[i+len("&signature="):] != want {
			t.Errorf("signature does not verify over %q", raw[:i])
		}
		q, _ := url.ParseQuery(raw)
		if ts := q.Get("timestamp"); len(ts) != 13 {
			t.Errorf("timestamp = %q", ts)
		}
		// Quota: 3 per minute for this secret; the permitted order used one.
		// Requests the rules refused used none.
		for i, want := range []int{200, 200, 429} {
			if code := order("symbol=ETHUSDT&quantity=0.1&side=SELL", ""); code != want {
				t.Errorf("order %d under quota: status %d, want %d", i+2, code, want)
			}
		}
		if strings.Contains(e.audit.String(), secret) {
			t.Error("exchange secret in the audit log")
		}
	})
}

func hmacHex(key, payload string) string {
	return func() string { b := hmacSHA256([]byte(key), payload); return hexString(b) }()
}

func hexString(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, d[c>>4], d[c&15])
	}
	return string(out)
}

func TestSigQueryEd25519(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	val, _ := json.Marshal(sigQuerySpec{APIKey: "ed25519-api-key-000", Algo: "ed25519", PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	spec, err := parseSigQuery(val)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest("POST", "https://x.test/api/v3/order?symbol=BTCUSDT", nil)
	sig, err := spec.sign(r, []byte("quantity=1"), time.UnixMilli(1700000000000))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(sig)
	if !ed25519.Verify(pub, []byte("symbol=BTCUSDT&timestamp=1700000000000quantity=1"), raw) {
		t.Error("Ed25519 signature does not verify")
	}
	if !strings.HasSuffix(r.URL.RawQuery, "&signature="+url.QueryEscape(sig)) {
		t.Errorf("query = %s", r.URL.RawQuery)
	}
	if _, err := parseSigQuery([]byte(strings.Replace(string(val), `"ed25519"`, `"rsa-sha256"`, 1))); err == nil {
		t.Error("an Ed25519 key was accepted for rsa-sha256")
	}
}

func TestQueryParamInjection(t *testing.T) {
	e := setupProxy(t, envOpts{})
	s := static("maps", "vendor/key+with=odd&chars", e.host)
	s.Query = "api_key"
	mustSet(t, e.store, s)
	tok := mustAgent(t, e.store, "bot", "", "maps")
	code, body, _ := e.do(t, tok, "GET", "/geocode?q=x&api_key=dummy", nil)
	if code != 200 {
		t.Fatalf("status %d %s", code, body)
	}
	got := <-e.seen
	q := got.URL.Query()
	if q.Get("api_key") != "vendor/key+with=odd&chars" || len(q["api_key"]) != 1 || q.Get("q") != "x" {
		t.Errorf("query as seen upstream: %s", got.URL.RawQuery)
	}
}
