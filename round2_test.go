package main

// Second-round review. Every test FAILS when the attack it describes
// succeeds and passes when kvault holds.
//
//	go test -race -count=1 -run Round2 -v ./...

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// redactHeader's "any 6-byte fragment => withhold the whole value" rule is an
// oracle. An upstream that reflects one request header (CORS Origin
// reflection is everywhere) tells the agent whether a 6-byte guess is a
// window of the secret. Vendor prefixes give the first 5 bytes for free, so
// the secret falls one character at a time.
// ---------------------------------------------------------------------------

func TestRound2_HeaderFragmentOracle(t *testing.T) {
	const prefix = "sk-ant-api03-" // public knowledge
	const secret = prefix + "Qz7_kP2-xW9bLm4T"
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
		}
		io.WriteString(w, "ok")
	}))
	api := static("api", secret, e.host)
	api.Header, api.Format = "X-Api-Key", "{}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	hc := e.client(tok)

	probe := func(guess string) bool {
		req, _ := http.NewRequest("GET", "https://"+e.host+"/", nil)
		req.Header.Set("Origin", "https://"+guess)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return strings.HasPrefix(resp.Header.Get("Access-Control-Allow-Origin"), "[REDACTED")
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	known, requests := prefix, 0
	for {
		found := false
		for _, c := range alphabet {
			requests++
			if probe(known[len(known)-5:] + string(c)) {
				known += string(c)
				found = true
				break
			}
		}
		if !found || len(known) > 200 {
			break
		}
	}
	if known == secret {
		t.Errorf("agent recovered the full secret %q in %d requests through the header-fragment oracle", known, requests)
	}
}

// The same rule replaces unrelated header values that merely share six bytes
// with a secret. Every JWT starts with the same base64 header.
func TestRound2_HeaderFragmentFalsePositive(t *testing.T) {
	scrub := []usedSecret{{"idp", []byte("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJrdmF1bHQifQ.c2lnbmF0dXJlLW9uZQ")}}
	other := "session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzb21lb25lIGVsc2UifQ.ZGlmZmVyZW50; Path=/"
	if got := redactHeader(other, scrub); got != other {
		t.Errorf("an unrelated Set-Cookie was replaced by %q", got)
	}
}

// ---------------------------------------------------------------------------
// Audit: an unauthenticated request with a non-UTF-8 path byte writes an
// entry whose MAC can never be recomputed (json.Marshal writes the six
// characters \ufffd for the bad byte; after a round trip the string holds a
// real U+FFFD, which marshals as three raw bytes). The log then fails
// verification and OpenAudit refuses to start.
//
// Toolchain-dependent: holds on a Go whose encoding/json is backed by json
// v2 (it writes the raw U+FFFD both times), fails with the classic encoder:
//
//	GOEXPERIMENT=nojsonv2 go test -run Round2_AuditBricked ./...
// ---------------------------------------------------------------------------

func TestRound2_AuditBrickedByInvalidUTF8Path(t *testing.T) {
	e := redSetup(t, http.NotFoundHandler())
	c, err := net.Dial("tcp", proxyHostport(e.kvault))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET /gw/x.example.com/%%ff HTTP/1.1\r\nHost: kvault\r\nConnection: close\r\n\r\n")
	io.Copy(io.Discard, c)
	if e.audit.String() == "" {
		t.Skip("request left no audit entry")
	}
	if _, _, err := VerifyAudit(strings.NewReader(e.audit.String()), e.store.auditKey); err != nil {
		t.Errorf("one unauthenticated request made the audit log unverifiable: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Approval: after the wait only the token is re-checked. A secret deleted
// (or re-ruled) while the request was parked is still used.
// ---------------------------------------------------------------------------

func TestRound2_ApprovalUsesSecretDeletedDuringWait(t *testing.T) {
	e := setupProxy(t, envOpts{approval: 5 * time.Second})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	r, _ := parseRule("* * approve")
	api.Rules = []Rule{r}
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")

	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequest("POST", "https://"+e.host+"/transfer", nil)
		if resp, err := e.client(tok, e.caPool).Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	var id string
	for i := 0; i < 400 && id == ""; i++ {
		if l := e.core.Approvals.List(); len(l) == 1 {
			id = l[0].ID
		} else {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if id == "" {
		t.Fatal("request never became pending")
	}
	if err := e.store.DeleteSecret("api"); err != nil {
		t.Fatal(err)
	}
	e.core.Approvals.Decide(id, true)
	<-done
	select {
	case got := <-e.seen:
		if strings.Contains(got.Header.Get("Authorization"), testSecret) {
			t.Error("a secret deleted while the request waited for approval was still injected")
		}
	default:
	}
}

// ---------------------------------------------------------------------------
// Audit failure: the response is withheld, but only after the request has
// already been sent upstream with the secret. A state-changing call then
// happens with no record at all.
// ---------------------------------------------------------------------------

func TestRound2_UnauditedSideEffect(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	e.core.Audit = NewAudit(failWriter{}, e.store.auditKey)
	// (The connection itself may now be refused when nothing can be recorded.)
	if req, err := http.NewRequest("DELETE", "https://"+e.host+"/everything", nil); err == nil {
		if resp, err := e.client(tok, e.caPool).Do(req); err == nil {
			resp.Body.Close()
		}
	}
	select {
	case got := <-e.seen:
		if strings.Contains(got.Header.Get("Authorization"), testSecret) {
			t.Errorf("%s %s reached the upstream with the secret although no audit entry could be written", got.Method, got.URL.Path)
		}
	default:
	}
}

// ---------------------------------------------------------------------------
// SigV4: every request is buffered whole (up to 32 MB) with no cap on how
// many are buffered at once and no body read deadline. A handful of stalled
// uploads pin memory indefinitely.
// ---------------------------------------------------------------------------

func TestRound2_SigV4BufferedBodiesUnbounded(t *testing.T) {
	e := setupProxy(t, envOpts{})
	val, _ := json.Marshal(sigv4Spec{AccessKeyID: "AKIDREAL", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", Region: "us-east-1", Service: "bedrock"})
	mustSet(t, e.store, SecretSpec{Name: "aws", Kind: "sigv4", Value: val, Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "relay", "", "aws")

	const conns, size = 8, 16 << 20
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	chunk := make([]byte, 1<<20)
	var wg sync.WaitGroup
	for i := 0; i < conns; i++ {
		c, err := net.Dial("tcp", proxyHostport(e.kvault))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		wg.Add(1)
		go func() {
			defer wg.Done()
			fmt.Fprintf(c, "POST /gw/%s/model/x/invoke HTTP/1.1\r\nHost: kvault\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", e.host, tok, size)
			for sent := 0; sent < size-len(chunk); sent += len(chunk) {
				if _, err := c.Write(chunk); err != nil {
					return
				}
			}
			// ...and never send the last megabyte.
		}()
	}
	wg.Wait()
	var grown uint64
	for i := 0; i < 30; i++ {
		if now := heap(); now > before {
			grown = now - before
		}
		if grown > 64<<20 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if grown > 64<<20 {
		t.Errorf("%d stalled sigv4 uploads pinned %d MB of heap; nothing bounds concurrent buffering or body read time", conns, grown>>20)
	}
	e.noUpstreamCall(t, "an unfinished upload")
}

// ---------------------------------------------------------------------------
// WebSocket: the token is checked at the handshake only. A revoked agent
// keeps its credentialed connection for as long as it likes.
// ---------------------------------------------------------------------------

func TestRound2_WebSocketSurvivesRevocation(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	api.Upgrade = true
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")

	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	writeReq(tc, "GET /ws HTTP/1.1", e.host, map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("upgrade failed: %v %v", resp, err)
	}
	<-e.seen
	if err := e.store.DeleteAgent("bot"); err != nil {
		t.Fatal(err)
	}
	// Give any revocation watcher ample time.
	time.Sleep(2 * time.Second)
	tc.SetDeadline(time.Now().Add(2 * time.Second))
	tc.Write([]byte("still here\n"))
	if line, err := br.ReadString('\n'); err == nil && line == "echo:still here\n" {
		t.Error("a revoked agent still exchanges data over its upgraded connection 2s after revocation")
	}
}

// An upstream answering 101 to a request that did not ask for an upgrade
// must not hand the agent a raw socket.
func TestRound2_Unasked101(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nRAW:%s\n", r.Header.Get("Authorization"))
		brw.Flush()
	}))
	tok := e.bindStatic(t)
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	// Upgrade header without the Connection token: not a real upgrade request.
	writeReq(tc, "GET / HTTP/1.1", e.host, map[string]string{"Upgrade": "websocket"})
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	tc.SetDeadline(time.Now().Add(500 * time.Millisecond))
	rest, _ := io.ReadAll(io.LimitReader(br, 4096))
	if resp.StatusCode == 101 || strings.Contains(string(rest), testSecret) {
		t.Errorf("unasked 101 was relayed: %d %q", resp.StatusCode, rest)
	}
}

// ---------------------------------------------------------------------------
// Minter: sweep drops the slot from the map after revoking, deciding on a
// read of s.l made without the slot lock. A mint in flight at that moment
// stores its lease in a slot nothing references any more: the credential is
// never revoked (not on expiry, not on shutdown, not when the agent is
// removed) and Cached no longer knows it.
// ---------------------------------------------------------------------------

type r2RT func(*http.Request) (*http.Response, error)

func (f r2RT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRound2_MinterOrphansLease(t *testing.T) {
	st, _ := newTestStore(t)
	spec, _ := json.Marshal(credSpec{
		Mint:   &httpSpec{URL: "https://mint.test/mint"},
		Revoke: &httpSpec{URL: "https://mint.test/revoke/{token}"},
	})
	mustSet(t, st, SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{"db.test"}})
	tok := mustAgent(t, st, "a", "", "db")
	ag := st.Authenticate(tok)
	sec := st.Resolve(ag, "db.test:443")[0]
	plain, err := st.Reveal(sec)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	mints, revoked := 0, []string{}
	var revokeGate, mintGate, revokeStarted, mintStarted chan struct{}
	reply := func(body string) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	rt := r2RT(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/revoke/") {
			mu.Lock()
			revoked = append(revoked, strings.TrimPrefix(r.URL.Path, "/revoke/"))
			gate, started := revokeGate, revokeStarted
			revokeGate, revokeStarted = nil, nil
			mu.Unlock()
			if gate != nil {
				close(started)
				<-gate
			}
			return reply("")
		}
		mu.Lock()
		mints++
		n := mints
		gate, started := mintGate, mintStarted
		mintGate, mintStarted = nil, nil
		mu.Unlock()
		if gate != nil {
			close(started)
			<-gate
		}
		return reply(fmt.Sprintf(`{"token":"minted-credential-%d"}`, n))
	})
	m := NewMinter(st, func() http.RoundTripper { return rt })
	defer close(m.stop)

	first, err := m.Token(sec, plain, ag.TokenHash)
	if err != nil {
		t.Fatal(err)
	}
	// Age the lease past its grace period, as 5 minutes would.
	s := m.slot(leaseKey(sec, ag.TokenHash), false)
	s.mu.Lock()
	s.l.exp = time.Now().Add(-time.Minute)
	s.mu.Unlock()

	rg, rs, mg, ms := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	mu.Lock()
	revokeGate, revokeStarted, mintGate, mintStarted = rg, rs, mg, ms
	mu.Unlock()

	swept := make(chan struct{})
	go func() { m.sweep(false); close(swept) }() // revoking the old lease, slowly
	<-rs
	var second string
	minted := make(chan struct{})
	go func() { second, _ = m.Token(sec, plain, ag.TokenHash); close(minted) }() // the agent's next request
	<-ms
	close(rg)
	<-swept
	close(mg)
	<-minted

	if second == "" || second == first {
		t.Fatalf("second mint returned %q", second)
	}
	if got := m.Cached(sec, ag.TokenHash); got != second {
		t.Errorf("live credential %q is no longer tracked by the minter (Cached = %q)", second, got)
	}
	m.sweep(true) // shutdown
	mu.Lock()
	all := strings.Join(revoked, ",")
	mu.Unlock()
	if !strings.Contains(all, second) {
		t.Errorf("credential %q was never revoked at shutdown (revoked: %s)", second, all)
	}
}

// ---------------------------------------------------------------------------
// Redaction: percent-encoding with lower-case hex digits is as common as
// upper-case. AWS secret keys routinely contain '/' and '+'.
// ---------------------------------------------------------------------------

func TestRound2_LowercasePercentEncodedEcho(t *testing.T) {
	const secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	enc := strings.NewReplacer("/", "%2f", "+", "%2b").Replace(secret)
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := strings.NewReplacer("/", "%2f", "+", "%2b").Replace(r.Header.Get("X-Api-Key"))
		fmt.Fprintf(w, "next=/cb?key=%s", v)
	}))
	api := static("api", secret, e.host)
	api.Header = "X-Api-Key"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	resp, err := e.client(tok).Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), enc) {
		t.Errorf("percent-encoded secret (lower-case hex) reached the agent: %q", body)
	}
}

// ---------------------------------------------------------------------------
// Part A controls that are expected to hold.
// ---------------------------------------------------------------------------

func TestRound2_HostVariants(t *testing.T) {
	for _, hp := range []string{
		"[2001:db8::bad%25.example.com]:443", "[::ffff:1.2.3.4]:443", "a.example.com.:443",
		"evil.com\x00.example.com:443", "evil.com#.example.com:443", "evil.com/.example.com:443",
		"evil.com@a.example.com:443", "a..example.com:443", ".example.com:443", "a.example.com:0443x",
		"a.example.com:443:443", "a_b.example.com:443", "a.example.com:99999", " a.example.com:443",
	} {
		if validHostPort(hp) || hostMatch("*.example.com", hp) {
			t.Errorf("%q accepted", hp)
		}
	}
	if hostMatch("*.example.com", "example.com:443") || hostMatch("*.example.com", "badexample.com:443") {
		t.Error("wildcard matched outside its domain")
	}
}

func TestRound2_ConnectionHeaderCannotDropSigner(t *testing.T) {
	e := setupProxy(t, envOpts{})
	val, _ := json.Marshal(hmacSpec{Key: "iflow-real-api-key-123456", SignHeader: "X-Sig", Payload: "{method}:{path}"})
	mustSet(t, e.store, SecretSpec{Name: "h", Kind: "hmac", Value: val, Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}"})
	tok := mustAgent(t, e.store, "bot", "", "h")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	writeReq(tc, "GET /x HTTP/1.1", e.host, map[string]string{"Connection": "X-Sig, Authorization", "X-Sig": "mine"})
	readResp(t, br)
	got := <-e.seen
	if got.Header.Get("X-Sig") == "" || got.Header.Get("X-Sig") == "mine" || got.Header.Get("Authorization") == "" {
		t.Errorf("signature or key header missing upstream: X-Sig=%q Authorization=%q", got.Header.Get("X-Sig"), got.Header.Get("Authorization"))
	}
}
