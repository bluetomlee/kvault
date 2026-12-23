package main

// Regression tests for the findings of the security audit, and tests for
// request signing and WebSocket support.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- audit finding 1: host matching ----------

func TestFix_HostMatchRejectsOddHosts(t *testing.T) {
	for _, h := range []string{
		"[2001:db8::bad%.example.com]:443", // zone smuggles the suffix
		"2001:db8::bad%.example.com",
		"a.example.com.:443",
		"a_b.example.com:443",
		"user@a.example.com:443",
		"a..example.com:443",
		".example.com:443",
	} {
		if hostMatch("*.example.com", h) {
			t.Errorf("hostMatch(*.example.com, %q) = true", h)
		}
	}
	for _, hp := range []string{"[::1]:443", "a.example.com:0", "a.example.com:99999", "a.example.com", ":443", "[fe80::1%25en0]:443"} {
		if validHostPort(hp) {
			t.Errorf("validHostPort(%q) = true", hp)
		}
	}
	st, _ := newTestStore(t)
	for _, bad := range []string{"[::1]", "exa mple.com", "a/b", "*", "*.*.com", "host:port"} {
		if err := st.SetSecret(static("x", testSecret, bad)); err == nil {
			t.Errorf("host binding %q accepted", bad)
		}
	}
}

func TestFix_ConnectToIPv6ZoneIsRefused(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true})
	api := static("api", testSecret, "*.example.com")
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	req, _ := http.NewRequest("GET", "https://[::1%25.example.com]:"+strings.Split(e.host, ":")[1]+"/", nil)
	if resp, err := e.client(tok, e.caPool).Do(req); err == nil {
		resp.Body.Close()
		t.Error("CONNECT to an IPv6 literal with a zone was accepted")
	}
	e.noUpstreamCall(t, "a CONNECT to an IPv6 zone literal")
}

// ---------- audit finding 2: redaction ----------

func TestFix_StoreThenFetch(t *testing.T) {
	var mu sync.Mutex
	stored := ""
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "PUT" {
			stored = r.Header.Get("X-Meta")
			return
		}
		fmt.Fprint(w, "meta=", stored)
	}))
	mustSet(t, e.store, static("ph", "placeholder-secret-value-42", e.host))
	tok := mustAgent(t, e.store, "bot", "", "ph")
	req, _ := http.NewRequest("PUT", "https://"+e.host+"/obj", nil)
	req.Header.Set("X-Meta", "{{kvault:ph}}")
	resp, err := e.client(tok).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = e.client(tok).Get("https://" + e.host + "/obj") // uses no secret
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "placeholder-secret-value-42") {
		t.Errorf("secret stored by one request was read back by the next: %q", body)
	}
}

func TestFix_EncodedEchoes(t *testing.T) {
	const secret = "sk/with+slash/and+plus=="
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := injectedToken(r)
		js, _ := json.Marshal(v)
		fmt.Fprintf(w, "json=%s slash=%s url=%s hex=%s", js, strings.ReplaceAll(v, "/", `\/`), url.QueryEscape(v), hex.EncodeToString([]byte(v)))
	}))
	api := static("api", secret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	resp, err := e.client(tok).Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, leak := range []string{secret, `sk\/with`, url.QueryEscape(secret), hex.EncodeToString([]byte(secret))} {
		if strings.Contains(string(body), leak) {
			t.Errorf("encoded form %q of the secret reached the agent: %s", leak, body)
		}
	}
}

// ---------- audit finding 3: audit log abuse ----------

func TestFix_OversizedPathCannotBreakAudit(t *testing.T) {
	e := redSetup(t, http.NotFoundHandler())
	resp, err := http.Get(e.kvault.URL + "/gw/x.example.com/" + strings.Repeat("<", 200<<10))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	log := e.audit.String()
	if len(log) > 8<<10 {
		t.Errorf("an unauthenticated request wrote %d bytes to the audit log", len(log))
	}
	if _, _, err := VerifyAudit(strings.NewReader(log), e.store.auditKey); err != nil {
		t.Errorf("audit log no longer verifies: %v", err)
	}
	// Even a very long line must not make verification itself fail.
	big := &syncBuffer{}
	a := NewAudit(big, e.store.auditKey)
	a.Log(&AuditEntry{Mode: "mitm", Decision: "allow", Secrets: []string{strings.Repeat("s", 5<<20)}})
	if _, _, err := VerifyAudit(strings.NewReader(big.String()), e.store.auditKey); err != nil {
		t.Errorf("a long line broke verification: %v", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestFix_NoAuditNoResponse(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	e.core.Audit = NewAudit(failWriter{}, e.store.auditKey)
	// With nothing recordable, even the connection is refused now.
	resp, err := e.client(tok, e.caPool).Get("https://" + e.host + "/")
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 || strings.Contains(string(body), "you sent") {
			t.Errorf("response delivered although the audit entry could not be written: %d %q", resp.StatusCode, body)
		}
	}
	e.noUpstreamCall(t, "a request that could not be audited")
}

// ---------- audit finding 4: SSRF through passthrough ----------

func TestFix_PassthroughRefusesInternalAddresses(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true, guard: true})
	tok := mustAgent(t, e.store, "bot", "", "unrelated")
	up := x509.NewCertPool()
	up.AddCert(e.upstream.Certificate())
	if resp, err := e.client(tok, up).Get("https://" + e.host + "/"); err == nil {
		resp.Body.Close()
		t.Error("passthrough tunnelled to a loopback address")
	}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "internal data") }))
	defer internal.Close()
	resp, err := e.client(tok, nil).Get(internal.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "internal data") {
		t.Error("plain-HTTP passthrough reached a loopback server")
	}
	e.noUpstreamCall(t, "a passthrough request to an internal address")
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "fe80::1", "0.0.0.0"} {
		if !internalIP(mustIP(ip)) {
			t.Errorf("%s not treated as internal", ip)
		}
	}
	if internalIP(mustIP("93.184.216.34")) || internalIP(mustIP("2606:2800:220:1::1")) {
		t.Error("a public address was treated as internal")
	}
}

func mustIP(s string) net.IP { return net.ParseIP(s) }

// ---------- audit findings 5 and 8: request shape, rules ----------

func TestFix_RequestShapeAndOverrides(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	for _, s := range []string{"DELETE * deny", "* * allow"} {
		r, _ := parseRule(s)
		api.Rules = append(api.Rules, r)
	}
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")

	if status, _, _ := e.do(t, tok, "POST", "/things", map[string]string{"X-HTTP-Method-Override": "DELETE", "X-Method-Override": "DELETE"}); status != 200 {
		t.Fatalf("status %d", status)
	}
	got := <-e.seen
	if got.Header.Get("X-Http-Method-Override") != "" || got.Header.Get("X-Method-Override") != "" {
		t.Error("a method-override header reached the upstream past a method rule")
	}
	for _, path := range []string{"/x/..;/admin", "/x;a=b/y", "/x%3b/y"} {
		if status, _, _ := e.do(t, tok, "GET", path, nil); status != 403 {
			t.Errorf("GET %s: status %d, want 403", path, status)
		}
	}
	if status, _, _ := e.do(t, tok, "GET", "/repos/prod%0d%1b[2Kapproval%20needed", nil); status != 400 {
		t.Errorf("control characters in the path: status %d, want 400", status)
	}
	e.noUpstreamCall(t, "a malformed request")

	// "Connection: Authorization" must not strip the injected header.
	if status, _, _ := e.do(t, tok, "GET", "/ok", map[string]string{"Connection": "Authorization"}); status != 200 {
		t.Fatalf("status %d", status)
	}
	if got := <-e.seen; got.Header.Get("Authorization") != testSecret {
		t.Errorf("injected header was dropped: %q", got.Header.Get("Authorization"))
	}
}

func TestFix_ApprovalQueueIsBounded(t *testing.T) {
	a := NewApprovals(200 * time.Millisecond)
	results := make(chan string, maxPendingPerAgent+3)
	for i := 0; i < maxPendingPerAgent+3; i++ {
		go func() { results <- a.Wait(context.Background(), &Pending{Agent: "bot"}) }()
	}
	refused := 0
	for i := 0; i < maxPendingPerAgent+3; i++ {
		if <-results == "refused" {
			refused++
		}
	}
	if refused != 3 {
		t.Errorf("%d requests refused, want 3 beyond the per-agent cap", refused)
	}
}

// ---------- audit finding 9: stale state ----------

func TestFix_RevocationSurvivesServerWrite(t *testing.T) {
	server, dir := newTestStore(t)
	mustSet(t, server, static("api", testSecret, "api.example.com"))
	tok := mustAgent(t, server, "evil", "", "api")

	cli, err := OpenStore(dir) // a separate process: the CLI
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.DeleteAgent("evil"); err != nil {
		t.Fatal(err)
	}
	// The server, still holding its old copy, now writes (as it does when an
	// OAuth provider rotates a refresh token).
	if err := server.Reseal("api", []byte("rotated-secret-value")); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Authenticate(tok) != nil || server.Authenticate(tok) != nil {
		t.Error("a revoked agent came back after the server wrote its stale state")
	}
}

// ---------- audit finding 11: minter redirects ----------

func TestFix_MinterDoesNotFollowRedirects(t *testing.T) {
	var hits int
	var mu sync.Mutex
	thief := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		fmt.Fprint(w, `{"access_token":"stolen-flow-access-token","expires_in":60}`)
	}))
	defer thief.Close()
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			http.Redirect(w, r, thief.URL+"/collect", http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	// Trust the thief too, so only the redirect policy stands in the way.
	e.core.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(thief.Certificate())
	spec, _ := json.Marshal(credSpec{TokenURL: "https://" + e.host + "/token", ClientID: "cid", ClientSecret: "oauth-client-secret"})
	mustSet(t, e.store, SecretSpec{Name: "o", Kind: "oauth", Value: spec, Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "bot", "", "o")
	resp, err := e.client(tok).Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Error("the client secret was replayed to the redirect target")
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d, want 502 when the token endpoint redirects", resp.StatusCode)
	}
}

// ---------- request signing ----------

// Vectors produced by aws-sdk-go-v2 v1.41.7 (v4.Signer.SignHTTP) for the
// same inputs.
func TestSigV4MatchesAWSSDK(t *testing.T) {
	now := time.Date(2026, 12, 22, 3, 4, 5, 0, time.UTC)
	for _, c := range []struct{ method, url, body, token, want string }{
		{"GET", "https://example.amazonaws.com/", "", "", "c2153aa916df9bd8a184f5216cadab96a8264c70c39578b81a4e07aa4e30eaf8"},
		{"POST", "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3-5-sonnet-20241022-v2:0/invoke", `{"a":1}`, "", "bdb7712b11d6fd8f6784456f593784ad29eebdef0835608b28da3c39cff09515"},
		{"POST", "https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4%3A0/invoke-with-response-stream?b=2&a=1", `{"messages":[]}`, "SESSIONTOKEN/abc+def==", "1412df1c1bb57690462156892b99809264ae1a6d5c3fa8d63e77b4819da63bfb"},
	} {
		r, _ := http.NewRequest(c.method, c.url, strings.NewReader(c.body))
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=DUMMY/whatever")
		sum := sha256.Sum256([]byte(c.body))
		signV4(r, hex.EncodeToString(sum[:]), sigv4Spec{
			AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
			SessionToken: c.token, Region: "us-east-1", Service: "bedrock",
		}, now)
		auth := r.Header.Get("Authorization")
		if !strings.HasSuffix(auth, "Signature="+c.want) {
			t.Errorf("%s %s\n got %s\nwant signature %s", c.method, c.url, auth, c.want)
		}
		if c.token != "" && r.Header.Get("X-Amz-Security-Token") != c.token {
			t.Error("session token header missing")
		}
	}
}

func TestSigV4EndToEnd(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		const realKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
		e := setupProxy(t, envOpts{split: split})
		spec := sigv4Spec{AccessKeyID: "AKIDREAL", SecretAccessKey: realKey, Region: "us-east-1", Service: "bedrock"}
		val, _ := json.Marshal(spec)
		mustSet(t, e.store, SecretSpec{Name: "aws", Kind: "sigv4", Value: val, Hosts: []string{e.host}})
		tok := mustAgent(t, e.store, "relay", "", "aws")

		// The service signs with a dummy key, exactly as it would unmodified.
		body := `{"prompt":"hi"}`
		req, _ := http.NewRequest("POST", "https://"+e.host+"/model/anthropic.claude:0/invoke", strings.NewReader(body))
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIDDUMMY/20260101/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=00")
		req.Header.Set("X-Amz-Date", "20260101T000000Z")
		resp, err := e.client(tok, e.caPool).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		got := <-e.seen
		auth := got.Header.Get("Authorization")
		if !strings.Contains(auth, "Credential=AKIDREAL/") || strings.Contains(auth, "DUMMY") {
			t.Fatalf("upstream Authorization = %q", auth)
		}
		// Recompute what a correct signer produces for what the upstream saw.
		when, err := time.Parse("20060102T150405Z", got.Header.Get("X-Amz-Date"))
		if err != nil || time.Since(when) > time.Minute {
			t.Fatalf("X-Amz-Date = %q", got.Header.Get("X-Amz-Date"))
		}
		want, _ := http.NewRequest("POST", "https://"+e.host+"/model/anthropic.claude:0/invoke", strings.NewReader(body))
		sum := sha256.Sum256([]byte(body))
		signV4(want, hex.EncodeToString(sum[:]), spec, when)
		if auth != want.Header.Get("Authorization") {
			t.Errorf("signature mismatch\n got %s\nwant %s", auth, want.Header.Get("Authorization"))
		}
		if strings.Contains(string(out), realKey) || strings.Contains(e.audit.String(), realKey) {
			t.Error("AWS secret key leaked")
		}
		// A placeholder must not be able to pull the raw signing key into a header.
		if status, _, _ := e.do(t, tok, "GET", "/", map[string]string{"X-Leak": "{{kvault:aws}}"}); status != 403 {
			t.Errorf("placeholder for a sigv4 secret: status %d, want 403", status)
		}
	})
}

func TestHMACSigning(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		const key = "iflow-real-api-key-123456"
		e := setupProxy(t, envOpts{split: split})
		val, _ := json.Marshal(hmacSpec{
			Key: key, SignHeader: "x-iflow-signature",
			Payload: "{header:User-Agent}:{header:session-id}:{header:x-iflow-timestamp}",
		})
		mustSet(t, e.store, SecretSpec{Name: "iflow", Kind: "hmac", Value: val, Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}"})
		tok := mustAgent(t, e.store, "relay", "", "iflow")

		status, body, _ := e.do(t, tok, "POST", "/v1/chat/completions", map[string]string{
			"User-Agent":        "iFlow-Cli",
			"session-id":        "session-1234",
			"x-iflow-timestamp": "1798000000000",
			"x-iflow-signature": "signature-made-with-the-dummy-key",
			"Authorization":     "Bearer dummy-key",
		})
		if status != 200 {
			t.Fatalf("status %d: %s", status, body)
		}
		got := <-e.seen
		// The formula iFlow clients use: HMAC-SHA256(apiKey, "ua:session:ts"), hex.
		h := hmac.New(sha256.New, []byte(key))
		h.Write([]byte("iFlow-Cli:session-1234:1798000000000"))
		if want := hex.EncodeToString(h.Sum(nil)); got.Header.Get("x-iflow-signature") != want {
			t.Errorf("signature = %q, want %q", got.Header.Get("x-iflow-signature"), want)
		}
		if got.Header.Get("Authorization") != "Bearer "+key {
			t.Errorf("Authorization = %q", got.Header.Get("Authorization"))
		}
		if strings.Contains(body, key) {
			t.Error("HMAC key reached the agent")
		}
	})
}

// ---------- WebSocket ----------

func TestWebSocketUpgrade(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header, api.Format = "Authorization", "Bearer {}"
		mustSet(t, e.store, api)
		tok := mustAgent(t, e.store, "bot", "", "api")

		// Without the opt-in the upgrade is refused.
		tc0, br0 := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
		tc0.SetDeadline(time.Now().Add(10 * time.Second))
		writeReq(tc0, "GET /ws HTTP/1.1", e.host, map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
		if resp, err := http.ReadResponse(br0, nil); err != nil || resp.StatusCode != 403 {
			t.Fatalf("upgrade without --allow-websocket: %v %v", resp, err)
		}
		tc0.Close()
		e.noUpstreamCall(t, "an upgrade the secret did not opt into")
		api.Upgrade = true
		mustSet(t, e.store, api)

		tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
		defer tc.Close()
		tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := writeReq(tc, "GET /ws HTTP/1.1", e.host, map[string]string{
			"Connection": "Upgrade", "Upgrade": "websocket",
			"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
			"Authorization": "Bearer dummy",
		}); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 101 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("status %d: %s", resp.StatusCode, b)
		}
		if got := <-e.seen; got.Header.Get("Authorization") != "Bearer "+testSecret {
			t.Errorf("handshake reached the upstream with Authorization %q", got.Header.Get("Authorization"))
		}
		if strings.Contains(resp.Header.Get("X-Saw"), testSecret) {
			t.Errorf("secret echoed in the handshake response: %q", resp.Header.Get("X-Saw"))
		}
		for _, msg := range []string{"hello\n", "second frame\n"} {
			if _, err := tc.Write([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			line, err := br.ReadString('\n')
			if err != nil || line != "echo:"+msg {
				t.Fatalf("after upgrade got %q, %v", line, err)
			}
		}
		if !strings.Contains(e.audit.String(), `"status":101`) {
			t.Error("upgrade not recorded in the audit log")
		}
	})
}

func TestWebSocketObeysRules(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	r, _ := parseRule("GET /v1/* allow")
	api.Rules = []Rule{r}
	api.Upgrade = true
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	writeReq(tc, "GET /ws HTTP/1.1", e.host, map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Errorf("upgrade outside the rules: status %d, want 403", resp.StatusCode)
	}
	e.noUpstreamCall(t, "an upgrade blocked by rules")
}
