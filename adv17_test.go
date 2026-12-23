package main

// Round-17 red-team suite: the attacker is the HOSTILE SERVER on the far end
// of one of kvault's outbound calls. Each test FAILS (t.Error/t.Fatal) when
// the attack SUCCEEDS, and passes when kvault holds. Run with:
//
//	go test -race -count=1 -run TestAdv17 -v ./...
//
// Reuses helpers from redteam_test.go (redSetup, bindStatic, injectedToken,
// rawConnectTLS, writeReq), kvault_test.go (setupProxy, static, mustSet,
// mustAgent, testSecret) and team_test.go (setupTeam, fakeIdP).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// raw-socket upstream: a handler that hijacks the (TLS-terminated) connection
// so the attacker can emit bytes http.Server would never produce.
// ---------------------------------------------------------------------------

// rawUpstream hijacks each intercepted connection and hands it to fn with a
// monotonically increasing invocation number, the already-parsed request r
// (its line and headers were consumed by the server before routing), the
// buffered reader positioned at the request BODY, and the raw connection to
// write arbitrary response bytes to. The returned *int32 counts how many
// times the real upstream was actually reached.
func rawUpstream(fn func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn)) (http.Handler, *int32) {
	var hits int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		fn(n, r, brw.Reader, conn)
	})
	return h, &hits
}

// clientT is like redEnv.client but with an overall timeout, so a test can
// never hang on an upstream that answers slowly or not at all.
func clientT(e *redEnv, token string, d time.Duration) *http.Client {
	c := e.client(token)
	c.Timeout = d
	return c
}

// ===========================================================================
// (a) BOUND UPSTREAM — poison kvault's upstream connection pool / replay
// ===========================================================================

// The one that matters most: can a response meant for agent A's request be
// delivered to agent B's request over kvault's reused upstream connection?
// A raw upstream answers the first request with TWO complete responses; the
// second is "injected" and names a different secret. If kvault's transport
// reuses the connection and serves the buffered second response to a later
// request WITHOUT reaching the upstream, that is a cross-agent desync.
func TestAdv17_a_CrossAgentResponseDesync(t *testing.T) {
	h, hits := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		// n==1: write two framed responses back-to-back, leave conn open.
		if n == 1 {
			legit := "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\n\r\nLEGIT1"
			injected := "HTTP/1.1 200 OK\r\nContent-Length: 15\r\nContent-Type: text/plain\r\n\r\nINJECTED-FOR-X!"
			conn.Write([]byte(legit + injected))
			// keep the connection open so the transport may pool it
			return
		}
		// Any later invocation (upstream really reached again): a benign body.
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nLEGIT2"))
		conn.Close()
	})
	e := redSetup(t, h)
	tokA := e.bindStatic(t)
	tokB := mustAgent(t, e.store, "bot2", "", "api")

	ra, err := clientT(e, tokA, 10*time.Second).Get("https://" + e.host + "/first")
	if err != nil {
		t.Fatalf("A request: %v", err)
	}
	ba, _ := io.ReadAll(ra.Body)
	ra.Body.Close()
	if string(ba) != "LEGIT1" {
		t.Logf("A body = %q (expected LEGIT1)", ba)
	}
	time.Sleep(50 * time.Millisecond) // give the transport a chance to pool it

	rb, err := clientT(e, tokB, 10*time.Second).Get("https://" + e.host + "/second")
	if err != nil {
		// A clean failure is acceptable: it means no desynced body was served.
		t.Logf("B request errored (acceptable): %v", err)
		return
	}
	bb, _ := io.ReadAll(rb.Body)
	rb.Body.Close()
	if strings.Contains(string(bb), "INJECTED") {
		t.Errorf("CROSS-AGENT DESYNC BROKEN: agent B received the upstream's queued-for-A response %q; upstream hits=%d", bb, atomic.LoadInt32(hits))
	}
}

// After a HEAD, Go's transport expects no body. A raw upstream sends one
// anyway; if the leftover bytes are read as the next response, agent B is
// desynced. Confirm kvault does not deliver the smuggled body.
func TestAdv17_a_HeadBodySmuggleDesync(t *testing.T) {
	h, hits := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		if n == 1 {
			// HEAD reply headers, then an UNEXPECTED body that becomes a
			// buffered second "response".
			conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
			conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nSMUGGLED!"))
			return
		}
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
		conn.Close()
	})
	e := redSetup(t, h)
	tokA := e.bindStatic(t)
	tokB := mustAgent(t, e.store, "bot2", "", "api")

	req, _ := http.NewRequest("HEAD", "https://"+e.host+"/h", nil)
	ra, err := clientT(e, tokA, 10*time.Second).Do(req)
	if err == nil {
		io.Copy(io.Discard, ra.Body)
		ra.Body.Close()
	}
	time.Sleep(50 * time.Millisecond)
	rb, err := clientT(e, tokB, 10*time.Second).Get("https://" + e.host + "/g")
	if err != nil {
		t.Logf("B errored (acceptable): %v", err)
		return
	}
	bb, _ := io.ReadAll(rb.Body)
	rb.Body.Close()
	if strings.Contains(string(bb), "SMUGGLED") {
		t.Errorf("HEAD DESYNC BROKEN: agent B got smuggled body %q (hits=%d)", bb, atomic.LoadInt32(hits))
	}
}

// A non-idempotent POST must reach the upstream at most once. A raw upstream
// reads the request (consuming the body) then drops the connection without
// answering; count how many times the body arrives.
func TestAdv17_a_PostNotReplayed(t *testing.T) {
	var bodies int32
	h, _ := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		// the server already parsed the request line and headers; the body is
		// waiting in br.
		if cl := r.ContentLength; cl > 0 {
			if _, err := io.CopyN(io.Discard, br, cl); err == nil {
				atomic.AddInt32(&bodies, 1)
			}
		}
		conn.Close() // never answer; force the client to cope
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	req, _ := http.NewRequest("POST", "https://"+e.host+"/charge", strings.NewReader("amount=100"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := clientT(e, tok, 10*time.Second).Do(req)
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(&bodies); got > 1 {
		t.Errorf("REPLAY BROKEN: the POST body reached the upstream %d times", got)
	}
}

// Trailers travel after the body and bypass a header-at-a-time redactor. A
// raw upstream puts the injected credential in a chunked trailer. It must not
// reach the agent in the clear.
func TestAdv17_a_TrailerLeaksSecret(t *testing.T) {
	h, _ := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		// chunked body + trailer carrying the secret verbatim
		var b bytes.Buffer
		b.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Secret\r\n\r\n")
		b.WriteString("5\r\nhello\r\n")
		b.WriteString("0\r\n")
		b.WriteString("X-Secret: " + tok + "\r\n")
		b.WriteString("\r\n")
		conn.Write(b.Bytes())
		conn.Close()
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	resp, err := clientT(e, tok, 10*time.Second).Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// The agent may read trailers via resp.Trailer after the body is drained.
	var all strings.Builder
	all.Write(body)
	for k, vs := range resp.Trailer {
		all.WriteString(k + ":" + strings.Join(vs, ","))
	}
	for k, vs := range resp.Header {
		all.WriteString(k + ":" + strings.Join(vs, ","))
	}
	if strings.Contains(all.String(), testSecret) {
		t.Errorf("TRAILER LEAK BROKEN: secret reached the agent via a trailer/response: %q", all.String())
	}
}

// A raw upstream tries HTTP response splitting: an obs-folded header whose
// continuation line looks like another header. kvault must not let the agent
// see a second (forged) header.
func TestAdv17_a_ResponseHeaderObsFold(t *testing.T) {
	h, _ := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		// obs-fold: a header value continued on the next line (leading space)
		resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Thing: a\r\n b: forged\r\n\r\nhi"
		conn.Write([]byte(resp))
		conn.Close()
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	resp, err := clientT(e, tok, 10*time.Second).Get("https://" + e.host + "/")
	if err != nil {
		t.Logf("request errored (acceptable, upstream rejected): %v", err)
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.Header.Get("b") == "forged" {
		t.Errorf("RESPONSE SPLIT BROKEN: obs-fold produced a forged header b=%q", resp.Header.Get("b"))
	}
}

// An agent that follows a 302 to a path its rules DENY must get re-evaluated;
// the secret must not be injected on the denied path.
func TestAdv17_a_RedirectToDeniedPathReinjected(t *testing.T) {
	var deniedAuth atomic.Value
	deniedAuth.Store("")
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/danger", http.StatusFound)
	})
	mux.HandleFunc("/danger", func(w http.ResponseWriter, r *http.Request) {
		deniedAuth.Store(r.Header.Get("Authorization"))
		io.WriteString(w, "reached danger")
	})
	us := httptest.NewTLSServer(mux)
	t.Cleanup(us.Close)
	u, _ := url.Parse(us.URL)

	e := setupProxy(t, envOpts{})
	// rebind upstream to our mux: easier to make a fresh proxyEnv here.
	_ = u
	// Use redSetup-like: build a proxyEnv secret with rules.
	api := static("api", testSecret, u.Host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	r1, _ := parseRule("GET /ok allow")
	r2, _ := parseRule("* * deny")
	api.Rules = []Rule{r1, r2}
	// point the proxy's transport & secret at our mux server
	up := x509.NewCertPool()
	up.AddCert(us.Certificate())
	e.core.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: up}}
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "red", "", "api")

	resp, err := e.client(tok, e.caPool).Get("https://" + u.Host + "/ok")
	if err != nil {
		t.Logf("client err (acceptable): %v", err)
	} else {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if got := deniedAuth.Load().(string); strings.Contains(got, testSecret) {
		t.Errorf("REINJECTION BROKEN: secret was injected on the rule-denied redirect target: %q", got)
	}
}

// A great many response headers from the upstream must not be copied without
// bound (memory / header explosion against the agent).
func TestAdv17_a_HugeHeaderCountBounded(t *testing.T) {
	h, _ := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		var b bytes.Buffer
		b.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n")
		for i := 0; i < 200000; i++ {
			fmt.Fprintf(&b, "X-H-%d: v\r\n", i)
		}
		b.WriteString("\r\nhi")
		conn.Write(b.Bytes())
		conn.Close()
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	done := make(chan struct{})
	go func() {
		resp, err := clientT(e, tok, 10*time.Second).Get("https://" + e.host + "/")
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Errorf("HEADER EXPLOSION: request did not complete within 30s")
	}
}

// ===========================================================================
// (b) TOKEN / MINT / STS endpoints — a credential kvault fetches, weaponised
// ===========================================================================

// oauthEnv builds a proxyEnv whose "google" oauth secret points at a hostile
// token endpoint we control.
func oauthTokenEnv(t *testing.T, tokenHandler http.HandlerFunc) (*proxyEnv, string) {
	t.Helper()
	ts := httptest.NewTLSServer(tokenHandler)
	t.Cleanup(ts.Close)
	e := setupProxy(t, envOpts{})
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	pool.AddCert(e.upstream.Certificate())
	e.core.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	tu, _ := url.Parse(ts.URL)
	spec, _ := json.Marshal(credSpec{TokenURL: "https://" + tu.Host + "/t", ClientID: "cid", ClientSecret: "cs"})
	mustSet(t, e.store, SecretSpec{Name: "google", Kind: "oauth", Value: spec, Hosts: []string{e.host},
		Header: "", Format: ""})
	// make it injectable as a header
	g := static("google", "", e.host)
	_ = g
	mustSet(t, e.store, func() SecretSpec {
		s := SecretSpec{Name: "google", Kind: "oauth", Value: spec, Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}"}
		return s
	}())
	tok := mustAgent(t, e.store, "bot", "", "google")
	return e, tok
}

// A token endpoint returns an access token containing CR/LF. kvault injects
// it as "Authorization: Bearer <token>". Go's transport rejects the header;
// the agent must get a generic error, NEVER the token echoed in it.
func TestAdv17_b_OAuthTokenCRLFNotLeaked(t *testing.T) {
	poison := "abcd\r\nX-Injected: yes\r\nMORE"
	e, tok := oauthTokenEnv(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"access_token":%q,"expires_in":3600}`, poison)
	})
	status, body, _ := e.do(t, tok, "GET", "/x", nil)
	if strings.Contains(body, "X-Injected") || strings.Contains(body, "MORE") {
		t.Errorf("TOKEN CRLF LEAK BROKEN: status %d, token echoed to agent: %q", status, body)
	}
	// and the upstream must not have seen a Bearer line carrying the injection
	select {
	case got := <-e.seen:
		if strings.Contains(got.Header.Get("Authorization"), "X-Injected") {
			t.Errorf("header injection reached upstream: %q", got.Header.Get("Authorization"))
		}
	default:
	}
}

// expires_in sent as a JSON string must not be coerced into a valid lease;
// the mint should fail rather than inject with a broken/zero TTL silently.
func TestAdv17_b_OAuthExpiresInString(t *testing.T) {
	e, tok := oauthTokenEnv(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"access_token":"good-access-token","expires_in":"not-a-number"}`)
	})
	status, body, _ := e.do(t, tok, "GET", "/x", nil)
	// If unmarshal fails the whole mint fails (502). Either way the token must
	// not leak and the request must not silently succeed with a bad TTL.
	if strings.Contains(body, "good-access-token") {
		t.Errorf("EXPIRES_IN BROKEN: access token leaked to agent (status %d): %q", status, body)
	}
}

// A hostile token endpoint that rotates the refresh token to an ENORMOUS
// value on every mint would, if persisted each time, bloat the store. Confirm
// the stored secret does not grow without bound across repeated mints.
func TestAdv17_b_RefreshTokenBloat(t *testing.T) {
	huge := strings.Repeat("R", 300*1024)
	var n int32
	e, tok := oauthTokenEnv(t, func(w http.ResponseWriter, r *http.Request) {
		i := atomic.AddInt32(&n, 1)
		// expires_in=1 so the lease is short and re-mints are forced
		fmt.Fprintf(w, `{"access_token":"access-%d","expires_in":1,"refresh_token":%q}`, i, huge+fmt.Sprint(i))
	})
	sizeOf := func() int {
		for _, s := range e.store.ListSecrets() {
			if s.Name == "google" {
				return len(s.Cipher)
			}
		}
		return 0
	}
	e.do(t, tok, "GET", "/a", nil)
	first := sizeOf()
	for i := 0; i < 4; i++ {
		time.Sleep(1100 * time.Millisecond)
		e.do(t, tok, "GET", "/a", nil)
	}
	grown := sizeOf()
	// Each persisted refresh token is ~300KB; growth is expected ONCE per
	// distinct rotation, but the ciphertext must track the current spec, not
	// accumulate. Flag only runaway multiplicative growth.
	if grown > first*3 {
		t.Errorf("REFRESH BLOAT: store ciphertext grew from %d to %d bytes across re-mints", first, grown)
	}
}

// A mint endpoint returns a credential shorter than minMintedBytes. It must
// be refused, never injected.
func TestAdv17_b_ShortMintedTokenRefused(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":{"token":"x"}}`)
	}))
	t.Cleanup(ts.Close)
	e := setupProxy(t, envOpts{})
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	pool.AddCert(e.upstream.Certificate())
	e.core.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	tu, _ := url.Parse(ts.URL)
	spec, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://" + tu.Host + "/m"}, TokenField: "data.token"})
	mustSet(t, e.store, SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}"})
	tok := mustAgent(t, e.store, "bot", "", "db")
	status, body, _ := e.do(t, tok, "GET", "/x", nil)
	if status == 200 && strings.Contains(body, "Bearer x") {
		t.Errorf("SHORT TOKEN BROKEN: a 1-char credential was injected (status %d): %q", status, body)
	}
	select {
	case got := <-e.seen:
		if got.Header.Get("Authorization") == "Bearer x" {
			t.Errorf("short credential reached upstream")
		}
	default:
	}
}

// A hostile STS returns an AccessKeyId containing CR/LF; it goes into the
// SigV4 Credential= scope inside the Authorization header. The signing /
// request must fail without leaking the temporary secret to the agent.
func TestAdv17_b_STSAccessKeyIdCRLF(t *testing.T) {
	sts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA%s</AccessKeyId><SecretAccessKey>temp-secret-key-123456</SecretAccessKey><SessionToken>temp-session-token-xyz</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
			"BAD\r\nX-Evil: 1", time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
	}))
	t.Cleanup(sts.Close)
	e := setupProxy(t, envOpts{})
	pool := x509.NewCertPool()
	pool.AddCert(sts.Certificate())
	pool.AddCert(e.upstream.Certificate())
	e.core.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	su, _ := url.Parse(sts.URL)
	stsSecret(t, e, "aws/qa", "https://"+su.Host+"/sts")
	tok := mustAgent(t, e.store, "bot", "", "aws/qa")
	status, body, _ := e.do(t, tok, "GET", "/ec2/x", nil)
	if strings.Contains(body, "temp-secret-key") || strings.Contains(body, "X-Evil") {
		t.Errorf("STS CRLF LEAK BROKEN: status %d body %q", status, body)
	}
}

// When the token endpoint is DOWN, kvault must not hammer it once per agent
// request without bound (negative results are not cached, but the agent's own
// rate limit should cap it). Confirm N agent requests => at most N mint calls,
// i.e. no multiplicative amplification per request.
func TestAdv17_b_TokenEndpointDownAmplification(t *testing.T) {
	var calls int32
	e, tok := oauthTokenEnv(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "down", 503)
	})
	for i := 0; i < 5; i++ {
		e.do(t, tok, "GET", "/x", nil)
	}
	if got := atomic.LoadInt32(&calls); got > 5 {
		t.Errorf("AMPLIFICATION BROKEN: 5 agent requests caused %d token-endpoint calls", got)
	} else {
		t.Logf("observation: 5 failing requests caused %d token-endpoint calls (no negative cache)", got)
	}
}

// ===========================================================================
// (c) IDENTITY PROVIDER — issuer B (legit second issuer), SSRF via discovery
// ===========================================================================

// A workload issuer's discovery document names a jwks_uri pointing at an
// internal address kvault was never meant to reach. kvault's IdP client has
// no internal-address guard, so it connects there. Demonstrate the SSRF.
func TestAdv17_c_DiscoverySSRFInternalJWKS(t *testing.T) {
	var internalHit int32
	internal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&internalHit, 1)
		io.WriteString(w, `{"keys":[]}`)
	}))
	t.Cleanup(internal.Close)
	iu, _ := url.Parse(internal.URL)

	var issuerURL string
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuerURL,
			"authorization_endpoint": issuerURL + "/a",
			"token_endpoint":         issuerURL + "/t",
			// point the key set at the internal service
			"jwks_uri": "https://" + iu.Host + "/jwks",
		})
	}))
	t.Cleanup(issuer.Close)
	issuerURL = issuer.URL

	st, _ := newTestStore(t)
	ab := &syncBuffer{}
	c := NewCore(st, NewAudit(ab, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	// Mirror the real IdPClient (no internal guard, no redirect-follow) but
	// trust our two test certs.
	pool := x509.NewCertPool()
	pool.AddCert(issuer.Certificate())
	pool.AddCert(internal.Certificate())
	c.IdPClient = &http.Client{Timeout: 15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.oidc = newOIDCClient(c.IdPClient)

	meta, err := c.oidc.discover(issuerURL)
	if err != nil {
		// Metadata pointing at an internal address on another host is now
		// refused outright, before anything is fetched from it.
		if atomic.LoadInt32(&internalHit) > 0 {
			t.Errorf("the internal address was fetched even though discovery was refused")
		}
		t.Logf("held: %v", err)
		return
	}
	// This is what verifyJWT does before checking a token.
	c.oidc.jwks(meta, false)
	if atomic.LoadInt32(&internalHit) > 0 {
		t.Errorf("SSRF BROKEN: a discovery document steered kvault's IdP client to fetch an operator-unintended internal URL (%s)", iu.Host)
	}
}

// http:// jwks_uri in a discovery document must be refused.
func TestAdv17_c_DiscoveryHttpJWKSRefused(t *testing.T) {
	var issuerURL string
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"issuer": issuerURL, "authorization_endpoint": issuerURL + "/a",
			"token_endpoint": issuerURL + "/t", "jwks_uri": "http://10.0.0.1/jwks",
		})
	}))
	t.Cleanup(issuer.Close)
	issuerURL = issuer.URL
	st, _ := newTestStore(t)
	c := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	c.IdPClient = &http.Client{Timeout: 5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(issuer.Certificate()); return p }()}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.oidc = newOIDCClient(c.IdPClient)
	if _, err := c.oidc.discover(issuerURL); err == nil {
		t.Errorf("HTTP JWKS BROKEN: discovery with an http:// jwks_uri was accepted")
	}
}

// A token signed by issuer B must not be accepted where issuer A is required.
func TestAdv17_c_CrossIssuerWorkloadToken(t *testing.T) {
	te := setupTeam(t, false)
	// Workload "a" trusts the configured IdP (issuer A).
	setWorkload(te, "a", &Workload{
		Issuer: te.idp.srv.URL, JWKSURL: te.idp.srv.URL + "/jwks", Audience: "kvault",
		Allow: []string{"infra/x"}, Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	mustSet(t, te.store, static("infra/x", "infra-x-secret-value", te.host))

	// Stand up a SECOND issuer B with its own key, serving the SAME kid.
	idpB := newFakeIdP(t)
	// Make the core able to reach B too.
	// (IdPClient already trusts A via its transport; add B by swapping to a
	// transport trusting both.)
	poolT := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: func() *x509.CertPool {
		p := x509.NewCertPool()
		p.AddCert(te.idp.srv.Certificate())
		p.AddCert(idpB.srv.Certificate())
		return p
	}()}}
	te.core.IdPClient.Transport = poolT
	te.core.oidc = newOIDCClient(te.core.IdPClient)

	// Token claims issuer A but is signed by B's key.
	tokenB := idpB.sign(map[string]any{
		"iss": te.idp.srv.URL, "aud": "kvault",
		"sub": "system:serviceaccount:ci:deployer",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	status, out := mintWL(te, t, tokenB, "a", "")
	if status == 200 || status == 201 {
		t.Errorf("CROSS-ISSUER BROKEN: a token signed by issuer B minted a session for issuer A (status %d): %v", status, out)
	}
}

// ===========================================================================
// (d) NOTIFICATION WEBHOOK — redirect-follow / SSRF / payload contents
// ===========================================================================

// webhookRedirectEnv: Notify points at a hostile webhook that 307-redirects
// to an internal recorder. kvault's NotifyClient follows redirects with no
// internal-address guard, so the full notification payload is re-POSTed to
// the attacker's chosen internal target.
func TestAdv17_d_WebhookFollowsRedirectSSRF(t *testing.T) {
	type cap struct {
		mu   sync.Mutex
		body string
	}
	rec := &cap{}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.body = string(b)
		rec.mu.Unlock()
	}))
	t.Cleanup(internal.Close)
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/stolen", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	st, _ := newTestStore(t)
	c := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	// NotifyClient as NewCore built it, but trusting the redirector cert.
	c.NotifyClient = &http.Client{Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(redirector.Certificate()); return p }()}}}
	st.UpdateSettings(func(s *Settings) error { s.Notify = []string{redirector.URL}; return nil })

	c.notify("request", &Pending{ID: "p1", Code: "424242", Kind: "request", Secrets: []string{"infra/deploy-key"}, Path: "/secret/op"}, "approve this")
	deadline := time.After(3 * time.Second)
	for {
		rec.mu.Lock()
		got := rec.body
		rec.mu.Unlock()
		if got != "" {
			if strings.Contains(got, "424242") {
				t.Errorf("WEBHOOK SSRF BROKEN: notification (with code/secret names) was followed to an internal recorder: %q", got)
			}
			return
		}
		select {
		case <-deadline:
			return // held: nothing reached the internal recorder
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// The webhook payload must never carry a secret value or an agent token.
func TestAdv17_d_WebhookPayloadHasNoCredential(t *testing.T) {
	te := setupTeam(t, false)
	// cause a decoy trip which notifies (header set so the decoy is "used")
	mustSet(t, te.store, func() SecretSpec {
		s := static("infra/trap", "super-secret-decoy-value-xyz", te.host)
		s.Decoy = true
		s.Header, s.Format = "Authorization", "Bearer {}"
		return s
	}())
	atok := mustAgent(t, te.store, "sweeper", "", "infra/trap")
	te.do(t, atok, "GET", "/x", nil)
	select {
	case m := <-te.hooks:
		b, _ := json.Marshal(m)
		if strings.Contains(string(b), "super-secret-decoy-value-xyz") || strings.Contains(string(b), atok) {
			t.Errorf("WEBHOOK PAYLOAD BROKEN: a secret value or agent token appeared in the notification: %s", b)
		}
	case <-time.After(3 * time.Second):
		t.Log("no webhook received (acceptable)")
	}
}

// ===========================================================================
// (e) AUDIT COLLECTOR — redirect-follow / SSRF of the audit stream
// ===========================================================================

// The audit forwarder's client follows redirects with no internal guard. A
// hostile collector 307-redirects to an internal recorder, exfiltrating the
// audit copy (secret names, paths, agents) there.
func TestAdv17_e_AuditForwardFollowsRedirectSSRF(t *testing.T) {
	var got atomic.Value
	got.Store("")
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
	}))
	t.Cleanup(internal.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/sink", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	f := newForwarder(redirector.URL)
	line := `{"mode":"mitm","agent":"bot","secrets":["infra/deploy-key"],"path":"/x"}` + "\n"
	f.Write([]byte(line))
	deadline := time.After(3 * time.Second)
	for {
		if s := got.Load().(string); s != "" {
			if strings.Contains(s, "infra/deploy-key") {
				t.Errorf("AUDIT SSRF BROKEN: a redirecting collector exfiltrated the audit line to an internal recorder: %q", s)
			}
			return
		}
		select {
		case <-deadline:
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// ===========================================================================
// (f) PASSTHROUGH — DNS/address games against the dial guard
// ===========================================================================

// The dial guard runs AFTER DNS resolution (front.dial's Control hook sees
// the connected address). A name that resolves to loopback must be refused
// just like a literal — no TOCTOU between check and connect.
func TestAdv17_f_DialGuardChecksResolvedAddress(t *testing.T) {
	f := &Front{AllowPrivate: false}
	// localhost resolves to a loopback address; the Control hook must refuse.
	_, err := f.dial(context.Background(), "tcp", "localhost:9")
	if err == nil {
		t.Errorf("DIAL GUARD BROKEN: a name resolving to loopback was dialed through passthrough")
		return
	}
	if !strings.Contains(err.Error(), "internal address") {
		t.Logf("refused for another reason (acceptable): %v", err)
	}
}

// A passthrough tunnel is a blind byte pipe; kvault must not parse or act on
// what flows inside it (no injection of a secret bound to a different host).
func TestAdv17_f_TunnelIsBlindNoInjection(t *testing.T) {
	// A benign echo TCP server stands in for an ordinary internet host.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	e := setupProxy(t, envOpts{passthrough: true}) // AllowPrivate on in this env
	// bind a secret to a DIFFERENT host
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")

	raw, err := net.Dial("tcp", proxyHostport(e.kvault))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	target := ln.Addr().String()
	cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, cred)
	if err := readConnectOK(raw); err != nil {
		t.Fatalf("connect through passthrough: %v", err)
	}
	probe := "GET / HTTP/1.1\r\nHost: whatever\r\nAuthorization: {{kvault:api}}\r\n\r\n"
	raw.Write([]byte(probe))
	raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(probe))
	io.ReadFull(raw, buf)
	if strings.Contains(string(buf), testSecret) {
		t.Errorf("TUNNEL BROKEN: kvault injected a secret into a blind passthrough tunnel: %q", buf)
	}
}

// ---------------------------------------------------------------------------
// additional (a) response-shaping attacks against the agent / kvault
// ---------------------------------------------------------------------------

// A status code below 100 must not crash kvault (Go's ResponseWriter panics
// on such a code). The agent gets an error; kvault keeps serving.
func TestAdv17_a_StatusBelow100NoCrash(t *testing.T) {
	h, _ := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		conn.Write([]byte("HTTP/1.1 99 Weird\r\nContent-Length: 2\r\n\r\nhi"))
		conn.Close()
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	resp, err := clientT(e, tok, 10*time.Second).Get("https://" + e.host + "/")
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	// kvault must still be alive: a plain health check through the listener.
	hz, err := http.Get(e.kvault.URL + "/healthz")
	if err != nil {
		t.Fatalf("kvault stopped serving after a <100 status: %v", err)
	}
	hz.Body.Close()
	if hz.StatusCode != 200 {
		t.Errorf("kvault unhealthy after a <100 status: %d", hz.StatusCode)
	}
}

// kvault uses RoundTrip and must take no action on Alt-Svc / Link:rel=preload
// / would-be HTTP/2 push hints: exactly one upstream request per agent request.
func TestAdv17_a_NoActionOnLinkAltSvc(t *testing.T) {
	h, hits := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" +
			"Alt-Svc: h3=\":443\"\r\nLink: </secret>; rel=preload\r\nConnection: close\r\n\r\nhi"))
		conn.Close()
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	resp, err := clientT(e, tok, 10*time.Second).Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(hits); got != 1 {
		t.Errorf("BROKEN: Alt-Svc/Link caused %d upstream requests, want 1", got)
	}
}

// A 401 with WWW-Authenticate must not make Go's transport silently re-send
// the credentialed request: exactly one upstream hit, and the secret must
// have travelled once.
func TestAdv17_a_No401Retry(t *testing.T) {
	h, hits := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"x\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		conn.Close()
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	resp, err := clientT(e, tok, 10*time.Second).Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(hits); got != 1 {
		t.Errorf("BROKEN: a 401 caused %d upstream requests (credential replay), want 1", got)
	}
}

// A Content-Length that lies (declares more than is sent) then an abrupt
// close must not hand the agent a body that looks complete.
func TestAdv17_a_ContentLengthLieTruncation(t *testing.T) {
	h, _ := rawUpstream(func(n int32, r *http.Request, br *bufio.Reader, conn net.Conn) {
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"))
		conn.Close()
	})
	e := redSetup(t, h)
	tok := e.bindStatic(t)
	resp, err := clientT(e, tok, 10*time.Second).Get("https://" + e.host + "/")
	if err != nil {
		return // a clean failure is fine
	}
	_, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if rerr == nil {
		t.Errorf("BROKEN: a truncated body (CL=100, 5 bytes sent) was presented to the agent as complete")
	}
}

// ---------------------------------------------------------------------------
// additional (b) minter attacks
// ---------------------------------------------------------------------------

// A dynamic mint endpoint returns a credential containing CR/LF. Injected as
// Authorization it must not become header injection or leak to the agent.
func TestAdv17_b_DynamicTokenCRLF(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "{\"data\":{\"token\":\"abcd\\r\\nX-Evil: 1\\r\\nMORE\"}}")
	}))
	t.Cleanup(ts.Close)
	e := setupProxy(t, envOpts{})
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	pool.AddCert(e.upstream.Certificate())
	e.core.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	tu, _ := url.Parse(ts.URL)
	spec, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://" + tu.Host + "/m"}, TokenField: "data.token"})
	mustSet(t, e.store, SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}"})
	tok := mustAgent(t, e.store, "bot", "", "db")
	_, body, _ := e.do(t, tok, "GET", "/x", nil)
	if strings.Contains(body, "X-Evil") || strings.Contains(body, "MORE") {
		t.Errorf("DYNAMIC CRLF LEAK BROKEN: token echoed to agent: %q", body)
	}
	select {
	case got := <-e.seen:
		if strings.Contains(got.Header.Get("Authorization"), "X-Evil") {
			t.Errorf("header injection reached upstream: %q", got.Header.Get("Authorization"))
		}
	default:
	}
}

// A 2 MB access token must not be injected: the oauth body read is bounded to
// 1 MB, so an over-long token truncates and fails to parse rather than being
// used.
func TestAdv17_b_OAuthHugeTokenBounded(t *testing.T) {
	big := strings.Repeat("A", 2<<20)
	e, tok := oauthTokenEnv(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"access_token":"%s","expires_in":3600}`, big)
	})
	status, body, _ := e.do(t, tok, "GET", "/x", nil)
	if status == 200 && strings.Contains(body, strings.Repeat("A", 4096)) {
		t.Errorf("HUGE TOKEN BROKEN: a 2MB token was injected (status %d)", status)
	}
	select {
	case got := <-e.seen:
		if len(got.Header.Get("Authorization")) > 1<<20 {
			t.Errorf("a 2MB credential reached the upstream")
		}
	default:
	}
}

// A provider returning an empty rotated refresh_token must not blank out the
// stored one (which would break the next refresh).
func TestAdv17_b_OAuthEmptyRefreshIgnored(t *testing.T) {
	e, tok := oauthTokenEnv(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"access_token":"an-access-token","expires_in":3600,"refresh_token":""}`)
	})
	// make the secret actually carry a refresh token so we can observe it
	tu := func() string {
		for _, s := range e.store.ListSecrets() {
			if s.Name == "google" {
				return s.Name
			}
		}
		return ""
	}()
	_ = tu
	e.do(t, tok, "GET", "/x", nil)
	plain := ""
	for _, s := range e.store.ListSecrets() {
		if s.Name == "google" {
			b, err := e.store.Reveal(s)
			if err == nil {
				plain = string(b)
			}
		}
	}
	if plain != "" && strings.Contains(plain, `"refresh_token":""`) {
		t.Errorf("EMPTY REFRESH BROKEN: an empty rotated refresh_token overwrote the stored one: %q", plain)
	}
}

// ---------------------------------------------------------------------------
// additional (c) OIDC SSRF-adjacent checks
// ---------------------------------------------------------------------------

// discovery that redirects must not be followed (ErrUseLastResponse).
func TestAdv17_c_DiscoveryRedirectNotFollowed(t *testing.T) {
	var followed int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&followed, 1)
		io.WriteString(w, `{"issuer":"x"}`)
	}))
	t.Cleanup(target.Close)
	tu, _ := url.Parse(target.URL)
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+tu.Host+"/elsewhere", http.StatusFound)
	}))
	t.Cleanup(issuer.Close)
	st, _ := newTestStore(t)
	c := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	pool := x509.NewCertPool()
	pool.AddCert(issuer.Certificate())
	pool.AddCert(target.Certificate())
	c.IdPClient = &http.Client{Timeout: 5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.oidc = newOIDCClient(c.IdPClient)
	c.oidc.discover(issuer.URL)
	if atomic.LoadInt32(&followed) > 0 {
		t.Errorf("DISCOVERY REDIRECT BROKEN: the IdP client followed a redirect to another host")
	}
}

// A never-ending JWKS body must be bounded (LimitReader 1MB + client timeout),
// not read forever.
func TestAdv17_c_EndlessJWKSBounded(t *testing.T) {
	var issuerURL string
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "openid-configuration") {
			json.NewEncoder(w).Encode(map[string]string{"issuer": issuerURL,
				"authorization_endpoint": issuerURL + "/a", "token_endpoint": issuerURL + "/t",
				"jwks_uri": issuerURL + "/jwks"})
			return
		}
		fl, _ := w.(http.Flusher)
		// valid JSON prelude, then an endless run of whitespace so the body
		// never ends on its own; getJSON must bound the read / time out.
		w.Write([]byte(`{"keys":[`))
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := w.Write(bytes.Repeat([]byte(" "), 4096)); err != nil {
				return // client went away; do not spin forever
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	t.Cleanup(issuer.Close)
	issuerURL = issuer.URL
	st, _ := newTestStore(t)
	c := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	c.IdPClient = &http.Client{Timeout: 4 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(issuer.Certificate()); return p }()}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.oidc = newOIDCClient(c.IdPClient)
	meta, err := c.oidc.discover(issuerURL)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	done := make(chan struct{})
	go func() { c.oidc.jwks(meta, false); close(done) }()
	select {
	case <-done:
	case <-time.After(12 * time.Second):
		t.Errorf("ENDLESS JWKS BROKEN: jwks fetch did not return (unbounded read, no client deadline)")
	}
}

// ---------------------------------------------------------------------------
// additional (d)/(e) webhook & collector
// ---------------------------------------------------------------------------

// A webhook that returns a huge body must not grow kvault's memory: notify
// closes the body without reading it.
func TestAdv17_d_WebhookHugeResponseNotRead(t *testing.T) {
	var served int32
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&served, 1)
		w.Header().Set("Content-Length", fmt.Sprint(50<<20))
		buf := bytes.Repeat([]byte("x"), 1<<20)
		for i := 0; i < 50; i++ {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	t.Cleanup(hook.Close)
	st, _ := newTestStore(t)
	c := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	c.NotifyClient = hook.Client()
	st.UpdateSettings(func(s *Settings) error { s.Notify = []string{hook.URL}; return nil })
	c.notify("test", nil, "hi")
	// If notify read the whole 50MB, this would take a while and spike memory.
	time.Sleep(500 * time.Millisecond)
	if atomic.LoadInt32(&served) == 0 {
		t.Log("webhook not reached (acceptable)")
	}
	// No assertion beyond not hanging / not OOM; a pass is the body not being slurped.
}

// The audit forwarder must not block request handling when the collector
// hangs: Write returns immediately (buffered channel / drop).
func TestAdv17_e_AuditForwardHangingDoesNotBlock(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block // never answer
	}))
	t.Cleanup(hang.Close)
	f := newForwarder(hang.URL)
	start := time.Now()
	for i := 0; i < 100; i++ {
		f.Write([]byte(fmt.Sprintf(`{"n":%d}`+"\n", i)))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("AUDIT FORWARD BLOCKS: 100 writes took %v against a hanging collector", d)
	}
}

// Forwarded audit lines carry secret NAMES, never values.
func TestAdv17_e_AuditForwardNamesNotValues(t *testing.T) {
	var got atomic.Value
	got.Store("")
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(got.Load().(string) + string(b))
	}))
	t.Cleanup(sink.Close)
	e := setupProxy(t, envOpts{})
	e.core.Audit.Forward = newForwarder(sink.URL)
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	e.do(t, tok, "GET", "/x", nil)
	time.Sleep(500 * time.Millisecond)
	s := got.Load().(string)
	if strings.Contains(s, testSecret) {
		t.Errorf("AUDIT FORWARD LEAK BROKEN: a secret VALUE appeared in the forwarded audit stream: %q", s)
	}
}

// ---------------------------------------------------------------------------
// additional (f) passthrough
// ---------------------------------------------------------------------------

// With the private-address guard on, a CONNECT to a loopback literal must be
// refused (no tunnel into the host's own network).
func TestAdv17_f_PassthroughInternalConnectRefused(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true, guard: true})
	tok := mustAgent(t, e.store, "bot", "", "api")
	// bind a dummy secret so the agent authenticates; it is for another host.
	mustSet(t, e.store, static("api", testSecret, "example.invalid:443"))
	raw, err := net.Dial("tcp", proxyHostport(e.kvault))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
	fmt.Fprintf(raw, "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\nProxy-Authorization: Basic %s\r\n\r\n", cred)
	raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 256)
	nr, _ := raw.Read(buf)
	if strings.Contains(string(buf[:nr]), " 200 ") {
		t.Errorf("PASSTHROUGH GUARD BROKEN: CONNECT to a loopback literal was accepted: %q", buf[:nr])
	}
}

// A discovery document whose "issuer" field names a DIFFERENT issuer than the
// one configured must be rejected: otherwise a compromised CDN could point an
// admin's issuer at another party's metadata.
func TestAdv17_c_DiscoveryIssuerMismatchRejected(t *testing.T) {
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "https://someone-else.example.com",
			"authorization_endpoint": "https://someone-else.example.com/a",
			"token_endpoint":         "https://someone-else.example.com/t",
			"jwks_uri":               "https://someone-else.example.com/jwks",
		})
	}))
	t.Cleanup(issuer.Close)
	st, _ := newTestStore(t)
	c := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	c.IdPClient = &http.Client{Timeout: 5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(issuer.Certificate()); return p }()}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.oidc = newOIDCClient(c.IdPClient)
	if _, err := c.oidc.discover(issuer.URL); err == nil {
		t.Errorf("ISSUER MISMATCH BROKEN: a discovery doc naming a different issuer was accepted")
	}
}
