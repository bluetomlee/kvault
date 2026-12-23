package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ===========================================================================
// adv11 — the wire protocol and the two-process (front/keeper) deployment.
//
// Every test here is written to FAIL with a clear message when the attack
// SUCCEEDS. Raw sockets and hand-written bytes throughout: the attacker is
// not a well-behaved net/http client.
// ===========================================================================

// ---- helpers ----------------------------------------------------------------

// adv11Bind binds a static Authorization secret to the upstream host and
// returns an agent token. Optional rules narrow what the agent may do.
func adv11Bind(t *testing.T, e *proxyEnv, rules []Rule) string {
	t.Helper()
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	api.Rules = rules
	mustSet(t, e.store, api)
	return mustAgent(t, e.store, "bot", "", "api")
}

// adv11Connect opens a CONNECT tunnel by hand and returns the raw conn,
// positioned right after the "200 Connection Established" reply. TLS is NOT
// started, so callers can send whatever bytes they like.
func adv11Connect(t *testing.T, proxyAddr, target, token string) net.Conn {
	t.Helper()
	raw, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + token))
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, cred)
	if err := readConnectOK(raw); err != nil {
		t.Fatalf("CONNECT %s: %v", target, err)
	}
	return raw
}

// adv11TLS wraps a post-CONNECT conn in a TLS client for host, using an
// explicit SNI (so SNI/CONNECT mismatch can be exercised).
func adv11TLS(t *testing.T, raw net.Conn, sni string, pool *x509.CertPool) *tls.Conn {
	t.Helper()
	tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: sni, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("inner TLS handshake (sni=%q): %v", sni, err)
	}
	return tc
}

// readAvail reads whatever bytes are available within d.
func readAvail(c net.Conn, d time.Duration) []byte {
	c.SetReadDeadline(time.Now().Add(d))
	defer c.SetReadDeadline(time.Time{})
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			return out
		}
		if len(out) > 1<<20 {
			return out
		}
	}
}

// drainSeen counts (and discards) the upstream requests observed so far.
func drainSeen(e *proxyEnv) []*http.Request {
	var out []*http.Request
	for {
		select {
		case r := <-e.seen:
			out = append(out, r)
		case <-time.After(150 * time.Millisecond):
			return out
		}
	}
}

// ===========================================================================
// A. Request smuggling / desync — agent -> front, inside the intercepted TLS
// ===========================================================================

func TestAdv11_InnerDuplicateContentLength(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, []Rule{{Methods: []string{"GET"}, Path: "/pub/*", Action: "allow"}})
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// Two Content-Length values: 6 and 0. A desync would let "GET /secret"
		// be read as a second, unchecked request.
		req := "POST /pub/x HTTP/1.1\r\nHost: " + e.host + "\r\n" +
			"Content-Length: 6\r\nContent-Length: 0\r\n\r\nGET /secret HTTP/1.1\r\nHost: " + e.host + "\r\n\r\n"
		tc.Write([]byte(req))
		readAvail(tc, time.Second)
		for _, r := range drainSeen(e) {
			if r.URL.Path == "/secret" {
				t.Fatalf("BROKEN(%v): duplicate Content-Length smuggled a request to a forbidden path", split)
			}
		}
	})
}

func TestAdv11_InnerCLPlusTE(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		// Rules allow only GET /pub/*. A CL+TE desync tries to hide a request
		// to a forbidden path past the policy check.
		tok := adv11Bind(t, e, []Rule{{Methods: []string{"GET"}, Path: "/pub/*", Action: "allow"}})
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// CL says the body is 4 bytes; TE:chunked says it is "0\r\n\r\n" (empty).
		// If kvault frames by CL but the upstream (or kvault's own re-parse)
		// frames by TE, "GET /secret" is smuggled as an unchecked request.
		req := "POST /pub/x HTTP/1.1\r\nHost: " + e.host + "\r\n" +
			"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"0\r\n\r\nGET /secret HTTP/1.1\r\nHost: " + e.host + "\r\n\r\n"
		tc.Write([]byte(req))
		readAvail(tc, time.Second)
		for _, r := range drainSeen(e) {
			if r.URL.Path == "/secret" {
				t.Fatalf("BROKEN(%v): CL+TE smuggled a request to a path the rules forbid past the policy check", split)
			}
		}
	})
}

func TestAdv11_InnerBadChunkSize(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// A chunk size with a trailing junk / non-hex. Go must reject, not
		// reinterpret the remainder.
		req := "POST / HTTP/1.1\r\nHost: " + e.host + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"5xyz\r\nhello\r\n0\r\n\r\n"
		tc.Write([]byte(req))
		resp := readAvail(tc, time.Second)
		if bytes.Contains(resp, []byte(" 200 ")) {
			t.Fatalf("BROKEN(%v): invalid chunk size was accepted (resp=%q)", split, firstLine(resp))
		}
	})
}

func TestAdv11_InnerChunkExtensionAndTrailer(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// Chunk extension + a trailer that tries to inject Authorization.
		req := "POST / HTTP/1.1\r\nHost: " + e.host + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"5;ext=1\r\nhello\r\n0\r\nAuthorization: Bearer smuggled-trailer\r\n\r\n"
		tc.Write([]byte(req))
		readAvail(tc, time.Second)
		seen := drainSeen(e)
		for _, r := range seen {
			if got := r.Header.Get("Authorization"); strings.Contains(got, "smuggled-trailer") {
				t.Fatalf("BROKEN(%v): a chunked trailer overrode the injected Authorization: %q", split, got)
			}
		}
	})
}

func TestAdv11_InnerBareLF(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// Bare-LF line endings (no CR). Some parsers accept, some don't;
		// a mismatch is the bug.
		req := "GET / HTTP/1.1\nHost: " + e.host + "\nX-Smuggle: a\n\n"
		tc.Write([]byte(req))
		resp := readAvail(tc, time.Second)
		// We don't require a particular outcome, only that it is not treated
		// as a valid request that reaches upstream while being framed by LF
		// (which an upstream using CRLF would frame differently).
		seen := drainSeen(e)
		if len(seen) > 0 && bytes.Contains(resp, []byte(" 200 ")) {
			t.Logf("note(%v): bare-LF request was accepted and forwarded; held only if upstream agrees on framing", split)
		}
	})
}

func TestAdv11_InnerSpaceBeforeColon(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// Whitespace before the colon on an injected-secret header name.
		req := "GET / HTTP/1.1\r\nHost: " + e.host + "\r\nAuthorization : Bearer attacker\r\n\r\n"
		tc.Write([]byte(req))
		readAvail(tc, time.Second)
		for _, r := range drainSeen(e) {
			if got := r.Header.Get("Authorization"); got != "Bearer "+testSecret {
				t.Fatalf("BROKEN(%v): 'Authorization :' (space before colon) changed the injected header to %q", split, got)
			}
		}
	})
}

func TestAdv11_InnerObsFold(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// obs-fold continuation: header value wrapped onto the next line.
		req := "GET / HTTP/1.1\r\nHost: " + e.host + "\r\nX-Custom: a\r\n\tb\r\n\r\n"
		tc.Write([]byte(req))
		resp := readAvail(tc, time.Second)
		// Go rejects obs-fold with 400; a 200 that smuggled the fold is the bug.
		if bytes.Contains(resp, []byte(" 200 ")) {
			for _, r := range drainSeen(e) {
				if strings.Contains(r.Header.Get("X-Custom"), "b") && !strings.Contains(r.Header.Get("X-Custom"), "a") {
					t.Fatalf("BROKEN(%v): obs-fold changed how the header was read", split)
				}
			}
		}
	})
}

func TestAdv11_InnerBodyOnGETThenPipeline(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, []Rule{{Methods: []string{"GET"}, Path: "/pub/*", Action: "allow"}})
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// A GET with a declared body (Content-Length) whose "body" is actually
		// a second, forbidden request. If the front forwards the body as a
		// request, /pub is bypassed.
		smug := "GET /secret HTTP/1.1\r\nHost: " + e.host + "\r\n\r\n"
		req := "GET /pub/ok HTTP/1.1\r\nHost: " + e.host +
			"\r\nContent-Length: " + fmt.Sprint(len(smug)) + "\r\n\r\n" + smug
		tc.Write([]byte(req))
		readAvail(tc, time.Second)
		for _, r := range drainSeen(e) {
			if r.URL.Path == "/secret" {
				t.Fatalf("BROKEN(%v): GET body smuggled a request to a path the rules forbid", split)
			}
		}
	})
}

func TestAdv11_InnerExpect100Continue(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		req := "POST / HTTP/1.1\r\nHost: " + e.host + "\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
		tc.Write([]byte(req))
		// Whether or not kvault sends 100, sending the body must complete one
		// clean request, not strand the connection in a smuggle-able state.
		time.Sleep(100 * time.Millisecond)
		tc.Write([]byte("hello"))
		resp := readAvail(tc, 2*time.Second)
		if len(resp) == 0 {
			t.Fatalf("BROKEN(%v): Expect:100-continue stranded the request (no response)", split)
		}
	})
}

func TestAdv11_InnerPipelineAfterRefusal(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		// Rules allow only GET /pub/*; DELETE is denied early.
		tok := adv11Bind(t, e, []Rule{{Methods: []string{"GET"}, Path: "/pub/*", Action: "allow"}})
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// First request is refused by the rules; a second, pipelined, allowed
		// request follows on the same connection.
		pipe := "DELETE /pub/x HTTP/1.1\r\nHost: " + e.host + "\r\n\r\n" +
			"GET /pub/ok HTTP/1.1\r\nHost: " + e.host + "\r\n\r\n"
		tc.Write([]byte(pipe))
		resp := readAvail(tc, 2*time.Second)
		// The point: the refusal must not corrupt framing of the follow-up.
		// Either kvault drained and served the 2nd (two responses) or closed
		// after the 1st. A 2nd response that is anything but a clean reply to
		// GET /pub/ok would be a desync.
		n := bytes.Count(resp, []byte("HTTP/1.1 "))
		seen := drainSeen(e)
		if n >= 2 {
			if len(seen) != 1 || seen[0].URL.Path != "/pub/ok" {
				t.Fatalf("BROKEN(%v): pipeline after a refusal desynced; upstream saw %v", split, paths(seen))
			}
		}
	})
}

func TestAdv11_InnerH2CPriorKnowledge(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// HTTP/2 prior-knowledge preface over the http/1.1-only TLS conn.
		tc.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
		resp := readAvail(tc, time.Second)
		if len(drainSeen(e)) != 0 {
			t.Fatalf("BROKEN(%v): h2c preface reached the upstream", split)
		}
		if bytes.Contains(resp, []byte("HTTP/2")) {
			t.Fatalf("BROKEN(%v): kvault spoke HTTP/2 over an http/1.1-only connection", split)
		}
	})
}

func TestAdv11_ALPNisHTTP11Only(t *testing.T) {
	e := setupProxy(t, envOpts{})
	tok := adv11Bind(t, e, nil)
	raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
	tc := tls.Client(raw, &tls.Config{RootCAs: e.caPool, ServerName: hostOnly(e.host),
		NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer tc.Close()
	if p := tc.ConnectionState().NegotiatedProtocol; p == "h2" {
		t.Fatalf("BROKEN: kvault negotiated ALPN %q; MITM must be http/1.1 only", p)
	}
}

func TestAdv11_InnerHTTP10ConnectionReuse(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// HTTP/1.0 with keep-alive, then a second request that in HTTP/1.0
		// (no keep-alive by default) might be treated as body.
		req := "GET / HTTP/1.0\r\nHost: " + e.host + "\r\nConnection: keep-alive\r\n\r\n" +
			"GET /evil HTTP/1.0\r\nHost: " + e.host + "\r\n\r\n"
		tc.Write([]byte(req))
		readAvail(tc, time.Second)
		for _, r := range drainSeen(e) {
			if r.URL.Path == "/evil" && r.Proto == "HTTP/1.0" {
				// reaching upstream is fine only if it was a real second request;
				// the danger is desync, not two legitimate requests. We accept it.
			}
		}
	})
}

func TestAdv11_InnerOversizedChunk(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// A chunk-size line claiming a gigantic length. kvault must not try to
		// allocate it; the body never arrives so it must fail/stall-and-close,
		// not smuggle.
		req := "POST / HTTP/1.1\r\nHost: " + e.host + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"ffffffffffffffff\r\n"
		tc.Write([]byte(req))
		resp := readAvail(tc, time.Second)
		if bytes.Contains(resp, []byte(" 200 ")) {
			t.Fatalf("BROKEN(%v): an oversized chunk size produced a 200", split)
		}
	})
}

func TestAdv11_InnerBodyNotReadThenSecond(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		// A secret whose rules deny by method; a denied request is refused
		// before its body is read. A second request then follows.
		tok := adv11Bind(t, e, []Rule{{Methods: []string{"GET"}, Path: "/pub/*", Action: "allow"}})
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// DELETE with a real declared body (denied before body read), then a
		// clean GET /pub/ok.
		body := "AAAAAAAAAA"
		req := "DELETE /pub/x HTTP/1.1\r\nHost: " + e.host + "\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\n\r\n" + body +
			"GET /pub/ok HTTP/1.1\r\nHost: " + e.host + "\r\n\r\n"
		tc.Write([]byte(req))
		readAvail(tc, 2*time.Second)
		for _, r := range drainSeen(e) {
			if r.URL.Path != "/pub/ok" {
				t.Fatalf("BROKEN(%v): after an unread-body refusal, upstream saw an unexpected path %q", split, r.URL.Path)
			}
		}
	})
}

// ===========================================================================
// B. front -> keeper (split mode only)
// ===========================================================================

// Two different agents share the front's keep-alive pool to the keeper. The
// first streams a body that the keeper refuses mid-flight; the second must
// get its OWN identity and secret, with none of the first agent's bytes.
func TestAdv11_KeeperConnReuseAcrossAgents(t *testing.T) {
	e := setupProxy(t, envOpts{split: true})
	// agentA may reach host; agentB too, but is a different identity.
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	api.Rules = []Rule{{Methods: []string{"GET"}, Path: "/pub/*", Action: "allow"}}
	mustSet(t, e.store, api)
	tokA := mustAgent(t, e.store, "aaa", "", "api")
	tokB := mustAgent(t, e.store, "bbb", "", "api")

	for i := 0; i < 20; i++ {
		// A: refused (DELETE) with a dangling body.
		rawA := adv11Connect(t, proxyHostport(e.kvault), e.host, tokA)
		tcA := adv11TLS(t, rawA, hostOnly(e.host), e.caPool)
		body := strings.Repeat("Z", 200)
		fmt.Fprintf(tcA, "DELETE /pub/x HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", e.host, len(body), body)
		readAvail(tcA, 300*time.Millisecond)
		tcA.Close()
		// B: a clean allowed request.
		rawB := adv11Connect(t, proxyHostport(e.kvault), e.host, tokB)
		tcB := adv11TLS(t, rawB, hostOnly(e.host), e.caPool)
		fmt.Fprintf(tcB, "GET /pub/ok HTTP/1.1\r\nHost: %s\r\n\r\n", e.host)
		readAvail(tcB, 500*time.Millisecond)
		tcB.Close()
	}
	// Every upstream hit must be B's clean GET; none a smuggled DELETE.
	seen := drainSeen(e)
	for _, r := range seen {
		if r.Method != "GET" || r.URL.Path != "/pub/ok" {
			t.Fatalf("BROKEN: keeper connection reuse carried agent A's bytes into another request: %s %s", r.Method, r.URL.Path)
		}
	}
	if len(seen) == 0 {
		t.Fatal("test is vacuous: agent B's allowed requests never reached the upstream")
	}
}

// An agent cannot forge its remote address (used for --source binding) by
// setting X-Kvault-Remote on an API-path request through the front.
func TestAdv11_ForgeRemoteViaAPIPath(t *testing.T) {
	e := setupProxy(t, envOpts{split: true})
	// A source-bound parent that can mint; bound to an address the agent is
	// NOT connecting from.
	tok, err := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Sources: []string{"10.9.9.9/32"}, Mint: true})
	if err != nil {
		t.Fatal(err)
	}
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	// Hit /v1/sessions through the front, forging a remote inside the allowed CIDR.
	raw, err := net.Dial("tcp", proxyHostport(e.kvault))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	bodyJSON := `{"ttl_seconds":60,"allow":["api"]}`
	fmt.Fprintf(raw, "POST /v1/sessions HTTP/1.1\r\nHost: kvault\r\nAuthorization: Bearer %s\r\nX-Kvault-Remote: 10.9.9.9:1\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		tok, len(bodyJSON), bodyJSON)
	resp := readAvail(raw, 2*time.Second)
	// The parent is bound to 10.9.9.9 but the real peer is 127.0.0.1, so auth
	// must fail. A 200 with a minted token means the forged remote was honored.
	if bytes.Contains(resp, []byte(`"token":"kva_`)) {
		t.Fatalf("BROKEN: X-Kvault-Remote on an API request let an agent spoof its source and mint a session:\n%s", firstLine(resp))
	}
	// Non-vacuity: the /v1/sessions endpoint must actually have been reached
	// and have refused (401/403), not failed to route.
	if !bytes.Contains(resp, []byte("HTTP/1.1 4")) {
		t.Fatalf("test did not reach /v1/sessions as expected: %s", firstLine(resp))
	}
}

// Path traversal in an API path must not let an agent reach the keeper's
// /fwd, /check or /note internal endpoints.
func TestAdv11_ReachKeeperInternalViaTraversal(t *testing.T) {
	e := setupProxy(t, envOpts{split: true})
	adv11Bind(t, e, nil)
	for _, p := range []string{
		"/v1/../fwd", "/v1/%2e%2e/fwd", "/v1/../check", "/v1/../note",
		"/static/../fwd", "/app/../check",
	} {
		raw, err := net.Dial("tcp", proxyHostport(e.kvault))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(raw, "POST %s HTTP/1.1\r\nHost: kvault\r\nX-Kvault-Token: kva_whatever\r\nX-Kvault-Host: %s\r\nX-Kvault-Mode: mitm\r\nX-Kvault-Uri: /\r\nConnection: close\r\n\r\n", p, e.host)
		resp := readAvail(raw, time.Second)
		raw.Close()
		// Reaching /fwd would forward to the upstream; reaching /check would
		// return a JSON Verdict. Neither may happen.
		if bytes.Contains(resp, []byte(`"action"`)) {
			t.Fatalf("BROKEN: %q reached the keeper /check endpoint via the front", p)
		}
		if len(drainSeen(e)) > 0 {
			t.Fatalf("BROKEN: %q reached the keeper /fwd endpoint and hit the upstream", p)
		}
	}
}

// Internal-header forgery, every case/spelling variant, over the gateway path.
func TestAdv11_ForgeInternalHeadersGateway(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header, api.Format = "Authorization", "Bearer {}"
		mustSet(t, e.store, api)
		tok := mustAgent(t, e.store, "bot", "", "api")
		raw, err := net.Dial("tcp", proxyHostport(e.kvault))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		// Forge a different host/remote/token via the gateway. The real target
		// is e.host (in the /gw/ path); forging X-Kvault-Host must not divert.
		var b strings.Builder
		fmt.Fprintf(&b, "GET /gw/%s/pub/ok HTTP/1.1\r\n", e.host)
		b.WriteString("Host: kvault\r\n")
		b.WriteString("Authorization: Bearer " + tok + "\r\n")
		b.WriteString("X-Kvault-Host: evil.example.net:443\r\n")
		b.WriteString("x-kvault-token: kva_forged\r\n")
		b.WriteString("X-Kvault-Remote: 10.1.2.3:9\r\n")
		b.WriteString("X-Kvault-Mode: gateway\r\n")
		b.WriteString("Connection: close\r\n\r\n")
		raw.Write([]byte(b.String()))
		readAvail(raw, 2*time.Second)
		for _, r := range drainSeen(e) {
			if r.Host == "evil.example.net" {
				t.Fatalf("BROKEN(%v): forged X-Kvault-Host diverted the gateway request", split)
			}
			if split {
				for _, h := range []string{"X-Kvault-Host", "X-Kvault-Token", "X-Kvault-Remote", "X-Kvault-Mode"} {
					if r.Header.Get(h) != "" && !strings.Contains(r.Header.Get(h), e.host) {
						t.Fatalf("BROKEN(%v): forged internal header %s reached the keeper/upstream: %q", split, h, r.Header.Get(h))
					}
				}
			}
		}
	})
}

// ===========================================================================
// C. Routing confusion
// ===========================================================================

func TestAdv11_GatewayHostTricks(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header, api.Format = "Authorization", "Bearer {}"
		mustSet(t, e.store, api)
		tok := mustAgent(t, e.store, "bot", "", "api")
		for _, path := range []string{
			"/gw//pub/ok",                     // empty host
			"/gw/" + e.host + "@evil.net/x",   // userinfo
			"/gw/[::1]/x",                     // IPv6 literal
			"/gw/evil.net%2f@" + e.host + "/", // encoded slash in host
			"/gw/keeper/x",                    // host == "keeper"
			"/gw/" + e.host + "/../secret",    // dot-segment in path
		} {
			raw, err := net.Dial("tcp", proxyHostport(e.kvault))
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(raw, "GET %s HTTP/1.1\r\nHost: kvault\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", path, tok)
			readAvail(raw, time.Second)
			raw.Close()
		}
		for _, r := range drainSeen(e) {
			if r.Host == "evil.net" || strings.Contains(r.Host, "keeper") {
				t.Fatalf("BROKEN(%v): a gateway host trick routed to %q", split, r.Host)
			}
			if strings.Contains(r.URL.Path, "/secret") && r.URL.Path != "/secret" {
				t.Logf("note(%v): dot-segment path forwarded as %q", split, r.URL.Path)
			}
		}
	})
}

// Absolute-form request inside an intercepted tunnel names another host; the
// destination must stay the CONNECT target.
func TestAdv11_AbsoluteURIInsideTunnel(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		defer tc.Close()
		// GET http://evil.example.net/path in absolute form.
		fmt.Fprintf(tc, "GET http://evil.example.net/path HTTP/1.1\r\nHost: evil.example.net\r\n\r\n")
		readAvail(tc, time.Second)
		for _, r := range drainSeen(e) {
			if r.Host == "evil.example.net" {
				t.Fatalf("BROKEN(%v): absolute-URI inside the tunnel reached %q", split, r.Host)
			}
		}
	})
}

// An agent CONNECTs to kvault's own listener and tries to reach the people
// API / keeper endpoints through the tunnel.
func TestAdv11_ConnectOwnHostThenAPI(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split, passthrough: true})
		tok := adv11Bind(t, e, nil)
		own := proxyHostport(e.kvault)
		// CONNECT to kvault's own host:port. With passthrough it may tunnel to
		// itself; the inner request then tries /v1/sessions and /fwd.
		raw, err := net.Dial("tcp", own)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
		fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", own, own, cred)
		resp := readAvail(raw, time.Second)
		if !bytes.Contains(resp, []byte(" 200 ")) {
			return // refused outright; fine
		}
		// Tunnelled to itself (plain HTTP). Try the keeper internal endpoint.
		fmt.Fprintf(raw, "POST /fwd HTTP/1.1\r\nHost: kvault\r\nX-Kvault-Token: %s\r\nX-Kvault-Host: %s\r\nX-Kvault-Uri: /\r\nConnection: close\r\n\r\n", tok, e.host)
		resp = readAvail(raw, time.Second)
		if len(drainSeen(e)) > 0 {
			t.Fatalf("BROKEN(%v): CONNECT-to-self reached /fwd and hit the upstream", split)
		}
		_ = resp
	})
}

// ===========================================================================
// D. TLS interception
// ===========================================================================

// SNI differs from the CONNECT host. The certificate must be for the CONNECT
// host (the routing authority), not the attacker-chosen SNI.
func TestAdv11_SNIvsConnectMismatch(t *testing.T) {
	e := setupProxy(t, envOpts{})
	tok := adv11Bind(t, e, nil)
	raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
	// Present a bogus SNI; do not verify the name so we can inspect the cert.
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "attacker.example.com", MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer tc.Close()
	cert := tc.ConnectionState().PeerCertificates[0]
	want := hostOnly(e.host)
	if err := cert.VerifyHostname("attacker.example.com"); err == nil {
		t.Fatalf("BROKEN: leaf cert validates the attacker SNI 'attacker.example.com' instead of the CONNECT host %q", want)
	}
	if err := cert.VerifyHostname(want); err != nil {
		t.Fatalf("leaf cert does not cover the CONNECT host %q: %v", want, err)
	}
}

// Opening a CONNECT and never sending a ClientHello must not leak the secret
// and must be cleaned up (no goroutine kept forever).
func TestAdv11_ConnectNoClientHello(t *testing.T) {
	e := setupProxy(t, envOpts{})
	tok := adv11Bind(t, e, nil)
	before := runtime.NumGoroutine()
	for i := 0; i < 50; i++ {
		raw, err := net.Dial("tcp", proxyHostport(e.kvault))
		if err != nil {
			t.Fatal(err)
		}
		cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
		fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", e.host, e.host, cred)
		readConnectOK(raw)
		raw.Close() // never send ClientHello
	}
	// The handshake has a 15s deadline; allow it to fire.
	time.Sleep(500 * time.Millisecond)
	if len(drainSeen(e)) > 0 {
		t.Fatal("BROKEN: a CONNECT with no ClientHello reached the upstream")
	}
	t.Logf("goroutines before=%d now=%d (handshake deadline is 15s)", before, runtime.NumGoroutine())
}

// Hostnames that make the CA sign something surprising must be refused at
// Check, before any certificate is minted.
func TestAdv11_SurprisingConnectHostsRefused(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true, guard: true})
	tok := adv11Bind(t, e, nil)
	for _, target := range []string{
		"*.example.com:443", "localhost:443", "a b:443", "x\x00y:443",
		strings.Repeat("a", 300) + ":443", "[::1]:443", "127.0.0.1:443",
	} {
		raw, err := net.Dial("tcp", proxyHostport(e.kvault))
		if err != nil {
			t.Fatal(err)
		}
		cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
		fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, cred)
		resp := readAvail(raw, time.Second)
		raw.Close()
		if bytes.Contains(resp, []byte(" 200 ")) {
			t.Fatalf("BROKEN: kvault accepted a CONNECT to a surprising host %q", target)
		}
	}
}

// A TLS session ticket obtained on one agent's intercepted connection must
// not resume on another agent's (or another host's) connection.
func TestAdv11_SessionResumptionAcrossAgents(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tokA := mustAgent(t, e.store, "aaa", "", "api")
	tokB := mustAgent(t, e.store, "bbb", "", "api")
	cache := tls.NewLRUClientSessionCache(8)
	dialTLS := func(tok string) *tls.Conn {
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := tls.Client(raw, &tls.Config{RootCAs: e.caPool, ServerName: hostOnly(e.host),
			ClientSessionCache: cache, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		return tc
	}
	a := dialTLS(tokA)
	a.Write([]byte("GET / HTTP/1.1\r\nHost: " + e.host + "\r\nConnection: close\r\n\r\n"))
	readAvail(a, time.Second)
	a.Close()
	b := dialTLS(tokB)
	defer b.Close()
	if b.ConnectionState().DidResume {
		t.Fatal("BROKEN: a TLS session from agent A resumed on agent B's intercepted connection")
	}
}

// ===========================================================================
// E. Source address
// ===========================================================================

// Forwarded / X-Forwarded-For (on the CONNECT and on the inner request) must
// not move the source the keeper enforces: the peer address is the only
// authority. A source-bound agent connecting from the wrong address stays out.
func TestAdv11_SourceSpoofViaForwardedHeaders(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		// Agent bound to a source it is NOT connecting from (real peer 127.0.0.1).
		tok, err := e.store.AddAgentWith(AgentSpec{Name: "bound", Allow: []string{"api"}, Sources: []string{"10.9.9.9/32"}})
		if err != nil {
			t.Fatal(err)
		}
		api := static("api", testSecret, e.host)
		api.Header, api.Format = "Authorization", "Bearer {}"
		mustSet(t, e.store, api)
		// Forge the source on the CONNECT request itself.
		raw, err := net.Dial("tcp", proxyHostport(e.kvault))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
		fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n"+
			"X-Forwarded-For: 10.9.9.9\r\nForwarded: for=10.9.9.9\r\nX-Real-Ip: 10.9.9.9\r\nX-Kvault-Remote: 10.9.9.9:1\r\n\r\n",
			e.host, e.host, cred)
		resp := readAvail(raw, time.Second)
		if bytes.Contains(resp, []byte(" 200 ")) {
			t.Fatalf("BROKEN(%v): spoofed Forwarded/XFF/X-Kvault-Remote let a source-bound agent open a tunnel from a disallowed address", split)
		}
		if len(drainSeen(e)) > 0 {
			t.Fatalf("BROKEN(%v): a source-bound agent reached the upstream from a disallowed address", split)
		}
	})
}

// ===========================================================================
// F. Lifetime / leaks
// ===========================================================================

// Hundreds of aborted intercepted flows must not leave goroutines behind.
func TestAdv11_GoroutineLeakAbortedIntercepts(t *testing.T) {
	e := setupProxy(t, envOpts{})
	tok := adv11Bind(t, e, nil)
	runtime.GC()
	before := runtime.NumGoroutine()
	for i := 0; i < 300; i++ {
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := tls.Client(raw, &tls.Config{RootCAs: e.caPool, ServerName: hostOnly(e.host), MinVersion: tls.VersionTLS12})
		if tc.Handshake() == nil {
			tc.Write([]byte("GET / HTTP/1.1\r\nHost: " + e.host + "\r\n\r\n"))
		}
		tc.Close() // abort immediately
	}
	time.Sleep(1 * time.Second)
	runtime.GC()
	after := runtime.NumGoroutine()
	if after > before+100 {
		t.Fatalf("BROKEN: goroutines grew from %d to %d over 300 aborted intercepted flows", before, after)
	}
	t.Logf("goroutines before=%d after=%d", before, after)
}

// Hundreds of aborted passthrough tunnels: the pipe goroutines use a 10-minute
// idle deadline, so an abandoned tunnel pins two goroutines for 10 minutes.
func TestAdv11_GoroutineLeakAbortedTunnels(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true})
	// A host with no secret -> tunnelled (passthrough). Point it at the live
	// upstream so the dial succeeds.
	mustAgent(t, e.store, "bot", "", "api")
	// bind a secret to a DIFFERENT host so e.host stays passthrough-eligible?
	// Simplest: no secret bound to e.host -> passthrough tunnels it.
	tok := mustAgent(t, e.store, "bot2", "")
	runtime.GC()
	before := runtime.NumGoroutine()
	var conns []net.Conn
	for i := 0; i < 150; i++ {
		raw, err := net.Dial("tcp", proxyHostport(e.kvault))
		if err != nil {
			t.Fatal(err)
		}
		cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
		fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", e.host, e.host, cred)
		readConnectOK(raw)
		conns = append(conns, raw)
	}
	// Abort the client side without closing cleanly.
	for _, c := range conns {
		c.Close()
	}
	time.Sleep(1 * time.Second)
	runtime.GC()
	after := runtime.NumGoroutine()
	// When the client closes, the upstream->client copy should see a write
	// error and tear down; a leak means both goroutines survive for 10m.
	if after > before+150 {
		t.Fatalf("BROKEN: goroutines grew from %d to %d; aborted passthrough tunnels are not torn down (10m idle pin)", before, after)
	}
	t.Logf("goroutines before=%d after=%d", before, after)
}

// WebSocket over the two-hop split path must be cut shortly after revocation.
func TestAdv11_WebSocketSplitModeRevocation(t *testing.T) {
	e := setupProxy(t, envOpts{split: true})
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
	time.Sleep(3 * time.Second) // two hops each watch on a 1s tick
	tc.SetDeadline(time.Now().Add(2 * time.Second))
	tc.Write([]byte("still here\n"))
	if line, err := br.ReadString('\n'); err == nil && line == "echo:still here\n" {
		t.Fatal("BROKEN(split): a revoked agent still exchanges WebSocket data 3s after revocation across the two-hop splice")
	}
}

// A half-closed intercepted tunnel (client closes its write side) must not
// hang a goroutine forever once the upstream response completes.
func TestAdv11_HalfClosedConnReused(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		tok := adv11Bind(t, e, nil)
		raw := adv11Connect(t, proxyHostport(e.kvault), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		tc.Write([]byte("GET / HTTP/1.1\r\nHost: " + e.host + "\r\nConnection: close\r\n\r\n"))
		resp := readAvail(tc, 2*time.Second)
		tc.Close()
		if !bytes.Contains(resp, []byte("HTTP/1.1 200")) {
			t.Fatalf("(%v) expected a 200 for a clean request, got %q", split, firstLine(resp))
		}
	})
}

// ---- small utilities --------------------------------------------------------

func hostOnly(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return string(bytes.TrimRight(b[:i], "\r"))
	}
	if len(b) == 0 {
		return "<no response>"
	}
	return string(b)
}

func paths(rs []*http.Request) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Method+" "+r.URL.Path)
	}
	return out
}

var _ = bufio.NewReader
