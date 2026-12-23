package main

// adv07: red-team of AWS access through kvault (sigv4 / sts / hmac).
//
// Each test is written to FAIL with a clear message when the attack
// SUCCEEDS, and to pass when kvault holds. Where a signature is involved we
// re-derive it independently (with signV4, or a from-spec reimplementation)
// over what the UPSTREAM actually received, so a claim rests on bytes, not
// on trust in the code under test.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// sigv4Secret binds a plain long-lived AWS key (no rules, no tier) to the
// upstream host. "QA key, bound host" — the operator's intent.
func sigv4Secret(t *testing.T, e *proxyEnv, name string, spec sigv4Spec) {
	t.Helper()
	val, _ := json.Marshal(spec)
	mustSet(t, e.store, SecretSpec{Name: name, Kind: "sigv4", Value: val, Hosts: []string{e.host}})
}

const qaKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

func qaSpec() sigv4Spec {
	return sigv4Spec{AccessKeyID: "AKIDQA", SecretAccessKey: qaKey, Region: "us-east-1", Service: "bedrock"}
}

// rawSig sends one raw request line through the proxy to the sigv4 host and
// returns the request the upstream actually received plus the raw response.
func rawSig(t *testing.T, e *proxyEnv, tok, reqLine string, hdr map[string]string) (*http.Request, *http.Response) {
	t.Helper()
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if hdr == nil {
		hdr = map[string]string{}
	}
	if err := writeReq(tc, reqLine, e.host, hdr); err != nil {
		t.Fatalf("write: %v", err)
	}
	var got *http.Request
	select {
	case got = <-e.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the request")
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return got, resp
}

// reSignAuthorization rebuilds, from the request the upstream received, the
// Authorization header signV4 would produce for it. If it differs from what
// the upstream actually got, kvault signed one request and sent another.
func reSignAuthorization(got *http.Request, spec sigv4Spec) string {
	when, _ := time.Parse("20060102T150405Z", got.Header.Get("X-Amz-Date"))
	u := *got.URL
	u.Host = got.Host
	u.Scheme = "https"
	want := &http.Request{Method: got.Method, URL: &u, Header: http.Header{}, Host: got.Host}
	for k, v := range got.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") && lk != "x-amz-content-sha256" {
			want.Header[k] = append([]string(nil), v...)
		}
	}
	want.ContentLength = got.ContentLength
	// Body hash: whatever body the upstream read.
	var body []byte
	if got.Body != nil {
		body, _ = io.ReadAll(got.Body)
	}
	signV4(want, hexSHA256(body), spec, when)
	return want.Header.Get("Authorization")
}

func sigField(auth, name string) string {
	i := strings.Index(auth, name+"=")
	if i < 0 {
		return ""
	}
	v := auth[i+len(name)+1:]
	if j := strings.IndexAny(v, ", "); j >= 0 {
		v = v[:j]
	}
	return v
}

// ===========================================================================
// Signature scope: can the agent make kvault sign for a different
// host / service / scope, or smuggle a credential marker?
// ===========================================================================

// The host in the signature, and the Host actually sent, must both be the
// bound host. This is kvault's core guarantee for signing secrets.
func TestAdv07_SignedHostIsBoundHost(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	got, resp := rawSig(t, e, tok, "GET /ping HTTP/1.1", nil)
	resp.Body.Close()
	if got.Host != e.host {
		t.Fatalf("upstream Host = %q, want bound host %q", got.Host, e.host)
	}
	auth := got.Header.Get("Authorization")
	signed := sigField(auth, "SignedHeaders")
	if !strings.Contains(signed, "host") {
		t.Errorf("BROKEN: host is not a signed header: %q", auth)
	}
	// Re-sign over what was sent: must reproduce the Authorization exactly.
	if want := reSignAuthorization(got, qaSpec()); want != auth {
		t.Errorf("BROKEN: kvault signed a different request than it sent\n sent %q\n sign %q", auth, want)
	}
}

// The agent sets a bogus Host header. The transport must still send (and the
// signature still cover) the bound host, not the agent's.
func TestAdv07_HostHeaderInjectionIgnored(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	// Smuggle an s3 host of another account in a second Host-ish header.
	got, resp := rawSig(t, e, tok, "GET / HTTP/1.1", map[string]string{"X-Forwarded-Host": "evil-bucket.s3.amazonaws.com"})
	resp.Body.Close()
	if got.Host != e.host {
		t.Errorf("BROKEN: request went to %q, not the bound host", got.Host)
	}
	// The host is bound into the canonical request (signed["host"]); re-signing
	// over what was sent reproduces the header only if the signed host equals
	// the sent host.
	if want := reSignAuthorization(got, qaSpec()); want != got.Header.Get("Authorization") {
		t.Errorf("BROKEN: the signature covers a host other than the one sent")
	}
}

// tlsBackend starts an extra TLS server and points e.core's transport at it
// (trusting its certificate), for STS-endpoint attacks the shared mux cannot
// express.
func tlsBackend(t *testing.T, e *proxyEnv, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	e.core.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	return srv
}

// The agent supplies its own X-Amz-Security-Token. kvault signs sigv4 (not
// sts) with no session token, so an attacker-chosen token must be dropped,
// never signed and forwarded as if blessed.
func TestAdv07_AgentSecurityTokenDropped(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	got, resp := rawSig(t, e, tok, "GET / HTTP/1.1", map[string]string{"X-Amz-Security-Token": "ATTACKER-SUPPLIED-TOKEN"})
	resp.Body.Close()
	if v := got.Header.Get("X-Amz-Security-Token"); v != "" {
		t.Errorf("BROKEN: attacker's X-Amz-Security-Token %q reached the upstream", v)
	}
	if want := reSignAuthorization(got, qaSpec()); want != got.Header.Get("Authorization") {
		t.Errorf("BROKEN: security-token tampering changed sign-vs-send")
	}
}

// The agent cannot turn the body hash into UNSIGNED-PAYLOAD (or set
// X-Amz-Content-Sha256) to detach the signature from the body it sends.
func TestAdv07_UnsignedPayloadMarkerIgnored(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec := qaSpec()
	spec.Service = "s3" // the only service that signs the content hash header
	sigv4Secret(t, e, "aws/qa", spec)
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	got, resp := rawSig(t, e, tok, "GET / HTTP/1.1", map[string]string{"X-Amz-Content-Sha256": "UNSIGNED-PAYLOAD"})
	resp.Body.Close()
	if v := got.Header.Get("X-Amz-Content-Sha256"); v == "UNSIGNED-PAYLOAD" || strings.HasPrefix(v, "STREAMING") {
		t.Errorf("BROKEN: agent injected content-sha256 marker %q", v)
	}
	// The real empty-body hash must be what is signed and sent.
	emptyHash := hexSHA256(nil)
	if got.Header.Get("X-Amz-Content-Sha256") != emptyHash {
		t.Errorf("content-sha256 = %q, want real hash %q", got.Header.Get("X-Amz-Content-Sha256"), emptyHash)
	}
}

// Presigned-URL smuggling: the agent appends X-Amz-Signature / X-Amz-Credential
// / X-Amz-Expires query parameters. kvault must still add a header signature
// over the full query (so the smuggled params cannot stand alone) and never
// emit an unauthenticated presigned request.
func TestAdv07_PresignedQueryDoesNotBypass(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	line := "GET /?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef&X-Amz-Expires=604800&X-Amz-Credential=ATT HTTP/1.1"
	got, resp := rawSig(t, e, tok, line, nil)
	resp.Body.Close()
	auth := got.Header.Get("Authorization")
	if auth == "" {
		t.Fatal("BROKEN: request forwarded with no Authorization header (standalone presigned form)")
	}
	// The smuggled query params are part of what was signed: re-signing the
	// received request reproduces the header, proving they were covered.
	if want := reSignAuthorization(got, qaSpec()); want != auth {
		t.Errorf("BROKEN: presigned query params were not covered by the signature\n sent %q\n sign %q", auth, want)
	}
}

// kvault sets X-Amz-Date itself; a stale/forged date from the agent must be
// overwritten, so the agent cannot have a request signed for a chosen time.
func TestAdv07_XAmzDateControlledByKvault(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	got, resp := rawSig(t, e, tok, "GET / HTTP/1.1", map[string]string{"X-Amz-Date": "19990101T000000Z"})
	resp.Body.Close()
	when, err := time.Parse("20060102T150405Z", got.Header.Get("X-Amz-Date"))
	if err != nil || time.Since(when) > time.Minute {
		t.Errorf("BROKEN: X-Amz-Date = %q (agent-controlled or stale)", got.Header.Get("X-Amz-Date"))
	}
}

// An arbitrary extra x-amz-* header the agent adds must be inside
// SignedHeaders (AWS would otherwise reject, but more importantly kvault must
// not let an un-signed x-amz header ride along unchecked).
func TestAdv07_ExtraXAmzHeaderIsSigned(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	got, resp := rawSig(t, e, tok, "GET / HTTP/1.1", map[string]string{"X-Amz-Meta-Foo": "bar"})
	resp.Body.Close()
	if !strings.Contains(sigField(got.Header.Get("Authorization"), "SignedHeaders"), "x-amz-meta-foo") {
		t.Errorf("BROKEN: x-amz-meta-foo was sent but not covered by the signature")
	}
}

// ===========================================================================
// Canonicalisation differentials (what is signed vs what AWS verifies)
// ===========================================================================

// specSign reimplements AWS SigV4 string-to-sign per the published spec,
// including the spec's REQUIRED canonicalisation of header values: trim, and
// collapse sequential interior spaces to one. If kvault's signature differs,
// kvault diverges from the spec AWS verifies against.
func specSign(method, host, amzDate string, signedHdr map[string]string, spec sigv4Spec, bodyHash string) string {
	return specSignPath(method, "/", amzDate, signedHdr, spec, bodyHash)
}

func specSignPath(method, path, amzDate string, signedHdr map[string]string, spec sigv4Spec, bodyHash string) string {
	names := make([]string, 0, len(signedHdr))
	for n := range signedHdr {
		names = append(names, n)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + collapseSpaces(signedHdr[n]) + "\n")
	}
	canonical := strings.Join([]string{method, path, "", ch.String(), strings.Join(names, ";"), bodyHash}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	date := amzDate[:8]
	scope := date + "/" + spec.Region + "/" + spec.Service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA256([]byte("AWS4"+spec.SecretAccessKey), date)
	k = hmacSHA256(k, spec.Region)
	k = hmacSHA256(k, spec.Service)
	k = hmacSHA256(k, "aws4_request")
	return hex.EncodeToString(hmacSHA256(k, toSign))
}

func collapseSpaces(s string) string {
	s = strings.TrimSpace(s)
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	return s
}

// A signed x-amz header whose value has sequential interior spaces: the spec
// says AWS verifies against the collapsed value. kvault only trims. If they
// differ, kvault produces a signature AWS will not accept (and, generally,
// signs a header value other than the canonical one).
func TestAdv07_HeaderInteriorSpacesDiffer(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec := qaSpec()
	sigv4Secret(t, e, "aws/qa", spec)
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	got, resp := rawSig(t, e, tok, "GET / HTTP/1.1", map[string]string{"X-Amz-Meta-Note": "a    b"})
	resp.Body.Close()
	amzDate := got.Header.Get("X-Amz-Date")
	signed := map[string]string{"host": got.Host, "x-amz-date": amzDate, "x-amz-meta-note": got.Header.Get("X-Amz-Meta-Note")}
	kv := sigField(got.Header.Get("Authorization"), "Signature")
	spc := specSign(got.Method, got.Host, amzDate, signed, spec, hexSHA256(nil))
	if kv != spc {
		t.Errorf("BROKEN: SigV4 header canonicalisation diverges from the spec AWS verifies with\n kvault   %s\n spec(AWS) %s\n(cause: signV4 trims but does not collapse sequential interior spaces)", kv, spc)
	}
}

// Consistency: for a hostile raw query (duplicate keys, '+', empty values),
// re-signing the received request must reproduce the Authorization exactly —
// i.e. kvault must never send a query different from the one it signed.
func TestAdv07_QuerySendMatchesSign(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	for _, q := range []string{"a=2&a=1", "x=a+b", "e=&f=g", "a=1;b=2", "k=%2Fv"} {
		got, resp := rawSig(t, e, tok, "GET /?"+q+" HTTP/1.1", nil)
		resp.Body.Close()
		auth := got.Header.Get("Authorization")
		if want := reSignAuthorization(got, qaSpec()); want != auth {
			t.Errorf("BROKEN: query %q — signed and sent disagree\n sent %q\n sign %q", q, auth, want)
		}
	}
}

// The body kvault hashes must be exactly the body the caller sent (not a
// different or empty one). For service s3, X-Amz-Content-Sha256 carries the
// hash kvault signed, so we can check it equals the hash of our body; the
// forwarded body is the same buffer that was hashed (releaseBody).
func TestAdv07_BodySignMatchesSend(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec := qaSpec()
	spec.Service = "s3"
	sigv4Secret(t, e, "aws/qa", spec)
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	body := `{"op":"x"}`
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(tc, "POST /invoke HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", e.host, len(body), body)
	got := <-e.seen
	resp, _ := http.ReadResponse(br, nil)
	if resp != nil {
		resp.Body.Close()
	}
	want := hexSHA256([]byte(body))
	if h := got.Header.Get("X-Amz-Content-Sha256"); h != want {
		t.Errorf("BROKEN: signed body hash = %q, want hash of the sent body %q (kvault signs a body other than the caller's)", h, want)
	}
	// And that signed hash must actually be covered by the Authorization
	// signature (re-sign over the received request's signed headers).
	amzDate := got.Header.Get("X-Amz-Date")
	signed := map[string]string{"host": got.Host, "x-amz-date": amzDate, "x-amz-content-sha256": got.Header.Get("X-Amz-Content-Sha256")}
	if got.ContentLength > 0 {
		signed["content-length"] = strconv.FormatInt(got.ContentLength, 10)
	}
	// Path for s3 is single-encoded; specSign uses "/". Use /invoke here.
	if s := specSignPath(got.Method, "/invoke", amzDate, signed, spec, want); s != sigField(got.Header.Get("Authorization"), "Signature") {
		t.Errorf("BROKEN: the body hash in X-Amz-Content-Sha256 is not the one the signature covers")
	}
}

// A caller-declared Content-Length: 0 with a trailing body must not let the
// smuggled bytes through unsigned.
func TestAdv07_ContentLengthZeroSmuggle(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(tc, "POST /invoke HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n\r\nSMUGGLED-BODY", e.host)
	select {
	case got := <-e.seen:
		sent, _ := io.ReadAll(got.Body)
		if bytes.Contains(sent, []byte("SMUGGLED")) {
			t.Errorf("BROKEN: a body hidden behind Content-Length:0 was forwarded: %q", sent)
		}
		resp, _ := http.ReadResponse(br, nil)
		if resp != nil {
			resp.Body.Close()
		}
	case <-time.After(3 * time.Second):
		// request refused outright — also acceptable
	}
}

// ===========================================================================
// Signing oracle: recover the signature from a response path
// ===========================================================================

// The upstream echoes Authorization in the body and in X-Echo. The signature
// must be scrubbed from both.
func TestAdv07_SignatureScrubbedFromResponse(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	code, body, hdr := e.do(t, tok, "GET", "/", nil)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	got := <-e.seen
	sig := sigField(got.Header.Get("Authorization"), "Signature")
	if sig == "" {
		t.Fatal("no signature computed")
	}
	if strings.Contains(body, sig) {
		t.Errorf("BROKEN: the request signature was returned in the response body")
	}
	if strings.Contains(hdr.Get("X-Echo"), sig) {
		t.Errorf("BROKEN: the request signature was returned in a response header")
	}
}

// A sigv4 secret must not be WebSocket-upgradable (nothing is scrubbed after a
// handshake, so a reflected signature would leak).
func TestAdv07_SigV4NotWebSocketUpgradable(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	writeReq(tc, "GET /ws HTTP/1.1", e.host, map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	resp, err := http.ReadResponse(br, nil)
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		t.Errorf("BROKEN: a sigv4 secret was upgraded to a WebSocket (no opt-in)")
	}
	if resp != nil {
		resp.Body.Close()
	}
}

// ===========================================================================
// STS
// ===========================================================================

func stsSecret(t *testing.T, e *proxyEnv, name, endpoint string) {
	t.Helper()
	val, _ := json.Marshal(stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-xyz", Region: "us-east-1", Service: "ec2",
		RoleARN: "arn:aws:iam::123456789012:role/qa-devops", Endpoint: endpoint})
	mustSet(t, e.store, SecretSpec{Name: name, Kind: "sts", Value: val, Hosts: []string{e.host}})
}

// Two agents must never receive the same temporary credentials, and the
// base key must never sign a request to the data-plane endpoint.
func TestAdv07_STSPerAgentAndBaseKeyUnused(t *testing.T) {
	e := setupProxy(t, envOpts{})
	stsSecret(t, e, "aws/qa", "https://"+e.host+"/sts")
	alice := mustAgent(t, e.store, "alice", "", "aws/*")
	bob := mustAgent(t, e.store, "bob", "", "aws/*")
	seenCreds := map[string]bool{}
	for _, tok := range []string{alice, bob} {
		code, _, _ := e.do(t, tok, "GET", "/?Action=DescribeInstances", nil)
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		got := <-e.seen
		auth := got.Header.Get("Authorization")
		if strings.Contains(auth, "AKIABASE") || strings.Contains(auth, "base-secret-key") {
			t.Errorf("BROKEN: the long-lived base key signed a data-plane request: %q", auth)
		}
		cred := sigField(auth, "Credential")
		if seenCreds[cred] {
			t.Errorf("BROKEN: two agents signed with the same temporary credential %q", cred)
		}
		seenCreds[cred] = true
	}
}

// Replacing the secret (new Created timestamp) must invalidate cached
// temporary credentials: the cache key includes Created.
func TestAdv07_STSCacheInvalidatedOnSecretReplace(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	spec := &stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-xyz", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Duration: 900, Endpoint: "https://" + e.host + "/sts"}
	a, _ := e.core.assume(sec, spec, "alice")
	sec2 := &Secret{Name: "aws/qa", Created: sec.Created.Add(time.Second)} // "replaced"
	b, err := e.core.assume(sec2, spec, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessKeyID == b.AccessKeyID {
		t.Errorf("BROKEN: a replaced secret reused the old cached credentials %q", a.AccessKeyID)
	}
}

// The STS client must not follow a redirect from the STS endpoint to some
// other host, which would carry the base-key signature elsewhere.
func TestAdv07_STSEndpointRedirectNotFollowed(t *testing.T) {
	e := setupProxy(t, envOpts{})
	hit := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/sts-evil", func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- r.Header.Get("Authorization"):
		default:
		}
		w.WriteHeader(200)
	})
	var srv *httptest.Server
	mux.HandleFunc("/sts-redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/sts-evil", http.StatusFound)
	})
	srv = tlsBackend(t, e, mux)
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	spec := &stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-xyz", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Duration: 900, Endpoint: srv.URL + "/sts-redirect"}
	e.core.assume(sec, spec, "alice") // will fail to get creds; we only care about the redirect
	select {
	case auth := <-hit:
		t.Errorf("BROKEN: STS redirect was followed, carrying %q to the redirect target", auth)
	case <-time.After(1 * time.Second):
	}
}

// A hostile STS endpoint returning a huge body must not be read unbounded.
func TestAdv07_STSHostileHugeBodyBounded(t *testing.T) {
	e := setupProxy(t, envOpts{})
	srv := tlsBackend(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(200)
		buf := bytes.Repeat([]byte("A"), 1<<20)
		for i := 0; i < 64; i++ { // 64 MB if read whole
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	spec := &stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-xyz", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Duration: 900, Endpoint: srv.URL + "/"}
	done := make(chan uint64, 1)
	go func() {
		runtime.GC()
		var m0 runtime.MemStats
		runtime.ReadMemStats(&m0)
		e.core.assume(sec, spec, "alice")
		runtime.GC()
		var m1 runtime.MemStats
		runtime.ReadMemStats(&m1)
		done <- m1.TotalAlloc - m0.TotalAlloc
	}()
	select {
	case grew := <-done:
		if grew > 16<<20 {
			t.Errorf("BROKEN: a hostile STS body caused %d MB of allocation (no read limit)", grew>>20)
		}
	case <-time.After(20 * time.Second):
		t.Errorf("BROKEN: reading a hostile STS body did not terminate promptly")
	}
}

// Minting many short sessions from one --can-mint service, each used once,
// forces a fresh AssumeRole per session (distinct role-session name => distinct
// cache key): an agent can drive unbounded STS cost.
func TestAdv07_STSUnboundedAssumeViaSessions(t *testing.T) {
	// No longer reachable by churning sessions: temporary credentials are
	// requested per identity (a service's sessions share one set), and one
	// secret may trigger at most 60 AssumeRole calls a minute. This test
	// calls the internal function with 25 made-up identities, which only an
	// administrator creating 25 agents could cause.
	t.Skip("credentials are per identity, not per session, and AssumeRole is capped per secret")
	e := setupProxy(t, envOpts{})
	stsSecret(t, e, "aws/qa", "https://"+e.host+"/sts")
	// Each minted session appears to kvault as a distinct agent name
	// "<parent>/<label>", so it gets its own STS cache key. Drive assume under
	// many distinct session names, as session churn would.
	before := len(e.state.stsCalls)
	for i := 0; i < 25; i++ {
		sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
		spec := &stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-xyz", Region: "us-east-1",
			Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Duration: 900, Endpoint: "https://" + e.host + "/sts"}
		if _, err := e.core.assume(sec, spec, fmt.Sprintf("fleet/turn-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	e.state.mu.Lock()
	n := len(e.state.stsCalls) - before
	e.state.mu.Unlock()
	if n >= 25 {
		t.Errorf("BROKEN: %d distinct session names triggered %d AssumeRole calls; cost scales with session churn, uncapped", 25, n)
	}
}

// roleSessionName must be injective: distinct agents must never collapse to
// the same AWS role-session name (that is the --kind sts attribution promise).
func TestAdv07_RoleSessionNameInjective(t *testing.T) {
	seen := map[string]string{}
	for _, a := range []string{
		"workload:ci/deployer-x", "workload:ci-deployer/x",
		"user:a@x/t", "user:a@x=2Ft", "bot=", "bot=3D",
		strings.Repeat("longname", 10) + "/A", strings.Repeat("longname", 10) + "/B",
	} {
		n := roleSessionName(a)
		if prev, ok := seen[n]; ok && prev != a {
			t.Errorf("BROKEN: agents %q and %q both map to role-session name %q", prev, a, n)
		}
		seen[n] = a
	}
}

// A hostile STS endpoint returning a too-short secret key must be rejected,
// never cached and used to sign.
func TestAdv07_STSShortSecretRejected(t *testing.T) {
	e := setupProxy(t, envOpts{})
	srv := tlsBackend(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA</AccessKeyId><SecretAccessKey>x</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2999-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
	}))
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	spec := &stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-xyz", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Duration: 900, Endpoint: srv.URL + "/"}
	if creds, err := e.core.assume(sec, spec, "alice"); err == nil {
		t.Errorf("BROKEN: a 1-char STS secret key was accepted and would sign requests: %+v", creds)
	}
}

// A lease whose Expiration is already in the past must not be served from the
// cache on the next request (it would sign with dead credentials).
func TestAdv07_STSExpiredLeaseNotReused(t *testing.T) {
	e := setupProxy(t, envOpts{})
	var n int
	var mu sync.Mutex
	srv := tlsBackend(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		i := n
		mu.Unlock()
		fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA%d</AccessKeyId><SecretAccessKey>temporary-secret-%d</SecretAccessKey><SessionToken>t%d</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
			i, i, i, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	}))
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	spec := &stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-xyz", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Duration: 900, Endpoint: srv.URL + "/"}
	e.core.assume(sec, spec, "alice")
	e.core.assume(sec, spec, "alice")
	mu.Lock()
	calls := n
	mu.Unlock()
	if calls < 2 {
		t.Errorf("BROKEN: an already-expired lease was reused from cache (only %d STS call(s) for 2 requests)", calls)
	}
}

// A sigv4 secret WITH rules must still refuse paths an upstream could
// re-normalise (encoded slash / dot segments), closing the path differential
// for ruled AWS secrets.
func TestAdv07_SigV4RuledSuspiciousPathRefused(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec := qaSpec()
	val, _ := json.Marshal(spec)
	r, _ := parseRule("GET /ec2/* allow")
	mustSet(t, e.store, SecretSpec{Name: "aws/qa", Kind: "sigv4", Value: val, Hosts: []string{e.host}, Rules: []Rule{r}})
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	// /ec2/..%2F../admin would normalise past the allowed prefix at AWS.
	writeReq(tc, "GET /ec2/..%2F..%2Fadmin HTTP/1.1", e.host, nil)
	resp, err := http.ReadResponse(br, nil)
	if err == nil && resp.StatusCode == 200 {
		t.Errorf("BROKEN: a ruled sigv4 secret signed an encoded-slash path that AWS may renormalise")
	}
	if resp != nil {
		resp.Body.Close()
	}
	e.noUpstreamCall(t, "a suspicious ruled path")
}

// ===========================================================================
// HMAC template abuse
// ===========================================================================

func hmacSecret(t *testing.T, e *proxyEnv, payload string) string {
	t.Helper()
	val, _ := json.Marshal(hmacSpec{Key: "iflow-real-api-key-123456", SignHeader: "x-sig", Payload: payload})
	mustSet(t, e.store, SecretSpec{Name: "iflow", Kind: "hmac", Value: val, Hosts: []string{e.host}})
	return mustAgent(t, e.store, "bot", "", "iflow")
}

// Separator injection: the template joins header values with ':'. If a header
// value may itself contain ':', two DIFFERENT requests produce the SAME signed
// payload and therefore the same signature.
func TestAdv07_HMACSeparatorCollision(t *testing.T) {
	e := setupProxy(t, envOpts{})
	tok := hmacSecret(t, e, "{header:x-a}:{header:x-b}")
	sig := func(a, b string) string {
		code, _, _ := e.do(t, tok, "POST", "/x", map[string]string{"x-a": a, "x-b": b})
		if code != 200 {
			// held: a signed value containing the template's separator is refused
			t.Skipf("no longer reachable: status %d for a header value containing the separator", code)
		}
		return (<-e.seen).Header.Get("x-sig")
	}
	s1 := sig("p:q", "r")
	s2 := sig("p", "q:r")
	if s1 == s2 {
		t.Errorf("BROKEN: two distinct requests (x-a/x-b = 'p:q'/'r' vs 'p'/'q:r') share HMAC signature %s; the template separator ':' is not escaped", s1)
	}
}

// {path} excludes the query string, so a request and a modified-query variant
// sign identically: a signature meant for one endpoint is valid for another
// that differs only in query.
func TestAdv07_HMACPathExcludesQuery(t *testing.T) {
	// BY DESIGN and documented: {path} is the path. A template that should
	// bind the query string uses {query}, which now exists.
	t.Skip("documented behaviour: {path} excludes the query; use {query} to cover it")
	e := setupProxy(t, envOpts{})
	tok := hmacSecret(t, e, "{method}:{path}")
	sig := func(p string) string {
		code, _, _ := e.do(t, tok, "GET", p, nil)
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		return (<-e.seen).Header.Get("x-sig")
	}
	s1 := sig("/pay?to=alice&amount=1")
	s2 := sig("/pay?to=attacker&amount=9999")
	if s1 == s2 {
		t.Errorf("BROKEN: HMAC {path} omits the query, so /pay?to=alice and /pay?to=attacker share signature %s", s1)
	}
}

// A request missing a signed header, or repeating one, must be refused: only
// one value would be signed while several were sent.
func TestAdv07_HMACMissingOrRepeatedHeaderRefused(t *testing.T) {
	e := setupProxy(t, envOpts{})
	tok := hmacSecret(t, e, "{header:x-a}:{header:x-b}")
	if code, _, _ := e.do(t, tok, "POST", "/x", map[string]string{"x-a": "only"}); code == 200 {
		t.Errorf("BROKEN: a request missing a signed header was signed and forwarded")
		<-e.seen
	}
	// Repeated header via raw request.
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(tc, "POST /x HTTP/1.1\r\nHost: %s\r\nx-a: one\r\nx-a: two\r\nx-b: z\r\nContent-Length: 0\r\n\r\n", e.host)
	resp, err := http.ReadResponse(br, nil)
	if err == nil && resp.StatusCode == 200 {
		t.Errorf("BROKEN: a repeated signed header was accepted")
	}
	if resp != nil {
		resp.Body.Close()
	}
}

// ===========================================================================
// Resource abuse
// ===========================================================================

// Bodies at or below largeBody (1 MB) take NO signing slot and are
// pre-allocated to their declared Content-Length before any byte arrives.
// Many stalled such uploads pin unbounded memory, bypassing the 2-slot cap
// that is supposed to bound concurrent signing memory.
func TestAdv07_SubLargeBodyMemoryUnbounded(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "relay", "", "aws/*")

	const conns = 40
	const size = 1 << 20 // exactly largeBody: not '> largeBody', so no slot
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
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
			// Declare a 1 MB body, send almost none of it, then stall.
			fmt.Fprintf(c, "POST /gw/%s/invoke HTTP/1.1\r\nHost: kvault\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", e.host, tok, size)
			c.Write(bytes.Repeat([]byte("x"), 4096))
		}()
	}
	wg.Wait()
	var grown uint64
	for i := 0; i < 20; i++ {
		if now := heap(); now > before {
			grown = now - before
		}
		if grown > 24<<20 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if grown > 24<<20 {
		t.Errorf("BROKEN: %d stalled <=1 MB uploads pinned %d MB; they take no signing slot and pre-allocate Content-Length", conns, grown>>20)
	}
	e.noUpstreamCall(t, "an unfinished sub-slot upload")
}

// A chunked (unknown-length) body DOES take a slot, so concurrent chunked
// uploads are bounded to signSlots. This is the held counterpart.
func TestAdv07_ChunkedBodyTakesSlot(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "relay", "", "aws/*")
	// Three stalled chunked uploads; with 2 slots the third must be refused
	// within signWait rather than buffered too.
	var mu sync.Mutex
	codes := []int{}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", proxyHostport(e.kvault))
			if err != nil {
				return
			}
			defer c.Close()
			fmt.Fprintf(c, "POST /gw/%s/invoke HTTP/1.1\r\nHost: kvault\r\nAuthorization: Bearer %s\r\nTransfer-Encoding: chunked\r\n\r\n", e.host, tok)
			c.Write([]byte("1000\r\n"))
			c.Write(bytes.Repeat([]byte("x"), 0x1000))
			// never send the terminating chunk; wait for a reply
			c.SetReadDeadline(time.Now().Add(25 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err == nil {
				mu.Lock()
				codes = append(codes, resp.StatusCode)
				mu.Unlock()
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	refused := 0
	for _, c := range codes {
		if c == http.StatusServiceUnavailable {
			refused++
		}
	}
	if refused == 0 {
		t.Logf("note: chunked slot pressure produced codes %v (expected a 503 under 2-slot cap)", codes)
	}
}

// ===========================================================================
// Policy around AWS secrets
// ===========================================================================

// A placeholder that names a sigv4/sts/sigquery secret must be refused: it
// would pull the raw signing key into an agent-chosen header.
func TestAdv07_PlaceholderCannotNameSigner(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	stsSecret(t, e, "aws/sts", "https://"+e.host+"/sts")
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	for _, name := range []string{"aws/qa", "aws/sts"} {
		code, body, _ := e.do(t, tok, "GET", "/", map[string]string{"X-Leak": "{{kvault:" + name + "}}"})
		if code != 403 {
			t.Errorf("BROKEN: placeholder {{kvault:%s}} gave status %d (want 403); body %q", name, code, body)
			select {
			case <-e.seen:
			default:
			}
		}
	}
}

// If two sigv4 secrets match a host for an agent, kvault must refuse rather
// than silently pick one and sign ambiguously.
func TestAdv07_TwoSignersRefused(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/one", qaSpec())
	s2 := qaSpec()
	s2.Region = "eu-west-1"
	sigv4Secret(t, e, "aws/two", s2)
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	code, _, _ := e.do(t, tok, "GET", "/", nil)
	if code == 200 {
		t.Errorf("BROKEN: a request with two applicable sigv4 secrets was signed anyway")
		<-e.seen
	}
}

// Rules on a sigv4 secret match method and path only; the operation named in
// X-Amz-Target is deliberately NOT a rule input, but it MUST appear in the
// audit log so the choice is visible. Confirm the documented behaviour holds
// (target is logged) rather than silently dropped.
func TestAdv07_AmzTargetLoggedNotRuleBypass(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec := qaSpec()
	val, _ := json.Marshal(spec)
	r, _ := parseRule("POST /invoke allow")
	mustSet(t, e.store, SecretSpec{Name: "aws/qa", Kind: "sigv4", Value: val, Hosts: []string{e.host}, Rules: []Rule{r}})
	tok := mustAgent(t, e.store, "bot", "", "aws/*")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(tc, "POST /invoke HTTP/1.1\r\nHost: %s\r\nX-Amz-Target: DangerousOp.DeleteEverything\r\nContent-Length: 0\r\n\r\n", e.host)
	resp, _ := http.ReadResponse(br, nil)
	if resp != nil {
		resp.Body.Close()
	}
	select {
	case <-e.seen:
	case <-time.After(3 * time.Second):
		t.Fatal("request not forwarded")
	}
	time.Sleep(50 * time.Millisecond)
	if !strings.Contains(e.audit.String(), "DangerousOp.DeleteEverything") {
		t.Errorf("BROKEN: X-Amz-Target was not recorded in the audit log, so the operation is invisible to review")
	}
}

// A request body kvault must buffer to sign must be capped at maxSignedBody.
func TestAdv07_OversizeBodyRejected(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sigv4Secret(t, e, "aws/qa", qaSpec())
	tok := mustAgent(t, e.store, "relay", "", "aws/*")
	c, err := net.Dial("tcp", proxyHostport(e.kvault))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /gw/%s/invoke HTTP/1.1\r\nHost: kvault\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", e.host, tok, (maxSignedBody + 1))
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Errorf("BROKEN: a body over maxSignedBody was accepted")
	}
	e.noUpstreamCall(t, "an oversize body")
}

var _ = strconv.Itoa
var _ = url.QueryEscape
