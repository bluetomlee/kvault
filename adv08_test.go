package main

// Adversary round 4 — attacks on login-session ("cookies") secrets, plus
// --query-param and {{kvault:...}} placeholder handling.
//
// Each test is written to FAIL (t.Errorf/t.Fatalf) when the attack SUCCEEDS,
// i.e. when a security claim is broken, and to pass when kvault holds. Reuses
// redSetup / rawConnectTLS / writeReq / readResp / static / mustSet /
// mustAgent / injectedToken from redteam_test.go and kvault_test.go.
//
//	go test -race -count=1 -run TestAdv08 -v ./...

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// ---------- helpers ----------

func cookiesSecret(t *testing.T, e *redEnv, name, value string, extraHosts ...string) {
	t.Helper()
	hosts := append([]string{e.host}, extraHosts...)
	mustSet(t, e.store, SecretSpec{Name: name, Kind: "cookies", Value: []byte(value), Hosts: hosts})
}

// storedJar reveals a cookies secret and parses it back into a map.
func storedJar(t *testing.T, e *redEnv, name string) map[string]string {
	t.Helper()
	for _, s := range e.store.ListSecrets() {
		if s.Name == name {
			plain, err := e.store.Reveal(s)
			if err != nil {
				t.Fatalf("reveal %s: %v", name, err)
			}
			jar, err := parseCookieLine(string(plain))
			if err != nil {
				return map[string]string{}
			}
			return jar
		}
	}
	t.Fatalf("no secret %q", name)
	return nil
}

// a recorder that captures what the upstream actually received.
type recorder struct {
	mu     sync.Mutex
	cookie []string
	query  []string
	n      int
}

func (rc *recorder) see(r *http.Request) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.cookie = append(rc.cookie, r.Header.Get("Cookie"))
	rc.query = append(rc.query, r.URL.RawQuery)
	rc.n++
}
func (rc *recorder) cookies() []string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]string(nil), rc.cookie...)
}
func (rc *recorder) count() int { rc.mu.Lock(); defer rc.mu.Unlock(); return rc.n }

// getBody drives one proxied GET and returns status, body, headers.
func getBody(t *testing.T, e *redEnv, tok, path string) (int, string, http.Header) {
	t.Helper()
	resp, err := e.client(tok).Get("https://" + e.host + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b), resp.Header
}

// =====================================================================
// A. Reading the session out of a response
// =====================================================================

// A1. absorb() strips only "Set-Cookie"; a value delivered in "Set-Cookie2"
// (RFC 2965) is neither absorbed nor stripped nor (if it is a freshly rotated,
// unknown value) scrubbed. A legacy-but-honest site rotating its session via
// Set-Cookie2 hands the live session straight to the agent.
func TestAdv08_SetCookie2Leak(t *testing.T) {
	rotated := "rotated-session-ABCDEF99"
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie2", "sid="+rotated+"; Version=1")
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001; theme=dark")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, _, hdr := getBody(t, e, tok, "/")
	if strings.Contains(hdr.Get("Set-Cookie2"), rotated) {
		t.Errorf("A1 BROKEN: live session reached the agent via Set-Cookie2: %q", hdr.Get("Set-Cookie2"))
	}
}

// A2. The scrubber knows base64/hex/url/json/reversed but not HTML entities.
// A careless site reflecting the session into HTML auto-escapes <, >, &, " —
// an encoding the scrubber does not cover — so the agent recovers it.
func TestAdv08_HtmlEntityCookieLeak(t *testing.T) {
	sess := `a<b>c&d"e=f` // >=8 bytes, contains HTML-special chars
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := strings.TrimPrefix(r.Header.Get("Cookie"), "sid=")
		esc := strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;", `"`, "&quot;").Replace(c)
		io.WriteString(w, "<div>"+esc+"</div>")
	}))
	cookiesSecret(t, e, "jira", "sid="+sess)
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, body, _ := getBody(t, e, tok, "/")
	un := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`).Replace(body)
	if strings.Contains(un, sess) {
		t.Errorf("A2 BROKEN: agent recovered the session by HTML-unescaping the reflected body: %q", body)
	}
}

// A3. Cookie values under 8 bytes are not scrubbed at all (core.go: len>=8).
// A short session id is handed back verbatim when the site reflects it.
func TestAdv08_ShortCookieValueLeak(t *testing.T) {
	short := "s3cr" // 4 bytes
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "you-sent="+strings.TrimPrefix(r.Header.Get("Cookie"), "sid="))
	}))
	cookiesSecret(t, e, "jira", "sid="+short)
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, body, _ := getBody(t, e, tok, "/")
	if strings.Contains(body, short) {
		t.Errorf("A3 BROKEN: short session id reached the agent unscrubbed: %q", body)
	}
}

// A4. Short cookie value leaks through a response header (Location) too.
func TestAdv08_ShortCookieInLocationLeak(t *testing.T) {
	short := "tok7" // <8
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := strings.TrimPrefix(r.Header.Get("Cookie"), "sid=")
		w.Header().Set("Location", "/next?s="+v)
		w.WriteHeader(302)
	}))
	cookiesSecret(t, e, "jira", "sid="+short)
	tok := mustAgent(t, e.store, "bot", "", "jira")
	c := e.client(tok)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if strings.Contains(resp.Header.Get("Location"), short) {
		t.Errorf("A4 BROKEN: short session id leaked in Location: %q", resp.Header.Get("Location"))
	}
}

// A5 (held). A long session reflected verbatim is scrubbed.
func TestAdv08_VerbatimReflectionScrubbed_Held(t *testing.T) {
	sess := "login-session-0001DEADBEEF"
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "echo="+strings.TrimPrefix(r.Header.Get("Cookie"), "sid="))
	}))
	cookiesSecret(t, e, "jira", "sid="+sess)
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, body, _ := getBody(t, e, tok, "/")
	if strings.Contains(body, sess) {
		t.Errorf("A5 BROKEN: verbatim session leaked: %q", body)
	}
}

// A6 (held). Long session reflected base64 is scrubbed (variants covers it).
func TestAdv08_Base64ReflectionScrubbed_Held(t *testing.T) {
	sess := "login-session-0001DEADBEEF"
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := strings.TrimPrefix(r.Header.Get("Cookie"), "sid=")
		io.WriteString(w, b64s(v))
	}))
	cookiesSecret(t, e, "jira", "sid="+sess)
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, body, _ := getBody(t, e, tok, "/")
	if dec := unb64s(body); strings.Contains(dec, sess) {
		t.Errorf("A6 BROKEN: base64 session leaked: %q", dec)
	}
}

// A7 (held). Mixed-case Set-Cookie canonicalises, so it is still stripped.
func TestAdv08_MixedCaseSetCookieStripped_Held(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SeT-CooKie", "sid=rotated-value-123456")
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, _, hdr := getBody(t, e, tok, "/")
	if v := hdr.Get("Set-Cookie"); v != "" {
		t.Errorf("A7 BROKEN: mixed-case Set-Cookie reached the agent: %q", v)
	}
}

// A8 (held). Multiple Set-Cookie headers are all stripped.
func TestAdv08_MultipleSetCookieStripped_Held(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid=rotated-aaaaaa11")
		w.Header().Add("Set-Cookie", "csrf=rotated-bbbbbb22")
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001; csrf=login-csrf-0001")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, _, hdr := getBody(t, e, tok, "/")
	if len(hdr.Values("Set-Cookie")) != 0 {
		t.Errorf("A8 BROKEN: Set-Cookie reached the agent: %v", hdr.Values("Set-Cookie"))
	}
}

// A9 (held). A long session echoed in a non-cookie response header is scrubbed.
func TestAdv08_NonCookieHeaderScrubbed_Held(t *testing.T) {
	sess := "login-session-0001DEADBEEF"
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Debug", "cookie-was: "+r.Header.Get("Cookie"))
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid="+sess)
	tok := mustAgent(t, e.store, "bot", "", "jira")
	_, _, hdr := getBody(t, e, tok, "/")
	if strings.Contains(hdr.Get("X-Debug"), sess) {
		t.Errorf("A9 BROKEN: session leaked in X-Debug: %q", hdr.Get("X-Debug"))
	}
}

// A10 (held). On a HEAD request the rotated Set-Cookie is still stripped.
func TestAdv08_HeadResponseSetCookieStripped_Held(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=rotated-value-123456")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	req, _ := http.NewRequest("HEAD", "https://"+e.host+"/", nil)
	resp, err := e.client(tok).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if v := resp.Header.Get("Set-Cookie"); v != "" {
		t.Errorf("A10 BROKEN: HEAD leaked Set-Cookie: %q", v)
	}
}

// =====================================================================
// B. Poisoning / hijacking the jar
// =====================================================================

// B1. Session fixation: an ordinary site that reflects a request parameter
// into Set-Cookie lets the agent CHOOSE the stored session value. The agent
// now knows the session and controls it — the "never holds the session"
// guarantee is gone, and the value is portable to another client.
func TestAdv08_SessionFixation(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("pref"); v != "" {
			w.Header().Set("Set-Cookie", "sid="+v)
		}
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001; theme=dark")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	attacker := "attacker-known-0xDEADBEEF"
	getBody(t, e, tok, "/?pref="+attacker)
	if storedJar(t, e, "jira")["sid"] == attacker {
		t.Errorf("B1 BROKEN: agent fixed the stored session to a value it knows: sid=%q", attacker)
	}
}

// B2. Logout DoS: the agent visits the site's logout endpoint, which clears
// the session (Max-Age=0). absorb deletes it from the jar and re-seals, so the
// stored login is destroyed and the real user is logged out.
func TestAdv08_LogoutDoS(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			w.Header().Set("Set-Cookie", "sid=; Max-Age=0")
		}
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001; theme=dark")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	getBody(t, e, tok, "/logout")
	if _, ok := storedJar(t, e, "jira")["sid"]; !ok {
		t.Errorf("B2 BROKEN: the agent logged the real user out; stored jar now = %v", storedJar(t, e, "jira"))
	}
}

// B2b. absorb only re-seals when len(jar)>0 (core.go). If the session cookie
// is the ONLY cookie, the site's logout (Max-Age=0) empties the jar, the guard
// skips the re-seal, and kvault keeps replaying the server-invalidated session.
func TestAdv08_FullLogoutNotPersisted(t *testing.T) {
	// BY DESIGN since the fix for the logout attack next to this one: the
	// jar never deletes, because honouring a deletion lets any agent that
	// can reach /logout end the session for everyone. The price is that a
	// session the site really ended keeps being sent until the operator
	// stores a fresh one; requests then fail as "not logged in", they do
	// not succeed as someone else. Documented in the README.
	t.Skip("documented behaviour: the jar rotates cookies but never deletes them")
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logout" {
			w.Header().Set("Set-Cookie", "sid=; Max-Age=0")
		}
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001") // single cookie
	tok := mustAgent(t, e.store, "bot", "", "jira")
	getBody(t, e, tok, "/logout")
	if storedJar(t, e, "jira")["sid"] == "login-session-0001" {
		t.Errorf("B2b BROKEN: server invalidated the session but kvault still stores and will replay it: %v", storedJar(t, e, "jira"))
	}
}

// C4 (held). Over a raw socket the agent spoofs the Host header to another
// site; kvault routes and injects by the CONNECT target, so the session is
// sent to the bound host only and is not diverted.
func TestAdv08_HostSpoofNotDiverted_Held(t *testing.T) {
	rc := &recorder{}
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001DEAD")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	if err := writeReq(tc, "GET / HTTP/1.1", "evil.example.com", nil); err != nil {
		t.Fatal(err)
	}
	readResp(t, br)
	if rc.count() != 1 || !strings.Contains(rc.cookies()[0], "login-session-0001DEAD") {
		t.Errorf("C4 BROKEN: Host spoof diverted the session (hits=%d cookie=%q)", rc.count(), rc.cookies())
	}
}

// B3. Unbounded jar growth: absorb stores every new cookie name a response
// sets. An upstream (or path) that sets a fresh cookie per request grows the
// encrypted jar without limit — repeated re-seals and storage.
func TestAdv08_JarUnboundedGrowth(t *testing.T) {
	var n int
	var mu sync.Mutex
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		i := n
		mu.Unlock()
		w.Header().Set("Set-Cookie", fmt.Sprintf("trk%d=v%d", i, i))
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	const rounds = 60
	for i := 0; i < rounds; i++ {
		getBody(t, e, tok, "/")
	}
	if len(storedJar(t, e, "jira")) > 5 {
		t.Errorf("B3 BROKEN: jar grew unbounded to %d cookies from agent-driven requests", len(storedJar(t, e, "jira")))
	}
}

// B4. Cross-secret contamination: two cookies secrets (two different logged-in
// users) bound to the same host. A response cookie is absorbed into BOTH jars,
// so a cookie a response sets is absorbed into the WRONG secret's jar. The
// request is sent with sessB's cookies (last jar wins, see B5), yet the first
// absorb writes the response's Set-Cookie into sessA — poisoning alice's
// stored session with a cookie produced in bob's context.
func TestAdv08_CrossSecretJarContamination(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=POISON-cross-99999999")
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "sessA", "sid=alice-session-1111")
	cookiesSecret(t, e, "sessB", "bbb=bob-session-2222") // sessB is the jar actually sent
	tok := mustAgent(t, e.store, "bot", "", "sessA", "sessB")
	getBody(t, e, tok, "/")
	if storedJar(t, e, "sessA")["sid"] == "POISON-cross-99999999" {
		t.Errorf("B4 BROKEN: a Set-Cookie from a request sent with sessB's cookies was absorbed into alice's (sessA) jar: %v", storedJar(t, e, "sessA"))
	}
}

// B5. With two cookies secrets in use, r.Header.Set("Cookie",...) is called
// once per jar, so only the last jar's cookies are actually sent — the other
// user's session is silently dropped from the request.
func TestAdv08_OnlyLastJarSent(t *testing.T) {
	rc := &recorder{}
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "sessA", "aaa=alice-session-1111")
	cookiesSecret(t, e, "sessB", "bbb=bob-session-2222")
	tok := mustAgent(t, e.store, "bot", "", "sessA", "sessB")
	getBody(t, e, tok, "/")
	if len(rc.cookies()) == 0 {
		return // held: two cookies secrets on one host for one agent are refused outright
	}
	got := rc.cookies()[0]
	if !(strings.Contains(got, "aaa=") && strings.Contains(got, "bbb=")) {
		t.Errorf("B5 BROKEN: only one jar was sent upstream; Cookie=%q", got)
	}
}

// B6 (held). absorb re-seals a cookies secret without disturbing its policy
// (host binding, allow-list). The value changes; the binding does not.
func TestAdv08_ResealKeepsPolicy_Held(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=rotated-value-7777777")
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	getBody(t, e, tok, "/")
	var sec *Secret
	for _, s := range e.store.ListSecrets() {
		if s.Name == "jira" {
			sec = s
		}
	}
	if sec == nil || len(sec.Hosts) != 1 || sec.Hosts[0] != e.host || sec.Kind != "cookies" {
		t.Errorf("B6 BROKEN: reseal mangled the policy: %+v", sec)
	}
	if storedJar(t, e, "jira")["sid"] != "rotated-value-7777777" {
		t.Errorf("B6 note: rotation did not land: %v", storedJar(t, e, "jira"))
	}
}

// B7 (held). Concurrent rotations do not lose the jar (jarMu + re-read).
func TestAdv08_ConcurrentAbsorbNoLoss_Held(t *testing.T) {
	// Superseded: this checked that concurrently ADDED cookie names were
	// not lost. The jar no longer adds names at all (that was the growth
	// and fixation attack), so there is nothing to lose. Rotation of an
	// existing name under concurrency is covered by jar_test.go.
	t.Skip("the jar only rotates existing cookies; it no longer adds names")
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// each request rotates a distinct, stable cookie name
		w.Header().Set("Set-Cookie", "k"+r.URL.Query().Get("i")+"=val"+r.URL.Query().Get("i")+"xxxx")
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := e.client(tok).Get(fmt.Sprintf("https://%s/?i=%d", e.host, i))
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}(i)
	}
	wg.Wait()
	jar := storedJar(t, e, "jira")
	if len(jar) < 12 {
		t.Errorf("B7 BROKEN: concurrent absorb lost updates; jar has %d cookies: %v", len(jar), jar)
	}
}

// =====================================================================
// C. Carrying the session elsewhere
// =====================================================================

// C1 (held). kvault does not follow redirects; a 302 to an unbound host is
// returned to the agent, and the agent cannot reach that host through kvault,
// so the cookie cannot be carried off-host that way.
func TestAdv08_RedirectDoesNotCarryCookie_Held(t *testing.T) {
	rc := &recorder{}
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		w.Header().Set("Location", "https://evil.example.com/steal")
		w.WriteHeader(302)
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001DEAD")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	resp, err := e.client(tok).Get("https://" + e.host + "/")
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if rc.count() != 1 {
		t.Errorf("C1 BROKEN: kvault followed a cross-host redirect carrying the cookie (%d upstream hits)", rc.count())
	}
}

// C2 (held). Over a raw socket the agent supplies its own Cookie header; the
// jar must replace it, not merge, so the agent cannot add/override cookies.
func TestAdv08_AgentCookieReplacedRaw_Held(t *testing.T) {
	rc := &recorder{}
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001DEAD")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	if err := writeReq(tc, "GET / HTTP/1.1", e.host, map[string]string{"Cookie": "sid=agent-forged; admin=1"}); err != nil {
		t.Fatal(err)
	}
	readResp(t, br)
	got := rc.cookies()[0]
	if strings.Contains(got, "agent-forged") || strings.Contains(got, "admin=1") {
		t.Errorf("C2 BROKEN: agent's own cookies reached upstream: %q", got)
	}
}

// C3 (held). Two Cookie headers from the agent (raw) are still replaced by the
// jar, not merged.
func TestAdv08_AgentDoubleCookieRaw_Held(t *testing.T) {
	rc := &recorder{}
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001DEAD")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	var b strings.Builder
	b.WriteString("GET / HTTP/1.1\r\nHost: " + e.host + "\r\n")
	b.WriteString("Cookie: sid=forged-1\r\n")
	b.WriteString("cookie: evilextra=2\r\n\r\n")
	if _, err := tc.Write([]byte(b.String())); err != nil {
		t.Fatal(err)
	}
	readResp(t, br)
	got := rc.cookies()[0]
	if strings.Contains(got, "forged-1") || strings.Contains(got, "evilextra") {
		t.Errorf("C3 BROKEN: agent-supplied cookies survived: %q", got)
	}
}

// =====================================================================
// D. --query-param secrets
// =====================================================================

func queryParamSecret(t *testing.T, e *redEnv, name, key, value string) {
	t.Helper()
	mustSet(t, e.store, SecretSpec{Name: name, Value: []byte(value), Hosts: []string{e.host}, Query: key})
}

// D1. dropParam is case-sensitive: the agent supplies API_KEY (upper), which
// is NOT dropped, and kvault appends the real api_key. The upstream receives
// both; a case-insensitive or first-wins upstream reads the agent's value.
func TestAdv08_QueryParamCaseSmuggle(t *testing.T) {
	rc := &recorder{}
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		io.WriteString(w, "ok")
	}))
	queryParamSecret(t, e, "weather", "api_key", "REAL-KEY-0123456789")
	tok := mustAgent(t, e.store, "bot", "", "weather")
	getBody(t, e, tok, "/data?API_KEY=agent-chosen-value")
	q := rc.query[0]
	if strings.Contains(q, "API_KEY=agent-chosen-value") {
		t.Errorf("D1 BROKEN: agent smuggled a confusable query param past dropParam: %q", q)
	}
}

// D2. The agent puts api_key in the POST body; kvault injects only into the
// query, so an upstream that reads the body sees the agent's value.
func TestAdv08_QueryParamBodySmuggle(t *testing.T) {
	rc := &recorder{}
	var bodies []string
	var mu sync.Mutex
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	queryParamSecret(t, e, "weather", "api_key", "REAL-KEY-0123456789")
	tok := mustAgent(t, e.store, "bot", "", "weather")
	resp, err := e.client(tok).Post("https://"+e.host+"/data", "application/x-www-form-urlencoded",
		strings.NewReader("api_key=agent-body-value&q=sf"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) == 0 {
		return // held: a body carrying the injected parameter is refused before it is sent
	}
	if strings.Contains(bodies[0], "api_key=agent-body-value") {
		t.Errorf("D2 BROKEN: agent supplied api_key in the body, bypassing the query injection: %q", bodies[0])
	}
}

// D3 (held). The real query key value is scrubbed when the upstream reflects
// it url-encoded.
func TestAdv08_QueryParamReflectionScrubbed_Held(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "you-asked: "+r.URL.RawQuery)
	}))
	queryParamSecret(t, e, "weather", "api_key", "REAL-KEY-0123456789")
	tok := mustAgent(t, e.store, "bot", "", "weather")
	_, body, _ := getBody(t, e, tok, "/data?q=sf")
	if strings.Contains(body, "REAL-KEY-0123456789") {
		t.Errorf("D3 BROKEN: query-param key leaked in reflected query: %q", body)
	}
}

// D4 (held). An exact-spelling duplicate the agent supplies is dropped.
func TestAdv08_QueryParamExactDuplicateDropped_Held(t *testing.T) {
	rc := &recorder{}
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		io.WriteString(w, "ok")
	}))
	queryParamSecret(t, e, "weather", "api_key", "REAL-KEY-0123456789")
	tok := mustAgent(t, e.store, "bot", "", "weather")
	getBody(t, e, tok, "/data?api_key=agent-guess")
	if strings.Contains(rc.query[0], "agent-guess") {
		t.Errorf("D4 BROKEN: agent's exact-key duplicate survived: %q", rc.query[0])
	}
}

// =====================================================================
// E. {{kvault:name}} placeholders
// =====================================================================

// E1 (held). A placeholder naming a cookies secret does not leak the cookie
// line: cookies have no scalar value in the values map, so it substitutes
// empty.
func TestAdv08_PlaceholderCookiesNoLeak_Held(t *testing.T) {
	rc := &recorder{}
	var hdrs []string
	var mu sync.Mutex
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.see(r)
		mu.Lock()
		hdrs = append(hdrs, r.Header.Get("X-Try"))
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	cookiesSecret(t, e, "jira", "sid=login-session-0001DEAD")
	tok := mustAgent(t, e.store, "bot", "", "jira")
	resp, err := reqWithHeader(e, tok, "X-Try", "{{kvault:jira}}")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(hdrs[0], "login-session") || strings.Contains(hdrs[0], "sid=") {
		t.Errorf("E1 BROKEN: cookie line leaked through a header placeholder: %q", hdrs[0])
	}
}

// E2 (held). A placeholder in a header NAME is not honoured (only values are
// substituted), so no secret is injected there.
func TestAdv08_PlaceholderInHeaderNameNotHonored_Held(t *testing.T) {
	var names []string
	var mu sync.Mutex
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		for k := range r.Header {
			names = append(names, k+"="+r.Header.Get(k))
		}
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	tc, br := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	var b strings.Builder
	b.WriteString("GET / HTTP/1.1\r\nHost: " + e.host + "\r\n")
	b.WriteString("{{kvault:api}}: x\r\n\r\n")
	tc.Write([]byte(b.String()))
	readResp(t, br)
	mu.Lock()
	defer mu.Unlock()
	for _, n := range names {
		if strings.Contains(n, testSecret) {
			t.Errorf("E2 BROKEN: secret injected via a header-name placeholder: %q", n)
		}
	}
}

// E3 (held). A placeholder in the path is sent literally, not substituted.
func TestAdv08_PlaceholderInPathNotHonored_Held(t *testing.T) {
	var paths []string
	var mu sync.Mutex
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.RequestURI())
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	// url-escape the braces so the client sends them raw
	getBody(t, e, tok, "/%7B%7Bkvault:api%7D%7D")
	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths {
		if strings.Contains(p, testSecret) {
			t.Errorf("E3 BROKEN: secret substituted into the request path: %q", p)
		}
	}
}

// E4 (held). A placeholder naming a secret the agent cannot use on this host
// is refused, not silently blanked.
func TestAdv08_PlaceholderUnknownSecretRefused_Held(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	resp, err := reqWithHeader(e, tok, "X-Try", "{{kvault:does-not-exist}}")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Errorf("E4 BROKEN: unknown-secret placeholder was accepted (status %d)", resp.StatusCode)
	}
}

// E5 (held). A placeholder-injected header value that the upstream reflects is
// scrubbed.
func TestAdv08_PlaceholderValueReflectionScrubbed_Held(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hdr="+r.Header.Get("X-Key"))
	}))
	mustSet(t, e.store, SecretSpec{Name: "api", Value: []byte(testSecret), Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "bot", "", "api")
	resp, err := reqWithHeader(e, tok, "X-Key", "{{kvault:api}}")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), testSecret) {
		t.Errorf("E5 BROKEN: placeholder-injected secret leaked when reflected: %q", body)
	}
}

func reqWithHeader(e *redEnv, tok, k, v string) (*http.Response, error) {
	req, _ := http.NewRequest("GET", "https://"+e.host+"/", nil)
	req.Header.Set(k, v)
	return e.client(tok).Do(req)
}

func b64s(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
func unb64s(s string) string {
	d, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	return string(d)
}
