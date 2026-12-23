package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// 1. Signing out does not stop the login token from minting agent sessions.
//    c.human() consults the signed-out list; minterFor() (session.go:98) calls
//    Store.verifyHuman directly and never does.
// ---------------------------------------------------------------------------

func TestAdv20_SignedOutLoginStillMintsSessions(t *testing.T) {
	te := setupTeam(t, false)
	llm := static("llm", "llm-key-0123456789abcdef", te.host)
	llm.Header, llm.Format = "Authorization", "Bearer {}"
	mustSet(t, te.store, llm)
	tok := te.login(t, "bob@corp.test", "", "eng")

	if c, o := te.call(t, tok, "POST", "/auth/logout", map[string]string{}); c != 200 {
		t.Fatalf("logout: %d %v", c, o)
	}
	if c, _ := te.call(t, tok, "GET", "/v1/me", nil); c != 401 {
		t.Fatalf("sanity: /v1/me after logout answered %d, want 401", c)
	}
	c, o := te.call(t, tok, "POST", "/v1/sessions", map[string]any{"allow": []string{"llm"}})
	if c == 201 {
		sess, _ := o["token"].(string)
		code, body, _ := te.do(t, sess, "GET", "/x", nil)
		t.Errorf("a login token that was signed out (\"refused from now on, wherever it was copied to\") still minted a session (201); that session then got status %d from the upstream path, body %q", code, body)
	}
}

// A session minted before sign-out keeps working: no code path ties a
// person's sessions to the login that minted them.
func TestAdv20_SessionSurvivesSignOut(t *testing.T) {
	te := setupTeam(t, false)
	llm := static("llm", "llm-key-0123456789abcdef", te.host)
	llm.Header, llm.Format = "Authorization", "Bearer {}"
	mustSet(t, te.store, llm)
	tok := te.login(t, "bob@corp.test", "", "eng")
	c, o := te.call(t, tok, "POST", "/v1/sessions", map[string]any{"allow": []string{"llm"}})
	if c != 201 {
		t.Fatalf("session: %d %v", c, o)
	}
	sess, _ := o["token"].(string)
	if c, _ := te.call(t, tok, "POST", "/auth/logout", map[string]string{}); c != 200 {
		t.Fatalf("logout: %d", c)
	}
	if code, _, _ := te.do(t, sess, "GET", "/x", nil); code == 200 {
		t.Errorf("after the person signed out, the agent session they minted still reached the upstream with their secret (status 200)")
	}
}

// ---------------------------------------------------------------------------
// 2. Redaction: context-dependent decoding lets the agent hide a verbatim
//    secret. The response is decoded BEFORE matching and there is no pass
//    over the raw bytes, so "%" + a secret that begins with two hex digits
//    decodes "%de" to one byte and the secret no longer lines up.
// ---------------------------------------------------------------------------

func TestAdv20_RedactPercentPrefixEndToEnd(t *testing.T) {
	const hexKey = "deadbeefcafe0123456789abcdef0123" // a hex API key, the commonest shape there is
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, static("api", hexKey, e.host)) // placeholder-only secret
	tok := mustAgent(t, e.store, "bot", "", "api")

	// Control: without the prefix the echo is scrubbed.
	_, body, _ := e.do(t, tok, "GET", "/echo", map[string]string{"X-Custom": "{{kvault:api}}"})
	<-e.seen
	if strings.Contains(body, hexKey) {
		t.Fatalf("control failed: plain echo not scrubbed: %q", body)
	}
	// Attack: the agent chooses what sits in front of the placeholder.
	_, body, _ = e.do(t, tok, "GET", "/echo", map[string]string{"X-Custom": "%{{kvault:api}}"})
	<-e.seen
	if strings.Contains(body, hexKey) {
		t.Errorf("the agent read the secret verbatim by putting %% in front of its placeholder: response body %q", body)
	}
}

func TestAdv20_RedactEscapePrefixes(t *testing.T) {
	const hexKey = "deadbeefcafe0123456789abcdef0123"
	for _, prefix := range []string{"%", `\x`, `\u`, "%25"} {
		var out bytes.Buffer
		r := newRedactor(&out, []usedSecret{{"api", []byte(hexKey)}})
		r.Write([]byte("value=" + prefix + hexKey + " end"))
		r.Close()
		if strings.Contains(out.String(), hexKey) {
			t.Errorf("prefix %q: the secret passed through verbatim: %q", prefix, out.String())
		}
	}
}

// A secret containing a backslash, echoed inside a JSON string. canonical()
// decodes the SECRET too ("\Q" -> "Q"), but the JSON form "\\Q" decodes to
// "\" + "Q", so pattern and stream never meet.
func TestAdv20_RedactBackslashSecretInJSON(t *testing.T) {
	secret := `Zx9\Qw7pL2mN4vB8` // 16 characters, one backslash
	doc, _ := json.Marshal(map[string]string{"echo": secret})
	var out bytes.Buffer
	r := newRedactor(&out, []usedSecret{{"pw", []byte(secret)}})
	r.Write(doc)
	r.Close()
	var back map[string]string
	if json.Unmarshal(out.Bytes(), &back) == nil && back["echo"] == secret {
		t.Errorf("a secret with a backslash survives ordinary JSON encoding unredacted: %s", out.String())
	}
	// And a secret that ENDS in a backslash, echoed raw, followed by anything.
	secret2 := `Tr0ub4dor&3xyz\`
	out.Reset()
	r = newRedactor(&out, []usedSecret{{"pw", []byte(secret2)}})
	r.Write([]byte("password is " + secret2 + " ok"))
	r.Close()
	if strings.Contains(out.String(), secret2) {
		t.Errorf("a secret ending in a backslash is echoed raw and not redacted: %q", out.String())
	}
}

// Exploration: chunk boundaries must not change the result, and non-secret
// bytes must come out untouched.
func TestAdv20_RedactChunkingInvariant(t *testing.T) {
	rng := rand.New(rand.NewSource(20))
	alpha := []string{`\`, "u", "x", "%", "&", ";", "#", "0", "2", "5", "B", "b", "d", "8", "c", "+", " ", "a", "S", "e", "amp", "lt", "\\u002B", "%2B", "%25", "&#43;", "\\ud83d\\ude00", "sEcr+t=/&x9", "sEcr"}
	secrets := []usedSecret{{"a", []byte("sEcr+t=/&x9")}, {"b", []byte("t=/&x9ABCD")}, {"c", []byte("0025B")}}
	for i := 0; i < 4000; i++ {
		var in []byte
		for n := rng.Intn(40); n >= 0; n-- {
			in = append(in, alpha[rng.Intn(len(alpha))]...)
		}
		var whole bytes.Buffer
		r := newRedactor(&whole, secrets)
		r.Write(in)
		r.Close()
		var parts bytes.Buffer
		r = newRedactor(&parts, secrets)
		for rest := in; len(rest) > 0; {
			n := 1 + rng.Intn(min(len(rest), 7))
			r.Write(rest[:n])
			rest = rest[n:]
		}
		r.Close()
		if whole.String() != parts.String() {
			t.Fatalf("chunking changed the output for %q:\n whole %q\n parts %q", in, whole.String(), parts.String())
		}
		if !strings.Contains(whole.String(), "[REDACTED:") && whole.String() != string(in) {
			t.Fatalf("bytes were altered without a redaction: in %q out %q", in, whole.String())
		}
		// Whatever is not a label must be a subsequence-in-order of the input.
		rest := string(in)
		for _, piece := range strings.FieldsFunc(strings.NewReplacer("[REDACTED:a]", "\x00", "[REDACTED:b]", "\x00", "[REDACTED:c]", "\x00").Replace(whole.String()), func(r rune) bool { return r == 0 }) {
			j := strings.Index(rest, piece)
			if j < 0 {
				t.Fatalf("output piece %q is not in the input %q (out %q)", piece, in, whole.String())
			}
			rest = rest[j+len(piece):]
		}
	}
}

// ---------------------------------------------------------------------------
// 3. The audit log's defence against being filled by callers with no identity
//    keys on e.Agent == "". apiWorkload sets e.Agent from the request body
//    BEFORE anything is verified (workload.go:62), so anybody on the network
//    writes one line per request, without limit.
// ---------------------------------------------------------------------------

func TestAdv20_WorkloadEndpointFillsAuditUnauthenticated(t *testing.T) {
	te := setupTeam(t, false)
	const n = anonPerMinute + 400
	for i := 0; i < n; i++ {
		req := httptest.NewRequest("POST", "/v1/workload/session", strings.NewReader(`{"workload":"no-such-job"}`))
		req.Header.Set("Authorization", "Bearer not.a.jwt")
		te.core.API(httptest.NewRecorder(), req, "203.0.113.9:4444")
	}
	lines := strings.Count(te.audit.String(), `"mode":"workload"`)
	if lines > anonPerMinute {
		t.Errorf("%d requests with no valid credential, naming a workload that does not exist, wrote %d audit lines in one burst; unidentified refusals are supposed to stop at %d a minute", n, lines, anonPerMinute)
	}
}

// ---------------------------------------------------------------------------
// 4. X-Amz-Target repeated is refused; Content-Type repeated is not, although
//    it decides how a where-rule reads the body. kvault reads the first value.
// ---------------------------------------------------------------------------

func TestAdv20_RepeatedContentTypeWithWhereRule(t *testing.T) {
	e := setupProxy(t, envOpts{})
	rule, err := parseRule("POST /order allow where quantity <= 1 and note any")
	if err != nil {
		t.Fatal(err)
	}
	s := static("ex", "exchange-key-0123456789", e.host)
	s.Header, s.Rules = "X-Key", []Rule{rule}
	mustSet(t, e.store, s)
	tok := mustAgent(t, e.store, "bot", "", "ex")

	// As JSON (the first Content-Type): quantity 1, note = a string.
	// As a form (the second): note={"quantity":"1","note":"  and  quantity=1000000.
	body := `{"quantity":"1","note":"&quantity=1000000&x="}`
	req, _ := http.NewRequest("POST", "https://"+e.host+"/order", strings.NewReader(body))
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.client(tok, e.caPool).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode == 200 {
		up := <-e.seen
		t.Errorf("a request with two Content-Type headers %q passed a where-rule that capped quantity at 1; an upstream that reads the last one sees a form with quantity=1000000", up.Header.Values("Content-Type"))
	}
}

// ---------------------------------------------------------------------------
// 5. sigquery: Forward hides "timestamp" and "signature" from where-rules by
//    those literal names (core.go:610), but the secret may name its own
//    parameters. Then the caller's timestamp= and signature= are neither
//    judged by the rule nor removed from what is sent.
// ---------------------------------------------------------------------------

func TestAdv20_SigQueryCustomParamsHideFromRules(t *testing.T) {
	e := setupProxy(t, envOpts{})
	rule, _ := parseRule("GET /api/order allow where symbol in BTCUSDT")
	spec := SecretSpec{Name: "ex", Kind: "sigquery", Hosts: []string{e.host}, Rules: []Rule{rule},
		Value: []byte(`{"api_key":"exchange-api-key","secret":"exchange-secret-key","sig_param":"sign","ts_param":"ts"}`)}
	mustSet(t, e.store, spec)
	tok := mustAgent(t, e.store, "bot", "", "ex")
	code, _, _ := e.do(t, tok, "GET", "/api/order?symbol=BTCUSDT&signature=smuggled&timestamp=1", nil)
	if code == 200 {
		up := <-e.seen
		t.Errorf("parameters the rule does not name reached the upstream past a where-rule: %q", up.URL.RawQuery)
	}
}

// ---------------------------------------------------------------------------
// 6. Audit start-up: deleting the second-to-last entry is "repaired". The last
//    entry is genuine (kvault wrote it) yet is moved aside as foreign, and the
//    log verifies clean afterwards.
// ---------------------------------------------------------------------------

func TestAdv20_AuditDeletionOfPenultimateEntryIsHealed(t *testing.T) {
	st, dir := newTestStore(t)
	path := filepath.Join(dir, "audit.log")
	a, f, err := OpenAudit(path, st.auditKey)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		a.Log(&AuditEntry{Mode: "mitm", Agent: "bot", Decision: "allow", Reason: fmt.Sprintf("entry %d", i)})
	}
	f.Close()
	b, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(b, []byte("\n"))
	// Remove entry 4 (the one someone wants gone); entry 5 stays.
	tampered := append(append([]byte{}, bytes.Join(lines[:3], nil)...), lines[4]...)
	os.WriteFile(path, tampered, 0o600)

	if _, _, err := VerifyAudit(bytes.NewReader(tampered), st.auditKey); err == nil {
		t.Fatal("sanity: the tampered log verifies")
	}
	a2, f2, err := OpenAudit(path, st.auditKey)
	if err != nil {
		return // refused to start over a log with a hole in it: correct
	}
	f2.Close()
	after, _ := os.ReadFile(path)
	n, _, verr := VerifyAudit(bytes.NewReader(after), st.auditKey)
	t.Errorf("an entry was deleted from the middle of the log (4 of 5); the next start did not refuse: it moved the genuine entry 5 aside as \"bytes kvault did not write\", continued from seq %d, and the log now verifies (entries=%d, err=%v)", a2.seq, n, verr)
}

// Exploration for 2e(1): whatever goes in, a log written by Log verifies.
func TestAdv20_AuditRoundTripOddStrings(t *testing.T) {
	st, _ := newTestStore(t)
	var buf bytes.Buffer
	a := NewAudit(&buf, st.auditKey)
	odd := []string{"<script>&amp;</script>", "\xff\xfe\x00", "a\u2028b\u2029c", "\x00\x01\x7f", strings.Repeat("é", 3000), strings.Repeat("\xf0\x9f\x98", 700), "\\u0000", "\ufffd", "tab\tnl\ncr\r", `"quoted"`}
	for _, s := range odd {
		for _, agent := range []string{"", "bot", s} {
			if err := a.Log(&AuditEntry{Mode: s, Agent: agent, Method: s, Host: s, Path: s, Query: s, Target: s, Reason: s, Approval: s, Decision: "deny", Status: 403, Secrets: []string{"x"}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, err := VerifyAudit(bytes.NewReader(buf.Bytes()), st.auditKey); err != nil {
		t.Errorf("a log written by Log does not verify: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 7. A freeze that cannot be saved is reported as done. trip() and watch()
//    drop the error from UpdateSettings; the audit line and the alert both say
//    the caller was frozen. Here the store file no longer verifies (kvault
//    keeps running "on the last good copy"), so no write can succeed.
// ---------------------------------------------------------------------------

func TestAdv20_DecoyFreezeLostWhenStoreCannotBeWritten(t *testing.T) {
	e := setupProxy(t, envOpts{})
	real := static("real", "real-key-0123456789abcdef", e.host)
	real.Header, real.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, real)
	trap := static("trap", "trap-key-0123456789abcdef", e.host)
	trap.Decoy = true
	mustSet(t, e.store, trap)
	tok := mustAgent(t, e.store, "bot", "", "*")

	// The store on disk stops verifying; the running kvault carries on.
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(e.store.path, []byte(`{"payload":{},"mac":"00"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := e.do(t, tok, "GET", "/x", map[string]string{"X-Custom": "{{kvault:trap}}"})
	if code != 403 {
		t.Fatalf("decoy use answered %d", code)
	}
	if !strings.Contains(e.audit.String(), "used a decoy secret; froze bot") {
		t.Fatalf("no decoy line in the audit log: %s", e.audit.String())
	}
	code, _, _ = e.do(t, tok, "GET", "/y", nil)
	if code == 200 {
		<-e.seen
		t.Errorf("the audit log says \"used a decoy secret; froze bot\", but bot is not frozen: its next request went through with the real secret (frozen list: %v)", e.store.Settings().Frozen)
	}
}

// ---------------------------------------------------------------------------
// Matrix probes (2f). These document behaviour; the README states the first
// two are intended ("run until they expire").
// ---------------------------------------------------------------------------

func TestAdv20_MatrixProbes(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/deploy-key", "deploy-key-0123456789abcdef", te.host)
	s.Header, s.Format = "Authorization", "Bearer {}"
	mustSet(t, te.store, s)
	te.store.UpdateSettings(func(st *Settings) error {
		st.Workloads = map[string]*Workload{"deploy": {Issuer: te.idp.srv.URL, Audience: "kvault", Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"}, Allow: []string{"infra/deploy-key"}}}
		return nil
	})
	c, o := te.call(t, accJWT(te, nil), "POST", "/v1/workload/session", map[string]string{"workload": "deploy"})
	if c != 201 {
		t.Fatalf("workload session: %d %v", c, o)
	}
	job, _ := o["token"].(string)
	human := te.login(t, "ann@corp.test", "infra")
	c, o = te.call(t, human, "POST", "/v1/sessions", map[string]any{"allow": []string{"infra/deploy-key"}})
	if c != 201 {
		t.Fatalf("human session: %d %v", c, o)
	}
	hs, _ := o["token"].(string)

	te.store.UpdateSettings(func(st *Settings) error { st.Workloads = nil; return nil })
	code, _, _ := te.do(t, job, "GET", "/a", nil)
	t.Logf("workload removed -> existing workload session: status %d (200 = still works)", code)
	te.store.UpdateSettings(func(st *Settings) error { st.OIDC = nil; return nil })
	code, _, _ = te.do(t, hs, "GET", "/b", nil)
	t.Logf("identity provider removed -> existing human-minted session: status %d (200 = still works)", code)
}
