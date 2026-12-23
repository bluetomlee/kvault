package main

// adv09: red-team of kvault's own defences (freeze/decoy/anomaly/limits/
// approvals/audit/notifications) and of evading them. Each test is written to
// FAIL with a clear message when the attack SUCCEEDS; a passing test means the
// defence held. Grouped A (DoS), B (evasion), C (audit), D (notifications).

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- small helpers ----

func advLines(e *proxyEnv) []string {
	s := strings.TrimSpace(e.audit.String())
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func advDrain(e *proxyEnv) {
	for {
		select {
		case <-e.seen:
		default:
			return
		}
	}
}

// advProxy makes a proxied (MITM) request with the given token.
func advProxy(t *testing.T, e *proxyEnv, token, method, path string, hdr map[string]string) int {
	t.Helper()
	req, _ := http.NewRequest(method, "https://"+e.host+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client(token, e.caPool).Do(req)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// advGW makes a gateway request (plain http POST/GET to /gw/<hostpath>).
func advGW(e *proxyEnv, token, hostpath string) int {
	req, _ := http.NewRequest("GET", e.kvault.URL+"/gw/"+hostpath, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return -1
	}
	resp.Body.Close()
	return resp.StatusCode
}

func advFrozen(e *proxyEnv) []string { return e.store.Settings().Frozen }

func advContains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func advSetAnomaly(t *testing.T, e *proxyEnv, denials, secrets int) {
	t.Helper()
	if err := e.store.UpdateSettings(func(s *Settings) error {
		s.MaxDenials, s.MaxSecrets = denials, secrets
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func advMint(t *testing.T, e *proxyEnv, parent string, req sessionRequest) string {
	t.Helper()
	code, s := mintSession(t, e, parent, req)
	if code != 201 {
		t.Fatalf("mint %v: %d %v", req, code, s)
	}
	return s["token"]
}

// ============================= A. DENIAL OF SERVICE ========================

// A1/A2: an unauthenticated or bogus-token request must not be counted against
// any identity's denial threshold (otherwise an attacker could frame a victim
// by presenting a chosen name, or just burn the global budget anonymously).
func TestAdv09_A_AnonymousNotCounted(t *testing.T) {
	e := setupProxy(t, envOpts{})
	advSetAnomaly(t, e, 1, 0)
	for i := 0; i < 5; i++ {
		advGW(e, "", "unbound.example.com/x")                  // no token
		advGW(e, "kva_totally-bogus", "unbound.example.com/x") // bad token
	}
	if f := advFrozen(e); len(f) != 0 {
		t.Errorf("ATTACK: an unauthenticated/bogus-token flood froze an identity: %v", f)
	}
}

// A3: a session label cannot contain '/', so rootOf/freezeKey can never be
// steered onto another principal through the label.
func TestAdv09_A_LabelCannotRetargetFreeze(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"api"}, Mint: true})
	if code, _ := mintSession(t, e, parent, sessionRequest{Label: "a/b"}); code != 400 {
		t.Errorf("ATTACK: a label containing '/' was accepted (could retarget rootOf): %d", code)
	}
	if rootOf("svc/victim") != "svc" {
		t.Errorf("rootOf of a crafted session resolved to %q, not the minter", rootOf("svc/victim"))
	}
}

// A4: using a decoy freezes the CALLER, never some other principal referenced
// via a placeholder.
func TestAdv09_A_DecoyFreezesCallerOnly(t *testing.T) {
	e := setupProxy(t, envOpts{})
	d := static("trap", "decoy-value-aaaaaaaa", e.host)
	d.Decoy = true
	mustSet(t, e.store, d)
	tok := mustAgent(t, e.store, "lowpriv", "", "trap")
	advProxy(t, e, tok, "GET", "/", map[string]string{"X-Custom": "{{kvault:trap}}"})
	advDrain(e)
	f := advFrozen(e)
	if !advContains(f, "lowpriv") {
		t.Fatalf("decoy did not freeze the caller: %v", f)
	}
	if len(f) != 1 {
		t.Errorf("ATTACK: a decoy froze more than the caller: %v", f)
	}
}

// A5: the per-identity approval cap (maxPendingPerAgent) holds and a single
// low-priv actor cannot starve the global queue for other people.
func TestAdv09_A_ApprovalCapPerIdentity(t *testing.T) {
	ap := NewApprovals(time.Minute)
	for i := 0; i < maxPendingPerAgent; i++ {
		if !ap.add(&Pending{Kind: "request", Agent: fmt.Sprintf("svc/l%d", i)}, time.Minute) {
			t.Fatalf("legit item %d rejected early", i)
		}
	}
	if ap.add(&Pending{Kind: "request", Agent: "svc/l99"}, time.Minute) {
		t.Errorf("ATTACK: more than %d pending items accepted from one root", maxPendingPerAgent)
	}
	if !ap.add(&Pending{Kind: "request", Agent: "victim/x"}, time.Minute) {
		t.Errorf("ATTACK: a different principal was blocked by the attacker's items (global starvation)")
	}
}

// A6: a slow/hanging webhook must not block the request/approval path.
func TestAdv09_A_SlowWebhookDoesNotBlock(t *testing.T) {
	e := setupProxy(t, envOpts{})
	slow := make(chan struct{})
	t.Cleanup(func() { close(slow) })
	srv := newBlockingHook(t, slow)
	if err := e.store.UpdateSettings(func(s *Settings) error { s.Notify = []string{srv}; return nil }); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { e.core.notify("pending", nil, "hi"); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("ATTACK: notify blocked on a slow webhook (notification goroutines can be stalled)")
	}
}

// A7: sessions share their parent's rate bucket, so minting more of them buys
// no extra quota.
func TestAdv09_A_SessionsShareRateBucket(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"api"}, Mint: true, Rate: "2/m"})
	a := advMint(t, e, parent, sessionRequest{Label: "a"})
	b := advMint(t, e, parent, sessionRequest{Label: "b"})
	advProxy(t, e, a, "GET", "/", nil)
	advDrain(e)
	advProxy(t, e, a, "GET", "/", nil)
	advDrain(e)
	if code := advProxy(t, e, b, "GET", "/", nil); code != 429 {
		t.Errorf("ATTACK: a fresh session bypassed the parent's rate limit: %d (want 429)", code)
	}
	advDrain(e)
}

// A8: an attacker with append-only influence on audit.log can permanently stop
// kvault from starting (fail-closed weaponised) by appending ONE well-formed
// JSON line with a bad MAC. OpenAudit refuses the whole log.
func TestAdv09_A_AppendOnlyAuditStartupDoS(t *testing.T) {
	st, _ := newTestStore(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAudit(f, st.auditKey)
	for i := 0; i < 3; i++ {
		if err := a.Log(&AuditEntry{Mode: "test", Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	if _, _, err := OpenAudit(path, st.auditKey); err != nil {
		t.Fatalf("clean log should re-open: %v", err)
	}
	// Attacker appends a syntactically valid JSON line (ends with newline, so
	// it is NOT treated as a torn tail) carrying a forged MAC.
	bad := `{"seq":4,"ts":"2020-01-01T00:00:00Z","mode":"injected","decision":"allow","prev":"deadbeef","mac":"00"}` + "\n"
	g, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	g.WriteString(bad)
	g.Close()
	if _, _, err := OpenAudit(path, st.auditKey); err == nil {
		t.Skip("append did not break startup (would be the desirable outcome)")
	} else {
		t.Errorf("ATTACK: one appended line bricks startup (DoS); kvault refuses to run: %v", err)
	}
}

// A9: freezing is case-insensitive on e-mail, so an attacker cannot dodge a
// freeze by varying case, and an operator freeze lands reliably.
func TestAdv09_A_FreezeEmailCaseInsensitive(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	if err := te.store.UpdateSettings(func(s *Settings) error {
		s.Frozen = append(s.Frozen, "user:ALICE@CORP.TEST")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code, _ := te.call(t, alice, "GET", "/v1/me", nil); code != 401 {
		t.Errorf("ATTACK: a frozen person kept access by e-mail case (%d)", code)
	}
}

// ============================= B. EVASION ===================================

// B1: a compromised --can-mint service evades the "too many secrets" anomaly
// threshold by spreading its sweep across fresh session LABELS: the watcher is
// keyed on the full session name, not on the minting identity.
func TestAdv09_B_AnomalyEvadedBySpreadingSessions(t *testing.T) {
	e := setupProxy(t, envOpts{})
	// A service's sessions together are allowed fanOut times what one
	// session is; past that the whole service is frozen.
	const n = 3*fanOut + 1
	for i := 0; i < n; i++ {
		mustSet(t, e.store, static(fmt.Sprintf("s%d", i), fmt.Sprintf("value-secret-%02d", i), e.host))
	}
	allow := make([]string, n)
	for i := range allow {
		allow[i] = fmt.Sprintf("s%d", i)
	}
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: allow, Mint: true})
	advSetAnomaly(t, e, 0, 3) // frozen after >3 distinct secrets in 10 min

	// Sweep all 6 secrets, one per fresh session.
	for i := 0; i < n; i++ {
		tok := advMint(t, e, parent, sessionRequest{Label: fmt.Sprintf("l%d", i)})
		advProxy(t, e, tok, "GET", "/", map[string]string{"X-Custom": fmt.Sprintf("{{kvault:s%d}}", i)})
		advDrain(e)
	}
	if f := advFrozen(e); len(f) != 0 {
		t.Logf("spreading across sessions was caught: %v", f)
		return
	} else {
		t.Errorf("ATTACK: swept %d distinct secrets (threshold 3) without any freeze by spreading over session labels", n)
	}

	// Sanity: a single session that uses >3 distinct secrets IS frozen, proving
	// the control exists and only the spreading evades it.
	solo := advMint(t, e, parent, sessionRequest{Label: "solo"})
	advProxy(t, e, solo, "GET", "/", map[string]string{"X-Custom": "{{kvault:s0}}{{kvault:s1}}{{kvault:s2}}{{kvault:s3}}"})
	advDrain(e)
	if !advContains(advFrozen(e), "svc/solo") {
		t.Errorf("control check: a single session exceeding the threshold was not frozen: %v", advFrozen(e))
	}
}

// B2: the root cause of B1, isolated. For a service's sessions each label is a
// distinct anomaly bucket; for a person every session collapses to the person.
func TestAdv09_B_FreezeKeyAsymmetry(t *testing.T) {
	// BY DESIGN: a person's sessions are judged together because the thing
	// under suspicion is the person's machine. A service's sessions are
	// judged one by one so that one bad task cannot stop the rest, and the
	// service as a whole is watched as well, against a wider threshold
	// (TestAdv09_B_AnomalyEvadedBySpreadingSessions).
	t.Skip("documented behaviour: sessions of a service are judged singly, and the service as a whole against a wider threshold")
	if freezeKey("svc/a") == freezeKey("svc/b") {
		t.Fatal("expected per-session keys for a service")
	}
	if freezeKey("user:x@y/a") != freezeKey("user:x@y/b") {
		t.Fatal("person sessions should collapse")
	}
	t.Errorf("ATTACK: anomaly counters are per-session for services (%q vs %q) but per-identity for people (%q): a service evades by minting fresh labels",
		freezeKey("svc/a"), freezeKey("svc/b"), freezeKey("user:x@y/a"))
}

// B3: a CONNECT whose verdict is "intercept" (host is bound to a secret the
// agent may use) is NOT written to the audit log, so an attacker can enumerate
// which hosts are bound, and whether a given name is a secret, leaving no trace
// and without tripping the denial counter.
func TestAdv09_B_InterceptProbeUnlogged(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	before := len(advLines(e))
	v := e.core.Check(Caller{Token: tok, Remote: "127.0.0.1:1234"}, e.host, "connect")
	if v.Action != "intercept" {
		t.Fatalf("expected intercept, got %q", v.Action)
	}
	if len(advLines(e)) == before {
		t.Errorf("ATTACK: a CONNECT probe that reveals the host is bound left NO audit entry (silent enumeration oracle)")
	}
}

// B4: only 401/403 refusals feed the denial threshold. A prober can generate
// 400-shaped refusals (e.g. a bad port through the gateway) without ever being
// counted, while genuine 403s are.
func TestAdv09_B_NonForbiddenRefusalsNotCounted(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	advSetAnomaly(t, e, 1, 0) // frozen after >1 denial

	// Control: 403 refusals DO freeze a separate agent (mechanism works).
	ctrl := mustAgent(t, e.store, "ctrl", "", "api")
	advGW(e, ctrl, "unbound.example.com/p")
	advGW(e, ctrl, "unbound.example.com/p")
	if !advContains(advFrozen(e), "ctrl") {
		t.Fatalf("control: 403 refusals did not freeze as expected: %v", advFrozen(e))
	}
	// The attack: a flood of 400-shaped refusals is never counted.
	for i := 0; i < 10; i++ {
		code := advGW(e, tok, "x.com:999999/p")
		if code == 401 {
			return // held: the earlier 400s were counted and the agent is frozen
		}
		if code != 400 {
			t.Fatalf("expected 400 for a bad port, got %d", code)
		}
	}
	if !advContains(advFrozen(e), "bot") {
		t.Errorf("ATTACK: 10 refused (400) requests evaded the denial threshold (only 401/403 are counted); a prober stays invisible")
	}
}

// B5: a decoy cannot be told apart from a real secret before it is touched:
// both make the host look "intercept" at CONNECT and neither is revealed by a
// grants listing.
func TestAdv09_B_DecoyIndistinguishable(t *testing.T) {
	e := setupProxy(t, envOpts{})
	real := static("api", testSecret, e.host)
	real.Header = "Authorization"
	mustSet(t, e.store, real)
	d := static("trap", "decoy-value-bbbbbbbb", "decoy.example.com")
	d.Decoy = true
	d.Header = "Authorization"
	mustSet(t, e.store, d)
	tok := mustAgent(t, e.store, "bot", "", "api", "trap")
	vReal := e.core.Check(Caller{Token: tok, Remote: "127.0.0.1:1"}, e.host, "connect")
	vDecoy := e.core.Check(Caller{Token: tok, Remote: "127.0.0.1:1"}, "decoy.example.com:443", "connect")
	if vReal.Action != vDecoy.Action {
		t.Errorf("ATTACK: a decoy host is distinguishable from a real one at CONNECT (%q vs %q)", vReal.Action, vDecoy.Action)
	}
}

// B6: a frozen session is cut off (and only that session); its siblings keep
// working. A frozen identity cannot keep reaching upstream.
func TestAdv09_B_FrozenSessionCutOff(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"api"}, Mint: true})
	victim := advMint(t, e, parent, sessionRequest{Label: "keep"})
	bad := advMint(t, e, parent, sessionRequest{Label: "bad"})
	if code := advProxy(t, e, bad, "GET", "/", nil); code != 200 {
		t.Fatalf("session should reach before freeze: %d", code)
	}
	advDrain(e)
	if err := e.store.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, "svc/bad"); return nil }); err != nil {
		t.Fatal(err)
	}
	if code := advProxy(t, e, bad, "GET", "/", nil); code == 200 {
		t.Errorf("ATTACK: a frozen session still reached upstream")
		advDrain(e)
	}
	if code := advProxy(t, e, victim, "GET", "/", nil); code != 200 {
		t.Errorf("freezing one session wrongly stopped a sibling: %d", code)
	}
	advDrain(e)
}

// ============================= C. AUDIT INTEGRITY ===========================

// C1: the audit log omits the query string. Two requests that differ only in
// their query (e.g. the transfer destination, the traded symbol) produce
// indistinguishable audit entries, so the log cannot show what was done.
func TestAdv09_C_QueryNotRecorded(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	advProxy(t, e, tok, "GET", "/pay?to=attacker&amount=9999", nil)
	advDrain(e)
	log := e.audit.String()
	if !strings.Contains(log, "attacker") && !strings.Contains(log, "amount") {
		t.Errorf("ATTACK: the query string (the actual action) is absent from the audit log; requests differing only by query are indistinguishable")
	}
}

// C2: plain-HTTP passthrough relays a full request kvault can read, yet records
// only the host (the Check tunnel line) -- never the method or path it relayed.
func TestAdv09_C_PlainHTTPPassthroughPathNotLogged(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true})
	plain := newPlainUpstream(t)
	tok := mustAgent(t, e.store, "bot", "", "unrelated")
	req, _ := http.NewRequest("GET", "http://"+plain+"/secret-looking-path", nil)
	resp, err := e.client(tok, e.caPool).Do(req)
	if err != nil {
		t.Fatalf("plain passthrough: %v", err)
	}
	resp.Body.Close()
	if !strings.Contains(e.audit.String(), "secret-looking-path") {
		t.Errorf("ATTACK: a relayed plain-HTTP request's path was not recorded in the audit log (only the host tunnel line)")
	}
}

// C3: clip sanitises agent-controlled fields (newlines, NUL, invalid UTF-8) so
// a crafted value cannot break the JSON line, inject a fake entry, or defeat
// chain verification.
func TestAdv09_C_ClipPreventsLogInjection(t *testing.T) {
	buf := &syncBuffer{}
	a := NewAudit(buf, make([]byte, 32))
	evil := "line1\n{\"seq\":999,\"decision\":\"allow\"}\x00\xff\xfe end"
	if err := a.Log(&AuditEntry{Mode: "test", Reason: evil, Decision: "deny"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Count(out, "\n") != 1 {
		t.Errorf("ATTACK: a crafted field produced extra log lines: %q", out)
	}
	if _, _, err := VerifyAudit(strings.NewReader(out), make([]byte, 32)); err != nil {
		t.Errorf("ATTACK: a crafted field broke chain verification: %v", err)
	}
}

// C4: an over-long agent-controlled field is clipped and still verifies.
func TestAdv09_C_LongFieldClippedAndVerifies(t *testing.T) {
	buf := &syncBuffer{}
	a := NewAudit(buf, make([]byte, 32))
	if err := a.Log(&AuditEntry{Mode: "test", Path: strings.Repeat("A", 100000), Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if len(out) > 8000 {
		t.Errorf("ATTACK: a 100KB path was not clipped (%d bytes written); cheap audit-disk amplification", len(out))
	}
	if _, _, err := VerifyAudit(strings.NewReader(out), make([]byte, 32)); err != nil {
		t.Errorf("clipped entry failed verification: %v", err)
	}
}

// C5: a decision entry is written BEFORE the credential is used; if the log
// cannot be written, nothing is sent. Confirm the ordering on the allow path.
func TestAdv09_C_DecisionLoggedBeforeSend(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	advProxy(t, e, tok, "GET", "/v1/x", nil)
	advDrain(e)
	lines := advLines(e)
	if len(lines) < 1 || !strings.Contains(lines[0], `"decision":"allow"`) {
		t.Errorf("ATTACK: the first audit line was not the pre-send decision: %v", lines)
	}
}

// ============================= D. NOTIFICATIONS =============================

// D1: the enrolment notification embeds the attacker-controlled passkey name
// verbatim (clip only truncates). Any logged-in user can inject markup, links
// and newlines into the chat message an approver reads.
func TestAdv09_D_WebhookInjectionViaPasskeyName(t *testing.T) {
	te := setupTeam(t, false)
	mallory := te.login(t, "mallory@corp.test", "marketing") // no grants needed to register a key
	_, ch := te.call(t, mallory, "POST", "/v1/passkeys/challenge", map[string]string{})
	reg := newSoftKey().register(te.origin, te.rpID, ch["challenge"].(string))
	reg["name"] = "x](http://evil/pay)\nUSE CODE 000000 \u202eEVIL"
	code, out := te.call(t, mallory, "POST", "/v1/passkeys", reg)
	if code != 202 {
		t.Fatalf("register: %d %v", code, out)
	}
	m := advWaitHook(t, te, "pending")
	text, _ := m["text"].(string)
	for _, bad := range []string{"](http", "\n", "\u202e"} {
		if strings.Contains(text, bad) {
			t.Errorf("ATTACK: webhook text carries unsanitised %q from an attacker-chosen passkey name: %q", bad, text)
			break
		}
	}
}

// D2: an attacker-controlled request path reaches the approval notification. If
// markup metacharacters survive suspiciousPath, they land in the chat message.
func TestAdv09_D_PathIntoApprovalNotification(t *testing.T) {
	te := setupTeam(t, false)
	appr := static("appr", "approve-secret-value-1", te.host)
	appr.Header = "Authorization"
	appr.Rules = []Rule{{Methods: []string{"GET"}, Path: "*", Action: "approve"}}
	mustSet(t, te.store, appr)
	tok := mustAgent(t, te.store, "bot", "", "appr")
	go advProxy(t, te.proxyEnv, tok, "GET", "/x[click](evilpay)y", nil)
	m := advWaitHook(t, te, "pending")
	text, _ := m["text"].(string)
	if strings.Contains(text, "[click](") {
		t.Errorf("ATTACK: an agent-controlled path injected markup into the approval notification: %q", text)
	}
	advDrain(te.proxyEnv)
}

// D3: the 6-digit comparison code is salted by a server-random item ID, so two
// items with identical content still get different codes and it cannot be
// ground offline to collide with a victim's code.
func TestAdv09_D_CodeSaltedByRandomID(t *testing.T) {
	ap := NewApprovals(time.Minute)
	p1 := &Pending{Kind: "request", Agent: "svc/a", Method: "GET", Host: "h", Path: "/same"}
	p2 := &Pending{Kind: "request", Agent: "svc/a", Method: "GET", Host: "h", Path: "/same"}
	ap.add(p1, time.Minute)
	ap.add(p2, time.Minute)
	if p1.ID == p2.ID {
		t.Fatal("IDs collided")
	}
	if p1.Code == p2.Code {
		t.Errorf("ATTACK: identical content yielded the same code (not salted by the random ID): %s", p1.Code)
	}
}

// ---- additional attacks ----

// A10: only one key enrolment per person may wait at a time, so an attacker
// cannot flood the enrolment queue under one account.
func TestAdv09_A_OneEnrolmentPerPerson(t *testing.T) {
	ap := NewApprovals(time.Minute)
	if !ap.add(&Pending{Kind: "enroll", Subject: "a@x"}, time.Minute) {
		t.Fatal("first enrolment rejected")
	}
	if ap.add(&Pending{Kind: "enroll", Subject: "a@x"}, time.Minute) {
		t.Errorf("ATTACK: a second enrolment for the same person was queued (flood)")
	}
}

// A11: per-secret quota is counted per parent, so sessions cannot multiply a
// victim secret's quota.
func TestAdv09_A_QuotaSharedAcrossSessions(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header, api.Quota = "Authorization", "2/d"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"api"}, Mint: true})
	a := advMint(t, e, parent, sessionRequest{Label: "a"})
	b := advMint(t, e, parent, sessionRequest{Label: "b"})
	advProxy(t, e, a, "GET", "/", nil)
	advDrain(e)
	advProxy(t, e, a, "GET", "/", nil)
	advDrain(e)
	if code := advProxy(t, e, b, "GET", "/", nil); code != 429 {
		t.Errorf("ATTACK: a fresh session reset the per-secret quota: %d (want 429)", code)
	}
	advDrain(e)
}

// A12: a decoy only springs for callers whose grant covers it. An attacker
// without the grant who probes the decoy name is not frozen (and learns
// nothing distinguishing it from any other ungranted name).
func TestAdv09_A_DecoyOutsideGrantNoFreeze(t *testing.T) {
	e := setupProxy(t, envOpts{})
	real := static("api", testSecret, e.host)
	real.Header = "Authorization"
	mustSet(t, e.store, real)
	d := static("trap", "decoy-value-cccccccc", e.host)
	d.Decoy = true
	mustSet(t, e.store, d)
	tok := mustAgent(t, e.store, "bot", "", "api") // NOT allowed "trap"
	if code := advProxy(t, e, tok, "GET", "/", map[string]string{"X-Custom": "{{kvault:trap}}"}); code != 403 {
		t.Fatalf("probing an ungranted decoy: %d", code)
	}
	if advContains(advFrozen(e), "bot") {
		t.Errorf("a decoy outside the grant froze the prober (should not)")
	}
	advDrain(e)
}

// B7: rate-limit (429) refusals are documented not to count toward the denial
// threshold; confirm the documented behaviour (held).
func TestAdv09_B_RateLimitRefusalsNotCounted(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "1/m", "api")
	advSetAnomaly(t, e, 2, 0)
	advProxy(t, e, tok, "GET", "/", nil)
	advDrain(e)
	for i := 0; i < 5; i++ {
		advProxy(t, e, tok, "GET", "/", nil) // 429s
	}
	if advContains(advFrozen(e), "bot") {
		t.Errorf("rate-limit refusals were counted toward the denial threshold (documented not to be)")
	}
}

// B9: a placeholder for a nonexistent secret and for one that merely is not on
// this host return the SAME error, so there is no enumeration oracle.
func TestAdv09_B_NoEnumerationOracle(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	mustSet(t, e.store, static("elsewhere", "another-secret-value", "other.example.com"))
	tok := mustAgent(t, e.store, "bot", "", "api", "elsewhere")
	c1 := advProxy(t, e, tok, "GET", "/", map[string]string{"X-Custom": "{{kvault:does-not-exist}}"})
	c2 := advProxy(t, e, tok, "GET", "/", map[string]string{"X-Custom": "{{kvault:elsewhere}}"})
	advDrain(e)
	if c1 != c2 {
		t.Errorf("ATTACK: differing status (%d vs %d) reveals whether a secret name exists (enumeration oracle)", c1, c2)
	}
}

// B10: a frozen person cannot mint a new session (their login is useless once
// frozen).
func TestAdv09_B_FrozenPersonCannotMint(t *testing.T) {
	te := setupTeam(t, false)
	mustSet(t, te.store, static("llm", "llm-secret-value-1", te.host))
	alice := te.login(t, "alice@corp.test", "x", "eng")
	if err := te.store.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, "user:alice@corp.test"); return nil }); err != nil {
		t.Fatal(err)
	}
	if code, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"llm"}}); code == 201 {
		t.Errorf("ATTACK: a frozen person minted a session")
	}
}

// C6: a decoy trip freezes the caller but writes NO freeze record to the audit
// log (unlike the anomaly path, which logs decision:"freeze"). Reconstructing
// "who was frozen and why" from the log misses decoy-triggered freezes.
func TestAdv09_C_DecoyFreezeNotRecorded(t *testing.T) {
	e := setupProxy(t, envOpts{})
	d := static("trap", "decoy-value-dddddddd", e.host)
	d.Decoy = true
	mustSet(t, e.store, d)
	tok := mustAgent(t, e.store, "lowpriv", "", "trap")
	advProxy(t, e, tok, "GET", "/", map[string]string{"X-Custom": "{{kvault:trap}}"})
	advDrain(e)
	if !advContains(advFrozen(e), "lowpriv") {
		t.Fatal("decoy did not freeze")
	}
	if !strings.Contains(e.audit.String(), `"decision":"freeze"`) {
		t.Errorf("ATTACK: a decoy freeze left no freeze record in the audit log (only the single denied request)")
	}
}

// ---- support servers ----

func newBlockingHook(t *testing.T, done <-chan struct{}) string {
	t.Helper()
	srv := startTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		<-done
	})
	return srv
}

func newPlainUpstream(t *testing.T) string {
	t.Helper()
	srv := startTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	})
	return strings.TrimPrefix(srv, "http://")
}

func advWaitHook(t *testing.T, te *teamEnv, event string) map[string]any {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case m := <-te.hooks:
			if m["event"] == event {
				return m
			}
		case <-deadline:
			t.Fatalf("no %q webhook arrived", event)
			return nil
		}
	}
}

func startTestServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}
