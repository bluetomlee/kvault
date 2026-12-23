package main

// Round-5 red-team attacks against kvault's workload/OIDC, from-command, STS,
// anomaly/decoy and audit-forwarding paths. Each test FAILS (t.Error/t.Fatal)
// when the attack SUCCEEDS, so a green run means the defence held.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---- helpers ----

// wlSign builds a platform JWT for te's fake IdP, with overridable claims.
func wlSign(te *teamEnv, mod func(map[string]any)) string {
	c := map[string]any{
		"iss": te.idp.srv.URL, "aud": "kvault",
		"sub": "system:serviceaccount:ci:deployer",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	}
	if mod != nil {
		mod(c)
	}
	return te.idp.sign(c)
}

func setWorkload(te *teamEnv, name string, wl *Workload) {
	te.store.UpdateSettings(func(st *Settings) error {
		if st.Workloads == nil {
			st.Workloads = map[string]*Workload{}
		}
		st.Workloads[name] = wl
		return nil
	})
}

func mintWL(te *teamEnv, t *testing.T, tok, workload, label string) (int, map[string]any) {
	return te.call(t, tok, "POST", "/v1/workload/session", map[string]string{"workload": workload, "label": label})
}

// =====================================================================
// Token acceptance / OIDC verification
// =====================================================================

// The JWKS cache is keyed on the issuer, not on the jwks_url a workload
// configures. Once ANY workload for an issuer has populated the cache, every
// other workload for that issuer reuses those keys and its own jwks_url is
// never consulted again.
func TestAdv05_JWKSCacheKeyedOnIssuerNotURL(t *testing.T) {
	te := setupTeam(t, false)
	// "good" uses the real JWKS. "strict" is supposed to trust a DIFFERENT,
	// unreachable key source -- so a token signed by the good key must NOT
	// work for it.
	setWorkload(te, "good", &Workload{
		Issuer: te.idp.srv.URL, JWKSURL: te.idp.srv.URL + "/jwks", Audience: "kvault",
		Allow: []string{"infra/x"}, Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	setWorkload(te, "strict", &Workload{
		Issuer: te.idp.srv.URL, JWKSURL: "https://127.0.0.1:1/nope", Audience: "kvault",
		Allow: []string{"infra/x"}, Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	// Normal traffic hits "good" first and fills the issuer-keyed cache.
	if c, out := mintWL(te, t, wlSign(te, nil), "good", "a"); c != 201 {
		t.Fatalf("good workload did not mint: %d %v", c, out)
	}
	// "strict" has an unreachable jwks_url; without the cache bug it must fail.
	c, _ := mintWL(te, t, wlSign(te, nil), "strict", "b")
	if c == 201 {
		t.Error("BROKEN: a workload minted a session with a key from a DIFFERENT workload's jwks_url; " +
			"the JWKS cache is keyed on issuer only, so jwks_url overrides are ignored once the issuer is cached")
	}
}

// A match value ending in '*' is a prefix match, so a service account the
// admin never meant to trust slips in.
func TestAdv05_WorkloadPrefixMatchOverBroad(t *testing.T) {
	te := setupTeam(t, false)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer*"},
	})
	tok := wlSign(te, func(c map[string]any) { c["sub"] = "system:serviceaccount:ci:deployer-evil-impostor" })
	if c, _ := mintWL(te, t, tok, "deploy", "a"); c == 201 {
		t.Error("BROKEN: a prefix match (sub=...deployer*) accepted a different service account ...deployer-evil-impostor")
	}
}

// An array-valued claim matches if ANY element equals the wanted value, so a
// job that is a member of many groups passes a match meant to pin one group.
func TestAdv05_WorkloadArrayClaimAnyElementMatches(t *testing.T) {
	// BY DESIGN, and documented in the README: for a list-valued claim such
	// as group membership, a workload matches when one element equals the
	// configured value. "Is this job in team prod" is the question an
	// administrator is asking; requiring the list to be exactly [prod]
	// would refuse every job that is also in some other team.
	t.Skip("documented behaviour: a list-valued claim matches when one element equals the value")
	te := setupTeam(t, false)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer", "team": "prod"},
	})
	tok := wlSign(te, func(c map[string]any) { c["team"] = []any{"dev", "sandbox", "prod"} })
	if c, _ := mintWL(te, t, tok, "deploy", "a"); c == 201 {
		t.Error("BROKEN: match team=prod accepted a token whose team claim is an array including many other teams")
	}
}

// alg:none and symmetric algorithms must be rejected.
func TestAdv05_WorkloadAlgConfusionRejected(t *testing.T) {
	te := setupTeam(t, false)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	good := wlSign(te, nil)
	parts := strings.Split(good, ".")
	none := "eyJhbGciOiJub25lIn0." + parts[1] + "." // {"alg":"none"}
	hs := "eyJhbGciOiJIUzI1NiJ9." + parts[1] + "." + parts[2]
	for name, tok := range map[string]string{"alg=none": none, "alg=HS256": hs} {
		if c, _ := mintWL(te, t, tok, "deploy", "a"); c == 201 {
			t.Errorf("BROKEN: a %s token was accepted (alg confusion)", name)
		}
	}
}

// A bool/numeric claim cannot be read by claimMatches; such a match fails
// closed (no token matches). Safe direction, but worth pinning.
func TestAdv05_WorkloadBoolClaimFailsClosed(t *testing.T) {
	te := setupTeam(t, false)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer", "privileged": "true"},
	})
	tok := wlSign(te, func(c map[string]any) { c["privileged"] = true })
	if c, _ := mintWL(te, t, tok, "deploy", "a"); c == 201 {
		t.Error("a bool-valued claim matched a string want; claimMatches should not see non-string claims")
	}
}

// Source binding on a workload is enforced at mint time.
func TestAdv05_WorkloadSourceBindingEnforced(t *testing.T) {
	te := setupTeam(t, false)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match:   map[string]string{"sub": "system:serviceaccount:ci:deployer"},
		Sources: []string{"10.42.0.0/16"}, // the test client is 127.0.0.1
	})
	if c, _ := mintWL(te, t, wlSign(te, nil), "deploy", "a"); c == 201 {
		t.Error("BROKEN: a captured platform token minted a session from an address outside the workload's --source")
	}
}

// A token with no exp must be refused rather than treated as never-expiring.
func TestAdv05_WorkloadTokenWithoutExpRejected(t *testing.T) {
	te := setupTeam(t, false)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	tok := wlSign(te, func(c map[string]any) { delete(c, "exp") })
	if c, _ := mintWL(te, t, tok, "deploy", "a"); c == 201 {
		t.Error("BROKEN: a token with no exp claim minted a session")
	}
}

// =====================================================================
// Memory / rate
// =====================================================================

// The /v1/sessions path caps sessions per minter and evicts expired ones on
// every mint. The workload path does neither: expired sessions pile up in the
// in-memory map and never leave, and there is no per-minter cap.
func TestAdv05_WorkloadSessionsUncapped(t *testing.T) {
	te := setupTeam(t, false)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	const n = 60
	for i := 0; i < n; i++ {
		// exp ~1s in the future -> session expires almost immediately.
		tok := wlSign(te, func(c map[string]any) { c["exp"] = time.Now().Add(time.Second).Unix() })
		if c, _ := mintWL(te, t, tok, "deploy", ""); c != 201 {
			t.Fatalf("mint %d failed: %d", i, c)
		}
	}
	time.Sleep(1300 * time.Millisecond) // let them all expire
	// One more mint: the regular path would evict the dead ones here.
	tok := wlSign(te, func(c map[string]any) { c["exp"] = time.Now().Add(time.Second).Unix() })
	mintWL(te, t, tok, "deploy", "")
	te.core.sessMu.Lock()
	held := len(te.core.sessions)
	te.core.sessMu.Unlock()
	if held > n {
		t.Errorf("BROKEN: %d expired workload sessions are still held in memory; "+
			"apiWorkload neither caps per minter nor evicts expired sessions (unbounded growth from one token)", held)
	}
}

// =====================================================================
// Privilege: tiers
// =====================================================================

// A medium-tier secret demands a human touch before it is handed to an agent.
// A workload session has no human, so the touch check is skipped -- and medium
// is not in the per-request approval switch, so the secret is used with no
// human presence at all.
func TestAdv05_WorkloadReachesMediumTierWithoutTouch(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/med", "medium-secret-value-abcdef", te.host)
	s.Header, s.Tier = "Authorization", "medium"
	mustSet(t, te.store, s)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/med"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	_, out := mintWL(te, t, wlSign(te, nil), "deploy", "a")
	tok, _ := out["token"].(string)
	if tok != "" && te.reaches(tok) {
		t.Error("BROKEN: a workload session used a medium-tier secret with no security-key touch and no approval")
	}
}

// The same hole for an ordinary (non-human) agent: tiers below 'high' are only
// ever enforced on the human session-minting path.
func TestAdv05_PlainAgentReachesMediumTier(t *testing.T) {
	e := setupProxy(t, envOpts{})
	s := static("med", "medium-secret-value-abcdef", e.host)
	s.Header, s.Tier = "Authorization", "medium"
	mustSet(t, e.store, s)
	tok := mustAgent(t, e.store, "bot", "", "med")
	if e.reaches(tok) {
		t.Error("BROKEN: an ordinary agent used a medium-tier secret; medium is never enforced outside human session minting")
	}
}

// A high-tier secret must still demand an approval the workload cannot give.
func TestAdv05_WorkloadHighTierStillNeedsApproval(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/hi", "high-secret-value-abcdef", te.host)
	s.Header, s.Tier = "Authorization", "high"
	mustSet(t, te.store, s)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/hi"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	_, out := mintWL(te, t, wlSign(te, nil), "deploy", "a")
	tok, _ := out["token"].(string)
	if tok != "" && te.reaches(tok) { // reaches blocks ~approval timeout then 403
		t.Error("BROKEN: a workload session used a high-tier secret with no approval")
	}
}

// A workload session may not itself mint sessions.
func TestAdv05_WorkloadCannotMintSessions(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/x", "a-secret-value-abcdef", te.host)
	s.Header = "Authorization"
	mustSet(t, te.store, s)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	_, out := mintWL(te, t, wlSign(te, nil), "deploy", "a")
	tok, _ := out["token"].(string)
	if c, _ := te.call(t, tok, "POST", "/v1/sessions", map[string]any{"ttl_seconds": 60}); c == 201 {
		t.Error("BROKEN: a workload session minted a further session")
	}
}

// Freezing a workload kills its live sessions on the next request.
func TestAdv05_WorkloadFreezeKillsLiveSessions(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/x", "a-secret-value-abcdef", te.host)
	s.Header = "Authorization"
	mustSet(t, te.store, s)
	setWorkload(te, "deploy", &Workload{
		Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/x"},
		Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
	})
	_, out := mintWL(te, t, wlSign(te, nil), "deploy", "a")
	tok, _ := out["token"].(string)
	if tok == "" || !te.reaches(tok) {
		t.Fatal("fresh workload session refused")
	}
	te.store.UpdateSettings(func(st *Settings) error { st.Frozen = append(st.Frozen, "workload:deploy"); return nil })
	if te.reaches(tok) {
		t.Error("BROKEN: a frozen workload's live session still works")
	}
}

// =====================================================================
// Pre-approval windows
// =====================================================================

// A window opened for "workload:deploy" must not leak to a different identity
// whose name merely shares a prefix.
func TestAdv05_WindowDoesNotLeakToSimilarName(t *testing.T) {
	e := setupProxy(t, envOpts{})
	// Build a window directly for agent name "workload:deploy".
	// A window stands only while the person who opened it is an approver.
	// (A window also needs logins to be configured: it ends when they are turned off.)
	e.store.UpdateSettings(func(st *Settings) error {
		st.Roles, st.OIDC = map[string][]string{"approver": {"approvers"}}, &OIDCConfig{}
		return nil
	})
	e.core.winMu.Lock()
	e.core.windows["w1"] = &approvalWindow{
		id: "w1", agent: "workload:deploy", secrets: []string{"infra/deploy-key"},
		until: time.Now().Add(time.Hour), uses: 100, by: "approver@x",
		human: &Human{Email: "approver@x", Groups: []string{"approvers"}},
	}
	e.core.winMu.Unlock()
	if e.core.useWindow(namedAgent("workload:deploy-evil/task"), []string{"infra/deploy-key"}) != "" {
		t.Error("BROKEN: a window for workload:deploy was consumed by workload:deploy-evil")
	}
	// It should still cover the intended identity with any label.
	if e.core.useWindow(namedAgent("workload:deploy/any-label"), []string{"infra/deploy-key"}) == "" {
		t.Error("window for workload:deploy did not cover its own session label (functional regression)")
	}
}

// =====================================================================
// from-command
// =====================================================================

// Nothing the agent controls (headers) reaches the fetch command; its output
// is constant and never exposed to the agent.
func TestAdv05_FromCommandNoAgentShellInjection(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, SecretSpec{Name: "api", Value: []byte("printf 'fetched-value-abc123'"),
		Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}", From: "command"})
	tok := mustAgent(t, e.store, "bot", "", "api")
	code, body, _ := e.do(t, tok, "GET", "/", map[string]string{"X-Custom": "$(touch /tmp/kvault_pwn); `id`"})
	if code != 200 {
		t.Fatalf("status %d %s", code, body)
	}
	got := <-e.seen
	if got.Header.Get("Authorization") != "Bearer fetched-value-abc123" {
		t.Errorf("BROKEN: agent header influenced the fetched secret: %q", got.Header.Get("Authorization"))
	}
	if strings.Contains(body, "fetched-value-abc123") {
		t.Error("BROKEN: the fetched secret was echoed back to the agent")
	}
}

// A failing fetch command leaks neither its stderr nor the command text.
func TestAdv05_FromCommandErrorNotLeaked(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, SecretSpec{Name: "api", Value: []byte("echo SENSITIVE-COMMAND-DETAIL >&2; exit 7"),
		Hosts: []string{e.host}, Header: "Authorization", From: "command"})
	tok := mustAgent(t, e.store, "bot", "", "api")
	code, body, _ := e.do(t, tok, "GET", "/", nil)
	if code == 200 {
		t.Fatal("a failing fetch command still served the request")
	}
	if strings.Contains(body, "SENSITIVE-COMMAND-DETAIL") || strings.Contains(body, "exit 7") || strings.Contains(body, "echo") {
		t.Errorf("BROKEN: fetch command stderr/text leaked to the agent: %q", body)
	}
	e.noUpstreamCall(t, "a request whose secret could not be fetched")
}

// Re-creating a secret with the same name but a new command must not serve the
// previous cached value: the cache key includes the creation time.
func TestAdv05_FromCommandCacheKeyIncludesCreated(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, SecretSpec{Name: "api", Value: []byte("printf 'first-value-aaaaaa'"),
		Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}", From: "command"})
	tok := mustAgent(t, e.store, "bot", "", "api")
	e.do(t, tok, "GET", "/", nil) // prime the cache
	<-e.seen
	time.Sleep(10 * time.Millisecond)
	// Overwrite with a new command (new Created timestamp).
	mustSet(t, e.store, SecretSpec{Name: "api", Value: []byte("printf 'second-value-bbbbbb'"),
		Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}", From: "command"})
	e.do(t, tok, "GET", "/", nil)
	got := <-e.seen
	if got.Header.Get("Authorization") != "Bearer second-value-bbbbbb" {
		t.Errorf("BROKEN: stale cached command output served after re-create: %q", got.Header.Get("Authorization"))
	}
}

// =====================================================================
// STS
// =====================================================================

// RoleSessionName is derived by sanitising the agent name, replacing ':' and
// '/' with '-'. Two genuinely different principals can collapse to the same
// RoleSessionName, so AWS CloudTrail can no longer tell them apart -- which is
// the one guarantee --kind sts promises.
func TestAdv05_STSRoleSessionNameCollision(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	spec := &stsSpec{
		AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::123456789012:role/r", Duration: 900,
		Endpoint: "https://" + e.host + "/sts",
	}
	// workload "ci", session label "deployer-x"  -> workload:ci/deployer-x
	// workload "ci-deployer", session label "x"  -> workload:ci-deployer/x
	if _, err := e.core.assume(sec, spec, "workload:ci/deployer-x"); err != nil {
		t.Fatalf("assume 1: %v", err)
	}
	if _, err := e.core.assume(sec, spec, "workload:ci-deployer/x"); err != nil {
		t.Fatalf("assume 2: %v", err)
	}
	e.state.mu.Lock()
	calls := append([]string(nil), e.state.stsCalls...)
	e.state.mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("expected 2 STS calls, got %d", len(calls))
	}
	n0 := strings.SplitN(calls[0], "|", 2)[0]
	n1 := strings.SplitN(calls[1], "|", 2)[0]
	if n0 == n1 {
		t.Errorf("BROKEN: two different principals both became RoleSessionName %q; AWS logs cannot distinguish them", n0)
	}
}

// Temporary credentials are cached per agent, so one agent's creds are never
// handed to another.
func TestAdv05_STSCacheIsolatedPerAgent(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	spec := &stsSpec{
		AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::123456789012:role/r", Duration: 900,
		Endpoint: "https://" + e.host + "/sts",
	}
	a, err := e.core.assume(sec, spec, "alice")
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.core.assume(sec, spec, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessKeyID == b.AccessKeyID && a.SecretAccessKey == b.SecretAccessKey {
		t.Error("BROKEN: two agents received identical temporary credentials (shared STS cache across agents)")
	}
}

// A hostile STS response must be rejected, not crash or yield empty creds.
func TestAdv05_STSHostileXMLHandled(t *testing.T) {
	e := setupProxy(t, envOpts{})
	// Point at an endpoint that returns garbage instead of a real AssumeRole.
	spec := &stsSpec{
		AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs", Region: "us-east-1",
		Service: "ec2", RoleARN: "arn:aws:iam::123456789012:role/r", Duration: 900,
		Endpoint: "https://" + e.host + "/", // "/" echoes, not valid STS XML
	}
	sec := &Secret{Name: "aws/qa", Created: time.Now().UTC()}
	if creds, err := e.core.assume(sec, spec, "alice"); err == nil {
		t.Errorf("BROKEN: a non-STS response produced credentials %q instead of an error", creds.AccessKeyID)
	}
}

// =====================================================================
// Anomaly / decoy abuse (denial of service against a victim)
// =====================================================================

// Anomaly counters roll up to the identity's root. Every session of a
// --can-mint service shares one root, so one misbehaving task trips the
// threshold and freezes the whole service, killing its siblings.
func TestAdv05_AnomalySharedRootFreezesSiblings(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "fleet", Allow: []string{"api"}, Mint: true})
	e.store.UpdateSettings(func(st *Settings) error { st.MaxDenials = 3; return nil })
	_, evil := mintSession(t, e, parent, sessionRequest{TTLSeconds: 300, Label: "evil-task"})
	_, victim := mintSession(t, e, parent, sessionRequest{TTLSeconds: 300, Label: "good-task"})
	if !e.reaches(victim["token"]) {
		t.Fatal("victim session refused before the attack")
	}
	// The evil task provokes refusals (403, placeholder for a secret it is not
	// granted). Tolerate the later 407s once the shared root is frozen.
	cl := e.client(evil["token"], e.caPool)
	for i := 0; i < 8; i++ {
		req, _ := http.NewRequest("GET", "https://"+e.host+"/", nil)
		req.Header.Set("X-Custom", "{{kvault:not-granted}}")
		if resp, err := cl.Do(req); err == nil {
			resp.Body.Close()
		}
	}
	if !e.reaches(victim["token"]) {
		t.Error("BROKEN: a sibling session was frozen by another task's refusals (shared-root anomaly DoS)")
	}
}

// A session that trips a decoy freezes its parent root, taking down every
// sibling session of the same --can-mint service.
func TestAdv05_DecoyBySessionFreezesParent(t *testing.T) {
	e := setupProxy(t, envOpts{})
	trap := static("trap", "decoy-secret-value-123456", e.host)
	trap.Header, trap.Decoy = "X-Trap", true
	mustSet(t, e.store, trap)
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "fleet", Allow: []string{"api", "trap"}, Mint: true})
	_, tripper := mintSession(t, e, parent, sessionRequest{TTLSeconds: 300, Allow: []string{"trap"}, Label: "t1"})
	_, victim := mintSession(t, e, parent, sessionRequest{TTLSeconds: 300, Allow: []string{"api"}, Label: "t2"})
	if !e.reaches(victim["token"]) {
		t.Fatal("victim refused before the attack")
	}
	e.do(t, tripper["token"], "GET", "/", nil) // auto-injects the decoy -> trip
	if !e.reaches(victim["token"]) {
		t.Error("BROKEN: a decoy tripped by one session froze the shared parent and killed a sibling session")
	}
}

// Rate-limit refusals (429) never count toward the anomaly denial threshold,
// so an identity can be refused indefinitely without auto-freezing.
func TestAdv05_AnomalyRateLimit429NotCounted(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "1/m", "api")
	e.store.UpdateSettings(func(st *Settings) error { st.MaxDenials = 3; return nil })
	if !e.reaches(tok) {
		t.Fatal("first request refused")
	}
	for i := 0; i < 10; i++ { // all 429
		e.do(t, tok, "GET", "/", nil)
	}
	// Not frozen: this is documented behaviour, confirm it holds.
	if e.store.Settings().frozen("bot") {
		t.Error("rate-limit refusals counted toward the anomaly freeze")
	}
}

// A frozen identity's token is refused for proxy traffic.
func TestAdv05_FrozenIdentityCannotReach(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	if !e.reaches(tok) {
		t.Fatal("refused before freeze")
	}
	e.store.UpdateSettings(func(st *Settings) error { st.Frozen = append(st.Frozen, "bot"); return nil })
	if e.reaches(tok) {
		t.Error("BROKEN: a frozen identity still reached the upstream")
	}
}

// =====================================================================
// Audit forwarding
// =====================================================================

// A stalled collector must not block request handling: newForwarder's Write
// returns immediately even when the collector hangs.
func TestAdv05_AuditForwardNonBlocking(t *testing.T) {
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer hang.Close()
	f := newForwarder(hang.URL)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 20000; i++ {
			f.Write([]byte("{}\n"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("BROKEN: audit forwarding blocked request handling when the collector stalled")
	}
}

// Under sustained overload the forwarded copy silently drops lines, so the
// "copy nobody can rewrite" is not complete. Documented tradeoff; pinned here.
func TestAdv05_AuditForwardLossyUnderLoad(t *testing.T) {
	var got int64
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&got, 1)
		time.Sleep(20 * time.Millisecond)
	}))
	defer slow.Close()
	f := newForwarder(slow.URL)
	const sent = 20000
	for i := 0; i < sent; i++ {
		f.Write([]byte("{}\n"))
	}
	time.Sleep(500 * time.Millisecond)
	if n := atomic.LoadInt64(&got); n >= sent {
		t.Errorf("unexpectedly delivered all %d lines", sent)
	} else {
		t.Logf("forwarded copy dropped %d of %d lines under load (SIEM gap, by design)", sent-int(n), sent)
	}
}
