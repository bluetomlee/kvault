package main

// Acceptance tests for the README section "Team mode". Each test quotes the
// README sentence it checks. They lean on the harness in team_test.go and
// kvault_test.go and aim at claims and combinations those files do not cover.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---------- helpers ----------

func accDir(te *teamEnv) string { return filepath.Dir(te.store.path) }

// accSecret stores a placeholder-only secret, so several can share one host.
func accSecret(t *testing.T, te *teamEnv, name, tier string) {
	t.Helper()
	s := static(name, "value-of-"+strings.ReplaceAll(name, "/", "-")+"-0123456789", te.host)
	s.Tier = tier
	mustSet(t, te.store, s)
}

func accValue(name string) string {
	return "value-of-" + strings.ReplaceAll(name, "/", "-") + "-0123456789"
}

// accUse sends one request that uses the named secret through a placeholder.
// It returns the status (0 when nothing came back within wait) and what the
// upstream received in the header.
func accUse(te *teamEnv, token, secret string, wait time.Duration) (int, string) {
	return accRequest(te, token, "GET", "/use", "", secret, wait)
}

func accRequest(te *teamEnv, token, method, path, body, secret string, wait time.Duration) (int, string) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, "https://"+te.host+path, rd)
	req.Header.Set("X-Custom", "{{kvault:"+secret+"}}")
	c := te.client(token, te.caPool)
	c.Timeout = wait
	defer c.CloseIdleConnections()
	resp, err := c.Do(req)
	if err != nil {
		return 0, ""
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	got := ""
	if resp.StatusCode == 200 {
		select {
		case up := <-te.seen:
			got = up.Header.Get("X-Custom")
		case <-time.After(2 * time.Second):
		}
	}
	return resp.StatusCode, got
}

// accAsync runs a request that is expected to wait for an approval.
func accAsync(te *teamEnv, token, method, path, body, secret string) chan int {
	ch := make(chan int, 1)
	go func() {
		code, _ := accRequest(te, token, method, path, body, secret, 10*time.Second)
		ch <- code
	}()
	return ch
}

// accQuiet waits until abandoned requests have left the approval queue.
func accQuiet(t *testing.T, te *teamEnv) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if len(te.core.Approvals.List()) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("approval queue did not drain: %d left", len(te.core.Approvals.List()))
}

// accSession mints a session for a person; the person touches key when the
// scope needs it. It returns the status and the response.
func accSession(t *testing.T, te *teamEnv, token string, key *softKey, req sessionRequest) (int, map[string]any) {
	t.Helper()
	type res struct {
		code int
		out  map[string]any
	}
	done := make(chan res, 1)
	go func() {
		c, o := te.call(t, token, "POST", "/v1/sessions", req)
		done <- res{c, o}
	}()
	for i := 0; i < 600; i++ {
		select {
		case r := <-done:
			return r.code, r.out
		default:
		}
		if key != nil {
			if l := te.pending(t, token, "authorize"); len(l) > 0 {
				if c, o := te.touch(t, token, key, l[0]["id"].(string)); c != 200 {
					t.Fatalf("touch for a session: %d %v", c, o)
				}
				r := <-done
				return r.code, r.out
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	r := <-done
	return r.code, r.out
}

func accToken(t *testing.T, code int, out map[string]any) string {
	t.Helper()
	tok, _ := out["token"].(string)
	if code != 201 || tok == "" {
		t.Fatalf("session: %d %v", code, out)
	}
	return tok
}

// accLogin signs in with arbitrary ID-token claims. It returns "" and the
// status of the hop that did not redirect when the login is refused.
func accLogin(t *testing.T, te *teamEnv, claims map[string]any) (string, int) {
	t.Helper()
	if _, has := claims["email_verified"]; !has {
		claims["email_verified"] = true
	}
	return te.loginAs(t, claims)
}

func accHook(te *teamEnv, match func(map[string]any) bool) map[string]any {
	deadline := time.After(3 * time.Second)
	for {
		select {
		case h := <-te.hooks:
			if match(h) {
				return h
			}
		case <-deadline:
			return nil
		}
	}
}

func accStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	out := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); out <- string(b) }()
	ferr := fn()
	w.Close()
	os.Stdout = old
	return <-out, ferr
}

func accSettings(t *testing.T, te *teamEnv, args ...string) {
	t.Helper()
	if err := runSettings(accDir(te), args); err != nil {
		t.Fatalf("kvault settings %s: %v", strings.Join(args, " "), err)
	}
}

func accFrozen(te *teamEnv) string {
	te.store.Refresh()
	return strings.Join(te.store.Settings().Frozen, ",")
}

// ---------- "Everything in this section is optional" ----------

func TestAcceptance_SingleUserUntilIdentityProviderConfigured(t *testing.T) {
	const claim = `README: "Until you configure an identity provider, kvault stays the single-user tool described above."`
	e := setupProxy(t, envOpts{})
	// An origin alone is not an identity provider.
	if err := runSettings(filepath.Dir(e.store.path), []string{"origin", "https://kvault.example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/auth/login", "/app"} {
		resp, err := noRedirect.Get(e.kvault.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s: %s with only an origin configured answered %d, want 404", claim, p, resp.StatusCode)
		}
	}
	// And an ordinary agent keeps working exactly as before.
	s := static("api", testSecret, e.host)
	s.Header = "Authorization"
	mustSet(t, e.store, s)
	if tok := mustAgent(t, e.store, "bot", "", "api"); !e.reaches(tok) {
		t.Errorf("%s: a plain agent token stopped working", claim)
	}
}

// Not a README claim, recorded for the report: what `settings oidc --off` does
// to people who are already signed in.
func TestAcceptance_Observation_OidcOffAndExistingLogins(t *testing.T) {
	te := setupTeam(t, false)
	accSecret(t, te, "llm", "")
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	accSettings(t, te, "oidc", "--off")
	resp, _ := noRedirect.Get(te.origin + "/auth/login")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("after `kvault settings oidc --off`, /auth/login answers %d, want 404", resp.StatusCode)
	}
	c, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"llm"}})
	t.Logf("OBSERVATION: after `kvault settings oidc --off` a login token issued earlier gets status %d from POST /v1/sessions (201 = people already signed in keep minting agent tokens until their 12h login expires)", c)
}

// ---------- "Who you are decides what you can reach" ----------

func TestAcceptance_GrantByEmail(t *testing.T) {
	const claim = `README: "A grant maps a group to secret names or prefixes" (the CLI help says GROUP_OR_EMAIL)`
	te := setupTeam(t, false)
	accSecret(t, te, "fin/ledger", "")
	accSettings(t, te, "grant", "Dana@Corp.Test", "--allow", "fin/*")
	dana := te.login(t, "dana@corp.test", "marketing") // no groups at all
	_, me := te.call(t, dana, "GET", "/v1/me", nil)
	if !strings.Contains(fmt.Sprint(me["grants"]), "fin/*") {
		t.Fatalf("%s: a grant made out to dana's e-mail did not reach her: %v", claim, me["grants"])
	}
	c, o := te.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"fin/ledger"}})
	if c != 201 {
		t.Fatalf("%s: session on an e-mail grant: %d %v", claim, c, o)
	}
	tok := accToken(t, c, o)
	if code, got := accUse(te, tok, "fin/ledger", 3*time.Second); code != 200 || got != accValue("fin/ledger") {
		t.Errorf("%s: request on an e-mail grant: status %d, upstream got %q", claim, code, got)
	}
	// Someone else gets nothing from dana's grant.
	erin := te.login(t, "erin@corp.test", "marketing")
	if c, _ := te.call(t, erin, "POST", "/v1/sessions", sessionRequest{Allow: []string{"fin/ledger"}}); c != 403 {
		t.Errorf(`README: "Nothing is reachable without a grant": erin got %d for a secret granted to dana only`, c)
	}
}

func TestAcceptance_ClaimAndGroupsBecomeGroupNames(t *testing.T) {
	const claim = "README: \"Their groups, and any claim named with `--claim`, become group names such as `department:infra`.\""
	te := setupTeam(t, false)
	accSecret(t, te, "sre/pager", "")
	accSecret(t, te, "ops/tool", "")
	// Reconfigure through the CLI code path: a different groups claim and a
	// different extra claim than the harness default.
	accSettings(t, te, "oidc", "--issuer", te.idp.srv.URL, "--client-id", "kvault-client", "--groups-claim", "roles", "--claim", "team", "--claim", "site")
	accSettings(t, te, "grant", "team:sre", "--allow", "sre/*")
	accSettings(t, te, "grant", "ops", "--allow", "ops/tool")
	base := func(email string) map[string]any { return map[string]any{"sub": "id-" + email, "email": email} }

	a := base("ana@corp.test")
	a["team"], a["roles"], a["site"] = []string{"web", "sre"}, []string{"ops"}, "ber"
	ana, code := accLogin(t, te, a)
	if ana == "" {
		t.Fatalf("login: %d", code)
	}
	_, me := te.call(t, ana, "GET", "/v1/me", nil)
	groups := fmt.Sprint(me["groups"])
	for _, want := range []string{"team:sre", "team:web", "site:ber", "ops"} {
		if !strings.Contains(groups, want) {
			t.Errorf("%s: group %q missing from %v", claim, want, groups)
		}
	}
	grants := fmt.Sprint(me["grants"])
	if !strings.Contains(grants, "sre/*") || !strings.Contains(grants, "ops/tool") {
		t.Errorf("%s: grants through a --claim group and a --groups-claim group missing: %v", claim, grants)
	}
	// The old claim names no longer count once the settings name others.
	b := base("ben@corp.test")
	b["department"], b["groups"] = "sre", []string{"ops"}
	ben, _ := accLogin(t, te, b)
	if _, m := te.call(t, ben, "GET", "/v1/me", nil); m["grants"] != nil && fmt.Sprint(m["grants"]) != "[]" {
		t.Errorf("%s: claims that are not named in the settings still produced grants: %v", claim, m["grants"])
	}
	// A claim that is not listed with --claim must not become a group.
	c := base("cy@corp.test")
	c["squad"] = "sre"
	cy, _ := accLogin(t, te, c)
	if _, m := te.call(t, cy, "GET", "/v1/me", nil); strings.Contains(fmt.Sprint(m["groups"]), "sre") {
		t.Errorf("%s: an unlisted claim became a group: %v", claim, m["groups"])
	}
	// Recorded for the report: a plain IdP group that is literally called
	// "team:sre" is the same group name as the claim team=sre.
	d := base("dee@corp.test")
	d["roles"] = []string{"team:sre"}
	dee, _ := accLogin(t, te, d)
	if _, m := te.call(t, dee, "GET", "/v1/me", nil); strings.Contains(fmt.Sprint(m["grants"]), "sre/*") {
		t.Logf("OBSERVATION: a person whose IdP *group* is literally named %q receives the grant written for the claim team=sre; group names from the groups claim and from --claim share one namespace", "team:sre")
	}
}

func TestAcceptance_NamespacesAndAgentSubset(t *testing.T) {
	const subset = `README: "an agent can only ever get a subset of what its owner has"`
	const ns = `README: "A grant maps a group to secret names or prefixes; secrets are namespaced with /."`
	te := setupTeam(t, false)
	for _, n := range []string{"infra/a", "infra/b", "infra/sub/c", "infrastructure/x", "infra", "finance/pay", "llm"} {
		accSecret(t, te, n, "")
	}
	alice := te.login(t, "alice@corp.test", "infra", "eng") // infra/* and llm
	for _, bad := range [][]string{{"finance/pay"}, {"infra/a", "finance/pay"}, {"*"}, {"infra*"}, {"infrastructure/x"}, {"infra"}, {"inf*"}, {"llm*"}} {
		if c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: bad}); c != 403 {
			t.Errorf("%s: a session for %v was not refused (%d %v); alice holds infra/* and llm", subset, bad, c, o)
		}
	}
	// The grant prefix reaches below the namespace, not beside it.
	c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{})
	all := accToken(t, c, o)
	for name, want := range map[string]int{"infra/a": 200, "infra/sub/c": 200, "llm": 200, "infrastructure/x": 403, "infra": 403, "finance/pay": 403} {
		if code, _ := accUse(te, all, name, 3*time.Second); code != want {
			t.Errorf("%s: secret %q with a grant of infra/* and llm: status %d, want %d", ns, name, code, want)
		}
	}
	// An agent given one secret cannot use its owner's others.
	c, o = te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}, Label: "narrow"})
	narrow := accToken(t, c, o)
	if code, got := accUse(te, narrow, "infra/a", 3*time.Second); code != 200 || got != accValue("infra/a") {
		t.Errorf("%s: the delegated secret itself: status %d upstream %q", subset, code, got)
	}
	for _, n := range []string{"infra/b", "llm", "infra/sub/c"} {
		if code, _ := accUse(te, narrow, n, 3*time.Second); code != 403 {
			t.Errorf("%s: an agent given only infra/a used %q (status %d)", subset, n, code)
		}
	}
	// An agent cannot widen itself by minting.
	if c, _ := te.call(t, narrow, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/b"}}); c == 201 {
		t.Errorf("%s: a session token minted another session", subset)
	}
}

func TestAcceptance_AgentLosesAccessWhenOwnerGrantIsRemoved(t *testing.T) {
	const claim = `README: "Nothing is reachable without a grant, and an agent can only ever get a subset of what its owner has."`
	te := setupTeam(t, false)
	accSecret(t, te, "infra/a", "")
	alice := te.login(t, "alice@corp.test", "infra")
	c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}, TTLSeconds: 3600})
	agent := accToken(t, c, o)
	if code, _ := accUse(te, agent, "infra/a", 3*time.Second); code != 200 {
		t.Fatalf("before the grant is removed: %d", code)
	}
	accSettings(t, te, "grant", "department:infra", "--allow", "") // removes the grant
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["grants"] != nil && fmt.Sprint(me["grants"]) != "[]" {
		t.Fatalf("the grant was not removed: %v", me["grants"])
	}
	if c, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}}); c != 403 {
		t.Errorf("%s: alice minted a new session after her grant was removed: %d", claim, c)
	}
	if code, _ := accUse(te, agent, "infra/a", 3*time.Second); code == 200 {
		t.Errorf("%s: alice no longer has any grant, but the agent session she minted earlier still used infra/a (status 200). Its access is fixed when the session is minted and lasts until the session expires (up to the 12h login); grants are not re-checked per request", claim)
	}
}

// ---------- "A login is a weak signal" ----------

func TestAcceptance_LoginAloneReachesOnlyUntieredSecrets(t *testing.T) {
	const claim = `README: "a login alone only reaches secrets with no tier. Everything else needs a security key"`
	te := setupTeam(t, false)
	accSecret(t, te, "infra/plain", "")
	accSecret(t, te, "infra/med", "medium")
	accSecret(t, te, "infra/hi", "high")
	accSecret(t, te, "infra/crit", "critical")
	alice := te.login(t, "alice@corp.test", "infra") // a grant, no key
	c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/plain"}})
	plain := accToken(t, c, o)
	if code, got := accUse(te, plain, "infra/plain", 3*time.Second); code != 200 || got != accValue("infra/plain") {
		t.Errorf(`README tier table "(none) | A login": status %d upstream %q`, code, got)
	}
	for _, n := range []string{"infra/med", "infra/hi", "infra/crit"} {
		c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{n}})
		if c != 403 {
			t.Errorf("%s: a person with a grant but no key got a session for %s: %d %v", claim, n, c, o)
		}
		if code, _ := accUse(te, plain, n, time.Second); code == 200 {
			t.Errorf("%s: the login-only session used %s", claim, n)
		}
	}
	// Asking for everything she is granted includes tiered secrets: refused,
	// and the refusal says where to register a key.
	c, o = te.call(t, alice, "POST", "/v1/sessions", sessionRequest{})
	if c != 403 || !strings.Contains(fmt.Sprint(o), "/app") {
		t.Errorf("%s: a session for the whole grant (which holds tiered secrets) without a key: %d %v", claim, c, o)
	}
	if len(te.core.Approvals.List()) != 0 {
		t.Errorf("%s: a person without a key left something waiting for a touch", claim)
	}
}

func TestAcceptance_LoginOnlySessionAndSecretTieredLater(t *testing.T) {
	const claim = `README: "a login alone only reaches secrets with no tier. Everything else needs a security key"`
	te := setupTeam(t, false)
	accSecret(t, te, "infra/plain", "")
	accSecret(t, te, "infra/later", "")
	alice := te.login(t, "alice@corp.test", "infra") // no key
	c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{TTLSeconds: 3600})
	agent := accToken(t, c, o) // infra/*, minted while nothing in it has a tier
	// The operator now raises a secret to medium (kvault secret set --tier medium).
	accSecret(t, te, "infra/later", "medium")
	accSecret(t, te, "infra/new", "medium")
	for _, n := range []string{"infra/later", "infra/new"} {
		if code, _ := accUse(te, agent, n, time.Second); code == 200 {
			t.Errorf("%s: a session minted with nothing but a login (no key registered) used the medium-tier secret %s. The tier is only checked when a session is minted (needsTouch in session.go); per request only high and critical are enforced (plan in core.go)", claim, n)
		}
	}
}

func TestAcceptance_MediumTierTouchAndOneHourCap(t *testing.T) {
	const claim = "README tier table: \"`medium` | The owner touches their key to hand the secret to an agent, for at most an hour\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/med", "medium")
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "infra", "approvers")
	aliceKey, bobKey := newSoftKey(), newSoftKey()
	te.enroll(t, alice, aliceKey)
	te.enroll(t, bob, bobKey)

	type res struct {
		code int
		out  map[string]any
	}
	minted := make(chan res, 1)
	go func() {
		c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/med"}, TTLSeconds: 4 * 3600, Label: "med"})
		minted <- res{c, o}
	}()
	item := te.waitPending(t, alice, "authorize")
	select {
	case r := <-minted:
		t.Fatalf("%s: the session was issued before any touch: %d", claim, r.code)
	default:
	}
	if !strings.Contains(fmt.Sprint(item["secrets"]), "infra/med") || !regexp.MustCompile(`^\d{6}$`).MatchString(fmt.Sprint(item["code"])) {
		t.Errorf("%s: the item to touch for does not name the secret or carry a six-digit code: %v", claim, item)
	}
	// An approver is not the owner: his touch does not hand out her secret.
	if c, _ := te.touch(t, bob, bobKey, item["id"].(string)); c == 200 {
		t.Errorf("%s: an approver who is not the owner authorised the hand-over", claim)
	}
	if c, o := te.touch(t, alice, aliceKey, item["id"].(string)); c != 200 {
		t.Fatalf("owner's touch: %d %v", c, o)
	}
	r := <-minted
	agent := accToken(t, r.code, r.out)
	exp, _ := time.Parse(time.RFC3339, r.out["expires_at"].(string))
	if d := time.Until(exp); d > time.Hour+5*time.Second || d < 50*time.Minute {
		t.Errorf("%s: asked for 4h, the session lasts %s", claim, d.Round(time.Second))
	}
	// Medium is a hand-over, not a per-request approval.
	for i := 0; i < 3; i++ {
		if code, got := accUse(te, agent, "infra/med", 3*time.Second); code != 200 || got != accValue("infra/med") {
			t.Fatalf("%s: request %d after the touch: status %d upstream %q", claim, i+1, code, got)
		}
	}
	if n := len(te.core.Approvals.List()); n != 0 {
		t.Errorf("%s: medium-tier requests left %d approval(s) waiting", claim, n)
	}
	// A denied hand-over issues nothing.
	go func() {
		c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/med"}, Label: "med2"})
		minted <- res{c, o}
	}()
	item = te.waitPending(t, alice, "authorize")
	if c, o := te.call(t, alice, "POST", "/v1/pending/"+item["id"].(string)+"/decide", map[string]any{"approve": false}); c != 200 {
		t.Fatalf("deny: %d %v", c, o)
	}
	if r := <-minted; r.code == 201 {
		t.Errorf("%s: a session was issued although the owner declined", claim)
	}
}

func TestAcceptance_HighTierApprovedByApproverWhoIsNotOwner(t *testing.T) {
	const claim = "README tier table: \"`high` | Every request is approved with a touch, by the owner or an approver\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/hi", "high")
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "sales", "approvers") // no grant on infra at all
	carol := te.login(t, "carol@corp.test", "infra")          // same department, not an approver
	dave := te.login(t, "dave@corp.test", "sales", "approvers")
	aliceKey, bobKey, carolKey := newSoftKey(), newSoftKey(), newSoftKey()
	te.enroll(t, alice, aliceKey)
	te.enroll(t, bob, bobKey)
	te.enroll(t, carol, carolKey)
	c, o := accSession(t, te, alice, aliceKey, sessionRequest{Allow: []string{"infra/hi"}, Label: "hi"})
	agent := accToken(t, c, o)

	// Every request: three in a row each wait for their own approval.
	for i := 0; i < 3; i++ {
		sent := accAsync(te, agent, "POST", fmt.Sprintf("/deploy/%d", i), `{"n":1}`, "infra/hi")
		item := te.waitPending(t, bob, "request")
		id := item["id"].(string)
		if item["owner"] != "alice@corp.test" || item["agent"] != "user:alice@corp.test/hi" || item["method"] != "POST" || !strings.Contains(fmt.Sprint(item["secrets"]), "infra/hi") || item["host"] == "" || item["host"] == nil {
			t.Errorf("%s: the item shown to the approver lacks agent/method/host/secrets: %v", claim, item)
		}
		if i == 0 {
			// Someone who is neither owner nor approver cannot decide, or even see it.
			if l := te.pending(t, carol, "request"); len(l) != 0 {
				t.Errorf("%s: a colleague who is neither owner nor approver sees the request: %v", claim, l)
			}
			if c, _ := te.touch(t, carol, carolKey, id); c == 200 {
				t.Errorf("%s: a colleague who is neither owner nor approver approved it", claim)
			}
			if c, _ := te.call(t, carol, "POST", "/v1/pending/"+id+"/decide", map[string]any{"approve": false}); c == 200 {
				t.Errorf("%s: a colleague who is neither owner nor approver denied it", claim)
			}
			// An approver who has no key cannot approve.
			if c, _ := te.touch(t, dave, newSoftKey(), id); c == 200 {
				t.Errorf("%s: an approver without a registered key approved", claim)
			}
			te.noUpstreamCall(t, "a high-tier request nobody has approved")
		}
		if c, o := te.touch(t, bob, bobKey, id); c != 200 || o["done"] != true {
			t.Fatalf("%s: the approver's touch: %d %v", claim, c, o)
		}
		if got := <-sent; got != 200 {
			t.Fatalf("%s: request %d approved by an approver who is not the owner: status %d", claim, i+1, got)
		}
	}
	if !strings.Contains(te.audit.String(), "approved by bob@corp.test") {
		t.Errorf("%s: the audit log does not name the approver", claim)
	}
}

func TestAcceptance_HighTierDenialAndTimeout(t *testing.T) {
	const claim = "README tier table: \"`high` | Every request is approved with a touch, by the owner or an approver\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/hi", "high")
	alice := te.login(t, "alice@corp.test", "infra")
	aliceKey := newSoftKey()
	te.enroll(t, alice, aliceKey)
	c, o := accSession(t, te, alice, aliceKey, sessionRequest{Allow: []string{"infra/hi"}})
	agent := accToken(t, c, o)

	sent := accAsync(te, agent, "GET", "/x", "", "infra/hi")
	id := te.waitPending(t, alice, "request")["id"].(string)
	// Approve:true with no signature at all is not an approval.
	if c, _ := te.call(t, alice, "POST", "/v1/pending/"+id+"/decide", map[string]any{"approve": true}); c == 200 {
		t.Errorf("%s: an approval without a touch was accepted", claim)
	}
	if c, _ := te.call(t, alice, "POST", "/v1/pending/"+id+"/decide", map[string]any{"approve": false}); c != 200 {
		t.Fatalf("deny: %d", c)
	}
	if got := <-sent; got != 403 {
		t.Errorf("%s: a denied request answered %d", claim, got)
	}
	// Nobody answers: the request is refused when the wait runs out.
	sent = accAsync(te, agent, "GET", "/y", "", "infra/hi")
	te.waitPending(t, alice, "request")
	if got := <-sent; got != 403 {
		t.Errorf("%s: an unanswered request answered %d, want 403", claim, got)
	}
	te.noUpstreamCall(t, "a denied or unanswered high-tier request")
}

func TestAcceptance_CriticalNeedsTwoDifferentPeople(t *testing.T) {
	const claim = "README tier table: \"`critical` | Every request is approved by two different people\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/crit", "critical")
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "sales", "approvers")
	carol := te.login(t, "carol@corp.test", "sales", "approvers")
	aliceKey, bobKey, carolKey := newSoftKey(), newSoftKey(), newSoftKey()
	te.enroll(t, alice, aliceKey)
	te.enroll(t, bob, bobKey)
	te.enroll(t, carol, carolKey)
	c, o := accSession(t, te, alice, aliceKey, sessionRequest{Allow: []string{"infra/crit"}, Label: "crit"})
	agent := accToken(t, c, o)

	// 1. Two approvers, neither of them the owner.
	sent := accAsync(te, agent, "POST", "/pay", "amount=1", "infra/crit")
	item := te.waitPending(t, bob, "request")
	id := item["id"].(string)
	if fmt.Sprint(item["need"]) != "2" {
		t.Errorf("%s: the item says it needs %v approvals", claim, item["need"])
	}
	if c, o := te.touch(t, bob, bobKey, id); c != 200 || o["done"] != false {
		t.Fatalf("%s: first approval: %d %v", claim, c, o)
	}
	if c, _ := te.touch(t, bob, bobKey, id); c == 200 {
		t.Errorf("%s: the same approver counted twice", claim)
	}
	te.noUpstreamCall(t, "a critical request with one approval")
	if c, o := te.touch(t, carol, carolKey, id); c != 200 || o["done"] != true {
		t.Fatalf("%s: second approval: %d %v", claim, c, o)
	}
	if got := <-sent; got != 200 {
		t.Errorf("%s: after two approvers: status %d", claim, got)
	}
	if a := te.audit.String(); !strings.Contains(a, "approved by bob@corp.test,carol@corp.test") {
		t.Errorf("%s: the audit log does not name both approvers", claim)
	}

	// 2. The owner counts as one of the two, never as both; and a second
	// login of the same person is still the same person.
	sent = accAsync(te, agent, "POST", "/pay", "amount=2", "infra/crit")
	id = te.waitPending(t, alice, "request")["id"].(string)
	if c, o := te.touch(t, alice, aliceKey, id); c != 200 || o["done"] != false {
		t.Fatalf("%s: the owner's approval: %d %v", claim, c, o)
	}
	alice2 := te.login(t, "alice@corp.test", "infra")
	if c, _ := te.touch(t, alice2, aliceKey, id); c == 200 {
		t.Errorf("%s: the owner signed in a second time and counted as the second person", claim)
	}
	te.noUpstreamCall(t, "a critical request approved only by its owner")
	if c, o := te.touch(t, carol, carolKey, id); c != 200 || o["done"] != true {
		t.Fatalf("%s: owner plus one approver: %d %v", claim, c, o)
	}
	if got := <-sent; got != 200 {
		t.Errorf("%s: owner plus one approver: status %d", claim, got)
	}

	// 3. One approval and then a refusal: refused.
	sent = accAsync(te, agent, "POST", "/pay", "amount=3", "infra/crit")
	id = te.waitPending(t, bob, "request")["id"].(string)
	te.touch(t, bob, bobKey, id)
	// Turning down someone else's request takes a touch, like approving it.
	if c, _ := te.call(t, carol, "POST", "/v1/pending/"+id+"/decide", map[string]any{"approve": false}); c == 200 {
		t.Fatalf("a refusal of someone else's request was accepted without a touch")
	}
	if c, _ := te.refuse(t, carol, carolKey, id); c != 200 {
		t.Fatalf("deny: %d", c)
	}
	if got := <-sent; got != 403 {
		t.Errorf("%s: one approval then a denial: status %d", claim, got)
	}
	te.noUpstreamCall(t, "a critical request that was denied")
}

func TestAcceptance_TouchBoundToOneRequestAndCodeMatchesWebhook(t *testing.T) {
	const bound = `README: "The touch signs a challenge derived from exactly what is shown: agent, method, host, path, query, body hash, secrets. It cannot be replayed or moved to another request."`
	const code = "README: \"The same six-digit code appears on the approval page (`/app`) and in the webhook notification\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/hi", "high")
	alice := te.login(t, "alice@corp.test", "infra")
	aliceKey := newSoftKey()
	te.enroll(t, alice, aliceKey)
	c, o := accSession(t, te, alice, aliceKey, sessionRequest{Allow: []string{"infra/hi"}, Label: "t"})
	agent := accToken(t, c, o)
	for len(te.hooks) > 0 { // enrolment and hand-over notifications
		<-te.hooks
	}

	small := accAsync(te, agent, "POST", "/transfer?to=alice", `{"amount":1}`, "infra/hi")
	a := te.waitPending(t, alice, "request")
	big := accAsync(te, agent, "POST", "/transfer?to=mallory", `{"amount":1000000}`, "infra/hi")
	var b map[string]any
	for i := 0; i < 400 && b == nil; i++ {
		for _, p := range te.pending(t, alice, "request") {
			if p["id"] != a["id"] {
				b = p
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	if b == nil {
		t.Fatal("the second request never showed up")
	}
	six := regexp.MustCompile(`^\d{6}$`)
	for _, p := range []map[string]any{a, b} {
		if !six.MatchString(fmt.Sprint(p["code"])) {
			t.Errorf("%s: code on the page is %q", code, p["code"])
		}
		for _, f := range []string{"agent", "method", "host", "path", "query", "body_sha256", "secrets"} {
			if p[f] == nil || p[f] == "" {
				t.Errorf("%s: the item shown lacks %q: %v", bound, f, p)
			}
		}
	}
	// Each notification carries the code of the item it is about.
	want := map[string]string{a["id"].(string): a["code"].(string), b["id"].(string): b["code"].(string)}
	for n := 0; n < 2; n++ {
		h := accHook(te, func(h map[string]any) bool { return h["kind"] == "request" })
		if h == nil {
			t.Fatalf("%s: notification %d never arrived", code, n+1)
		}
		id, _ := h["id"].(string)
		if h["code"] != want[id] || !strings.Contains(fmt.Sprint(h["text"]), want[id]) {
			t.Errorf("%s: notification for %s carries code %v (text %q), the page shows %s", code, id, h["code"], h["text"], want[id])
		}
		if h["url"] != te.origin+"/app" {
			t.Errorf("%s: the notification links to %v", code, h["url"])
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Errorf("%s: no notification for %v", code, want)
	}
	// A touch made for the small request must not approve the big one.
	_, ch := te.call(t, alice, "POST", "/v1/pending/"+a["id"].(string)+"/challenge", map[string]string{})
	forA := aliceKey.assert(te.origin, te.rpID, ch["challenge"].(string))
	if c, _ := te.call(t, alice, "POST", "/v1/pending/"+b["id"].(string)+"/decide", forA); c == 200 {
		t.Errorf("%s: a touch made for one request approved another", bound)
	}
	// ... not even when a challenge for the big one is outstanding.
	te.call(t, alice, "POST", "/v1/pending/"+b["id"].(string)+"/challenge", map[string]string{})
	if c, _ := te.call(t, alice, "POST", "/v1/pending/"+b["id"].(string)+"/decide", forA); c == 200 {
		t.Errorf("%s: a touch made for one request approved another that had its own challenge outstanding", bound)
	}
	te.noUpstreamCall(t, "a request approved with a signature made for another request")
	// Two challenges for the same item are never the same.
	_, c1 := te.call(t, alice, "POST", "/v1/pending/"+a["id"].(string)+"/challenge", map[string]string{})
	_, c2 := te.call(t, alice, "POST", "/v1/pending/"+a["id"].(string)+"/challenge", map[string]string{})
	if c1["challenge"] == c2["challenge"] {
		t.Errorf("%s: the same challenge was issued twice", bound)
	}
	if c, o := te.call(t, alice, "POST", "/v1/pending/"+a["id"].(string)+"/decide", aliceKey.assert(te.origin, te.rpID, c2["challenge"].(string))); c != 200 {
		t.Fatalf("the real touch: %d %v", c, o)
	}
	if got := <-small; got != 200 {
		t.Errorf("the approved request: %d", got)
	}
	select {
	case got := <-big:
		if got == 200 {
			t.Errorf("%s: approving one request let the other through", bound)
		}
	case <-time.After(5 * time.Second):
		t.Error("the unapproved request never finished")
	}
}

func TestAcceptance_ApprovalPageServedToSignedInPeople(t *testing.T) {
	const claim = "README: \"The same six-digit code appears on the approval page (`/app`)\""
	te := setupTeam(t, false)
	resp, err := noRedirect.Get(te.origin + "/app")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 || !strings.HasPrefix(resp.Header.Get("Location"), "/auth/login") {
		t.Errorf("%s: /app without a login: %d -> %q", claim, resp.StatusCode, resp.Header.Get("Location"))
	}
	alice := te.login(t, "alice@corp.test", "infra")
	req, _ := http.NewRequest("GET", te.origin+"/app", nil)
	req.AddCookie(&http.Cookie{Name: "kvh", Value: alice})
	resp, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), "/static/app.js") {
		t.Fatalf("%s: /app for a signed-in person: %d", claim, resp.StatusCode)
	}
	resp, _ = http.Get(te.origin + "/static/app.js")
	js, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(js), "p.code") || !strings.Contains(string(js), "body_sha256") {
		t.Errorf("%s: the page script does not show the code and the body hash", claim)
	}
}

// ---------- "A new key needs someone else" ----------

func TestAcceptance_NewKeyNeedsSomeoneElse(t *testing.T) {
	const claim = "README: \"Registering a key does not activate it: an approver must vouch for it with their own key, or the operator with `kvault approve`. A stolen login cannot bind an attacker's key to an account.\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/med", "medium")
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "sales", "approvers")
	dave := te.login(t, "dave@corp.test", "sales", "approvers")
	bobKey := newSoftKey()

	// Whoever holds alice's login (alice, or a thief) registers a key.
	stolen := alice
	thiefKey := newSoftKey()
	_, ch := te.call(t, stolen, "POST", "/v1/passkeys/challenge", map[string]string{})
	code, out := te.call(t, stolen, "POST", "/v1/passkeys", thiefKey.register(te.origin, te.rpID, ch["challenge"].(string)))
	if code != 202 {
		t.Fatalf("register: %d %v", code, out)
	}
	id := out["id"].(string)
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Fatalf("%s: the key is active straight after registration", claim)
	}
	if c, _ := te.call(t, stolen, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/med"}}); c != 403 {
		t.Errorf("%s: a key nobody vouched for was enough for a medium-tier session: %d", claim, c)
	}
	// The registration is announced, with the code the approver will see.
	h := accHook(te, func(h map[string]any) bool { return h["kind"] == "enroll" })
	if h == nil || h["code"] != out["code"] {
		t.Errorf("%s: no enrolment notification carrying the same code as the registrant was shown (%v vs %v)", claim, h, out["code"])
	}
	// An approver who has no active key of their own cannot vouch.
	if c, _ := te.touch(t, dave, newSoftKey(), id); c == 200 {
		t.Errorf("%s: an approver without a key of their own vouched", claim)
	}
	// Nor can the registrant, with the very key being registered.
	if c, _ := te.touch(t, stolen, thiefKey, id); c == 200 {
		t.Errorf("%s: the registrant vouched for their own key", claim)
	}
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Fatalf("%s: the key became active without a valid voucher", claim)
	}

	// The operator's path: the admin socket behind `kvault approve`.
	as := httptest.NewServer(adminHandler(te.core.Approvals, te.store))
	defer as.Close()
	post := func(id, action string) int {
		resp, err := http.Post(as.URL+"/decide?id="+id+"&action="+action, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	_, ch = te.call(t, bob, "POST", "/v1/passkeys/challenge", map[string]string{})
	_, bout := te.call(t, bob, "POST", "/v1/passkeys", bobKey.register(te.origin, te.rpID, ch["challenge"].(string)))
	if c := post(bout["id"].(string), "approve"); c != 200 {
		t.Fatalf("%s: `kvault approve` for a pending key answered %d", claim, c)
	}
	if _, me := te.call(t, bob, "GET", "/v1/me", nil); me["has_key"] != true {
		t.Fatalf("%s: the operator vouched and the key is still inactive", claim)
	}
	// An approver vouching with their own key: the operator can also say no.
	if c := post(id, "deny"); c != 200 {
		t.Fatalf("`kvault deny` for a pending key: %d", c)
	}
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Errorf("%s: a denied key is active", claim)
	}
	if c, _ := te.touch(t, bob, bobKey, id); c == 200 {
		t.Errorf("%s: a denied enrolment could still be vouched for", claim)
	}
	// After the denial alice registers her real key and bob vouches.
	aliceKey := newSoftKey()
	_, ch = te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
	_, out = te.call(t, alice, "POST", "/v1/passkeys", aliceKey.register(te.origin, te.rpID, ch["challenge"].(string)))
	if c, o := te.touch(t, bob, bobKey, out["id"].(string)); c != 200 || o["done"] != true {
		t.Fatalf("%s: an approver vouching with his own key: %d %v", claim, c, o)
	}
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != true {
		t.Errorf("%s: vouched for, still inactive", claim)
	}
	if !strings.Contains(te.audit.String(), `"mode":"enroll"`) {
		t.Error("enrolment is not in the audit log")
	}
	// With an identity provider configured the operator's terminal vouches for
	// keys only: it cannot approve an agent's request.
	accSecret(t, te, "infra/hi", "high")
	c, o := accSession(t, te, alice, aliceKey, sessionRequest{Allow: []string{"infra/hi"}})
	agent := accToken(t, c, o)
	sent := accAsync(te, agent, "GET", "/x", "", "infra/hi")
	rid := te.waitPending(t, alice, "request")["id"].(string)
	if c := post(rid, "approve"); c == 200 {
		t.Errorf("README tier table (high: approved with a touch): `kvault approve` on the host approved an agent request in team mode")
	}
	te.call(t, alice, "POST", "/v1/pending/"+rid+"/decide", map[string]any{"approve": false})
	<-sent
}

func TestAcceptance_OneKeyPerPersonAndPasskeyRm(t *testing.T) {
	const claim = "README: \"One key per person; `kvault passkey rm` to replace.\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/med", "medium")
	alice := te.login(t, "alice@corp.test", "infra")
	oldKey, newKey := newSoftKey(), newSoftKey()
	te.enroll(t, alice, oldKey)
	if c, _ := te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{}); c != 409 {
		t.Errorf("%s: a second registration could be started: %d", claim, c)
	}
	ls, err := accStdout(t, func() error { return runPasskey(accDir(te), []string{"ls"}) })
	if err != nil || !strings.Contains(ls, "alice@corp.test") {
		t.Errorf("`kvault passkey ls` does not list the key: %q %v", ls, err)
	}
	// A second pending registration cannot overwrite an active key either:
	// two registrations started before the first was vouched for.
	bob := te.login(t, "bob@corp.test", "infra")
	k1, k2 := newSoftKey(), newSoftKey()
	_, ch := te.call(t, bob, "POST", "/v1/passkeys/challenge", map[string]string{})
	_, o1 := te.call(t, bob, "POST", "/v1/passkeys", k1.register(te.origin, te.rpID, ch["challenge"].(string)))
	_, ch = te.call(t, bob, "POST", "/v1/passkeys/challenge", map[string]string{})
	// One enrolment per person may wait at a time: the second is turned away.
	c2, o2 := te.call(t, bob, "POST", "/v1/passkeys", k2.register(te.origin, te.rpID, ch["challenge"].(string)))
	if c2 == 202 || o2["id"] != nil {
		t.Errorf("%s: a second registration was queued behind the first: %d %v", claim, c2, o2)
	}
	if err := te.core.Approvals.Decide(o1["id"].(string), true); err != nil {
		t.Fatal(err)
	}
	if pk := te.store.Passkey("bob@corp.test"); pk == nil || string(pk.ID) != string(k1.id) {
		t.Errorf("%s: bob's key is not the first one vouched for", claim)
	}

	// Replace: the operator removes the key (case-insensitively), the person enrols again.
	if err := runPasskey(accDir(te), []string{"rm", "Alice@Corp.Test"}); err != nil {
		t.Fatalf("%s: kvault passkey rm: %v", claim, err)
	}
	if err := runPasskey(accDir(te), []string{"rm", "alice@corp.test"}); err == nil {
		t.Errorf("%s: removing a key that is not there reported success", claim)
	}
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Fatalf("%s: the key is still active after passkey rm", claim)
	}
	if c, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/med"}}); c != 403 {
		t.Errorf("%s: after the key was removed a medium-tier session was still offered for a touch or issued: %d", claim, c)
	}
	_, ch = te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
	code, out := te.call(t, alice, "POST", "/v1/passkeys", newKey.register(te.origin, te.rpID, ch["challenge"].(string)))
	if code != 202 {
		t.Fatalf("%s: re-enrolment after rm: %d %v", claim, code, out)
	}
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Errorf("%s: the replacement key is active without anyone vouching", claim)
	}
	if err := te.core.Approvals.Decide(out["id"].(string), true); err != nil {
		t.Fatal(err)
	}
	// The removed key no longer signs for her; the new one does.
	type res struct {
		code int
		out  map[string]any
	}
	minted := make(chan res, 1)
	go func() {
		c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/med"}})
		minted <- res{c, o}
	}()
	item := te.waitPending(t, alice, "authorize")
	if c, _ := te.touch(t, alice, oldKey, item["id"].(string)); c == 200 {
		t.Errorf("%s: the removed key still approves", claim)
	}
	if c, o := te.touch(t, alice, newKey, item["id"].(string)); c != 200 {
		t.Fatalf("%s: the replacement key: %d %v", claim, c, o)
	}
	if r := <-minted; r.code != 201 {
		t.Errorf("%s: session after replacing the key: %d %v", claim, r.code, r.out)
	}
	if err := runPasskey(accDir(te), []string{"rm"}); err == nil {
		t.Error("`kvault passkey rm` without an e-mail was accepted")
	}
	if err := runPasskey(accDir(te), []string{"bogus"}); err == nil {
		t.Error("`kvault passkey bogus` was accepted")
	}
}

// ---------- kvault login / kvault run ----------

func TestAcceptance_RunGivesCommandItsOwnSessionToken(t *testing.T) {
	const claim = "README: \"kvault run --allow infra/deploy -- ./deploy.sh      # session token for this command only\""
	te := setupTeam(t, false)
	s := static("infra/deploy", "deploy-credential-0123456789", te.host)
	s.Header = "Authorization"
	mustSet(t, te.store, s)
	accSecret(t, te, "infra/other", "")
	alice := te.login(t, "alice@corp.test", "infra")
	home := t.TempDir()
	state, _ := json.Marshal(clientState{Server: te.origin, Token: alice, Email: "alice@corp.test"})
	if err := os.WriteFile(clientFile(home), state, 0o600); err != nil {
		t.Fatal(err)
	}
	out, gate := filepath.Join(home, "seen-by-command"), filepath.Join(home, "go-on")
	script := fmt.Sprintf(`printf '%%s\n%%s\n%%s\n' "$KVAULT_TOKEN" "$HTTPS_PROXY" "$SSL_CERT_FILE" > %q; i=0; while [ ! -e %q ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done`, out+".tmp", gate)
	script += fmt.Sprintf("; mv %q %q 2>/dev/null; true", out+".tmp", out+".done")
	done := make(chan error, 1)
	go func() {
		done <- runChild(home, []string{"--allow", "infra/deploy", "--label", "deploy", "--", "sh", "-c", script})
	}()
	var lines []string
	for i := 0; i < 400; i++ {
		b, _ := os.ReadFile(out + ".tmp")
		if lines = strings.Split(strings.TrimSpace(string(b)), "\n"); len(lines) == 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(lines) != 3 || !strings.HasPrefix(lines[0], tokenPrefix) {
		os.WriteFile(gate, nil, 0o600)
		t.Fatalf("%s: the command did not receive a session token: %q (run: %v)", claim, lines, <-done)
	}
	tok := lines[0]
	if tok == alice || strings.Contains(lines[1], alice) {
		t.Errorf("%s: the command was handed the person's login token", claim)
	}
	if !strings.Contains(lines[1], tok) || !strings.Contains(lines[1], strings.TrimPrefix(te.origin, "http://")) {
		t.Errorf("%s: HTTPS_PROXY does not point at kvault with the session token: %q", claim, lines[1])
	}
	if pem, _ := os.ReadFile(lines[2]); !strings.Contains(string(pem), "BEGIN CERTIFICATE") {
		t.Errorf("%s: SSL_CERT_FILE does not hold a certificate", claim)
	}
	if !te.reaches(tok) {
		t.Errorf("%s: the token did not work while the command was running", claim)
	}
	if code, _ := accUse(te, tok, "infra/other", 2*time.Second); code == 200 {
		t.Errorf("%s: the token reaches a secret outside --allow", claim)
	}
	os.WriteFile(gate, nil, 0o600)
	if err := <-done; err != nil {
		t.Fatalf("kvault run: %v", err)
	}
	if te.reaches(tok) {
		t.Errorf("%s: the session token still works after the command ended", claim)
	}
	if b, _ := os.ReadFile(clientFile(home)); strings.Contains(string(b), tok) {
		t.Errorf("%s: the session token was written to the client state", claim)
	}
	if !strings.Contains(te.audit.String(), `user:alice@corp.test/deploy`) {
		t.Errorf("%s: the run is not attributed to the person in the audit log", claim)
	}
	// Not signed in, and a secret outside the grant.
	if err := runChild(t.TempDir(), []string{"--", "true"}); err == nil || !strings.Contains(err.Error(), "kvault login") {
		t.Errorf("kvault run without a login: %v", err)
	}
	ran := filepath.Join(home, "ran")
	if err := runChild(home, []string{"--allow", "finance/pay", "--", "touch", ran}); err == nil {
		t.Errorf("%s: kvault run for a secret outside the grant did not fail", claim)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Errorf("%s: the command ran although no session token could be issued", claim)
	}
}

// ---------- freeze ----------

func TestAcceptance_FreezeTakesEffectOnNextRequest(t *testing.T) {
	const claim = "README: \"kvault freeze user:alice@example.com        # or an agent name; takes effect on the next request\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/a", "")
	accSecret(t, te, "infra/hi", "high")
	alice := te.login(t, "alice@corp.test", "infra", "approvers")
	bob := te.login(t, "bob@corp.test", "infra")
	aliceKey, bobKey := newSoftKey(), newSoftKey()
	te.enroll(t, alice, aliceKey)
	te.enroll(t, bob, bobKey)
	c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}, Label: "one"})
	s1 := accToken(t, c, o)
	c, o = te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}, Label: "two"})
	s2 := accToken(t, c, o)
	c, o = te.call(t, bob, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}})
	bobAgent := accToken(t, c, o)
	c, o = accSession(t, te, bob, bobKey, sessionRequest{Allow: []string{"infra/hi"}})
	bobHi := accToken(t, c, o)
	bot := mustAgent(t, te.store, "bot", "", "infra/a")
	for _, tok := range []string{s1, s2, bobAgent, bot} {
		if code, _ := accUse(te, tok, "infra/a", 3*time.Second); code != 200 {
			t.Fatalf("before the freeze: %d", code)
		}
	}
	// A request of bob's that alice (an approver) could approve is waiting.
	sent := accAsync(te, bobHi, "GET", "/x", "", "infra/hi")
	rid := te.waitPending(t, alice, "request")["id"].(string)

	if _, err := accStdout(t, func() error { return runFreeze(accDir(te), []string{"freeze", "user:Alice@Corp.Test"}) }); err != nil {
		t.Fatal(err)
	}
	// No restart, no reload: the very next request is refused.
	for name, tok := range map[string]string{"session one": s1, "session two": s2} {
		if code, _ := accUse(te, tok, "infra/a", 2*time.Second); code == 200 {
			t.Errorf("%s: %s of the frozen person still works", claim, name)
		}
	}
	if c, _ := te.call(t, alice, "GET", "/v1/me", nil); c != 401 {
		t.Errorf("%s: the frozen person's login still answers /v1/me: %d", claim, c)
	}
	if c, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}}); c == 201 {
		t.Errorf("%s: the frozen person minted a new session", claim)
	}
	if c, _ := te.touch(t, alice, aliceKey, rid); c == 200 {
		t.Errorf("%s: a frozen approver approved a request", claim)
	}
	if tok, code := accLogin(t, te, map[string]any{"sub": "id-alice@corp.test", "email": "alice@corp.test", "department": "infra"}); tok != "" {
		t.Errorf("%s: the frozen person signed in again (status %d)", claim, code)
	}
	// Other people and agents are untouched.
	if code, _ := accUse(te, bobAgent, "infra/a", 3*time.Second); code != 200 {
		t.Errorf("%s: freezing alice stopped bob's agent: %d", claim, code)
	}
	if c, _ := te.touch(t, bob, bobKey, rid); c != 200 {
		t.Errorf("bob approving his own agent's request: %d", c)
	}
	if got := <-sent; got != 200 {
		t.Errorf("bob's approved request: %d", got)
	}
	show, _ := accStdout(t, func() error { return runSettings(accDir(te), []string{"show"}) })
	if !strings.Contains(strings.ToLower(show), "frozen: user:alice@corp.test") {
		t.Errorf("`kvault settings show` does not list the frozen person:\n%s", show)
	}

	// An agent name.
	if _, err := accStdout(t, func() error { return runFreeze(accDir(te), []string{"freeze", "bot"}) }); err != nil {
		t.Fatal(err)
	}
	if code, _ := accUse(te, bot, "infra/a", 2*time.Second); code == 200 {
		t.Errorf("%s: a frozen agent still works", claim)
	}
	// Unfreezing restores what was there: same tokens, nothing re-issued.
	for _, n := range []string{"user:alice@corp.test", "bot"} {
		if _, err := accStdout(t, func() error { return runFreeze(accDir(te), []string{"unfreeze", n}) }); err != nil {
			t.Fatal(err)
		}
	}
	for name, tok := range map[string]string{"session": s1, "agent": bot} {
		if code, _ := accUse(te, tok, "infra/a", 3*time.Second); code != 200 {
			t.Errorf("%s: after unfreeze the %s is still refused: %d", claim, name, code)
		}
	}
	if c, _ := te.call(t, alice, "GET", "/v1/me", nil); c != 200 {
		t.Errorf("%s: after unfreeze the person's login is still refused: %d", claim, c)
	}
	if f := accFrozen(te); f != "" {
		t.Errorf("after unfreezing both, the frozen list is %q", f)
	}
	// Usage errors.
	for _, bad := range [][]string{{"freeze"}, {"freeze", "a", "b"}} {
		if err := runFreeze(accDir(te), bad); err == nil {
			t.Errorf("kvault %s was accepted", strings.Join(bad, " "))
		}
	}
}

// Recorded for the report: how `kvault freeze` treats names it cannot act on.
func TestAcceptance_Observation_FreezeNameIsNotChecked(t *testing.T) {
	te := setupTeam(t, false)
	accSecret(t, te, "infra/a", "")
	alice := te.login(t, "alice@corp.test", "infra")
	c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}})
	agent := accToken(t, c, o)
	out, err := accStdout(t, func() error { return runFreeze(accDir(te), []string{"freeze", "alice@corp.test"}) }) // forgot "user:"
	code, _ := accUse(te, agent, "infra/a", 3*time.Second)
	t.Logf("OBSERVATION: `kvault freeze alice@corp.test` (without the user: prefix) prints %q, err=%v; her agent then gets status %d (200 = nothing was frozen and nothing warned the operator)", strings.TrimSpace(out), err, code)
	out, err = accStdout(t, func() error { return runFreeze(accDir(te), []string{"freeze", ""}) })
	t.Logf("OBSERVATION: `kvault freeze ''` prints %q, err=%v", strings.TrimSpace(out), err)
}

// ---------- unattended jobs ----------

func accJWT(te *teamEnv, mod func(map[string]any)) string {
	c := map[string]any{"iss": te.idp.srv.URL, "aud": "kvault", "sub": "system:serviceaccount:ci:deployer", "exp": time.Now().Add(10 * time.Minute).Unix()}
	if mod != nil {
		mod(c)
	}
	return te.idp.sign(c)
}

func TestAcceptance_WorkloadConfiguredFromCLIWithSource(t *testing.T) {
	const claim = "README: \"kvault settings workload deploy --issuer https://k8s.example.com --audience kvault --match sub=system:serviceaccount:ci:deployer --allow infra/deploy-key --source 10.42.0.0/16\" and \"POST /v1/workload/session  Authorization: Bearer <platform token>  {\\\"workload\\\":\\\"deploy\\\"}\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/deploy-key", "")
	accSecret(t, te, "infra/other", "")
	body := map[string]string{"workload": "deploy"}
	wl := func(source string) {
		accSettings(t, te, "workload", "deploy", "--issuer", te.idp.srv.URL, "--audience", "kvault",
			"--match", "sub=system:serviceaccount:ci:deployer", "--allow", "infra/deploy-key", "--source", source)
	}
	// The README's source: the test client is on loopback, so it is outside.
	wl("10.42.0.0/16")
	if c, o := te.call(t, accJWT(te, nil), "POST", "/v1/workload/session", body); c == 201 {
		t.Fatalf("%s: a job outside --source 10.42.0.0/16 was given a session: %v", claim, o)
	}
	wl("127.0.0.0/8,::1")
	c, o := te.call(t, accJWT(te, nil), "POST", "/v1/workload/session", body)
	job := accToken(t, c, o)
	if code, got := accUse(te, job, "infra/deploy-key", 3*time.Second); code != 200 || got != accValue("infra/deploy-key") {
		t.Errorf("%s: the job's request: status %d upstream %q", claim, code, got)
	}
	if code, _ := accUse(te, job, "infra/other", 2*time.Second); code == 200 {
		t.Errorf("%s: the job used a secret outside --allow", claim)
	}
	if exp, _ := time.Parse(time.RFC3339, o["expires_at"].(string)); time.Until(exp) > 10*time.Minute+5*time.Second {
		t.Errorf("%s: the session outlives the platform token: %s", claim, time.Until(exp))
	}
	// --match is exact: another service account, or a prefix of it, is refused.
	for name, tok := range map[string]string{
		"another subject":   accJWT(te, func(c map[string]any) { c["sub"] = "system:serviceaccount:ci:deployer-evil" }),
		"no subject":        accJWT(te, func(c map[string]any) { delete(c, "sub") }),
		"audience list w/o": accJWT(te, func(c map[string]any) { c["aud"] = []string{"other"} }),
	} {
		if c, _ := te.call(t, tok, "POST", "/v1/workload/session", body); c == 201 {
			t.Errorf("%s: a token with %s was accepted", claim, name)
		}
	}
	// The session it got is itself tied to the workload's addresses and is not a person.
	if c, _ := te.call(t, job, "POST", "/v1/sessions", sessionRequest{}); c == 201 {
		t.Errorf("%s: a workload session minted further sessions", claim)
	}
	if c, _ := te.call(t, job, "GET", "/v1/me", nil); c == 200 {
		t.Errorf("%s: a workload session was treated as a person", claim)
	}
	te.core.sessMu.Lock()
	var bound []string
	for _, s := range te.core.sessions {
		if strings.HasPrefix(s.agent.Name, "workload:deploy/") {
			bound = s.agent.Sources
		}
	}
	te.core.sessMu.Unlock()
	if len(bound) != 2 {
		t.Errorf("%s: the session is not bound to the workload's source addresses: %v", claim, bound)
	}
	// --rm
	accSettings(t, te, "workload", "deploy", "--rm")
	if c, _ := te.call(t, accJWT(te, nil), "POST", "/v1/workload/session", body); c == 201 {
		t.Errorf("%s: a removed workload still mints sessions", claim)
	}
	if code, _ := accUse(te, job, "infra/deploy-key", 2*time.Second); code == 200 {
		t.Logf("OBSERVATION: after `kvault settings workload deploy --rm` a session minted earlier keeps working until it expires (default 15 minutes)")
	}
}

func TestAcceptance_WindowForWorkloadUsesAndExpiry(t *testing.T) {
	const claim = "README: \"For a `high` secret, an approver can approve in advance: `POST /v1/windows {\\\"agent\\\":\\\"workload:deploy\\\",\\\"secrets\\\":[\\\"infra/deploy-key\\\"],\\\"minutes\\\":30,\\\"uses\\\":5}`, confirmed with a touch. `critical` secrets cannot be pre-approved.\""
	te := setupTeam(t, false)
	accSecret(t, te, "infra/deploy-key", "high")
	accSecret(t, te, "infra/second", "high")
	te.store.UpdateSettings(func(st *Settings) error {
		st.Workloads = map[string]*Workload{}
		for _, n := range []string{"deploy", "other"} {
			st.Workloads[n] = &Workload{Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/*"}, Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"}}
		}
		return nil
	})
	mint := func(workload, label string) string {
		c, o := te.call(t, accJWT(te, nil), "POST", "/v1/workload/session", map[string]string{"workload": workload, "label": label})
		return accToken(t, c, o)
	}
	job, job2, stranger := mint("deploy", "run-1"), mint("deploy", "run-2"), mint("other", "run-1")
	bob := te.login(t, "bob@corp.test", "ops", "approvers")
	dave := te.login(t, "dave@corp.test", "ops", "approvers") // approver, no key
	bobKey := newSoftKey()
	te.enroll(t, bob, bobKey)
	const held = 500 * time.Millisecond

	// Without a window the job is held: nobody is there to touch a key.
	if code, _ := accUse(te, job, "infra/deploy-key", held); code == 200 {
		t.Fatalf("%s: a high-tier request from a job went through with no approval at all", claim)
	}
	accQuiet(t, te)
	// The README's request, with fewer uses so the limit can be reached.
	open := map[string]any{"agent": "workload:deploy", "secrets": []string{"infra/deploy-key"}, "minutes": 30, "uses": 3}
	// An approver with no key can ask but can never confirm.
	if c, o := te.call(t, dave, "POST", "/v1/windows", open); c == 202 {
		if c, _ := te.touch(t, dave, newSoftKey(), o["id"].(string)); c == 200 {
			t.Errorf("%s: an approver without a registered key opened a window", claim)
		}
		// Another approver cannot confirm a window he did not ask for.
		if c, _ := te.touch(t, bob, bobKey, o["id"].(string)); c == 200 {
			t.Errorf("%s: one approver's touch confirmed a window requested under another's name", claim)
		}
	}
	for name, bad := range map[string]map[string]any{
		"minutes 0":        {"agent": "workload:deploy", "secrets": []string{"infra/deploy-key"}, "minutes": 0, "uses": 1},
		"minutes 100000":   {"agent": "workload:deploy", "secrets": []string{"infra/deploy-key"}, "minutes": 100000, "uses": 1},
		"uses 0":           {"agent": "workload:deploy", "secrets": []string{"infra/deploy-key"}, "minutes": 30, "uses": 0},
		"no secrets":       {"agent": "workload:deploy", "secrets": []string{}, "minutes": 30, "uses": 1},
		"every secret":     {"agent": "workload:deploy", "secrets": []string{"*"}, "minutes": 30, "uses": 1},
		"no agent":         {"secrets": []string{"infra/deploy-key"}, "minutes": 30, "uses": 1},
		"negative minutes": {"agent": "workload:deploy", "secrets": []string{"infra/deploy-key"}, "minutes": -5, "uses": 1},
	} {
		if c, _ := te.call(t, bob, "POST", "/v1/windows", bad); c == 202 {
			t.Errorf("%s: a window with %s was accepted", claim, name)
		}
	}
	code, out := te.call(t, bob, "POST", "/v1/windows", open)
	if code != 202 {
		t.Fatalf("%s: opening the window: %d %v", claim, code, out)
	}
	if code, _ := accUse(te, job, "infra/deploy-key", held); code == 200 {
		t.Fatalf("%s: the window worked before the touch", claim)
	}
	accQuiet2 := func() { // the window item itself is parked; wait for requests only
		for i := 0; i < 300; i++ {
			n := 0
			for _, p := range te.core.Approvals.List() {
				if p.Kind == "request" {
					n++
				}
			}
			if n == 0 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	accQuiet2()
	if c, o := te.touch(t, bob, bobKey, out["id"].(string)); c != 200 || o["done"] != true {
		t.Fatalf("%s: confirming with a touch: %d %v", claim, c, o)
	}
	// Covered: this workload (any of its runs), this secret.
	if code, got := accUse(te, job, "infra/deploy-key", 3*time.Second); code != 200 || got != accValue("infra/deploy-key") {
		t.Fatalf("%s: use 1 of 3: status %d upstream %q", claim, code, got)
	}
	// Not covered: another workload, another secret. Neither uses the window up.
	if code, _ := accUse(te, stranger, "infra/deploy-key", held); code == 200 {
		t.Errorf("%s: another workload rode on the window", claim)
	}
	if code, _ := accUse(te, job, "infra/second", held); code == 200 {
		t.Errorf("%s: a secret the window does not name went through", claim)
	}
	accQuiet2()
	if code, _ := accUse(te, job2, "infra/deploy-key", 3*time.Second); code != 200 {
		t.Errorf("%s: use 2 of 3 (another run of the same workload): %d", claim, code)
	}
	if code, _ := accUse(te, job, "infra/deploy-key", 3*time.Second); code != 200 {
		t.Errorf("%s: use 3 of 3: %d", claim, code)
	}
	if code, _ := accUse(te, job, "infra/deploy-key", held); code == 200 {
		t.Errorf("%s: a fourth request went through a window of 3 uses", claim)
	}
	accQuiet2()
	if a := te.audit.String(); !strings.Contains(a, "pre-approved by bob@corp.test") {
		t.Errorf("%s: the audit log does not say who pre-approved", claim)
	}

	// Expiry: a fresh window whose time has run out.
	code, out = te.call(t, bob, "POST", "/v1/windows", open)
	if c, o := te.touch(t, bob, bobKey, out["id"].(string)); code != 202 || c != 200 {
		t.Fatalf("second window: %d %d %v", code, c, o)
	}
	if code, _ := accUse(te, job, "infra/deploy-key", 3*time.Second); code != 200 {
		t.Fatalf("%s: the second window does not work: %d", claim, code)
	}
	te.core.winMu.Lock()
	for _, w := range te.core.windows {
		if d := time.Until(w.until); d > 30*time.Minute+time.Second || d < 29*time.Minute {
			t.Errorf("%s: a 30-minute window ends in %s", claim, d.Round(time.Second))
		}
		w.until = time.Now().Add(-time.Second) // thirty minutes later
	}
	te.core.winMu.Unlock()
	if code, _ := accUse(te, job, "infra/deploy-key", held); code == 200 {
		t.Errorf("%s: an expired window (2 uses left) still let a request through", claim)
	}
	accQuiet2()

	// Critical: refused when asked for by name, and a prefix window opened
	// before the secret became critical does not cover it either.
	// Windows name their secrets exactly; a prefix is refused outright.
	if code, _ = te.call(t, bob, "POST", "/v1/windows", map[string]any{"agent": "workload:deploy", "secrets": []string{"infra/*"}, "minutes": 30, "uses": 5}); code == 202 {
		t.Errorf("%s: a window over a prefix of secrets was accepted", claim)
	}
	accSecret(t, te, "infra/second", "critical")
	if c, _ := te.call(t, bob, "POST", "/v1/windows", map[string]any{"agent": "workload:deploy", "secrets": []string{"infra/second"}, "minutes": 30, "uses": 1}); c == 202 {
		t.Errorf("%s: a window naming a critical secret was accepted", claim)
	}
	if c, _ := te.call(t, bob, "POST", "/v1/windows", map[string]any{"agent": "workload:deploy", "secrets": []string{"infra/*"}, "minutes": 30, "uses": 1}); c == 202 {
		t.Errorf("%s: a prefix window that covers a critical secret was accepted", claim)
	}
	if code, _ := accUse(te, job, "infra/second", held); code == 200 {
		t.Errorf("%s: a critical secret was used on a window opened before it became critical", claim)
	}
}

// ---------- "When something looks wrong" ----------

func TestAcceptance_DecoyFreezesCallerAndOwnerAndAlerts(t *testing.T) {
	const claim = `README: "Using a decoy freezes the caller and its owner and raises an alert."`
	te := setupTeam(t, false)
	accSecret(t, te, "infra/a", "")
	trap := static("infra/old-root", "decoy-value-nobody-should-use", te.host)
	trap.Decoy = true
	mustSet(t, te.store, trap)
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "infra")
	mk := func(tok, label string, allow ...string) string {
		c, o := te.call(t, tok, "POST", "/v1/sessions", sessionRequest{Allow: allow, Label: label})
		return accToken(t, c, o)
	}
	curious, innocent, narrow := mk(alice, "curious"), mk(alice, "innocent"), mk(alice, "narrow", "infra/a")
	bobAgent := mk(bob, "b")
	bot := mustAgent(t, te.store, "bot", "", "infra/*")
	other := mustAgent(t, te.store, "other-bot", "", "infra/*")
	for len(te.hooks) > 0 {
		<-te.hooks
	}

	// An agent that was never given the decoy cannot reach it, and (recorded
	// for the report) is not frozen for naming it.
	code, _ := accUse(te, narrow, "infra/old-root", 2*time.Second)
	if code == 200 {
		t.Fatalf("%s: a decoy outside the agent's grant was injected", claim)
	}
	if f := accFrozen(te); f == "" {
		t.Logf("OBSERVATION: an agent that names a decoy it was not delegated gets status %d and is not frozen; the trap only springs for callers whose grant covers the decoy", code)
	} else {
		t.Fatalf("unexpected freeze before the decoy was used: %s", f)
	}

	if code, got := accUse(te, curious, "infra/old-root", 2*time.Second); code != 403 || got != "" {
		t.Errorf("%s: decoy use answered %d (upstream %q)", claim, code, got)
	}
	te.noUpstreamCall(t, "a request using a decoy")
	if f := accFrozen(te); !strings.Contains(f, "user:alice@corp.test") {
		t.Errorf("%s: the owner is not on the frozen list: %q", claim, f)
	}
	for name, tok := range map[string]string{"the caller": curious, "the owner's other session": innocent, "the owner's narrow session": narrow} {
		if code, _ := accUse(te, tok, "infra/a", 2*time.Second); code == 200 {
			t.Errorf("%s: %s still works", claim, name)
		}
	}
	if c, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/a"}}); c == 201 {
		t.Errorf("%s: the owner minted a fresh agent after the decoy was used", claim)
	}
	h := accHook(te, func(h map[string]any) bool { return h["event"] == "decoy" })
	if h == nil || !strings.Contains(fmt.Sprint(h["text"]), "infra/old-root") || !strings.Contains(fmt.Sprint(h["text"]), "alice@corp.test") {
		t.Errorf("%s: no alert naming the decoy and the caller: %v", claim, h)
	}
	if a := te.audit.String(); !strings.Contains(a, "decoy secret used: infra/old-root") {
		t.Errorf("%s: the decoy use is not in the audit log", claim)
	}
	if code, _ := accUse(te, bobAgent, "infra/a", 3*time.Second); code != 200 {
		t.Errorf("%s: someone else's agent was frozen too: %d", claim, code)
	}
	// A stored agent with no owner: only that agent.
	if code, _ := accUse(te, bot, "infra/old-root", 2*time.Second); code != 403 {
		t.Errorf("%s: decoy use by a stored agent answered %d", claim, code)
	}
	if code, _ := accUse(te, bot, "infra/a", 2*time.Second); code == 200 {
		t.Errorf("%s: the stored agent still works", claim)
	}
	if code, _ := accUse(te, other, "infra/a", 3*time.Second); code != 200 {
		t.Errorf("%s: an unrelated agent was frozen: %d", claim, code)
	}
	// It is the operator who lifts it.
	if _, err := accStdout(t, func() error { return runFreeze(accDir(te), []string{"unfreeze", "user:alice@corp.test"}) }); err != nil {
		t.Fatal(err)
	}
	if code, _ := accUse(te, innocent, "infra/a", 3*time.Second); code != 200 {
		t.Errorf("after `kvault unfreeze user:alice@corp.test` her session is still refused: %d", code)
	}
}

func TestAcceptance_AnomalyThresholdsFromCLI(t *testing.T) {
	const claim = `README: "The anomaly thresholds freeze an identity that is refused too often or reaches for too many different secrets within ten minutes." (kvault settings anomaly --denials 50 --secrets 20)`
	te := setupTeam(t, false)
	for i := 0; i < 5; i++ {
		accSecret(t, te, fmt.Sprintf("infra/s%d", i), "")
	}
	accSettings(t, te, "anomaly", "--denials", "4", "--secrets", "3")
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "infra")
	mk := func(tok, label string) string {
		c, o := te.call(t, tok, "POST", "/v1/sessions", sessionRequest{Label: label})
		return accToken(t, c, o)
	}
	a1, a2, b1 := mk(alice, "one"), mk(alice, "two"), mk(bob, "b")
	for len(te.hooks) > 0 {
		<-te.hooks
	}
	// The same secret many times is not a sweep.
	for i := 0; i < 6; i++ {
		if code, _ := accUse(te, a1, "infra/s0", 3*time.Second); code != 200 {
			t.Fatalf("%s: repeat use %d of one secret: %d", claim, i, code)
		}
	}
	// Three different secrets is the limit, spread over two of her sessions.
	if code, _ := accUse(te, a2, "infra/s1", 3*time.Second); code != 200 {
		t.Fatalf("second secret: %d", code)
	}
	if code, _ := accUse(te, a1, "infra/s2", 3*time.Second); code != 200 {
		t.Fatalf("%s: the third different secret (the threshold is 3) was refused: %d", claim, code)
	}
	if f := accFrozen(te); f != "" {
		t.Fatalf("%s: frozen at the threshold, not above it: %s", claim, f)
	}
	accUse(te, a2, "infra/s3", 3*time.Second) // the fourth
	if f := accFrozen(te); !strings.Contains(f, "user:alice@corp.test") {
		t.Fatalf("%s: four different secrets with --secrets 3 did not freeze the identity; frozen list: %q", claim, f)
	}
	for name, tok := range map[string]string{"session one": a1, "session two": a2} {
		if code, _ := accUse(te, tok, "infra/s0", 2*time.Second); code == 200 {
			t.Errorf("%s: %s still works after the automatic freeze", claim, name)
		}
	}
	h := accHook(te, func(h map[string]any) bool { return h["event"] == "anomaly" })
	if h == nil || !strings.Contains(fmt.Sprint(h["text"]), "user:alice@corp.test") {
		t.Errorf("%s: no alert for the automatic freeze: %v", claim, h)
	}
	if !strings.Contains(te.audit.String(), `"decision":"freeze"`) {
		t.Errorf("%s: the freeze is not in the audit log", claim)
	}
	// Refused too often: bob's agent probes for secrets it was never given.
	for i := 0; i < 4; i++ {
		accUse(te, b1, "finance/pay", 2*time.Second)
	}
	if f := accFrozen(te); strings.Contains(f, "bob") {
		t.Fatalf("%s: frozen at four refusals with --denials 4: %s", claim, f)
	}
	if code, _ := accUse(te, b1, "infra/s0", 3*time.Second); code != 200 {
		t.Fatalf("bob at the threshold: %d", code)
	}
	accUse(te, b1, "finance/pay", 2*time.Second)
	if f := accFrozen(te); !strings.Contains(f, "user:bob@corp.test") {
		t.Errorf("%s: five refusals with --denials 4 did not freeze the identity; frozen list: %q", claim, f)
	}
	// Zero switches the checks off.
	accSettings(t, te, "anomaly", "--denials", "0", "--secrets", "0")
	te.store.Refresh()
	if st := te.store.Settings(); st.MaxDenials != 0 || st.MaxSecrets != 0 {
		t.Errorf("`kvault settings anomaly --denials 0 --secrets 0` left thresholds %d/%d", st.MaxDenials, st.MaxSecrets)
	}
}

func TestAcceptance_AuditForwardReceivesEveryLine(t *testing.T) {
	const claim = `README: "kvault serve --audit-forward https://siem.example.com/ingest"`
	// The collector side of the real forwarder (workload_test.go swaps in a buffer).
	got := make(chan string, 64)
	col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.Header.Get("Content-Type") + "|" + string(b)
	}))
	defer col.Close()
	te := setupTeam(t, false)
	te.core.Audit.Forward = newForwarder(col.URL)
	accSecret(t, te, "infra/a", "")
	bot := mustAgent(t, te.store, "bot", "", "infra/a")
	accUse(te, bot, "infra/a", 3*time.Second)
	accUse(te, bot, "infra/nope", 3*time.Second)
	var lines []string
	for len(lines) < 2 {
		select {
		case l := <-got:
			lines = append(lines, l)
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the collector received %d of 2 audit lines", claim, len(lines))
		}
	}
	local := strings.Split(strings.TrimSpace(te.audit.String()), "\n")
	for i, l := range lines {
		ct, body, _ := strings.Cut(l, "|")
		if ct != "application/x-ndjson" || strings.TrimSpace(body) != local[i] {
			t.Errorf("%s: forwarded line %d differs from the local log:\n got %s\nwant %s", claim, i, body, local[i])
		}
	}
}

// ---------- the settings commands ----------

func TestAcceptance_SettingsCommandsAndValidation(t *testing.T) {
	_, dir := newTestStore(t)
	run := func(args ...string) error { return runSettings(dir, args) }
	// The README's own lines, verbatim.
	for _, ok := range [][]string{
		{"origin", "https://kvault.example.com"},
		{"oidc", "--issuer", "https://sso.example.com", "--client-id", "kvault", "--claim", "department"},
		{"role", "approver", "--members", "sec-approvers"},
		{"grant", "department:infra", "--allow", "infra/*"},
		{"notify", "https://chat.example.com/hooks/kvault"},
		{"workload", "deploy", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--match", "sub=system:serviceaccount:ci:deployer", "--allow", "infra/deploy-key", "--source", "10.42.0.0/16"},
		{"anomaly", "--denials", "50", "--secrets", "20"},
	} {
		if err := run(ok...); err != nil {
			t.Errorf("README example `kvault settings %s` failed: %v", strings.Join(ok, " "), err)
		}
	}
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := st.Settings()
	wl := s.Workloads["deploy"]
	if s.Origin != "https://kvault.example.com" || s.OIDC == nil || s.OIDC.Issuer != "https://sso.example.com" || s.OIDC.ClientID != "kvault" ||
		fmt.Sprint(s.OIDC.ExtraClaims) != "[department]" || fmt.Sprint(s.Roles["approver"]) != "[sec-approvers]" ||
		fmt.Sprint(s.Grants["department:infra"]) != "[infra/*]" || fmt.Sprint(s.Notify) != "[https://chat.example.com/hooks/kvault]" ||
		s.MaxDenials != 50 || s.MaxSecrets != 20 || wl == nil {
		t.Fatalf("the README's settings were not stored as written: %+v", s)
	}
	if wl.Issuer != "https://k8s.example.com" || wl.Audience != "kvault" || wl.Match["sub"] != "system:serviceaccount:ci:deployer" ||
		fmt.Sprint(wl.Allow) != "[infra/deploy-key]" || fmt.Sprint(wl.Sources) != "[10.42.0.0/16]" {
		t.Errorf("the README's workload was not stored as written: %+v", wl)
	}
	// Bad input is refused and changes nothing.
	for _, bad := range [][]string{
		{},
		{"bogus"},
		{"origin"},
		{"origin", "http://kvault.example.com"},
		{"origin", "https://kvault.example.com/app"},
		{"origin", "kvault.example.com"},
		{"origin", "https://"},
		{"oidc", "--issuer", "http://sso.example.com", "--client-id", "kvault"},
		{"oidc", "--issuer", "https://sso.example.com"},
		{"oidc", "--client-id", "kvault"},
		{"oidc", "--issuer", "sso.example.com", "--client-id", "kvault"},
		{"role", "superuser", "--members", "x"},
		{"role", "--members", "x"},
		{"grant", "--allow", "infra/*"},
		{"grant"},
		{"notify", "http://chat.example.com/hook"},
		{"notify", "https://ok.example.com/a,ftp://bad.example.com/b"},
		{"workload", "nightly", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "infra/x"},
		{"workload", "nightly", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "infra/x", "--match", "sub=*"},
		{"workload", "nightly", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "infra/x", "--match", "sub"},
		{"workload", "nightly", "--issuer", "https://k8s.example.com", "--allow", "infra/x", "--match", "sub=a"},
		{"workload", "nightly", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--match", "sub=a"},
		{"workload", "nightly", "--issuer", "http://k8s.example.com", "--audience", "kvault", "--allow", "infra/x", "--match", "sub=a"},
		{"workload", "nightly", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "infra/x", "--match", "sub=a", "--source", "not-an-address"},
		{"workload", "nightly", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "infra/x", "--match", "sub=a", "--jwks", "http://k8s.example.com/keys"},
		{"workload", "bad/name", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "infra/x", "--match", "sub=a"},
		{"anomaly", "--denials", "many"},
	} {
		if err := run(bad...); err == nil {
			t.Errorf("`kvault settings %s` was accepted", strings.Join(bad, " "))
		}
	}
	st2, _ := OpenStore(dir)
	before, _ := json.Marshal(s)
	after, _ := json.Marshal(st2.Settings())
	if string(before) != string(after) {
		t.Errorf("refused commands changed the settings:\nbefore %s\nafter  %s", before, after)
	}
	// Recorded for the report: input that is accepted although it cannot mean anything.
	for _, odd := range [][]string{
		{"anomaly", "--denials", "-5", "--secrets", "-1"},
		{"workload", "long", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "infra/x", "--match", "sub=a", "--ttl", "5h"},
		{"grant", "department:infra", "--allow", "*"},
		{"role", "approver", "--members", "*"},
	} {
		if err := run(odd...); err == nil {
			t.Logf("OBSERVATION: `kvault settings %s` is accepted without a warning", strings.Join(odd, " "))
		}
	}
	// Removing things.
	for _, rm := range [][]string{{"role", "approver"}, {"grant", "department:infra"}, {"notify"}, {"workload", "deploy", "--rm"}, {"oidc", "--off"}} {
		if err := run(rm...); err != nil {
			t.Errorf("`kvault settings %s`: %v", strings.Join(rm, " "), err)
		}
	}
	st3, _ := OpenStore(dir)
	s = st3.Settings()
	if s.OIDC != nil || len(s.Roles["approver"]) != 0 || len(s.Grants["department:infra"]) != 0 || len(s.Notify) != 0 || s.Workloads["deploy"] != nil {
		t.Errorf("removal left settings behind: %+v", s)
	}
}

func TestAcceptance_SettingsShowDoesNotPrintClientSecret(t *testing.T) {
	_, dir := newTestStore(t)
	const secret = "oidc-client-secret-Zx81-do-not-print"
	r, w, _ := os.Pipe()
	w.WriteString(secret + "\n")
	w.Close()
	old := os.Stdin
	os.Stdin = r
	err := runSettings(dir, []string{"oidc", "--issuer", "https://sso.example.com", "--client-id", "kvault", "--client-secret-stdin"})
	os.Stdin = old
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{{"origin", "https://kvault.example.com"}, {"role", "approver", "--members", "sec-approvers,root@example.com"}, {"grant", "department:infra", "--allow", "infra/*,llm"},
		{"workload", "deploy", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--match", "sub=x", "--allow", "infra/deploy-key"}, {"anomaly", "--denials", "50", "--secrets", "20"}} {
		if err := runSettings(dir, a); err != nil {
			t.Fatal(err)
		}
	}
	out, err := accStdout(t, func() error { return runSettings(dir, []string{"show"}) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, secret) || strings.Contains(out, secret[:12]) {
		t.Errorf("`kvault settings show` prints the OIDC client secret:\n%s", out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	if strings.Contains(string(raw), secret) {
		t.Error("the OIDC client secret is stored in the clear in store.json")
	}
	st, _ := OpenStore(dir)
	o := st.Settings().OIDC
	if plain, err := st.openBlob("oidc-client-secret", o.SecretNonce, o.SecretCipher); err != nil || string(plain) != secret {
		t.Errorf("the stored client secret does not decrypt to what was typed: %q %v", plain, err)
	}
	for _, want := range []string{"https://kvault.example.com", "https://sso.example.com", "sec-approvers,root@example.com", "department:infra -> infra/*,llm", "secret=true"} {
		if !strings.Contains(out, want) {
			t.Errorf("`kvault settings show` does not show %q:\n%s", want, out)
		}
	}
	// Recorded for the report: what an admin cannot read back.
	for what, needle := range map[string]string{"workloads": "deploy", "anomaly thresholds": "50"} {
		if !strings.Contains(out, needle) {
			t.Logf("OBSERVATION: `kvault settings show` does not print the configured %s", what)
		}
	}
}

// The client secret reaches the identity provider's token endpoint and
// nowhere else.
func TestAcceptance_ConfidentialClientLogin(t *testing.T) {
	te := setupTeam(t, false)
	const secret = "oidc-client-secret-Zx81-do-not-print"
	seen := make(chan string, 4)
	inner := te.core.IdPClient.Transport
	te.core.IdPClient.Transport = accRoundTrip(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(b)))
			seen <- string(b)
		}
		return inner.RoundTrip(r)
	})
	rd, w, _ := os.Pipe()
	w.WriteString(secret + "\n")
	w.Close()
	old := os.Stdin
	os.Stdin = rd
	err := runSettings(accDir(te), []string{"oidc", "--issuer", te.idp.srv.URL, "--client-id", "kvault-client", "--claim", "department", "--client-secret-stdin"})
	os.Stdin = old
	if err != nil {
		t.Fatal(err)
	}
	tok, code := accLogin(t, te, map[string]any{"sub": "id-a", "email": "alice@corp.test", "department": "infra"})
	if tok == "" {
		t.Fatalf("login with a client secret configured: %d", code)
	}
	select {
	case form := <-seen:
		if v, _ := url.ParseQuery(form); v.Get("client_secret") != secret || v.Get("code_verifier") == "" {
			t.Errorf("the token request does not carry the configured client secret and a PKCE verifier")
		}
	default:
		t.Error("the token endpoint was never called")
	}
	if strings.Contains(te.audit.String(), secret) {
		t.Error("the client secret is in the audit log")
	}
}

type accRoundTrip func(*http.Request) (*http.Response, error)

func (f accRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
