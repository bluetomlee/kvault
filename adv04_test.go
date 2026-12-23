package main

// Adversarial round 4: authorization and session lifecycle.
//
// Each TestAdv04_* FAILS with a clear message when the attack SUCCEEDS; a
// passing test means the claim held. Run:
//
//	go test -race -count=1 -run TestAdv04 -v ./...

import (
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// 1. Pattern semantics: covers / matchAny differentials (pure, fast)
// ---------------------------------------------------------------------------

// The security invariant behind delegation: if a minter is allowed to
// delegate pattern p (covers(granted,p)), then every secret name p can reach
// (matchAny([p],name)) must also be reachable by the minter itself
// (matchAny(granted,name)). A violation means a session reaches a secret its
// minter cannot.
func TestAdv04_CoversProperty(t *testing.T) {
	segs := []string{"a", "b", "ab", "a/", "a/b", "a/bc", "abc", "x", ""}
	mk := func(rng *rand.Rand) string {
		s := segs[rng.Intn(len(segs))]
		if rng.Intn(2) == 0 {
			s += "*"
		}
		return s
	}
	names := []string{"a", "b", "ab", "abc", "a/b", "a/bc", "ab/c", "a/b/c", "x", "a/", ""}
	rng := rand.New(rand.NewSource(0x5eed))
	for i := 0; i < 400000; i++ {
		granted := []string{}
		for n := rng.Intn(3) + 1; n > 0; n-- {
			granted = append(granted, mk(rng))
		}
		p := mk(rng)
		if !covers(granted, p) {
			continue
		}
		for _, name := range names {
			if matchAny([]string{p}, name) && !matchAny(granted, name) {
				t.Fatalf("covers(%q,%q) but delegated pattern reaches %q which the minter cannot (matchAny(granted,name)=false)",
					granted, p, name)
			}
		}
	}
}

// Holding infra/* must not let you delegate the wider bare-prefix infra*
// (which would reach infra-prod/x, another team's namespace).
func TestAdv04_CoversInfraStarVsSlash(t *testing.T) {
	if covers([]string{"infra/*"}, "infra*") {
		t.Error("holder of infra/* was allowed to delegate infra* (reaches infra-prod/x etc.)")
	}
	// And the dangerous name is indeed outside infra/*.
	if matchAny([]string{"infra/*"}, "infra-prod/x") {
		t.Error("infra/* unexpectedly matches infra-prod/x")
	}
}

// Holding an exact grant must not let you widen it to a star.
func TestAdv04_CoversWidenExactToStar(t *testing.T) {
	if covers([]string{"infra/deploy"}, "infra/*") {
		t.Error("holder of exact infra/deploy was allowed to delegate infra/*")
	}
	if covers([]string{"infra/deploy"}, "infra/deploy-2") {
		t.Error("holder of infra/deploy was allowed to delegate a different exact name")
	}
}

// Without holding *, you cannot delegate * or an empty pattern that behaves
// like a wildcard.
func TestAdv04_CoversWildcardFromNonWildcard(t *testing.T) {
	if covers([]string{"infra/*"}, "*") {
		t.Error("holder of infra/* was allowed to delegate * (everything)")
	}
}

// Prefix grants must respect the / namespace boundary, both ways.
func TestAdv04_PrefixCrossNamespace(t *testing.T) {
	cases := []struct {
		grant, name string
		want        bool
	}{
		{"user/1/*", "user/12/key", false}, // 1 vs 12
		{"user/1/*", "user/1/key", true},
		{"infra", "infra-prod/x", false}, // exact must not prefix-match
		{"infra", "infra", true},
		{"team/mm/*", "team/mm2/x", false},
	}
	for _, c := range cases {
		if got := matchAny([]string{c.grant}, c.name); got != c.want {
			t.Errorf("matchAny([%q],%q)=%v, want %v (grant crosses a namespace boundary)", c.grant, c.name, got, c.want)
		}
	}
}

// matchAny is case-sensitive: a grant for infra/* must not reach INFRA/x.
func TestAdv04_GrantCaseSensitivity(t *testing.T) {
	if matchAny([]string{"infra/*"}, "INFRA/x") {
		t.Error("infra/* matched INFRA/x: case folding would let a case-variant secret be reached")
	}
}

// A secret cannot be named with a trailing * (which would turn a literal
// allow into an unintended wildcard). The name rules must reject it.
func TestAdv04_SecretNameWithStarRejected(t *testing.T) {
	st, _ := newTestStore(t)
	if err := st.SetSecret(static("infra*", "value-at-least-8", "api.example.com")); err == nil {
		t.Error("a secret literally named infra* was accepted; an allow of it would act as a wildcard")
	}
}

// ---------------------------------------------------------------------------
// 2. Tier bypass
// ---------------------------------------------------------------------------

// A plain stored agent reaches a medium-tier secret with no human presence at
// all. Medium is enforced ONLY by the human touch-gate in plan(); a non-human
// caller skips it and the tier switch has no `medium` case.
func TestAdv04_MediumTierPlainAgent(t *testing.T) {
	e := setupProxy(t, envOpts{})
	med := static("med", testSecret, e.host)
	med.Header, med.Tier = "Authorization", "medium"
	mustSet(t, e.store, med)
	tok := mustAgent(t, e.store, "bot", "", "med")
	if e.reaches(tok) {
		t.Error("medium-tier secret reached by a plain agent with no touch and no approval")
	}
}

// Same hole via a --can-mint service session (no human, so needsTouch is
// never consulted at mint time either).
func TestAdv04_MediumTierMintedSession(t *testing.T) {
	e := setupProxy(t, envOpts{})
	med := static("med", testSecret, e.host)
	med.Header, med.Tier = "Authorization", "medium"
	mustSet(t, e.store, med)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"med"}, Mint: true})
	code, s := mintSession(t, e, parent, sessionRequest{Allow: []string{"med"}})
	if code != 201 {
		t.Fatalf("mint: %d %v", code, s)
	}
	if e.reaches(s["token"]) {
		t.Error("medium-tier secret reached by a service-minted session with no touch")
	}
}

// For contrast: high tier is still enforced for a non-human caller (the
// request is held for approval, which never comes). This should PASS.
func TestAdv04_HighTierPlainAgentStillGated(t *testing.T) {
	e := setupProxy(t, envOpts{approval: 400 * time.Millisecond})
	hi := static("hi", testSecret, e.host)
	hi.Header, hi.Tier = "Authorization", "high"
	mustSet(t, e.store, hi)
	tok := mustAgent(t, e.store, "bot", "", "hi")
	if e.reaches(tok) {
		t.Error("high-tier secret reached by a plain agent without any approval")
	}
}

// Tier raised to medium AFTER a service session was minted is still ignored
// on the next request (the tier re-check is a no-op for non-human callers).
func TestAdv04_MediumTierSetAfterMint(t *testing.T) {
	e := setupProxy(t, envOpts{})
	s := static("late", testSecret, e.host)
	s.Header = "Authorization"
	mustSet(t, e.store, s)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"late"}, Mint: true})
	code, sess := mintSession(t, e, parent, sessionRequest{Allow: []string{"late"}})
	if code != 201 {
		t.Fatalf("mint: %d %v", code, sess)
	}
	// Raise the tier now.
	s.Tier = "medium"
	mustSet(t, e.store, s)
	if e.reaches(sess["token"]) {
		t.Error("session kept reaching a secret after it was raised to medium (tier not re-checked for non-human caller)")
	}
}

// A workload session (also owner-less) reaches a medium-tier secret.
func TestAdv04_MediumTierWorkloadSession(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/deploy-key", "deploy-secret-value-123456", te.host)
	s.Header, s.Tier = "Authorization", "medium"
	mustSet(t, te.store, s)
	te.store.UpdateSettings(func(st *Settings) error {
		st.Workloads = map[string]*Workload{"deploy": {
			Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/deploy-key"},
			Match: map[string]string{"sub": "ci:deployer"},
		}}
		return nil
	})
	jwt := te.idp.sign(map[string]any{"iss": te.idp.srv.URL, "aud": "kvault", "sub": "ci:deployer", "exp": time.Now().Add(5 * time.Minute).Unix()})
	code, out := te.call(t, jwt, "POST", "/v1/workload/session", map[string]string{"workload": "deploy"})
	if code != 201 {
		t.Fatalf("workload mint: %d %v", code, out)
	}
	if te.reaches(out["token"].(string)) {
		t.Error("medium-tier secret reached by a workload session with no human presence")
	}
}

// ---------------------------------------------------------------------------
// 3. Session escalation and lifecycle
// ---------------------------------------------------------------------------

// A session token cannot itself mint sessions.
func TestAdv04_SessionCannotMint(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, static("api", testSecret, e.host))
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Mint: true})
	_, s := mintSession(t, e, parent, sessionRequest{Allow: []string{"api"}})
	if code, _ := mintSession(t, e, s["token"], sessionRequest{Allow: []string{"api"}}); code == 201 {
		t.Error("a session minted a further session")
	}
}

// A session cannot be bound to addresses wider than its minter's.
func TestAdv04_SessionCannotWidenSources(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, static("api", testSecret, e.host))
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Mint: true, Sources: []string{"10.0.0.0/16"}})
	if code, _ := mintSession(t, e, parent, sessionRequest{Allow: []string{"api"}, Sources: []string{"10.0.0.0/8"}}); code == 201 {
		t.Error("a session was bound to a wider CIDR than its minter")
	}
	if code, _ := mintSession(t, e, parent, sessionRequest{Allow: []string{"api"}, Sources: []string{"0.0.0.0/0"}}); code == 201 {
		t.Error("a session was bound to the whole internet from a /16 minter")
	}
}

// A label may not carry / or : — otherwise a session could forge another
// identity's audit attribution or rate-limit root.
func TestAdv04_LabelCannotInjectSeparators(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, static("api", testSecret, e.host))
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Mint: true})
	for _, bad := range []string{"a/b", "user:root", "../x", "a b"} {
		if code, _ := mintSession(t, e, parent, sessionRequest{Allow: []string{"api"}, Label: bad}); code == 201 {
			t.Errorf("label %q was accepted; it can rewrite the audit identity / limit bucket", bad)
		}
	}
}

// A stored agent cannot be named like a person or a workload principal, so it
// cannot collide with a session root in the audit log or freeze namespace.
func TestAdv04_AgentNameCannotImpersonatePrincipal(t *testing.T) {
	st, _ := newTestStore(t)
	for _, name := range []string{"user:alice@corp.test", "workload:deploy", "user:bob"} {
		if _, err := st.AddAgentWith(AgentSpec{Name: name, Allow: []string{"x"}}); err == nil {
			t.Errorf("a stored agent named %q was accepted (collides with a session principal)", name)
		}
	}
}

// Re-adding an agent with the same name after rm must not resurrect sessions
// minted by the old agent (different token hash => different parent).
func TestAdv04_ReAddAgentDoesNotResurrectSessions(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, static("api", testSecret, e.host))
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Mint: true})
	_, child := mintSession(t, e, parent, sessionRequest{Allow: []string{"api"}})
	if !e.reaches(child["token"]) {
		t.Fatal("fresh session refused")
	}
	if err := e.store.DeleteAgent("p"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Mint: true}); err != nil {
		t.Fatal(err)
	}
	if e.reaches(child["token"]) {
		t.Error("a session was resurrected by re-adding its parent under the same name")
	}
}

// Freezing the parent agent kills its live sessions on the next request.
func TestAdv04_FrozenParentKillsSession(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, static("api", testSecret, e.host))
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Mint: true})
	_, s := mintSession(t, e, parent, sessionRequest{Allow: []string{"api"}})
	if !e.reaches(s["token"]) {
		t.Fatal("fresh session refused")
	}
	e.store.UpdateSettings(func(st *Settings) error { st.Frozen = []string{"p"}; return nil })
	if e.reaches(s["token"]) {
		t.Error("a frozen parent's session still works")
	}
}

// Session quota is counted against the parent, so minting many sessions must
// not multiply a per-secret quota.
func TestAdv04_SessionsShareParentQuota(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sec := static("api", testSecret, e.host)
	sec.Header, sec.Quota = "Authorization", "2/h"
	mustSet(t, e.store, sec)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"api"}, Mint: true})
	got := 0
	for i := 0; i < 4; i++ {
		_, s := mintSession(t, e, parent, sessionRequest{Allow: []string{"api"}})
		if e.reaches(s["token"]) {
			got++
		}
	}
	if got > 2 {
		t.Errorf("%d requests got through a 2/h quota by spreading them over fresh sessions", got)
	}
}

// ---------------------------------------------------------------------------
// 4. Source binding
// ---------------------------------------------------------------------------

// A client cannot spoof its source address by sending X-Kvault-Remote (or
// X-Forwarded-For) through the front: the peer address is what the listener
// sees. The agent is bound to a CIDR that does not include 127.0.0.1.
func TestAdv04_SourceSpoofViaHeader(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header = "Authorization"
		mustSet(t, e.store, api)
		tok, _ := e.store.AddAgentWith(AgentSpec{Name: "bound", Allow: []string{"api"}, Sources: []string{"10.20.30.0/24"}})
		for _, h := range []string{"X-Kvault-Remote", "X-Forwarded-For", "X-Real-Ip"} {
			req, _ := http.NewRequest("GET", "https://"+e.host+"/", nil)
			req.Header.Set(h, "10.20.30.40")
			// A refused CONNECT surfaces as a transport error; only a 200 is a bypass.
			resp, err := e.client(tok, e.caPool).Do(req)
			if err == nil {
				code := resp.StatusCode
				resp.Body.Close()
				if code == 200 {
					<-e.seen
					t.Errorf("source binding bypassed by spoofing %s", h)
				}
			}
		}
	})
}

// Agent.from must agree with itself on IPv4-mapped IPv6 forms: a token bound
// to a v4 CIDR must behave identically whether the peer is seen as 10.20.30.40
// or ::ffff:10.20.30.40, and a v4 binding must not silently admit real IPv6.
func TestAdv04_SourceIPv4MappedConsistency(t *testing.T) {
	a := &Agent{Sources: []string{"10.20.30.0/24"}}
	in4 := a.from("10.20.30.40:1234")
	inMapped := a.from("[::ffff:10.20.30.40]:1234")
	if in4 != inMapped {
		t.Errorf("from() disagrees on v4 vs v4-mapped: %v vs %v (a mapped peer address bypasses or breaks binding)", in4, inMapped)
	}
	if a.from("[2001:db8::10.20.30.40]:1234") {
		t.Error("a v4 CIDR admitted an embedded-v4 IPv6 address")
	}
}

// within() must not let an IPv6 ::/0 request slip past an IPv4-only minter
// (and vice versa): a source the minter cannot actually reach must be refused.
func TestAdv04_WithinFamilyConfusion(t *testing.T) {
	// Minter limited to a v4 /8; a v6 default route is not inside it.
	if within([]string{"::/0"}, []string{"10.0.0.0/8"}) {
		t.Error("within() placed ::/0 inside a v4 /8")
	}
	if within([]string{"0.0.0.0/0"}, []string{"10.0.0.0/8"}) {
		t.Error("within() placed the v4 default route inside a /8")
	}
	// Sanity: a true subset is accepted.
	if !within([]string{"10.1.0.0/16"}, []string{"10.0.0.0/8"}) {
		t.Error("within() rejected a genuine subset")
	}
}

// ---------------------------------------------------------------------------
// 5. Host binding
// ---------------------------------------------------------------------------

func TestAdv04_HostMatchRegressions(t *testing.T) {
	cases := []struct {
		pattern, hostport string
		want              bool
		why               string
	}{
		{"*.x.com", "x.com:443", false, "wildcard must not match the bare apex"},
		{"*.x.com", "evil-x.com:443", false, "wildcard must not match a different registrable name"},
		{"*.x.com", "a.x.com:443", true, "wildcard matches a subdomain"},
		{"api.x.com", "api.x.com:8443", false, "a :443 binding must not match :8443"},
		{"api.x.com", "api.x.com.:443", false, "a trailing-dot FQDN must not match"},
		{"api.x.com", "API.X.COM:443", true, "host comparison is case-insensitive"},
		{"api.x.com:8443", "api.x.com:8443", true, "explicit port matches"},
		{"api.x.com:8443", "api.x.com:443", false, "explicit port does not fall back to 443"},
	}
	for _, c := range cases {
		if got := hostMatch(c.pattern, c.hostport); got != c.want {
			t.Errorf("hostMatch(%q,%q)=%v, want %v: %s", c.pattern, c.hostport, got, c.want, c.why)
		}
	}
}

// A secret bound only to :443 must not be reachable on another port via the
// proxy (end to end, guard off but non-443 target not bound).
func TestAdv04_SecretNotReachableOnOtherPort(t *testing.T) {
	e := setupProxy(t, envOpts{})
	host, _, _ := net.SplitHostPort(e.host)
	// Bind the secret to an explicit non-upstream port; the real upstream is
	// on e.host. A request to e.host must then find no secret bound.
	api := static("api", testSecret, net.JoinHostPort(host, "8443"))
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	// reaches() hits https://e.host/ (port 443). No secret is bound there.
	if e.reaches(tok) {
		t.Error("a secret bound to :8443 was injected for a :443 request")
	}
}

// ---------------------------------------------------------------------------
// 6. Principal-name / freeze namespace divergence
// ---------------------------------------------------------------------------

// rootOf() cuts at the FIRST slash, but a person principal is "user:<email>"
// and auth() checks frozen(name, limitKey) where limitKey is the full
// parent. If an email contains a slash, the automatic anomaly freeze (which
// freezes rootOf) targets a principal that auth() never checks, so the freeze
// is ineffective.
func TestAdv04_FreezeRootDivergesFromLimitKey(t *testing.T) {
	// A person session for an email containing '/'.
	sessionName := "user:a/b@corp.test/label"
	limitKey := "user:a/b@corp.test" // == Agent.parent for this session
	frozenTarget := rootOf(sessionName)
	// The anomaly watcher freezes frozenTarget; auth() checks frozen(name,
	// limitKey). If they diverge, freezing never catches the session.
	st := Settings{Frozen: []string{frozenTarget}}
	if !st.frozen(sessionName, limitKey) {
		t.Errorf("anomaly freeze targets %q but auth checks %q/%q; an auto-freeze cannot stop this session",
			frozenTarget, sessionName, limitKey)
	}
}

// For an ordinary principal (no slash in the base name) the two must agree —
// a sanity anchor showing the divergence above is specific to slashed names.
func TestAdv04_FreezeRootMatchesForOrdinaryAgent(t *testing.T) {
	sessionName := "worker/turn-1"
	limitKey := "worker"
	if rootOf(sessionName) != limitKey {
		t.Fatalf("test assumption wrong: rootOf(%q)=%q", sessionName, rootOf(sessionName))
	}
	st := Settings{Frozen: []string{rootOf(sessionName)}}
	if !st.frozen(sessionName, limitKey) {
		t.Error("freezing a plain agent root failed to catch its session")
	}
}

// ---------------------------------------------------------------------------
// 7. Session cannot outlive its minter's login
// ---------------------------------------------------------------------------

// A person-minted session's expiry is capped at the login's expiry.
func TestAdv04_SessionCappedAtLoginExpiry(t *testing.T) {
	te := setupTeam(t, false)
	llm := static("llm", "llm-secret-value-123456", te.host)
	llm.Header = "Authorization"
	mustSet(t, te.store, llm)
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	// Ask for the full 24h; the login lasts 12h, so it must be clamped.
	code, s := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"llm"}, TTLSeconds: 24 * 3600})
	if code != 201 {
		t.Fatalf("mint: %d %v", code, s)
	}
	exp, err := time.Parse(time.RFC3339, s["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(exp) > humanTTL+time.Minute {
		t.Errorf("session (%s) outlives the 12h login", time.Until(exp))
	}
}

// ---------------------------------------------------------------------------
// 8. Placeholder vs auto-injection cannot dodge a signer-only restriction
// ---------------------------------------------------------------------------

// A placeholder {{kvault:name}} must not be usable to pull in a sigv4/sts/
// sigquery secret (which must only ever be applied as a signature).
func TestAdv04_PlaceholderCannotNameSigner(t *testing.T) {
	e := setupProxy(t, envOpts{})
	sig := SecretSpec{Name: "bedrock", Kind: "sigv4",
		Value: []byte(`{"access_key_id":"AKIAEXAMPLE","secret_access_key":"abcdefgh12345678","region":"us-east-1","service":"bedrock"}`),
		Hosts: []string{e.host}}
	mustSet(t, e.store, sig)
	tok := mustAgent(t, e.store, "bot", "", "bedrock")
	code, _, _ := e.do(t, tok, "GET", "/", map[string]string{"X-Try": "{{kvault:bedrock}}"})
	if code == 200 {
		t.Error("a sigv4 secret was injected through an explicit placeholder")
	}
}

// ---------------------------------------------------------------------------
// 9. Gateway path: a token in any header is accepted, but still source/tier bound
// ---------------------------------------------------------------------------

// The gateway path must enforce the same medium-tier rule as the proxy path.
// (Shares the plan() hole, so this documents that the bypass is not path-specific.)
func TestAdv04_MediumTierViaGateway(t *testing.T) {
	e := setupProxy(t, envOpts{})
	med := static("med", testSecret, e.host)
	med.Header, med.Tier = "Authorization", "medium"
	mustSet(t, e.store, med)
	tok := mustAgent(t, e.store, "bot", "", "med")
	r, _ := http.NewRequest("GET", e.kvault.URL+"/gw/"+e.host+"/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		<-e.seen
		t.Error("medium-tier secret reached through the gateway path with no human presence")
	}
}

// ---------------------------------------------------------------------------
// 10. Delegating a pattern the minter holds only via a wider star
// ---------------------------------------------------------------------------

// End to end: a --can-mint agent granted infra/* must not be able to mint a
// session for infra* (the cross-team widening checked in unit form above).
func TestAdv04_MintCannotWidenAcrossNamespace(t *testing.T) {
	e := setupProxy(t, envOpts{})
	mustSet(t, e.store, static("infra/ok", testSecret, e.host))
	// A decoy-ish victim secret in a neighbouring namespace the minter must not reach.
	mustSet(t, e.store, static("infra-prod/secret", "another-teams-secret-value", e.host))
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "p", Allow: []string{"infra/*"}, Mint: true})
	if code, _ := mintSession(t, e, parent, sessionRequest{Allow: []string{"infra*"}}); code == 201 {
		t.Error("infra/* minter delegated infra* (reaches infra-prod/secret, another namespace)")
	}
}

// helper to keep fmt imported even if a test above is edited out.
var _ = fmt.Sprintf
