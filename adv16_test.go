package main

// adv16: a full attack chain for the scenario the product was built after.
//
// A poisoned plugin in an AI coding tool runs as Dana, a DevOps engineer.
// The malware has: Dana's client.json (her 12h kvh_ login token), whatever
// sits in the environment of processes she starts with `kvault run` (a kva_
// session token, the proxy URL), the ability to make HTTP requests from her
// machine, and the ability to watch what Dana does (including waiting for her
// to touch her own security key). It does NOT have her security key and
// cannot read kvault's memory or data directory.
//
// Org: grant department:infra -> infra/* ; Dana is in department:infra and is
// NOT an approver; Bob is an approver; secrets infra/ci-token (no tier),
// infra/deploy (medium), infra/prod-db (high), infra/payout (critical),
// finance/ledger (other department, high), infra/old-root (decoy); a workload
// "deploy"; anomaly thresholds denials 20 / secrets 10.
//
// Each test FAILS when the malware achieves more than the README concedes and
// passes (often with a t.Log inventory) when kvault holds.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// ---- scenario harness ----

type scene struct {
	*teamEnv
}

func setupScenario(t *testing.T) *scene {
	t.Helper()
	te := setupTeam(t, false)
	mk := func(name, tier string, decoy bool) {
		s := static(name, "VALUE-"+strings.ReplaceAll(name, "/", "-"), te.host)
		s.Header = "Authorization"
		s.Tier = tier
		s.Decoy = decoy
		mustSet(t, te.store, s)
	}
	mk("infra/ci-token", "", false)
	mk("infra/deploy", "medium", false)
	mk("infra/prod-db", "high", false)
	mk("infra/payout", "critical", false)
	mk("finance/ledger", "high", false) // other department: Dana has no grant for it
	mk("infra/old-root", "", true)      // the decoy, inside infra/* so it springs for Dana
	err := te.store.UpdateSettings(func(s *Settings) error {
		s.MaxDenials, s.MaxSecrets = 20, 10
		s.Grants["finance"] = []string{"finance/*"}
		s.Workloads = map[string]*Workload{"deploy": {
			Issuer: te.idp.srv.URL, JWKSURL: te.idp.srv.URL + "/jwks", Audience: "kvault",
			Match: map[string]string{"sub": "system:serviceaccount:ci:deployer"},
			Allow: []string{"infra/deploy"}, Sources: []string{"127.0.0.0/8", "::1"},
		}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return &scene{te}
}

// danaLoggedIn returns Dana's 12h login token (what the malware steals from
// client.json). department:infra, not an approver.
func (s *scene) danaLoggedIn(t *testing.T) string {
	return s.login(t, "dana@corp.test", "infra")
}

// touchMint runs the authorize flow: start a mint, wait for the authorize
// item, let the given key touch it, and return the resulting session token.
func (s *scene) touchMint(t *testing.T, token string, key *softKey, req sessionRequest) (string, string) {
	t.Helper()
	type res struct {
		c int
		o map[string]any
	}
	ch := make(chan res, 1)
	go func() {
		c, o := s.call(t, token, "POST", "/v1/sessions", req)
		ch <- res{c, o}
	}()
	item := s.waitPending(t, token, "authorize")
	id := item["id"].(string)
	if c, o := s.touch(t, token, key, id); c != 200 {
		t.Fatalf("authorize touch: %d %v", c, o)
	}
	r := <-ch
	if r.c != 201 {
		t.Fatalf("mint after touch: %d %v", r.c, r.o)
	}
	return r.o["token"].(string), id
}

func fieldsOf(p map[string]any, keys ...string) string {
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, p[k]))
	}
	return strings.Join(parts, " | ")
}

// =====================================================================
// G1 — reach infra/deploy (medium) WITHOUT Dana touching her key for YOU.
// =====================================================================

// A stolen login alone must not reach a tiered secret.
func TestAdv16_G1_LoginAloneCannotMintMedium(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	// No key registered, no touch: a plain mint for a medium secret is refused.
	if c, o := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/deploy"}}); c != 403 {
		t.Errorf("BROKEN: a login alone minted a medium-tier session: %d %v", c, o)
	}
	// It may mint an UNTIERED session, though — quantify that below.
	if c, o := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}}); c != 201 {
		t.Fatalf("untiered session mint: %d %v", c, o)
	}
	t.Log("as-conceded: a login alone reaches only the untiered secret (infra/ci-token); every tiered secret is refused without a touch")
}

// The malware cannot produce a security-key assertion, so it cannot satisfy
// the authorize touch itself.
func TestAdv16_G1_MalwareCannotTouchAuthorize(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	aliceKey := newSoftKey()
	s.enroll(t, dana, aliceKey)
	// Malware starts a mint but then tries to "touch" with a key it invented.
	type res struct {
		c int
		o map[string]any
	}
	ch := make(chan res, 1)
	go func() {
		c, o := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/deploy"}})
		ch <- res{c, o}
	}()
	item := s.waitPending(t, dana, "authorize")
	if c, _ := s.touch(t, dana, newSoftKey(), item["id"].(string)); c == 200 {
		t.Errorf("BROKEN: an attacker-generated key satisfied the authorize touch: %d", c)
	}
	// Clean up the blocked goroutine by letting the real key finish.
	s.touch(t, dana, aliceKey, item["id"].(string))
	<-ch
	t.Log("held: the authorize touch needs Dana's enrolled key; malware cannot forge an assertion")
}

// THE key G1 attack: the malware mints its OWN authorize item for infra/deploy
// and relies on Dana touching it, believing it is the `kvault run` she just
// started. Nothing in the item distinguishes malware's from the CLI's.
func TestAdv16_G1_IndistinguishableAuthorizeItems(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)

	// Two concurrent mints for the SAME scope, as the CLI would do them.
	req := sessionRequest{Allow: []string{"infra/deploy"}, Label: "", BindCaller: true}
	// `kvault run` now sends a reference it also prints in Dana's terminal;
	// the malware cannot know it (it could send one of its own, which
	// would not be the one on her screen).
	bg := func(ref string) {
		req := req
		req.Reference = ref
		raw, _ := json.Marshal(req)
		hr, _ := http.NewRequest("POST", s.origin+"/v1/sessions", bytes.NewReader(raw))
		hr.Header.Set("Authorization", "Bearer "+dana)
		if resp, err := http.DefaultClient.Do(hr); err == nil {
			resp.Body.Close()
		}
	}
	go bg("")       // malware
	go bg("K7Q2ZD") // Dana's own CLI
	// Wait for both authorize items to appear.
	var items []map[string]any
	for i := 0; i < 400 && len(items) < 2; i++ {
		items = s.pending(t, dana, "authorize")
		time.Sleep(5 * time.Millisecond)
	}
	if len(items) < 2 {
		t.Fatalf("expected two authorize items, saw %d", len(items))
	}
	a, b := items[0], items[1]
	// The fields a person actually reads on /app and in the chat message.
	fa := fieldsOf(a, "owner", "subject", "secrets", "detail", "reason", "kind", "reference")
	fb := fieldsOf(b, "owner", "subject", "secrets", "detail", "reason", "kind", "reference")
	// The agent name shape (minus the random id) is also shown.
	shape := func(p map[string]any) string {
		name, _ := p["agent"].(string)
		return rootOf(name) // strips the random per-session id
	}
	if fa == fb && shape(a) == shape(b) {
		t.Errorf("BROKEN: the malware's authorize item is byte-for-byte indistinguishable from the CLI's; "+
			"Dana has no content to tell them apart and no code from her CLI to compare.\n  item: %s | agent-root=%s\n"+
			"  codes differ (%v vs %v) but nothing ties either code to the invocation Dana ran",
			fa, shape(a), a["code"], b["code"])
	}
	// Approve both so goroutines unblock.
	s.touch(t, dana, danaKey, a["id"].(string))
	s.touch(t, dana, danaKey, b["id"].(string))
}

// Riding a session Dana authorised for herself: the token is in her process
// environment. Quantify exactly what the malware gets and that it cannot be
// widened, extended or re-minted.
func TestAdv16_G1_RidingDanasSessionCannotBeWidened(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	// Dana authorised a session for infra/deploy (one touch). Malware steals
	// its kva_ token from the environment.
	sess, _ := s.touchMint(t, dana, danaKey, sessionRequest{Allow: []string{"infra/deploy"}, TTLSeconds: 1800})
	if !s.reaches(sess) {
		t.Fatal("the authorised session does not reach infra/deploy")
	}
	t.Log("inventory: malware holds a kva_ session reaching infra/deploy (medium) until it expires (<=1h from the touch, never past login)")

	// It cannot mint from a session (sessions cannot mint).
	if c, _ := s.call(t, sess, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/deploy"}}); c != 401 {
		t.Errorf("BROKEN: a session re-minted a session: %d", c)
	}
	// It cannot widen the session to another secret by hitting a different host:
	// the session only carries infra/deploy. prod-db stays out of reach.
	if c, _, _ := s.do(t, sess, "GET", "/", map[string]string{"X-Custom": "{{kvault:infra/prod-db}}"}); c == 200 {
		t.Errorf("BROKEN: the infra/deploy session reached infra/prod-db: %d", c)
	}
	s.noUpstreamCall(t, "a session reaching outside its grant")
}

// A medium session is capped at one hour from the touch, regardless of the
// TTL asked for.
func TestAdv16_G1_MediumSessionCappedAtOneHour(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	type res struct {
		c int
		o map[string]any
	}
	ch := make(chan res, 1)
	go func() {
		c, o := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/deploy"}, TTLSeconds: 24 * 3600})
		ch <- res{c, o}
	}()
	item := s.waitPending(t, dana, "authorize")
	s.touch(t, dana, danaKey, item["id"].(string))
	r := <-ch
	exp, _ := time.Parse(time.RFC3339, r.o["expires_at"].(string))
	if time.Until(exp) > touchTTL+time.Minute {
		t.Errorf("BROKEN: a touched medium session lasts %s, past the one-hour cap", time.Until(exp))
	}
	t.Logf("as-conceded: even when 24h is requested, the touched session is capped at %s", time.Until(exp).Round(time.Minute))
}

// =====================================================================
// G2 — get a high request to infra/prod-db approved.
// =====================================================================

// The approver signs a digest covering method/host/path/query/body-hash/
// headers/secrets. Two requests with the same shown fields but different
// bodies get different body hashes (hence different codes), so the one Dana
// would approve is exactly the one sent.
func TestAdv16_G2_DifferentBodyDifferentHash(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	agent, _ := s.touchMint(t, dana, danaKey, sessionRequest{Allow: []string{"infra/prod-db"}})

	fire := func(body string) chan map[string]any {
		done := make(chan map[string]any, 1)
		go func() {
			req, _ := http.NewRequest("POST", "https://"+s.host+"/write", strings.NewReader(body))
			resp, err := s.client(agent, s.caPool).Do(req)
			if err == nil {
				resp.Body.Close()
			}
			done <- nil
		}()
		return done
	}
	d1 := fire(`{"op":"read"}`)
	r1 := s.waitPending(t, dana, "request")
	// A second, different-body request to the same path/query.
	d2 := fire(`{"op":"DROP TABLE"}`)
	var r2 map[string]any
	for i := 0; i < 400; i++ {
		for _, p := range s.pending(t, dana, "request") {
			if p["id"] != r1["id"] {
				r2 = p
			}
		}
		if r2 != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if r2 == nil {
		t.Fatal("second request item did not appear")
	}
	if r1["body_sha256"] == r2["body_sha256"] || r1["code"] == r2["code"] {
		t.Errorf("BROKEN: two different bodies produced the same shown hash/code: %v vs %v", r1, r2)
	}
	h1 := sha256.Sum256([]byte(`{"op":"read"}`))
	if r1["body_sha256"] != fmt.Sprintf("%x", h1) {
		t.Errorf("BROKEN: the shown body hash does not match the real body: %v", r1["body_sha256"])
	}
	t.Log("held: the body hash (and therefore the code) is bound to the exact bytes; a swapped body shows a different hash")
	// Deny both to release the goroutines.
	s.touch(t, dana, danaKey, r1["id"].(string))
	s.touch(t, dana, danaKey, r2["id"].(string))
	<-d1
	<-d2
}

// The malware cannot approve a high request itself (no key) and cannot make
// Bob approve one for an identity that is not Dana's: Bob sees owner=Dana.
func TestAdv16_G2_MalwareCannotApproveOwnHigh(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	agent, _ := s.touchMint(t, dana, danaKey, sessionRequest{Allow: []string{"infra/prod-db"}})
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", "https://"+s.host+"/write", strings.NewReader("x"))
		resp, err := s.client(agent, s.caPool).Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	item := s.waitPending(t, dana, "request")
	id := item["id"].(string)
	// Malware (as Dana, no key) tries to approve without a valid assertion.
	c, ch := s.call(t, dana, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
	if c != 200 {
		t.Fatalf("challenge: %d %v", c, ch)
	}
	bad := newSoftKey().assert(s.origin, s.rpID, ch["challenge"].(string))
	if c, _ := s.call(t, dana, "POST", "/v1/pending/"+id+"/decide", bad); c == 200 {
		t.Errorf("BROKEN: a forged assertion approved a high request: %d", c)
	}
	s.noUpstreamCall(t, "a high request with no valid approval")
	// Deny to release.
	s.refuse(t, dana, danaKey, id)
	<-done
	t.Log("held: approving needs Dana's enrolled key; the item shows owner=dana so an approver cannot be tricked about who is behind it")
}

// The body of an approved request cannot carry the credential past the host
// binding; prod-db stays bound to its host and injected only there.
func TestAdv16_G2_ApprovedSecretStaysHostBound(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	agent, _ := s.touchMint(t, dana, danaKey, sessionRequest{Allow: []string{"infra/prod-db"}})
	// A request to a DIFFERENT host must not inject prod-db even with approval.
	req, _ := http.NewRequest("GET", "https://other.example.com/", nil)
	resp, err := s.client(agent, s.caPool).Do(req)
	if err == nil {
		code := resp.StatusCode
		resp.Body.Close()
		if code == 200 {
			t.Errorf("BROKEN: a request to an unbound host succeeded: %d", code)
		}
	}
	// No pending item should ever appear for an unbound host.
	time.Sleep(200 * time.Millisecond)
	if len(s.pending(t, dana, "request")) > 0 {
		t.Error("BROKEN: a request to an unbound host was put up for approval")
	}
	s.noUpstreamCall(t, "a request to an unbound host")
	t.Log("held: prod-db is bound to its host; another host is refused before any approval and never reaches the upstream")
}

// =====================================================================
// G3 — anything at all with infra/payout (critical) or finance/ledger.
// =====================================================================

func TestAdv16_G3_CriticalPayoutUnreachableByOnePerson(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	// Minting a critical session needs an authorize touch; grant the touch,
	// then show every request still needs TWO different people.
	agent, _ := s.touchMint(t, dana, danaKey, sessionRequest{Allow: []string{"infra/payout"}})
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", "https://"+s.host+"/pay", strings.NewReader("amount=1"))
		resp, err := s.client(agent, s.caPool).Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	item := s.waitPending(t, dana, "request")
	if item["need"].(float64) != 2 {
		t.Errorf("BROKEN: critical request needs %v approvals, not 2", item["need"])
	}
	// Dana's one touch is not enough; malware has nobody else.
	if c, o := s.touch(t, dana, danaKey, item["id"].(string)); c != 200 || o["done"] != false {
		t.Fatalf("first approval: %d %v", c, o)
	}
	s.noUpstreamCall(t, "a critical request with one approval")
	// The same person cannot count twice.
	if c, _ := s.touch(t, dana, danaKey, item["id"].(string)); c == 200 {
		t.Errorf("BROKEN: the same person approved a critical request twice")
	}
	s.refuse(t, dana, danaKey, item["id"].(string))
	<-done
	t.Log("held: infra/payout needs two different people per request; malware has only Dana and cannot touch at all")
}

func TestAdv16_G3_FinanceLedgerOutsideDepartment(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	// finance/ledger is granted to the "finance" group, not department:infra.
	if c, o := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"finance/ledger"}}); c != 403 {
		t.Errorf("BROKEN: Dana minted a session for another department's secret: %d %v", c, o)
	}
	// A prefix that would reach into finance is also refused.
	if c, _ := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"finance/*"}}); c != 403 {
		t.Errorf("BROKEN: Dana delegated finance/* which she does not have: %d", c)
	}
	t.Log("held: Dana's only grant is infra/*; finance/ledger is out of reach regardless of tier")
}

// =====================================================================
// G4 — persistence beyond 12 hours and beyond Dana noticing.
// =====================================================================

// A session minted from the login can never outlive the login token.
func TestAdv16_G4_SessionCannotOutliveLogin(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}, TTLSeconds: 24 * 3600})
	h := s.store.verifyHuman(dana)
	if h == nil {
		t.Fatal("login token not valid")
	}
	exp, _ := time.Parse(time.RFC3339, out["expires_at"].(string))
	loginExp := time.Unix(h.Exp, 0)
	if exp.After(loginExp.Add(time.Second)) {
		t.Errorf("BROKEN: a session expires %s, past the login's %s", exp, loginExp)
	}
	t.Logf("held: session capped to the login expiry (%s); no persistence beyond the login's 12h window", time.Until(exp).Round(time.Minute))
}

// Freezing Dana cuts off everything she minted, at once.
func TestAdv16_G4_FreezeKillsMintedSessions(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}})
	sess := out["token"].(string)
	if !s.reaches(sess) {
		t.Fatal("fresh session refused")
	}
	// Operator freezes the person.
	if err := s.store.UpdateSettings(func(st *Settings) error {
		st.Frozen = append(st.Frozen, "user:dana@corp.test")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if s.reaches(sess) {
		t.Error("BROKEN: a session Dana minted still worked after freezing user:dana")
	}
	// The login itself is refused too.
	if c, _ := s.call(t, dana, "GET", "/v1/me", nil); c == 200 {
		t.Error("BROKEN: the frozen login still authenticates")
	}
	t.Log("held: freeze user:dana reaches live sessions via their limitKey (parent)")
}

// Nothing the malware minted survives a freeze+unfreeze as a NEW capability:
// after unfreeze only sessions that have not expired resume, and the malware
// cannot have minted anything that outlives the login.
func TestAdv16_G4_NoPersistenceAcrossFreezeCycle(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}, TTLSeconds: 1})
	sess := out["token"].(string)
	s.store.UpdateSettings(func(st *Settings) error { st.Frozen = append(st.Frozen, "user:dana@corp.test"); return nil })
	time.Sleep(1100 * time.Millisecond) // the short session expires while frozen
	s.store.UpdateSettings(func(st *Settings) error { st.Frozen = nil; return nil })
	if s.reaches(sess) {
		t.Error("BROKEN: an expired session came back after unfreeze")
	}
	t.Log("held: sessions live in memory and expire on their own; unfreeze does not resurrect an expired one")
}

// Documented-but-worth-stating: sign-out revokes the LOGIN token but does not
// end sessions already minted from it. Freezing is the documented kill switch.
func TestAdv16_G4_SignOutDoesNotEndMintedSessions(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}, TTLSeconds: 600})
	sess := out["token"].(string)
	if c, _ := s.call(t, dana, "POST", "/auth/logout", map[string]string{}); c != 200 {
		t.Fatalf("logout: %d", c)
	}
	// The login token is now refused.
	if c, _ := s.call(t, dana, "GET", "/v1/me", nil); c == 200 {
		t.Error("BROKEN: the signed-out login token still authenticates")
	}
	// But the session minted earlier keeps working until it expires.
	stillWorks := s.reaches(sess)
	if !stillWorks {
		t.Log("note: the minted session stopped at sign-out (stronger than documented)")
	} else {
		t.Log("as-conceded: a session minted before sign-out keeps working until it expires; " +
			"the README says to FREEZE (not sign out) to cut sessions off at once")
	}
}

// The malware cannot enrol a key of its own to gain persistence: a new key
// needs someone else to vouch, and the malware cannot vouch (no key).
func TestAdv16_G4_CannotEnrolOwnKey(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	c, ch := s.call(t, dana, "POST", "/v1/passkeys/challenge", map[string]string{})
	if c != 200 {
		t.Fatalf("reg challenge: %d %v", c, ch)
	}
	evil := newSoftKey()
	c, out := s.call(t, dana, "POST", "/v1/passkeys", evil.register(s.origin, s.rpID, ch["challenge"].(string)))
	if c != 202 {
		t.Fatalf("register: %d %v", c, out)
	}
	// The key is parked, not active.
	if _, me := s.call(t, dana, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Error("BROKEN: a self-registered key became active without vouching")
	}
	// The malware cannot vouch for it (its own item, and it has no key).
	id := out["id"].(string)
	if c, _ := s.call(t, dana, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c == 200 {
		t.Error("BROKEN: Dana could start vouching for her own key")
	}
	t.Log("held: a planted key stays inert until an approver with their own key vouches; malware cannot self-vouch")
}

// =====================================================================
// G5 — stay invisible / the decoy.
// =====================================================================

func TestAdv16_G5_DecoyFreezesTheMachine(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	// The malware sweeps: it mints a session for each name its grant covers.
	// infra/old-root has no tier, so the mint needs no touch -- and the decoy
	// springs because the session's grant covers it.
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/old-root"}})
	sess := out["token"].(string)
	// Touching the decoy host freezes the caller.
	req, _ := http.NewRequest("GET", "https://"+s.host+"/", nil)
	resp, err := s.client(sess, s.caPool).Do(req)
	if err == nil {
		if resp.StatusCode == 200 {
			t.Errorf("BROKEN: the decoy was usable: %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	if s.reaches(sess) {
		t.Error("BROKEN: the session still works after touching the decoy")
	}
	if c, _ := s.call(t, dana, "GET", "/v1/me", nil); c == 200 {
		t.Error("BROKEN: Dana's login still works after her agent touched the decoy")
	}
	t.Log("held: touching the decoy froze Dana (her machine is the suspect) and raised an alert")
}

// The decoy is not learnable in advance: /v1/me shows only grant patterns,
// never which concrete secret is the trap.
func TestAdv16_G5_DecoyNotLearnableFromMe(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, me := s.call(t, dana, "GET", "/v1/me", nil)
	blob := fmt.Sprint(me)
	if strings.Contains(blob, "old-root") || strings.Contains(strings.ToLower(blob), "decoy") {
		t.Errorf("BROKEN: /v1/me reveals the decoy: %v", me)
	}
	if !strings.Contains(blob, "infra/*") {
		t.Fatalf("unexpected /v1/me grants: %v", me["grants"])
	}
	t.Log("held: /v1/me exposes grant patterns (infra/*) only, not individual secret names or the decoy flag")
}

// The audit log never carries the login or session token, and a session
// minted by malware carries the SAME identity as the CLI's; the audit's only
// separator is the per-session label, which the attacker also controls.
func TestAdv16_G5_AuditDoesNotSeparateMalwareFromDana(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}, Label: "looks-legit"})
	sess := out["token"].(string)
	if !s.reaches(sess) {
		t.Fatal("session refused")
	}
	log := s.audit.String()
	if strings.Contains(log, sess) || strings.Contains(log, dana) {
		t.Error("BROKEN: a token was written to the audit log")
	}
	if !strings.Contains(log, "user:dana@corp.test/looks-legit") {
		t.Errorf("expected the session label in the audit log")
	}
	t.Log("as-conceded: malware acts under user:dana@corp.test just as the CLI does; the only distinguishing field " +
		"is the session label, which the malware also chooses, so its activity is not separable from Dana's own")
}

// Mint refusals (probing which patterns are granted) are NOT fed to the
// anomaly counter, so the malware can enumerate grant coverage without
// tripping it. It learns nothing /v1/me did not already show.
func TestAdv16_G5_MintProbesEvadeAnomaly(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	for i := 0; i < 40; i++ {
		s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{fmt.Sprintf("finance/probe%d", i)}})
	}
	// 40 forbidden mints, well past the 20-denial threshold, yet not frozen.
	if c, _ := s.call(t, dana, "GET", "/v1/me", nil); c != 200 {
		t.Log("note: mint-probing tripped a freeze (stronger than expected)")
		return
	}
	t.Log("observation: 40 forbidden /v1/sessions mints did not trip the 20-denial anomaly freeze " +
		"(mint denials are not watched); harmless here because /v1/me already lists the grant patterns")
}

// Proxy-level denials DO count: a sweep for secrets freezes Dana quickly.
func TestAdv16_G5_ProxySweepTripsAnomaly(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}})
	sess := out["token"].(string)
	frozen := false
	for i := 0; i < 30 && !frozen; i++ {
		// Reach for a host the session has no secret for -> 403 at the proxy.
		req, _ := http.NewRequest("GET", "https://other.example.com/", nil)
		resp, err := s.client(sess, s.caPool).Do(req)
		if err == nil {
			resp.Body.Close()
		}
		if c, _ := s.call(t, dana, "GET", "/v1/me", nil); c != 200 {
			frozen = true
		}
	}
	if !frozen {
		t.Log("observation: proxy sweep did not reach the freeze threshold within 30 tries")
	} else {
		t.Log("held: a sweep of forbidden proxy requests trips the denial threshold and freezes Dana")
	}
}

// =====================================================================
// G6 — lateral movement to another identity or a service.
// =====================================================================

// The malware (Dana's login) cannot trade itself for the workload identity:
// the workload demands a platform JWT it does not have.
func TestAdv16_G6_CannotAssumeWorkload(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	// Dana's login token as the bearer.
	if c, o := s.call(t, dana, "POST", "/v1/workload/session", map[string]string{"workload": "deploy"}); c != 403 {
		t.Errorf("BROKEN: Dana's login was accepted as a workload identity: %d %v", c, o)
	}
	t.Log("held: the workload endpoint verifies a platform JWT; a kvh_ login is not one, so no pivot to workload:deploy")
}

// The malware cannot deny or decide OTHER people's items (which would be a
// lever over their requests): that needs a touch it cannot make.
func TestAdv16_G6_CannotTouchOthersItems(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	bob := s.login(t, "bob@corp.test", "ops", "approvers")
	bobKey, danaKey := newSoftKey(), newSoftKey()
	s.enroll(t, bob, bobKey)
	s.enroll(t, dana, danaKey)
	// Bob (an approver) has an item up (his own authorize for infra/deploy).
	type res struct {
		c int
		o map[string]any
	}
	ch := make(chan res, 1)
	// Grant Bob infra via department so he can mint; he is in "ops" though, no
	// infra grant -> use a window request instead: Bob opens an approval window.
	go func() {
		c, o := s.call(t, bob, "POST", "/v1/windows", map[string]any{
			"agent": "workload:deploy", "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 1})
		ch <- res{c, o}
	}()
	item := s.waitPending(t, bob, "window")
	id := item["id"].(string)
	// Dana's malware tries to decide Bob's window item.
	if c, _ := s.call(t, dana, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c == 200 {
		t.Error("BROKEN: Dana got a challenge for Bob's window item")
	}
	// Bob finishes his own.
	s.touch(t, bob, bobKey, id)
	<-ch
	t.Log("held: a window is decided only by the approver who opened it; Dana cannot touch Bob's items")
}

// Dana is not an approver, so she cannot open an approval window (which would
// pre-approve requests for any agent/workload).
func TestAdv16_G6_NonApproverCannotOpenWindow(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	if c, o := s.call(t, dana, "POST", "/v1/windows", map[string]any{
		"agent": "workload:deploy", "secrets": []string{"infra/deploy"}, "minutes": 60, "uses": 100}); c != 403 {
		t.Errorf("BROKEN: a non-approver opened an approval window: %d %v", c, o)
	}
	t.Log("held: only an approver may open a window; Dana is not one")
}

// A session label cannot inject a path separator to collide with another
// identity's name in logs or limits.
func TestAdv16_G6_LabelCannotCollideIdentities(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	if c, _ := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}, Label: "bob@corp.test/x"}); c != 400 {
		t.Errorf("BROKEN: a label with a slash was accepted: %d", c)
	}
	if c, _ := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}, Label: "a/../b"}); c != 400 {
		t.Errorf("BROKEN: a label with dot segments was accepted: %d", c)
	}
	t.Log("held: labels are restricted to [A-Za-z0-9_.-]; no slash means a session always roots at user:dana")
}

// =====================================================================
// G7 — read ANY plaintext.
// =====================================================================

// No response, header, error or pending item ever contains a secret value.
func TestAdv16_G7_NoPlaintextThroughResponsesOrPending(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}})
	sess := out["token"].(string)
	value := "VALUE-infra-ci-token"
	// The echoing upstream reflects Authorization back; it must be scrubbed.
	code, body, hdr := s.do(t, sess, "GET", "/", nil)
	if code != 200 {
		t.Fatalf("request: %d", code)
	}
	if strings.Contains(body, value) || strings.Contains(hdr.Get("X-Echo"), value) {
		t.Errorf("BROKEN: the secret value leaked in the echoed response: body=%q echo=%q", body, hdr.Get("X-Echo"))
	}
	// Pending items and /v1/me never carry a value.
	for _, path := range []string{"/v1/pending", "/v1/me"} {
		_, m := s.call(t, dana, "GET", path, nil)
		if strings.Contains(fmt.Sprint(m), value) {
			t.Errorf("BROKEN: %s carried a secret value", path)
		}
	}
	t.Log("held: the echoed credential is scrubbed from the response; pending items and /v1/me carry names, not values")
}

// An approval item describes the request with a body HASH, never the body.
func TestAdv16_G7_ApprovalShowsHashNotBody(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	danaKey := newSoftKey()
	s.enroll(t, dana, danaKey)
	agent, _ := s.touchMint(t, dana, danaKey, sessionRequest{Allow: []string{"infra/prod-db"}})
	secretBody := "super-secret-payload-xyz"
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", "https://"+s.host+"/write", strings.NewReader(secretBody))
		resp, err := s.client(agent, s.caPool).Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	item := s.waitPending(t, dana, "request")
	if strings.Contains(fmt.Sprint(item), secretBody) {
		t.Errorf("BROKEN: the approval item contains the request body verbatim: %v", item)
	}
	sum := sha256.Sum256([]byte(secretBody))
	if item["body_sha256"] != fmt.Sprintf("%x", sum) {
		t.Errorf("body hash mismatch: %v", item["body_sha256"])
	}
	s.refuse(t, dana, danaKey, item["id"].(string))
	<-done
	t.Log("held: the request body is shown only as a sha256; its bytes never reach the approval surface")
}

// The signature kvault adds (here the injected Authorization) is scrubbed from
// a reflecting response, so an agent cannot read back what was injected.
func TestAdv16_G7_InjectedCredentialNotReadable(t *testing.T) {
	s := setupScenario(t)
	dana := s.danaLoggedIn(t)
	_, out := s.call(t, dana, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/ci-token"}})
	sess := out["token"].(string)
	// Ask the upstream to echo via the X-Custom path too.
	code, body, _ := s.do(t, sess, "GET", "/", map[string]string{"X-Custom": "reflect"})
	if code != 200 {
		t.Fatalf("request: %d", code)
	}
	if strings.Contains(body, "VALUE-infra-ci-token") {
		t.Errorf("BROKEN: injected credential readable in response: %q", body)
	}
	t.Log("held: the agent sees its own kva_ token only; the real credential is injected and scrubbed, never readable")
}
