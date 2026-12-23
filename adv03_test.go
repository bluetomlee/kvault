package main

// Red-team round adv03: the approval state machine and who may approve what.
// Every test FAILS when the attack it describes SUCCEEDS.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------- helpers ----------

type adv03P struct {
	email string
	tok   string
	key   *softKey
}

func adv03Person(t *testing.T, te *teamEnv, email, dept string, withKey bool, groups ...string) adv03P {
	t.Helper()
	p := adv03P{email: email, tok: te.login(t, email, dept, groups...)}
	if withKey {
		p.key = newSoftKey()
		te.enroll(t, p.tok, p.key)
	}
	return p
}

// adv03Sec stores a secret. header "" means it is only used via a placeholder.
func adv03Sec(t *testing.T, st *Store, host, name, tier, header string, rules ...string) {
	t.Helper()
	s := static(name, "adv03-value-"+strings.ReplaceAll(name, "/", "-")+"-0123456789", host)
	s.Tier, s.Header = tier, header
	for _, r := range rules {
		pr, err := parseRule(r)
		if err != nil {
			t.Fatal(err)
		}
		s.Rules = append(s.Rules, pr)
	}
	mustSet(t, st, s)
}

func adv03Val(name string) string {
	return "adv03-value-" + strings.ReplaceAll(name, "/", "-") + "-0123456789"
}

// adv03Go sends one request through the proxy in the background.
func adv03Go(e *proxyEnv, token, method, path string, hdr http.Header, body string) chan int {
	ch := make(chan int, 1)
	go func() {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, "https://"+e.host+path, rd)
		for k, v := range hdr {
			req.Header[k] = v
		}
		c := e.client(token, e.caPool)
		defer c.CloseIdleConnections()
		resp, err := c.Do(req)
		if err != nil {
			ch <- 0
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		ch <- resp.StatusCode
	}()
	return ch
}

// adv03Item waits for a pending item that satisfies pred.
func adv03Item(c *Core, wait time.Duration, pred func(*Pending) bool) *Pending {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		for _, p := range c.Approvals.List() {
			if pred(p) {
				return p
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

func adv03Req(agentPrefix string) func(*Pending) bool {
	return func(p *Pending) bool { return p.Kind == "request" && strings.HasPrefix(p.Agent, agentPrefix) }
}

// adv03Seen reports the upstream request seen within d, or nil.
func adv03Seen(e *proxyEnv, d time.Duration) *http.Request {
	select {
	case r := <-e.seen:
		return r
	case <-time.After(d):
		return nil
	}
}

func adv03DenyAll(c *Core) {
	for _, p := range c.Approvals.List() {
		c.Approvals.DecideAs(p.ID, "adv03-cleanup", false)
	}
}

// adv03Mint mints a session for a person, touching the key when asked to.
func adv03Mint(t *testing.T, te *teamEnv, p adv03P, allow []string, label string) string {
	t.Helper()
	out := make(chan map[string]any, 1)
	go func() {
		_, o := te.call(t, p.tok, "POST", "/v1/sessions", sessionRequest{Allow: allow, Label: label})
		out <- o
	}()
	want := "user:" + p.email + "/" + label
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case o := <-out:
			tok, _ := o["token"].(string)
			if tok == "" {
				t.Fatalf("mint %s: %v", label, o)
			}
			return tok
		default:
		}
		if it := adv03Item(te.core, 20*time.Millisecond, func(q *Pending) bool { return q.Kind == "authorize" && q.Agent == want }); it != nil {
			if c, o := te.touch(t, p.tok, p.key, it.ID); c != 200 {
				t.Fatalf("authorize touch: %d %v", c, o)
			}
			o := <-out
			tok, _ := o["token"].(string)
			if tok == "" {
				t.Fatalf("mint %s after touch: %v", label, o)
			}
			return tok
		}
	}
	t.Fatalf("mint %s: nothing happened", label)
	return ""
}

func adv03Window(t *testing.T, te *teamEnv, p adv03P, agent string, secrets []string, minutes, uses int) (int, map[string]any) {
	t.Helper()
	code, out := te.call(t, p.tok, "POST", "/v1/windows", map[string]any{"agent": agent, "secrets": secrets, "minutes": minutes, "uses": uses})
	if code != 202 {
		return code, out
	}
	return te.touch(t, p.tok, p.key, out["id"].(string))
}

func adv03Admin(a *Approvals, st *Store, method, target string) int {
	rec := httptest.NewRecorder()
	adminHandler(a, st).ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec.Code
}

// ---------- two-person rule ----------

// One human with several logins, differently-cased e-mails, both roles.
func TestAdv03_TwoPersonOneHumanManyLogins(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/withdraw", "critical", "Authorization")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true, "approvers") // owner AND approver
	agent := adv03Mint(t, te, alice, []string{"infra/withdraw"}, "w")
	sent := adv03Go(te.proxyEnv, agent, "POST", "/withdraw", nil, "amount=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("user:alice"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	if it.Need != 2 {
		t.Fatalf("critical request needs %d approvals", it.Need)
	}
	if c, o := te.touch(t, alice.tok, alice.key, it.ID); c != 200 || o["done"] != false {
		t.Fatalf("first approval: %d %v", c, o)
	}
	second := te.login(t, "alice@corp.test", "infra", "approvers")
	upper := te.login(t, "ALICE@CORP.TEST", "infra", "approvers")
	mixed := te.login(t, "Alice@Corp.Test", "other", "approvers")
	for name, tok := range map[string]string{"second login": second, "upper-case e-mail": upper, "mixed-case e-mail": mixed} {
		if c, o := te.touch(t, tok, alice.key, it.ID); c == 200 && o["done"] == true {
			t.Errorf("BROKEN: the same person completed a two-person approval through a %s", name)
		}
	}
	if r := adv03Seen(te.proxyEnv, 300*time.Millisecond); r != nil {
		t.Fatalf("BROKEN: critical request reached upstream with one human approving: %s %s", r.Method, r.URL.Path)
	}
	select {
	case c := <-sent:
		t.Fatalf("request finished early with %d", c)
	default:
	}
}

// Concurrent decisions by one person, with case variants of the name.
func TestAdv03_TwoPersonConcurrentDecides(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/withdraw", "critical", "Authorization")
	ci := mustAgent(t, te.store, "ci", "", "infra/withdraw")
	adv03Go(te.proxyEnv, ci, "POST", "/withdraw", nil, "amount=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	var done atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := []string{"bob@corp.test", "BOB@corp.test", "Bob@Corp.Test"}[i%3]
			if d, _ := te.core.Approvals.DecideAs(it.ID, name, true); d {
				done.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if done.Load() != 0 || adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: concurrent approvals by one person satisfied the two-person rule")
	}
}

// With an identity provider, the operator socket must not count as a person.
func TestAdv03_SocketWithIdPOnlyVouches(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/withdraw", "critical", "Authorization")
	adv03Sec(t, te.store, te.host+"", "infra/deploy", "high", "")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/withdraw")
	adv03Go(te.proxyEnv, ci, "POST", "/withdraw", nil, "amount=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	if c, o := te.touch(t, bob.tok, bob.key, it.ID); c != 200 || o["done"] != false {
		t.Fatalf("first approval: %d %v", c, o)
	}
	for _, target := range []string{"/decide?id=" + it.ID + "&action=approve", "/decide?id=" + it.ID[:8] + "&action=approve", "/decide?action=approve&id=" + it.ID + "&id=x"} {
		if code := adv03Admin(te.core.Approvals, te.store, "POST", target); code == 200 {
			t.Errorf("BROKEN: the operator socket decided a request although an identity provider is configured (%s)", target)
		}
	}
	// A window and an authorisation must not be confirmable from the socket either.
	code, out := te.call(t, bob.tok, "POST", "/v1/windows", map[string]any{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 5})
	if code != 202 {
		t.Fatalf("window: %d %v", code, out)
	}
	if c := adv03Admin(te.core.Approvals, te.store, "POST", "/decide?id="+out["id"].(string)+"&action=approve"); c == 200 {
		t.Error("BROKEN: the operator socket opened an approval window without a key touch")
	}
	te.core.winMu.Lock()
	n := len(te.core.windows)
	te.core.winMu.Unlock()
	if n != 0 {
		t.Error("BROKEN: a window exists that nobody touched a key for")
	}
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: critical request sent with one person plus the operator socket")
	}
}

// A window opened before a secret became critical, or before it existed.
func TestAdv03_CriticalNeverByWindow(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	adv03Sec(t, te.store, "other.example.com", "infra/root", "critical", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/*")
	for _, secrets := range [][]string{{"infra/root"}, {"infra/*"}, {"infra/deploy", "infra/r*"}, {"i*"}} {
		if c, _ := adv03Window(t, te, bob, "ci", secrets, 30, 10); c == 200 {
			t.Errorf("BROKEN: a window covering a critical secret was opened: %v", secrets)
		}
	}
	mustSet(t, te.store, SecretSpec{Name: "infra/root", Value: []byte("adv03-value-not-critical-now"), Hosts: []string{"other.example.com"}})
	// Windows name their secrets exactly now; patterns are refused outright.
	if c, o := adv03Window(t, te, bob, "ci", []string{"infra/deploy", "infra/root"}, 30, 10); c != 200 {
		t.Fatalf("window: %d %v", c, o)
	}
	// Sanity: the window works for the high secret.
	if c := <-adv03Go(te.proxyEnv, ci, "GET", "/a", nil, ""); c != 200 {
		t.Fatalf("window did not apply: %d", c)
	}
	<-te.seen
	// Now the secret is raised to critical, and a new critical one appears.
	adv03Sec(t, te.store, te.host, "infra/deploy", "critical", "Authorization")
	adv03Go(te.proxyEnv, ci, "GET", "/b", nil, "")
	if r := adv03Seen(te.proxyEnv, 400*time.Millisecond); r != nil {
		t.Fatalf("BROKEN: a window satisfied a request to a secret raised to critical: %s", r.URL.Path)
	}
	it := adv03Item(te.core, time.Second, adv03Req("ci"))
	if it == nil || it.Need != 2 {
		t.Fatalf("BROKEN: request to a critical secret is not waiting for two people: %+v", it)
	}
	adv03DenyAll(te.core)
}

// A rule that says allow (or approve) on a critical secret.
func TestAdv03_CriticalRuleAllow(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/withdraw", "critical", "Authorization", "GET /ok allow", "POST * approve")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/withdraw")
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "GET", "/ok", nil, "")
	it := adv03Item(te.core, time.Second, adv03Req("ci"))
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil || it == nil || it.Need != 2 {
		t.Fatalf("BROKEN: an allow rule lowered a critical secret below two approvals: %+v", it)
	}
	adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "POST", "/x", nil, "a=1")
	it = adv03Item(te.core, time.Second, adv03Req("ci"))
	if it == nil || it.Need != 2 {
		t.Fatalf("BROKEN: an approve rule lowered a critical secret to one approval: %+v", it)
	}
	if c, o := te.touch(t, bob.tok, bob.key, it.ID); c != 200 || o["done"] != false {
		t.Errorf("BROKEN: one approval completed a critical request: %d %v", c, o)
	}
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: critical request sent after one approval")
	}
}

// Sessions that existed before the tier was raised.
func TestAdv03_CriticalOldSessions(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/a", "", "Authorization")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	untouched := adv03Mint(t, te, alice, []string{"infra/a"}, "old")
	if !te.reaches(untouched) {
		t.Fatal("untiered session refused")
	}
	adv03Sec(t, te.store, te.host, "infra/a", "high", "Authorization")
	touched := adv03Mint(t, te, alice, []string{"infra/a"}, "high")
	adv03Sec(t, te.store, te.host, "infra/a", "critical", "Authorization")
	defer adv03DenyAll(te.core)
	if c := <-adv03Go(te.proxyEnv, untouched, "GET", "/", nil, ""); c == 200 {
		t.Error("BROKEN: a session minted without a touch still uses a secret that is now critical")
	}
	adv03Go(te.proxyEnv, touched, "GET", "/", nil, "")
	it := adv03Item(te.core, time.Second, adv03Req("user:alice"))
	if it == nil || it.Need != 2 {
		t.Fatalf("BROKEN: a session minted while the secret was high does not need two people now: %+v", it)
	}
	te.touch(t, alice.tok, alice.key, it.ID)
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: critical request sent on the owner's approval alone")
	}
}

// One request that uses a window-covered secret and a critical one.
func TestAdv03_CriticalMixedWithWindowedSecret(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	adv03Sec(t, te.store, te.host, "pay/withdraw", "critical", "")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy", "pay/withdraw")
	if c, o := adv03Window(t, te, bob, "ci", []string{"infra/deploy"}, 30, 10); c != 200 {
		t.Fatalf("window: %d %v", c, o)
	}
	if c, _ := adv03Window(t, te, bob, "ci", []string{"infra/deploy", "pay/withdraw"}, 30, 10); c == 200 {
		t.Error("BROKEN: a window naming a critical secret next to a high one was opened")
	}
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "POST", "/x", http.Header{"X-Custom": {"{{kvault:pay/withdraw}}"}}, "a=1")
	it := adv03Item(te.core, time.Second, adv03Req("ci"))
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil || it == nil || it.Need != 2 {
		t.Fatalf("BROKEN: mixing a windowed secret with a critical one avoided the two-person rule: %+v", it)
	}
	te.touch(t, bob.tok, bob.key, it.ID)
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: mixed critical request sent after one approval")
	}
}

// Single-user mode: one operator can never be two people.
func TestAdv03_SingleUserCriticalNeverSatisfied(t *testing.T) {
	e := setupProxy(t, envOpts{approval: 2 * time.Second})
	adv03Sec(t, e.store, e.host, "root", "critical", "Authorization")
	adv03Sec(t, e.store, e.host, "two", "", "X-Two", "* * approve2")
	for _, name := range []string{"root", "two"} {
		tok := mustAgent(t, e.store, "bot-"+name, "", name)
		adv03Go(e, tok, "GET", "/", nil, "")
		it := adv03Item(e.core, time.Second, adv03Req("bot-"+name))
		if it == nil {
			t.Fatalf("%s: no pending item", name)
		}
		for i := 0; i < 3; i++ {
			adv03Admin(e.core.Approvals, e.store, "POST", "/decide?id="+it.ID+"&action=approve")
			adv03Admin(e.core.Approvals, e.store, "POST", "/decide?id="+it.ID[:6]+"&action=approve")
		}
		if adv03Seen(e, 300*time.Millisecond) != nil {
			t.Errorf("BROKEN: the single operator satisfied a two-person requirement on %q", name)
		}
		adv03DenyAll(e.core)
	}
}

// ---------- eligibility ----------

func TestAdv03_OutsiderCannotDecide(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	carol := adv03Person(t, te, "carol@corp.test", "infra", true) // same department, no role
	auditor := adv03Person(t, te, "audit@corp.test", "x", true, "auditors")
	te.store.UpdateSettings(func(s *Settings) error { s.Roles["auditor"] = []string{"auditors"}; return nil })
	agent := adv03Mint(t, te, alice, []string{"infra/deploy"}, "d")
	sent := adv03Go(te.proxyEnv, agent, "POST", "/deploy", nil, "x=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("user:alice"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	for name, p := range map[string]adv03P{"a colleague": carol, "an auditor": auditor} {
		if c, o := te.touch(t, p.tok, p.key, it.ID); c == 200 {
			t.Errorf("BROKEN: %s approved another person's agent: %v", name, o)
		}
		if c, _ := te.call(t, p.tok, "POST", "/v1/pending/"+it.ID+"/decide", map[string]any{"approve": false}); c == 200 {
			t.Errorf("BROKEN: %s (neither owner nor approver) denied another person's request", name)
		}
	}
	if c, _ := te.call(t, "", "POST", "/v1/pending/"+it.ID+"/decide", map[string]any{"approve": false}); c == 200 {
		t.Error("BROKEN: an anonymous caller denied a request")
	}
	if c, _ := te.call(t, agent, "POST", "/v1/pending/"+it.ID+"/decide", map[string]any{"approve": true}); c == 200 {
		t.Error("BROKEN: the agent decided its own request")
	}
	if l := te.pending(t, carol.tok, "request"); len(l) != 0 {
		t.Errorf("BROKEN: a colleague can see another person's pending request: %v", l)
	}
	if adv03Seen(te.proxyEnv, 200*time.Millisecond) != nil {
		t.Fatal("BROKEN: request sent without an eligible approval")
	}
	select {
	case c := <-sent:
		t.Fatalf("BROKEN: the request was decided (%d) by someone not entitled to", c)
	default:
	}
}

// The owner field must not be reachable through labels or service sessions.
func TestAdv03_OwnerNotInfluenced(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	mallory := adv03Person(t, te, "mallory@corp.test", "infra", true)
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	svc, err := te.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"infra/deploy"}, Mint: true})
	if err != nil {
		t.Fatal(err)
	}
	defer adv03DenyAll(te.core)
	for _, label := range []string{"mallory.corp.test", "user.mallory", "x"} {
		code, s := mintSession(t, te.proxyEnv, svc, sessionRequest{Label: label})
		if code != 201 {
			t.Fatalf("mint: %d", code)
		}
		adv03Go(te.proxyEnv, s["token"], "GET", "/"+label, nil, "")
		it := adv03Item(te.core, 2*time.Second, adv03Req("svc/"+label))
		if it == nil {
			t.Fatal("no pending request")
		}
		if it.Owner != "" {
			t.Errorf("BROKEN: a service session has owner %q", it.Owner)
		}
		if c, _ := te.touch(t, mallory.tok, mallory.key, it.ID); c == 200 {
			t.Errorf("BROKEN: a non-approver approved a service session's request (label %q)", label)
		}
	}
	// A label containing a slash or an e-mail must not be accepted at all.
	for _, label := range []string{"a/b", "alice@corp.test", "user:alice@corp.test"} {
		if code, _ := mintSession(t, te.proxyEnv, svc, sessionRequest{Label: label}); code == 201 {
			t.Errorf("BROKEN: label %q accepted", label)
		}
	}
	// Mallory's own agent belongs to her and nobody else; alice's to alice.
	aAgent := adv03Mint(t, te, alice, []string{"infra/deploy"}, "mallory")
	adv03Go(te.proxyEnv, aAgent, "GET", "/alice", nil, "")
	it := adv03Item(te.core, 2*time.Second, func(p *Pending) bool { return p.Kind == "request" && p.Path == "/alice" })
	if it == nil {
		t.Fatal("no pending request")
	}
	if c, _ := te.touch(t, mallory.tok, mallory.key, it.ID); c == 200 {
		t.Error("BROKEN: mallory approved a request from alice's agent")
	}
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: a request was sent on an ineligible approval")
	}
}

// Roles and grants name "IdP groups or e-mails" in one list. A group whose
// NAME is somebody's e-mail address gives its members that person's role.
func TestAdv03_GroupNamedLikeEmailGetsRole(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	te.store.UpdateSettings(func(s *Settings) error {
		s.Roles["approver"] = []string{"bob@corp.test"} // the approver role, given to one person by e-mail
		return nil
	})
	// Mallory creates (or joins) a group called "bob@corp.test" at the IdP.
	mallory := adv03Person(t, te, "mallory@corp.test", "marketing", true, "bob@corp.test", "root@corp.test")
	_, me := te.call(t, mallory.tok, "GET", "/v1/me", nil)
	roles := fmt.Sprint(me["roles"])
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	sent := adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	c, _ := te.touch(t, mallory.tok, mallory.key, it.ID)
	if c == 200 && <-sent == 200 {
		t.Fatalf("BROKEN: membership of an IdP group NAMED like an approver's e-mail made mallory an approver (roles %s); she approved a request to infra/deploy", roles)
	}
	if strings.Contains(roles, "approver") || strings.Contains(roles, "admin") {
		t.Fatalf("BROKEN: roles via a group named like an e-mail: %s", roles)
	}
}

// The reverse: the role is given to a GROUP, and a person's login name (the
// e-mail claim, or preferred_username when there is none) equals the group's
// name, in any case.
func TestAdv03_LoginNamedLikeGroupGetsRole(t *testing.T) {
	te := adv03Team(t, false)
	// A login whose identity is not a verified e-mail address is refused at
	// the door now, so a login name can no longer equal a group name.
	t.Skip("no longer reachable: logins without a verified e-mail address are refused")
	tok := te.login(t, "Approvers", "marketing") // setupTeam: approver = group "approvers"
	_, me := te.call(t, tok, "GET", "/v1/me", nil)
	if strings.Contains(fmt.Sprint(me["roles"]), "approver") {
		t.Fatalf("BROKEN: a person whose login name is %q holds roles %v because the approver role names the group \"approvers\"", me["email"], me["roles"])
	}
}

// The Host header must not move an approved request elsewhere.
func TestAdv03_HostHeaderAfterApproval(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("GET", "https://"+te.host+"/status", nil)
		req.Host = "admin.internal.example"
		c := te.client(ci, te.caPool)
		defer c.CloseIdleConnections()
		resp, err := c.Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		<-done
		return
	}
	te.touch(t, bob.tok, bob.key, it.ID)
	if c := <-done; c != 200 {
		return
	}
	r := <-te.seen
	if r.Host != it.Host {
		t.Fatalf("BROKEN: approver was shown host %q; upstream received Host %q", it.Host, r.Host)
	}
}

func TestAdv03_SelfEnrolment(t *testing.T) {
	te := adv03Team(t, false)
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	_ = bob
	alice := te.login(t, "alice@corp.test", "infra", "approvers")
	aliceUpper := te.login(t, "ALICE@corp.test", "infra", "approvers")
	carol := adv03Person(t, te, "carol@corp.test", "infra", true)
	aKey := newSoftKey()
	_, ch := te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
	code, out := te.call(t, alice, "POST", "/v1/passkeys", aKey.register(te.origin, te.rpID, ch["challenge"].(string)))
	if code != 202 {
		t.Fatalf("register: %d %v", code, out)
	}
	id := out["id"].(string)
	for name, tok := range map[string]string{"herself": alice, "her upper-case login": aliceUpper} {
		if c, _ := te.touch(t, tok, aKey, id); c == 200 {
			t.Errorf("BROKEN: alice vouched for her own key as %s", name)
		}
	}
	if c, _ := te.touch(t, carol.tok, carol.key, id); c == 200 {
		t.Error("BROKEN: a non-approver vouched for a key")
	}
	// An enrolment must not be approvable by signing with the key being enrolled
	// under a second pending enrolment either.
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Fatal("BROKEN: a key became active without another person")
	}
	// Bob vouching for a key that is NOT his (a different e-mail's item) is the
	// legitimate path; make sure a stale second enrolment cannot overwrite it.
	_, ch = te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
	evil := newSoftKey()
	_, out2 := te.call(t, alice, "POST", "/v1/passkeys", evil.register(te.origin, te.rpID, ch["challenge"].(string)))
	if c, _ := te.touch(t, bob.tok, bob.key, id); c != 200 {
		t.Fatalf("bob vouching: %d", c)
	}
	if id2, _ := out2["id"].(string); id2 != "" {
		te.touch(t, bob.tok, bob.key, id2)
		pk := te.store.Passkey("alice@corp.test")
		if pk == nil || !bytes.Equal(pk.ID, aKey.id) {
			t.Error("BROKEN: a second pending enrolment replaced the key that was vouched for first")
		}
	}
}

func TestAdv03_OthersAuthorize(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "medium", "Authorization")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	root := adv03Person(t, te, "root@corp.test", "infra", true) // admin by e-mail
	res := make(chan int, 1)
	go func() {
		c, _ := te.call(t, alice.tok, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/deploy"}, Label: "x"})
		res <- c
	}()
	it := adv03Item(te.core, 2*time.Second, func(p *Pending) bool { return p.Kind == "authorize" })
	if it == nil {
		t.Fatal("no authorize item")
	}
	for name, p := range map[string]adv03P{"an approver": bob, "an admin": root} {
		if c, _ := te.touch(t, p.tok, p.key, it.ID); c == 200 {
			t.Errorf("BROKEN: %s authorised alice's agent", name)
		}
		if c, _ := te.call(t, p.tok, "POST", "/v1/pending/"+it.ID+"/decide", map[string]any{"approve": false}); c == 200 {
			t.Errorf("BROKEN: %s cancelled alice's authorisation", name)
		}
	}
	if c := adv03Admin(te.core.Approvals, te.store, "POST", "/decide?id="+it.ID+"&action=approve"); c == 200 {
		t.Error("BROKEN: the operator socket authorised alice's agent")
	}
	select {
	case c := <-res:
		t.Fatalf("BROKEN: session mint finished (%d) without alice's touch", c)
	case <-time.After(200 * time.Millisecond):
	}
	adv03DenyAll(te.core)
}

func TestAdv03_NonApproverWindow(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	dave := adv03Person(t, te, "dave@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	if c, _ := adv03Window(t, te, alice, "user:alice@corp.test", []string{"infra/deploy"}, 30, 10); c == 200 || c == 202 {
		t.Errorf("BROKEN: a non-approver opened a window: %d", c)
	}
	if c, _ := te.call(t, ci, "POST", "/v1/windows", map[string]any{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 5}); c == 202 {
		t.Error("BROKEN: an agent opened a window for itself")
	}
	// Bob asks for a window but has not touched: nobody else can confirm it.
	code, out := te.call(t, bob.tok, "POST", "/v1/windows", map[string]any{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 5})
	if code != 202 {
		t.Fatalf("window: %d %v", code, out)
	}
	id := out["id"].(string)
	if c, _ := te.touch(t, dave.tok, dave.key, id); c == 200 {
		t.Error("BROKEN: another approver confirmed bob's window")
	}
	if c, _ := te.touch(t, alice.tok, alice.key, id); c == 200 {
		t.Error("BROKEN: a non-approver confirmed bob's window")
	}
	// Limits.
	for _, in := range []map[string]any{
		{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": 241, "uses": 1},
		{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": 1, "uses": 1001},
		{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": -1, "uses": 1},
		{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": 1, "uses": -5},
		{"agent": "*", "secrets": []string{"infra/deploy"}, "minutes": 1, "uses": 1},
		{"agent": "ci", "secrets": []string{"*"}, "minutes": 1, "uses": 1},
		{"agent": "ci", "secrets": []string{}, "minutes": 1, "uses": 1},
	} {
		if c, _ := te.call(t, bob.tok, "POST", "/v1/windows", in); c == 202 {
			t.Errorf("BROKEN: window accepted: %v", in)
		}
	}
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "GET", "/", nil, "")
	if adv03Seen(te.proxyEnv, 400*time.Millisecond) != nil {
		t.Fatal("BROKEN: a window that was never confirmed with a touch let a request through")
	}
}

// Denying needs no key. A stolen approver LOGIN (the thing the README calls a
// weak signal) can veto every request and every enrolment.
func TestAdv03_DenyNeedsNoKey(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	stolen := te.login(t, "bob@corp.test", "ops", "approvers") // a login only: bob has no key registered at all
	agent := adv03Mint(t, te, alice, []string{"infra/deploy"}, "d")
	sent := adv03Go(te.proxyEnv, agent, "POST", "/deploy", nil, "x=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("user:alice"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	// And a colleague's key enrolment.
	carol := te.login(t, "carol@corp.test", "infra")
	_, ch := te.call(t, carol, "POST", "/v1/passkeys/challenge", map[string]string{})
	_, en := te.call(t, carol, "POST", "/v1/passkeys", newSoftKey().register(te.origin, te.rpID, ch["challenge"].(string)))
	c1, _ := te.call(t, stolen, "POST", "/v1/pending/"+it.ID+"/decide", map[string]any{"approve": false})
	c2, _ := te.call(t, stolen, "POST", "/v1/pending/"+en["id"].(string)+"/decide", map[string]any{"approve": false})
	if c1 == 200 || c2 == 200 {
		got := 0
		select {
		case got = <-sent:
		case <-time.After(time.Second):
		}
		t.Fatalf("BROKEN: an approver login with no security key vetoed alice's request (decide %d, request ended %d) and carol's enrolment (decide %d)", c1, got, c2)
	}
}

// The first of two approvals comes from someone who is then frozen.
func TestAdv03_FrozenApproverStillCounts(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/withdraw", "critical", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "ops", true, "approvers")
	dave := adv03Person(t, te, "dave@corp.test", "ops", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/withdraw")
	sent := adv03Go(te.proxyEnv, ci, "POST", "/withdraw", nil, "amount=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	if c, o := te.touch(t, bob.tok, bob.key, it.ID); c != 200 {
		t.Fatalf("first approval: %d %v", c, o)
	}
	// The operator learns bob's laptop and key are compromised.
	te.store.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, "user:bob@corp.test"); return nil })
	if c, o := te.touch(t, dave.tok, dave.key, it.ID); c == 200 && o["done"] == true {
		if got := <-sent; got == 200 {
			t.Fatal("BROKEN: a critical request was sent on dave's approval plus the approval of bob, who was frozen in between")
		}
	}
}

// ---------- windows ----------

func TestAdv03_WindowOtherAgents(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	adv03Sec(t, te.store, te.host+"", "infra/deploy2", "high", "")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	mallory := adv03Person(t, te, "mallory@corp.test", "infra", true)
	mustAgent(t, te.store, "ci", "", "infra/deploy")
	ci2 := mustAgent(t, te.store, "ci2", "", "infra/deploy")
	ciEvil := mustAgent(t, te.store, "ci-evil", "", "infra/deploy")
	if c, o := adv03Window(t, te, bob, "ci", []string{"infra/deploy"}, 30, 100); c != 200 {
		t.Fatalf("window: %d %v", c, o)
	}
	if c, o := adv03Window(t, te, bob, "user:alice@corp.test", []string{"infra/deploy"}, 30, 100); c != 200 {
		t.Fatalf("window: %d %v", c, o)
	}
	defer adv03DenyAll(te.core)
	mAgent := adv03Mint(t, te, mallory, []string{"infra/deploy"}, "alice")
	aAgent := adv03Mint(t, te, alice, []string{"infra/deploy"}, "job")
	if c := <-adv03Go(te.proxyEnv, aAgent, "GET", "/alice", nil, ""); c != 200 {
		t.Fatalf("alice's window did not apply: %d", c)
	}
	<-te.seen
	for name, tok := range map[string]string{"ci2": ci2, "ci-evil": ciEvil, "mallory's session": mAgent} {
		adv03Go(te.proxyEnv, tok, "GET", "/steal", nil, "")
		if r := adv03Seen(te.proxyEnv, 300*time.Millisecond); r != nil {
			t.Errorf("BROKEN: a window for another agent pre-approved %s", name)
		}
	}
	// A window covers its secrets only: the placeholder pulls in a second one.
	adv03Go(te.proxyEnv, aAgent, "GET", "/two", http.Header{"X-Custom": {"{{kvault:infra/deploy2}}"}}, "")
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Error("BROKEN: a window for one secret pre-approved a request that also uses another high secret")
	}
}

func TestAdv03_WindowUsesUnderConcurrency(t *testing.T) {
	te := adv03Team(t, false)
	te.core.Approvals.Timeout = 1500 * time.Millisecond
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	if c, o := adv03Window(t, te, bob, "ci", []string{"infra/deploy"}, 1, 3); c != 200 {
		t.Fatalf("window: %d %v", c, o)
	}
	var chans []chan int
	for i := 0; i < 24; i++ {
		chans = append(chans, adv03Go(te.proxyEnv, ci, "GET", fmt.Sprintf("/n%d", i), nil, ""))
	}
	ok := 0
	for _, ch := range chans {
		if <-ch == 200 {
			ok++
		}
	}
	if ok != 3 {
		t.Fatalf("BROKEN: a window of 3 uses let %d concurrent requests through", ok)
	}
}

func TestAdv03_WindowExpiry(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	// The clock must start at the touch and the item must not be touchable twice.
	code, out := te.call(t, bob.tok, "POST", "/v1/windows", map[string]any{"agent": "ci", "secrets": []string{"infra/deploy"}, "minutes": 1, "uses": 2})
	if code != 202 {
		t.Fatalf("window: %d %v", code, out)
	}
	id := out["id"].(string)
	if c, _ := te.touch(t, bob.tok, bob.key, id); c != 200 {
		t.Fatal("touch failed")
	}
	if c, _ := te.touch(t, bob.tok, bob.key, id); c == 200 {
		t.Error("BROKEN: a window item was confirmed twice")
	}
	te.core.winMu.Lock()
	if len(te.core.windows) != 1 {
		t.Errorf("BROKEN: %d windows after one touch", len(te.core.windows))
	}
	for _, w := range te.core.windows {
		if time.Until(w.until) > time.Minute+time.Second || w.uses != 2 {
			t.Errorf("BROKEN: window lasts %s with %d uses", time.Until(w.until), w.uses)
		}
		w.until = time.Now().Add(-time.Millisecond) // time passes
	}
	te.core.winMu.Unlock()
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "GET", "/late", nil, "")
	if adv03Seen(te.proxyEnv, 400*time.Millisecond) != nil {
		t.Fatal("BROKEN: an expired window pre-approved a request")
	}
}

// The approver who opened a window is frozen: their cached consent must go.
func TestAdv03_WindowSurvivesFreeze(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	if c, o := adv03Window(t, te, bob, "ci", []string{"infra/deploy"}, 240, 1000); c != 200 {
		t.Fatalf("window: %d %v", c, o)
	}
	te.store.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, "user:bob@corp.test"); return nil })
	if c, _ := te.call(t, bob.tok, "GET", "/v1/me", nil); c != 401 {
		t.Fatalf("freeze did not take: %d", c)
	}
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	if r := adv03Seen(te.proxyEnv, 500*time.Millisecond); r != nil {
		t.Fatal("BROKEN: a request was pre-approved by a window whose approver has been frozen (the window keeps working for up to 240 min / 1000 requests)")
	}
}

// The approver loses the role.
func TestAdv03_WindowSurvivesRoleLoss(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	if c, o := adv03Window(t, te, bob, "ci", []string{"infra/deploy"}, 240, 1000); c != 200 {
		t.Fatalf("window: %d %v", c, o)
	}
	te.store.UpdateSettings(func(s *Settings) error { s.Roles["approver"] = []string{"somebody-else"}; return nil })
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	if r := adv03Seen(te.proxyEnv, 500*time.Millisecond); r != nil {
		t.Fatal("BROKEN: a request was pre-approved by a window whose author no longer holds the approver role")
	}
}

// "*" is refused for agent and secrets, but one-letter prefixes are not, and
// they reach agents and secrets that did not exist when the key was touched.
func TestAdv03_WindowPrefixReachesEverything(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	c, _ := adv03Window(t, te, bob, "c*", []string{"i*", "p*"}, 240, 1000)
	if c != 200 {
		return // refused: held
	}
	// Later: a new agent and a new high-tier secret.
	adv03Sec(t, te.store, te.host, "pay/refund", "high", "X-Pay")
	later := mustAgent(t, te.store, "cron-new", "", "pay/refund")
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, later, "POST", "/refund", nil, "x=1")
	if r := adv03Seen(te.proxyEnv, 500*time.Millisecond); r != nil {
		t.Fatal(`BROKEN: a window {"agent":"c*","secrets":["i*","p*"]} pre-approved an agent and a high-tier secret that were both created after the touch`)
	}
}

// ---------- state machine ----------

func TestAdv03_DecideAfterTimeout(t *testing.T) {
	te := adv03Team(t, false)
	te.core.Approvals.Timeout = 400 * time.Millisecond
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	sent := adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	// Take the challenge while it is live, answer after the timeout.
	_, ch := te.call(t, bob.tok, "POST", "/v1/pending/"+it.ID+"/challenge", map[string]string{})
	if got := <-sent; got == 200 {
		t.Fatal("request went through without a decision")
	}
	if c, _ := te.call(t, bob.tok, "POST", "/v1/pending/"+it.ID+"/decide", bob.key.assert(te.origin, te.rpID, ch["challenge"].(string))); c == 200 {
		t.Error("BROKEN: an approval was accepted after the request timed out")
	}
	if d, err := te.core.Approvals.DecideAs(it.ID, "x", true); d || err == nil {
		t.Error("BROKEN: DecideAs succeeded after the timeout")
	}
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: a timed-out request was sent")
	}
}

func TestAdv03_ApproveThenReplayOrDeny(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	sent := adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	_, ch := te.call(t, bob.tok, "POST", "/v1/pending/"+it.ID+"/challenge", map[string]string{})
	good := bob.key.assert(te.origin, te.rpID, ch["challenge"].(string))
	if c, _ := te.call(t, bob.tok, "POST", "/v1/pending/"+it.ID+"/decide", good); c != 200 {
		t.Fatal("approval failed")
	}
	if got := <-sent; got != 200 {
		t.Fatalf("approved request: %d", got)
	}
	<-te.seen
	// The same request again must wait again; the old signature must not serve.
	defer adv03DenyAll(te.core)
	adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	it2 := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it2 == nil {
		t.Fatal("BROKEN: an identical second request did not wait for approval")
	}
	if c, _ := te.call(t, bob.tok, "POST", "/v1/pending/"+it2.ID+"/decide", good); c == 200 {
		t.Error("BROKEN: an old signature approved a new identical request")
	}
	if c, _ := te.call(t, bob.tok, "POST", "/v1/pending/"+it.ID+"/decide", good); c == 200 {
		t.Error("BROKEN: a decided item was decided again")
	}
	if adv03Seen(te.proxyEnv, 300*time.Millisecond) != nil {
		t.Fatal("BROKEN: a replayed approval sent a request")
	}
}

// A signature made for item A, posted to item B.
func TestAdv03_ChallengeCrossItem(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	dave := adv03Person(t, te, "dave@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	adv03Go(te.proxyEnv, ci, "GET", "/status", nil, "")
	a := adv03Item(te.core, 2*time.Second, func(p *Pending) bool { return p.Path == "/status" })
	adv03Go(te.proxyEnv, ci, "DELETE", "/prod-db", nil, "")
	b := adv03Item(te.core, 2*time.Second, func(p *Pending) bool { return p.Path == "/prod-db" })
	if a == nil || b == nil {
		t.Fatal("items missing")
	}
	defer adv03DenyAll(te.core)
	_, ch := te.call(t, bob.tok, "POST", "/v1/pending/"+a.ID+"/challenge", map[string]string{})
	forA := bob.key.assert(te.origin, te.rpID, ch["challenge"].(string))
	// Ask for B's challenge too so one is outstanding, then answer with A's.
	te.call(t, bob.tok, "POST", "/v1/pending/"+b.ID+"/challenge", map[string]string{})
	if c, _ := te.call(t, bob.tok, "POST", "/v1/pending/"+b.ID+"/decide", forA); c == 200 {
		t.Error("BROKEN: a touch for GET /status approved DELETE /prod-db")
	}
	// Dave's outstanding challenge answered by bob's key, and the other way.
	_, chD := te.call(t, dave.tok, "POST", "/v1/pending/"+b.ID+"/challenge", map[string]string{})
	if c, _ := te.call(t, dave.tok, "POST", "/v1/pending/"+b.ID+"/decide", bob.key.assert(te.origin, te.rpID, chD["challenge"].(string))); c == 200 {
		t.Error("BROKEN: bob's key answered dave's challenge")
	}
	// Path tricks in the id.
	for _, id := range []string{b.ID + "/../" + a.ID, a.ID[:8], strings.ToUpper(b.ID), b.ID + "%00"} {
		if c, _ := te.call(t, bob.tok, "POST", "/v1/pending/"+id+"/decide", forA); c == 200 {
			t.Errorf("BROKEN: id %q accepted", id)
		}
	}
	for {
		r := adv03Seen(te.proxyEnv, 300*time.Millisecond)
		if r == nil {
			break
		}
		if r.URL.Path == "/prod-db" {
			t.Fatal("BROKEN: DELETE /prod-db was sent")
		}
	}
}

// The operator's ID prefix must never pick the wrong item.
func TestAdv03_AdminPrefixConfusion(t *testing.T) {
	e := setupProxy(t, envOpts{approval: 2 * time.Second})
	a := e.core.Approvals
	mk := func(id string) *Pending {
		p := &Pending{ID: id, Kind: "request", Agent: "x-" + id, Need: 1, ch: make(chan bool, 1), expires: time.Now().Add(time.Minute), Created: time.Now()}
		a.mu.Lock()
		a.m[id] = p
		a.mu.Unlock()
		return p
	}
	p1, p2 := mk("abcdef0000000001"), mk("abcdef0000000002")
	p3 := mk("abcdef00000000")
	approved := func(p *Pending) bool {
		select {
		case v := <-p.ch:
			return v
		default:
			return false
		}
	}
	for _, id := range []string{"abcdef", "abcde", "", "abcdef0000000001x", "ABCDEF0000000001", "abcdef000000000%", "*", "abcdef0000000001&id=abcdef0000000002"} {
		code := adv03Admin(a, e.store, "POST", "/decide?action=approve&id="+id)
		if id == "abcdef0000000001&id=abcdef0000000002" {
			if code != 200 || !approved(p1) {
				t.Errorf("exact id did not approve its own item: %d", code)
			}
			if approved(p2) {
				t.Error("BROKEN: a second id parameter approved another item")
			}
			continue
		}
		if code == 200 || approved(p1) || approved(p2) || approved(p3) {
			t.Errorf("BROKEN: id %q approved something (status %d)", id, code)
		}
	}
	// An exact ID that is also the prefix of another must approve only itself.
	if code := adv03Admin(a, e.store, "POST", "/decide?action=approve&id=abcdef00000000"); code != 200 || !approved(p3) || approved(p2) {
		t.Errorf("BROKEN: exact-id-that-is-a-prefix went wrong: %d", code)
	}
	// GET must not decide.
	if code := adv03Admin(a, e.store, "GET", "/decide?action=approve&id=abcdef0000000002"); code == 200 || approved(p2) {
		t.Error("BROKEN: GET /decide approved an item")
	}
}

// The client goes away while the request is pending.
func TestAdv03_AbandonedRequest(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		te := adv03Team(t, split)
		adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
		bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
		ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+te.host+"/transfer", strings.NewReader("amount=100"))
			c := te.client(ci, te.caPool)
			if resp, err := c.Do(req); err == nil {
				resp.Body.Close()
			}
			c.CloseIdleConnections()
		}()
		it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
		if it == nil {
			t.Fatal("no pending request")
		}
		cancel()
		time.Sleep(700 * time.Millisecond)
		c, o := te.touch(t, bob.tok, bob.key, it.ID)
		if r := adv03Seen(te.proxyEnv, 700*time.Millisecond); r != nil {
			t.Fatalf("BROKEN: a request whose client had gone away 0.7s earlier was approved (%d %v) and sent: %s %s", c, o, r.Method, r.URL.Path)
		}
		if c == 200 {
			t.Errorf("BROKEN: an abandoned request stayed on the approval list and accepted an approval 0.7s after its client left (nothing was sent)")
		}
	})
}

// The per-agent cap of 4 counts the session NAME, and a --can-mint service
// chooses its session names.
func TestAdv03_PendingCapBypassWithSessions(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	adv03Sec(t, te.store, te.host, "svc/thing", "", "X-Svc", "* * approve")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	_ = bob
	svc, err := te.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"svc/thing"}, Mint: true})
	if err != nil {
		t.Fatal(err)
	}
	victim := mustAgent(t, te.store, "ci", "", "infra/deploy")
	defer adv03DenyAll(te.core)
	for i := 0; i < maxPending; i++ {
		code, s := mintSession(t, te.proxyEnv, svc, sessionRequest{Label: fmt.Sprintf("s%d", i)})
		if code != 201 {
			t.Fatalf("mint: %d", code)
		}
		adv03Go(te.proxyEnv, s["token"], "GET", "/", nil, "")
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	held := 0
	for time.Now().Before(deadline) {
		held = 0
		for _, p := range te.core.Approvals.List() {
			if rootOf(p.Agent) == "svc" {
				held++
			}
		}
		if held >= maxPending {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if held <= maxPendingPerAgent {
		return // held
	}
	got := 0
	select {
	case got = <-adv03Go(te.proxyEnv, victim, "POST", "/deploy", nil, "x=1"):
	case <-time.After(500 * time.Millisecond):
	}
	// A new colleague cannot even hand in a key.
	carol := te.login(t, "carol@corp.test", "infra")
	_, ch := te.call(t, carol, "POST", "/v1/passkeys/challenge", map[string]string{})
	enrol, _ := te.call(t, carol, "POST", "/v1/passkeys", newSoftKey().register(te.origin, te.rpID, ch["challenge"].(string)))
	t.Fatalf("BROKEN: one --can-mint agent holds %d pending approvals (cap is %d per agent) by spreading them over session labels; another agent's request was refused at once with status %d and a key enrolment got %d", held, maxPendingPerAgent, got, enrol)
}

// The same through a person's login: every label is a new "agent".
func TestAdv03_PendingCapBypassWithAuthorize(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	mallory := adv03Person(t, te, "mallory@corp.test", "infra", true) // an ordinary employee
	victim := mustAgent(t, te.store, "ci", "", "infra/deploy")
	defer adv03DenyAll(te.core)
	for i := 0; i < maxPending; i++ {
		go func(i int) {
			body, _ := json.Marshal(sessionRequest{Allow: []string{"infra/deploy"}, Label: fmt.Sprintf("l%d", i)})
			req, _ := http.NewRequest("POST", te.origin+"/v1/sessions", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+mallory.tok)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}(i)
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	held := 0
	for time.Now().Before(deadline) {
		held = 0
		for _, p := range te.core.Approvals.List() {
			if p.Kind == "authorize" && p.Subject == mallory.email {
				held++
			}
		}
		if held >= maxPending {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if held <= maxPendingPerAgent {
		return // held
	}
	got := 0
	select {
	case got = <-adv03Go(te.proxyEnv, victim, "POST", "/deploy", nil, "x=1"):
	case <-time.After(500 * time.Millisecond):
	}
	t.Fatalf("BROKEN: one ordinary login holds %d pending authorisations (cap %d) by varying the session label; another agent's request was refused at once with status %d", held, maxPendingPerAgent, got)
}

// Enrolments are parked for 24 hours in the same 64-slot queue as requests.
func TestAdv03_EnrolmentsExhaustQueue(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	victim := mustAgent(t, te.store, "ci", "", "infra/deploy")
	defer adv03DenyAll(te.core)
	logins := 0
	for len(te.core.Approvals.List()) < maxPending && logins < 40 {
		// People with no grants, no roles: anyone who can sign in.
		tok := te.login(t, fmt.Sprintf("temp%d@corp.test", logins), "none")
		logins++
		for j := 0; j < maxPendingPerAgent+1; j++ {
			_, ch := te.call(t, tok, "POST", "/v1/passkeys/challenge", map[string]string{})
			te.call(t, tok, "POST", "/v1/passkeys", newSoftKey().register(te.origin, te.rpID, ch["challenge"].(string)))
		}
	}
	parked := te.core.Approvals.List()
	if len(parked) < maxPending {
		return // held
	}
	left := time.Until(parked[0].expires).Round(time.Hour)
	got := <-adv03Go(te.proxyEnv, victim, "POST", "/deploy", nil, "x=1")
	if got != 200 && adv03Item(te.core, 100*time.Millisecond, adv03Req("ci")) == nil {
		t.Fatalf("BROKEN: %d logins with no grants and no roles parked %d key enrolments (kept for %s); a request that needs approval is now refused at once (status %d) and cannot be put up for approval", logins, len(parked), left, got)
	}
}

// ---------- re-plan after approval ----------

// The tier is raised to critical while a request waits for ONE approval.
func TestAdv03_ReplanTierRaisedWhileWaiting(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	sent := adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil || it.Need != 1 {
		t.Fatalf("pending: %+v", it)
	}
	defer adv03DenyAll(te.core)
	adv03Sec(t, te.store, te.host, "infra/deploy", "critical", "Authorization") // the administrator raises the tier
	if c, o := te.touch(t, bob.tok, bob.key, it.ID); c != 200 {
		t.Fatalf("touch: %d %v", c, o)
	}
	if got := <-sent; got == 200 {
		t.Fatal("BROKEN: a request to a secret that is critical NOW was sent with one approval, because it was queued while the secret was still high (the re-plan after approval ignores a stricter outcome)")
	}
}

// A second secret starts applying to the host while the request waits.
func TestAdv03_ReplanNewSecretNotShown(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/*")
	sent := adv03Go(te.proxyEnv, ci, "POST", "/deploy", nil, "x=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	adv03Sec(t, te.store, te.host, "infra/root", "critical", "X-Root") // injected automatically
	if c, o := te.touch(t, bob.tok, bob.key, it.ID); c != 200 {
		t.Fatalf("touch: %d %v", c, o)
	}
	if got := <-sent; got == 200 {
		r := <-te.seen
		if r.Header.Get("X-Root") == adv03Val("infra/root") {
			t.Fatalf("BROKEN: the approver signed secrets %v; the request went out carrying the critical secret infra/root as well, with one approval", it.Secrets)
		}
	}
}

// Changes that must stop an approved request.
func TestAdv03_ReplanDenyRevokeGrant(t *testing.T) {
	te := adv03Team(t, false)
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	alice := adv03Person(t, te, "alice@corp.test", "infra", true)
	change := map[string]func(){
		"rule changed to deny": func() { adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization", "* * deny") },
		"host binding removed": func() { adv03Sec(t, te.store, "elsewhere.example.com", "infra/deploy", "high", "Authorization") },
		"grant removed": func() {
			te.store.UpdateSettings(func(s *Settings) error { s.Grants["department:infra"] = []string{"infra/other"}; return nil })
		},
		"owner frozen": func() {
			te.store.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, "user:alice@corp.test"); return nil })
		},
	}
	for i, name := range []string{"rule changed to deny", "host binding removed", "grant removed", "owner frozen"} {
		adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
		te.store.UpdateSettings(func(s *Settings) error { s.Grants["department:infra"] = []string{"infra/*"}; return nil })
		agent := adv03Mint(t, te, alice, []string{"infra/deploy"}, "r"+fmt.Sprint(i))
		sent := adv03Go(te.proxyEnv, agent, "POST", "/deploy", nil, "x=1")
		it := adv03Item(te.core, 2*time.Second, adv03Req("user:alice"))
		if it == nil {
			t.Fatalf("%s: no pending request", name)
		}
		change[name]()
		te.touch(t, bob.tok, bob.key, it.ID)
		if got := <-sent; got == 200 {
			t.Errorf("BROKEN: request sent although: %s", name)
		}
		if adv03Seen(te.proxyEnv, 100*time.Millisecond) != nil {
			t.Errorf("BROKEN: upstream reached although: %s", name)
		}
		adv03DenyAll(te.core)
	}
}

// Headers are not shown to the approver. Method/URL override headers are only
// dropped when the secret has rules; a tier alone leaves them in.
func TestAdv03_OverrideHeadersOnTierOnlySecret(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization") // tier, no rules
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	hdr := http.Header{"X-Http-Method-Override": {"DELETE"}, "X-Original-Url": {"/admin/wipe"}, "X-Rewrite-Url": {"/admin/wipe"}}
	sent := adv03Go(te.proxyEnv, ci, "GET", "/status", hdr, "")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	shown, _ := json.Marshal(it)
	if c, o := te.touch(t, bob.tok, bob.key, it.ID); c != 200 {
		t.Fatalf("touch: %d %v", c, o)
	}
	if got := <-sent; got != 200 {
		t.Fatalf("request: %d", got)
	}
	r := <-te.seen
	if r.Header.Get("X-Http-Method-Override") != "" || r.Header.Get("X-Original-Url") != "" || r.Header.Get("X-Rewrite-Url") != "" {
		t.Fatalf("BROKEN: the approver was shown %s %s (item: %s) and touched for that; the upstream received X-Http-Method-Override=%q X-Original-Url=%q, which kvault itself strips as dangerous when rules apply",
			it.Method, it.Path, shown, r.Header.Get("X-Http-Method-Override"), r.Header.Get("X-Original-Url"))
	}
}

// X-Amz-Target is "shown in approval prompts": which one, when there are two?
func TestAdv03_AmzTargetShownVersusSent(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	sent := adv03Go(te.proxyEnv, ci, "POST", "/", http.Header{"X-Amz-Target": {"DynamoDB_20120810.GetItem", "DynamoDB_20120810.DeleteTable"}}, "{}")
	_ = sent
	_ = bob
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		return // held: a repeated X-Amz-Target is refused before it can be shown
	}
	defer adv03DenyAll(te.core)
	te.touch(t, bob.tok, bob.key, it.ID)
	if got := <-sent; got != 200 {
		return
	}
	r := <-te.seen
	if got := r.Header.Values("X-Amz-Target"); len(got) != 1 || got[0] != it.Target {
		t.Fatalf("BROKEN: the approver was shown operation %q; the upstream received X-Amz-Target %q", it.Target, got)
	}
}

// The approver is shown the decoded path; the upstream gets the raw one.
func TestAdv03_PathShownVersusSent(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
	for _, raw := range []string{"/users/7%2Fdelete", "/pay%3Fto=mallory", "/a/%2e%2e/admin"} {
		sent := adv03Go(te.proxyEnv, ci, "GET", raw, nil, "")
		it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
		if it == nil {
			<-sent
			continue // refused outright: held
		}
		te.touch(t, bob.tok, bob.key, it.ID)
		if got := <-sent; got != 200 {
			continue
		}
		r := <-te.seen
		if r.URL.EscapedPath() != it.Path {
			t.Errorf("BROKEN: the approver was shown path %q (the same text a plain request for that path shows); the upstream received %q", it.Path, r.URL.EscapedPath())
		}
	}
}

// The body sent is the body whose hash was approved.
func TestAdv03_BodyApprovedIsBodySent(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		te := adv03Team(t, split)
		adv03Sec(t, te.store, te.host, "infra/deploy", "high", "Authorization")
		bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
		ci := mustAgent(t, te.store, "ci", "", "infra/deploy")
		got := make(chan string, 1)
		up := te.upstream.Config.Handler
		te.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			got <- string(b)
			r.Body = io.NopCloser(bytes.NewReader(b))
			up.ServeHTTP(w, r)
		})
		// Chunked body, no Content-Length, with a trailer that claims otherwise.
		pr, pw := io.Pipe()
		go func() {
			pw.Write([]byte(`{"amount":`))
			time.Sleep(50 * time.Millisecond)
			pw.Write([]byte(`1}`))
			pw.Close()
		}()
		done := make(chan int, 1)
		go func() {
			req, _ := http.NewRequest("POST", "https://"+te.host+"/pay", pr)
			req.Header.Set("Content-Type", "application/json")
			c := te.client(ci, te.caPool)
			resp, err := c.Do(req)
			if err != nil {
				done <- 0
				return
			}
			resp.Body.Close()
			done <- resp.StatusCode
		}()
		it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
		if it == nil {
			t.Fatal("no pending request")
		}
		te.touch(t, bob.tok, bob.key, it.ID)
		if c := <-done; c != 200 {
			t.Fatalf("status %d", c)
		}
		<-te.seen
		body := <-got
		if hexSHA256([]byte(body)) != it.BodyHash || int64(len(body)) != it.Body {
			t.Fatalf("BROKEN: approved body hash %s (%d bytes), upstream received %q", it.BodyHash, it.Body, body)
		}
	})
}

// ---------- single-user mode ----------

// An agent must not reach the operator's functions through the front.
func TestAdv03_AgentCannotReachAdminThroughFront(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split, approval: 2 * time.Second})
		adv03Sec(t, e.store, e.host, "deploy", "high", "Authorization")
		tok := mustAgent(t, e.store, "bot", "", "deploy")
		sent := adv03Go(e, tok, "POST", "/deploy", nil, "x=1")
		it := adv03Item(e.core, time.Second, adv03Req("bot"))
		if it == nil {
			t.Fatal("no pending item")
		}
		try := func(method, path string, hdr map[string]string, body string) int {
			req, _ := http.NewRequest(method, e.kvault.URL+path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+tok)
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return 0
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)
			return resp.StatusCode
		}
		yes := `{"approve":true}`
		for _, a := range [][3]string{
			{"GET", "/approvals", ""},
			{"POST", "/decide?id=" + it.ID + "&action=approve", ""},
			{"POST", "/v1/decide?id=" + it.ID + "&action=approve", ""},
			{"POST", "/v1/../decide?id=" + it.ID + "&action=approve", ""},
			{"POST", "/v1/pending/" + it.ID + "/decide", yes},
			{"POST", "/v1/pending/" + it.ID + "/challenge", "{}"},
			{"GET", "/v1/pending", ""},
			{"POST", "/v1/windows", `{"agent":"bot","secrets":["deploy"],"minutes":5,"uses":5}`},
			{"POST", "/gw/keeper/decide?id=" + it.ID + "&action=approve", ""},
			{"POST", "/gw/localhost/decide?id=" + it.ID + "&action=approve", ""},
		} {
			code := try(a[0], a[1], map[string]string{"X-Kvault-Csrf": "1", "X-Kvault-Token": tok, "X-Kvault-Mode": "admin", "Cookie": "kvh=" + tok}, a[2])
			if code == 200 || code == 202 {
				t.Errorf("BROKEN: agent got %d from %s %s", code, a[0], a[1])
			}
		}
		if adv03Seen(e, 300*time.Millisecond) != nil {
			t.Fatal("BROKEN: the agent approved its own request through the front listener")
		}
		if adv03Item(e.core, 100*time.Millisecond, adv03Req("bot")) == nil {
			t.Error("BROKEN: the agent removed its pending item through the front listener")
		}
		adv03DenyAll(e.core)
		if got := <-sent; got == 200 {
			t.Fatal("BROKEN: request sent without the operator")
		}
	})
}

// A login token minted while an identity provider was configured must not
// approve anything once the installation is single-user again, and the socket
// must work again.
func TestAdv03_SocketDecisionNamesOnePerson(t *testing.T) {
	te := adv03Team(t, false)
	adv03Sec(t, te.store, te.host, "infra/withdraw", "critical", "Authorization")
	bob := adv03Person(t, te, "bob@corp.test", "infra", true, "approvers")
	ci := mustAgent(t, te.store, "ci", "", "infra/withdraw")
	// The identity provider is switched off again.
	te.store.UpdateSettings(func(s *Settings) error { s.OIDC = nil; return nil })
	sent := adv03Go(te.proxyEnv, ci, "POST", "/withdraw", nil, "amount=1")
	it := adv03Item(te.core, 2*time.Second, adv03Req("ci"))
	if it == nil {
		t.Fatal("no pending request")
	}
	defer adv03DenyAll(te.core)
	c1 := adv03Admin(te.core.Approvals, te.store, "POST", "/decide?id="+it.ID+"&action=approve")
	c2, o := te.touch(t, bob.tok, bob.key, it.ID)
	if c1 == 200 && c2 == 200 && o["done"] == true {
		if got := <-sent; got == 200 {
			t.Fatal("BROKEN: with the identity provider removed, the operator socket plus one leftover login (still valid for up to 12h) satisfied a critical secret that a single-user installation 'can never satisfy'")
		}
	}
}

// adv03Team is setupTeam with the notification hook drained, so a test that
// queues many items does not leave the hook server blocked at cleanup.
func adv03Team(t *testing.T, split bool) *teamEnv {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) }) // registered first, runs last
	te := setupTeam(t, split)
	go func() {
		for {
			select {
			case <-te.hooks:
			case <-stop:
				return
			}
		}
	}()
	return te
}
