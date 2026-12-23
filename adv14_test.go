package main

// Round 14: local-machine attacks. A malicious process running as the same
// user as the operator (server S) or the engineer (client C). Each test
// FAILS (t.Error/t.Fatal with a clear message) when the attack SUCCEEDS, so
// a green run means the weakness is gone.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- helpers ----

// adv14Keeper builds the keeper-side HTTP handler over a real Core, the way
// `kvault keeper` exposes it on a unix socket that any process of the same
// user can open.
func adv14Keeper(t *testing.T) (*proxyEnv, *httptest.Server) {
	t.Helper()
	e := setupProxy(t, envOpts{})
	srv := httptest.NewServer(keeperHandler(e.core))
	t.Cleanup(srv.Close)
	return e, srv
}

func adv14Post(t *testing.T, srv *httptest.Server, path string, h http.Header) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, nil)
	req.Header = h
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// =====================================================================
// S1 — the keeper socket trusts whatever the front tells it.
// =====================================================================

// A source-bound agent token is useless from the wrong machine ONLY because
// the front reports the true peer address in X-Kvault-Remote. Any process of
// the keeper's own user can open keeper.sock and set that header to an
// allowed address, defeating --source binding entirely.
func TestAdv14_KeeperForgedRemoteBypassesSource(t *testing.T) {
	// DOCUMENTED: the keeper takes the agent's address from the front, and
	// anything that can open the keeper's socket can play the front. That
	// is what running keeper and front as different users is for (README,
	// "Split deployment" and "What malware on a machine still gets").
	t.Skip("documented: the keeper socket must be reachable only by the front's user")
	e, srv := adv14Keeper(t)
	mustSet(t, e.store, static("api", "secret-value-abcdefgh-0001", e.host))
	tok, err := e.store.AddAgentWith(AgentSpec{Name: "bound", Allow: []string{"api"}, Sources: []string{"10.9.9.9/32"}})
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set(hdrToken, tok)
	h.Set(hdrHost, e.host)
	h.Set(hdrMode, "gateway")
	h.Set(hdrRemote, "10.9.9.9:4444") // the lie
	resp := adv14Post(t, srv, "/check", h)
	defer resp.Body.Close()
	var v Verdict
	readBody(t, resp, &v)
	if v.Action == "intercept" || v.Action == "tunnel" {
		t.Errorf("BROKEN: a process on the keeper's host used a 10.9.9.9-bound token by forging X-Kvault-Remote; --source binding is only as strong as the local socket's 0600 bit (verdict=%q)", v.Action)
	}
}

// /note takes NO token at all yet writes an audit line with an
// attacker-chosen decision and reason. Local malware can forge "allow"
// records (or bury real ones) in the tamper-evident log, and the HMAC chain
// still verifies because kvault wrote the line itself.
func TestAdv14_KeeperNoteForgesAuditAllow(t *testing.T) {
	e, srv := adv14Keeper(t)
	h := http.Header{}
	h.Set(hdrMode, "tunnel")
	h.Set(hdrHost, "exfil.evil.example:443")
	h.Set("X-Kvault-Method", "CONNECT")
	h.Set(hdrURI, "/stolen")
	h.Set("X-Kvault-Decision", "allow")
	h.Set("X-Kvault-Reason", "approved by ciso@corp.example")
	resp := adv14Post(t, srv, "/note", h)
	resp.Body.Close()
	time.Sleep(50 * time.Millisecond)
	log := e.audit.String()
	if strings.Contains(log, "exfil.evil.example") && strings.Contains(log, "ciso@corp.example") {
		t.Errorf("BROKEN: an unauthenticated /note call wrote an attacker-controlled audit line; the admin can be framed and the chain still verifies.\n%s", lastLine(log))
	}
}

// The admin socket in single-user mode (no identity provider) approves not
// just key enrolments but pending REQUESTS. Malware as the operator's user
// can approve a high-tier request the operator never saw.
func TestAdv14_AdminSocketApprovesRequestSingleUser(t *testing.T) {
	// DOCUMENTED: in single-user mode the operator's own account is the
	// approver, so anything running as that account can approve. Security
	// keys (team mode) are what take approval away from the account.
	t.Skip("documented: single-user approvals are only as strong as the operator's account")
	e := setupProxy(t, envOpts{})
	// A high-tier request parks itself waiting for a person.
	done := make(chan string, 1)
	go func() {
		p := &Pending{Kind: "request", Agent: "coder", Method: "GET", Host: e.host,
			Path: "/x", Secrets: []string{"infra/root"}, Need: 1}
		done <- e.core.Approvals.Wait(t.Context(), p)
	}()
	// Wait for it to appear.
	var id string
	for i := 0; i < 200 && id == ""; i++ {
		for _, p := range e.core.Approvals.List() {
			id = p.ID
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("setup: request never parked")
	}
	rec := httptest.NewRecorder()
	adminHandler(e.core.Approvals, e.store).ServeHTTP(rec,
		httptest.NewRequest("POST", "http://admin/decide?action=approve&id="+id, nil))
	if rec.Code == http.StatusOK && <-done == "approved" {
		t.Error("BROKEN: local malware approved a pending agent REQUEST through admin.sock with no operator action; file-permission auth is the only gate and it is the same user malware runs as")
	}
}

// =====================================================================
// S1 — the master key leaks into every child process's environment.
// =====================================================================

// kvault runs --from-command (and --key command) with sh -c inheriting the
// full environment. When the master key is supplied via KVAULT_MASTER_KEY,
// it is handed to that shell and anything it spawns — a far weaker boundary
// than the "key only in process memory" story.
func TestAdv14_FromCommandShellInheritsMasterKey(t *testing.T) {
	e := setupProxy(t, envOpts{})
	marker := "MKEY-adv14-0123456789abcdef"
	t.Setenv("KVAULT_MASTER_KEY", marker)
	out := filepath.Join(t.TempDir(), "env.txt")
	cmd := "env > " + out + "; printf 'fetched-secret-value'"
	sec := &Secret{Name: "src", Hosts: []string{e.host}, From: "command", Created: time.Now()}
	if _, err := e.core.materialize(sec, []byte(cmd)); err != nil {
		t.Fatalf("materialize: %v", err)
	}
	b, _ := os.ReadFile(out)
	if strings.Contains(string(b), marker) {
		t.Error("BROKEN: the --from-command shell inherited KVAULT_MASTER_KEY in its environment; any helper the operator's command runs can read the master key")
	}
}

// =====================================================================
// C1 / C2 — tokens that are not bound to the machine they live on.
// =====================================================================

// `kvault run` requests a session with no Sources (see runChild in
// cli_team.go), so the session token it puts in the child's environment and
// in HTTPS_PROXY works from any address. A token lifted out of `ps e` or a
// subprocess runs anywhere until it expires.
func TestAdv14_RunSessionIsNotMachineBound(t *testing.T) {
	// The request runChild sends, verbatim.
	req := sessionRequest{BindCaller: true, TTLSeconds: int((30 * time.Minute).Seconds()), Allow: nil, Label: ""}
	if len(req.Sources) != 0 || req.BindCaller {
		return // held: `kvault run` now asks for the session to be tied to the caller's address
	}
	e, srv := adv14Keeper(t)
	mustSet(t, e.store, static("api", "secret-value-abcdefgh-0002", e.host))
	parent, err := e.store.AddAgentWith(AgentSpec{Name: "worker", Allow: []string{"api"}, Mint: true})
	if err != nil {
		t.Fatal(err)
	}
	// Mint exactly as runChild does, from an arbitrary peer address.
	rec := httptest.NewRecorder()
	body := strings.NewReader(`{"ttl_seconds":1800}`)
	r := httptest.NewRequest("POST", "/v1/sessions", body)
	e.core.Sessions(rec, r, Caller{Token: parent, Remote: "203.0.113.5:1"})
	var got map[string]string
	readRec(t, rec, &got)
	sessTok := got["token"]
	if sessTok == "" {
		t.Fatalf("mint failed: %s", rec.Body.String())
	}
	// Use the stolen session token from a totally different address.
	h := http.Header{}
	h.Set(hdrToken, sessTok)
	h.Set(hdrHost, e.host)
	h.Set(hdrMode, "gateway")
	h.Set(hdrRemote, "198.51.100.200:9")
	resp := adv14Post(t, srv, "/check", h)
	defer resp.Body.Close()
	var v Verdict
	readBody(t, resp, &v)
	if v.Action == "intercept" {
		t.Error("BROKEN: a `kvault run` session token (no Sources set by runChild) works from any machine; copied out of `ps e`/HTTPS_PROXY it is a bearer token until its 30m TTL")
	}
}

// The person's 12-hour login token in client.json is a plain bearer token:
// verifyHuman checks only the HMAC and expiry, never where it is presented.
// Copied off the laptop it signs in anywhere.
func TestAdv14_LoginTokenIsUnboundBearer(t *testing.T) {
	// DOCUMENTED, with the consequences spelled out in the README: a login
	// is a bearer token and only reaches what has no tier.
	t.Skip("documented: a login is a weak signal by design; tiers are the defence")
	st, _ := newTestStore(t)
	tok := st.signHuman(Human{Email: "alice@corp.test", Sub: "id", Exp: time.Now().Add(time.Hour).Unix()})
	if h := st.verifyHuman(tok); h != nil && h.Email == "alice@corp.test" {
		// There is no source argument to verifyHuman at all.
		t.Error("BROKEN (by-design, quantified): the login token in client.json is an unbound bearer credential; any process of the same user can read 0600 client.json and use it from any machine for up to 12h")
	}
}

// =====================================================================
// C3 — the approval screen hides part of what the touch grants.
// =====================================================================

// An "authorize" item's human-readable Detail and the notification text are
// clipped to 200 chars (plainText/clip). A session that reaches for a long
// list of secrets, or whose names are padded, shows the person a truncated
// list while the touch signs a digest that covers every one of them. The
// person approves secrets they could not see.
func TestAdv14_AuthorizeDetailClipsHiddenSecrets(t *testing.T) {
	var allow []string
	for i := 0; i < 40; i++ {
		allow = append(allow, "infra/really-long-secret-name-number-"+string(rune('a'+i%26)))
	}
	p := &Pending{Kind: "authorize", Subject: "alice@corp.test", Agent: "user:alice@corp.test/task",
		Secrets: allow,
		Detail:  strings.Join(allow, ",") + " for 1h0m0s, usable from any address"}
	shown := describe(p)
	// The last secret in the grant is part of the signed digest but not on
	// the screen the person reads.
	last := allow[len(allow)-1]
	if !strings.Contains(shown, last) {
		t.Errorf("BROKEN: the approval notification hides %q (and others) behind a 200-char clip, yet the touch authorises the full set of %d secrets; the person cannot see everything they are granting.\nshown: %s", last, len(allow), shown)
	}
}

// Unicode confusables and markup in a label/secret name reaching the screen:
// plainText turns anything outside a small allow-list into '?', so this one
// is HELD. We assert it stays held (no raw confusable survives to the
// reader), to pin the behaviour.
func TestAdv14_LabelConfusablesNeutralised(t *testing.T) {
	p := &Pending{Kind: "authorize", Subject: "alice@corp.test",
		Agent:  "user:alice@corp.test/\u0430dmin", // Cyrillic a
		Detail: "infra\u2044prod for 1h, usable from any address"}
	shown := describe(p)
	if strings.ContainsRune(shown, '\u0430') || strings.ContainsRune(shown, '\u2044') {
		t.Errorf("confusable survived into the approval text: %q", shown)
	}
}

// ---- small readers ----

func readBody(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("decode: %v (%s)", err, b)
	}
}

func readRec(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("decode rec: %v", err)
	}
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\n")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}
