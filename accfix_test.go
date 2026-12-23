package main

// Regression tests for what the acceptance rounds found.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAcc_SessionInheritsSourceLimit(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"api"}, Mint: true, Sources: []string{"127.0.0.1"}})
	_, plain := mintSession(t, e, parent, sessionRequest{})
	ag := e.core.sessionAgent(plain["token"])
	if ag == nil || ag.from("203.0.113.9:1234") || !ag.from("127.0.0.1:5") {
		t.Errorf("a session with no sources of its own must inherit its minter's: %+v", ag)
	}
	for _, wider := range []string{"0.0.0.0/0", "203.0.113.9", "127.0.0.0/8"} {
		if code, _ := mintSession(t, e, parent, sessionRequest{Sources: []string{wider}}); code != 400 {
			t.Errorf("a session wider than its minter (%s) was minted: %d", wider, code)
		}
	}
}

func TestAcc_TierAndGrantChangesReachLiveSessions(t *testing.T) {
	te := setupTeam(t, false)
	db := static("infra/db", "db-secret-value-123456", te.host)
	db.Header = "Authorization"
	mustSet(t, te.store, db)
	alice := te.login(t, "alice@corp.test", "infra")
	_, s := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{})
	agent := s["token"].(string)
	if !te.reaches(agent) {
		t.Fatal("session refused")
	}
	// The secret is raised to medium: a session minted with a bare login loses it.
	db.Tier = "medium"
	mustSet(t, te.store, db)
	if te.reaches(agent) {
		t.Error("a login-only session still reaches a secret after it was raised to medium")
	}
	db.Tier = ""
	mustSet(t, te.store, db)
	if !te.reaches(agent) {
		t.Fatal("session should work again once the tier is lowered")
	}
	// The department's grant is taken away: the live session loses it too.
	te.store.UpdateSettings(func(st *Settings) error { delete(st.Grants, "department:infra"); return nil })
	if te.reaches(agent) {
		t.Error("a live session still reaches a secret after its owner's grant was removed")
	}
}

func TestAcc_NothingIsMintedWithoutAnAuditRecord(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://" + e.host + "/mint", Headers: map[string]string{"Authorization": "Bearer bootstrap-credential-xyz"}}, TokenField: "data.token"})
	mustSet(t, e.store, SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "bot", "", "db")
	e.core.Audit = NewAudit(failWriter{}, e.store.auditKey)
	if resp, err := e.client(tok, e.caPool).Get("https://" + e.host + "/"); err == nil {
		resp.Body.Close()
	}
	e.state.mu.Lock()
	defer e.state.mu.Unlock()
	if e.state.mintCalls != 0 {
		t.Errorf("a credential was minted %d time(s) although the decision could not be recorded", e.state.mintCalls)
	}
}

func TestAcc_TooLongToApproveIsRefused(t *testing.T) {
	e := setupProxy(t, envOpts{approval: 300 * time.Millisecond})
	api := static("api", testSecret, e.host)
	api.Header, api.Tier = "Authorization", "high"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	// Two requests that differ only beyond what an approver could be shown.
	if code, _, _ := e.do(t, tok, "GET", "/pay?"+strings.Repeat("a=1&", 200)+"amount=1000000", nil); code != http.StatusRequestURITooLong {
		t.Errorf("a query too long to show in full was put up for approval: %d", code)
	}
	if len(e.core.Approvals.List()) != 0 {
		t.Error("an unshowable request is waiting for approval")
	}
}

func TestAcc_AuditLogRecoversFromATornLineAndNoticesRemoval(t *testing.T) {
	key := []byte("k")
	path := filepath.Join(t.TempDir(), "audit.log")
	a, f, err := OpenAudit(path, key)
	if err != nil {
		t.Fatal(err)
	}
	a.Log(&AuditEntry{Mode: "mitm", Decision: "allow"})
	a.Log(&AuditEntry{Mode: "mitm", Decision: "result"})
	f.Close()
	// A crash or a full disk leaves half a line.
	whole, _ := os.ReadFile(path)
	os.WriteFile(path, append(whole, []byte(`{"seq":3,"ts":"2026-`)...), 0o600)
	a, f, err = OpenAudit(path, key)
	if err != nil {
		t.Fatalf("a torn last line stopped kvault from starting: %v", err)
	}
	kept, _ := filepath.Glob(path + ".torn-*")
	if len(kept) != 1 {
		t.Fatalf("the torn fragment was not kept: %v", kept)
	}
	if torn, _ := os.ReadFile(kept[0]); !bytes.HasPrefix(torn, []byte(`{"seq":3`)) {
		t.Error("the torn fragment was not kept intact")
	}
	if err := a.Log(&AuditEntry{Mode: "mitm", Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	now, _ := os.ReadFile(path)
	if n, _, err := VerifyAudit(bytes.NewReader(now), key); err != nil || n != 3 {
		t.Errorf("chain after recovery: n=%d err=%v", n, err)
	}
	// Damage in the middle is still damage, not something to repair.
	os.WriteFile(path, bytes.Replace(now, []byte(`"allow"`), []byte(`"deny"`), 1), 0o600)
	if _, _, err := OpenAudit(path, key); err == nil {
		t.Error("a modified entry was accepted as a torn line")
	}
	os.WriteFile(path, now, 0o600)
	// Deleting the file under a running server must not go unnoticed.
	os.Remove(path)
	if err := a.Log(&AuditEntry{Mode: "mitm", Decision: "allow"}); err == nil {
		t.Error("an entry was 'written' to a log file that no longer exists")
	}
	f.Close()
}

func TestAcc_HalfACAIsRefused(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateCA(dir); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, caCertFile))
	os.Remove(filepath.Join(dir, caKeyFile))
	if _, err := LoadOrCreateCA(dir); err == nil {
		t.Error("a directory holding only ca.crt was silently given a new CA")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, caCertFile)); !bytes.Equal(before, after) {
		t.Error("ca.crt was overwritten")
	}
}

func TestAcc_FailedTunnelIsNotAuditedAsAllowed(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true, guard: true})
	tok := mustAgent(t, e.store, "bot", "", "unrelated")
	if resp, err := e.client(tok, nil).Get("https://" + e.host + "/"); err == nil {
		resp.Body.Close()
	}
	log := e.audit.String()
	if !strings.Contains(log, `"mode":"tunnel"`) || !strings.Contains(log, `"decision":"deny"`) || !strings.Contains(log, "tunnel not opened") {
		t.Errorf("a refused tunnel left no deny entry: %s", log)
	}
}

// The command line itself: defaults and the guards around dangerous flags.
func TestAcc_CommandLine(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	dir := t.TempDir()
	t.Setenv("KVAULT_HOME", dir)
	in := func(s string) func() {
		old := os.Stdin
		r, w, _ := os.Pipe()
		w.WriteString(s)
		w.Close()
		os.Stdin = r
		return func() { os.Stdin = old }
	}
	must := func(args ...string) {
		t.Helper()
		if err := run(args); err != nil {
			t.Fatalf("kvault %s: %v", strings.Join(args, " "), err)
		}
	}
	fails := func(why string, args ...string) {
		t.Helper()
		if err := run(args); err == nil {
			t.Errorf("kvault %s succeeded; %s", strings.Join(args, " "), why)
		}
	}
	must("init")
	restore := in("sk-FAKE-cli-test-0123456789\n")
	must("secret", "set", "team/api", "--host", "api.example.com", "--header", "Authorization", "--format", "Bearer {}",
		"--rule", "GET /v1/* allow", "--rule", "POST /v1/order allow where qty <= 5", "--tier", "high", "--quota", "10/m")
	restore()
	st, _ := OpenStore(dir)
	sec := st.ListSecrets()[0]
	if sec.Tier != "high" || sec.Quota != "10/m" || len(sec.Rules) != 2 || len(sec.Rules[1].Where) != 1 {
		t.Errorf("secret as stored: %+v", sec)
	}
	// A bare `secret rules` shows; it must not clear.
	must("secret", "rules", "team/api")
	st, _ = OpenStore(dir)
	if len(st.ListSecrets()[0].Rules) != 2 {
		t.Fatal("`kvault secret rules NAME` with no flags removed the rules")
	}
	must("secret", "rules", "team/api", "--clear")
	st, _ = OpenStore(dir)
	if len(st.ListSecrets()[0].Rules) != 0 {
		t.Error("--clear did not clear")
	}
	fails("it would issue a token that never expires", "agent", "add", "a1", "--allow", "team/api", "--ttl", "1h", "--no-expiry")
	fails("--ttl 0 must be spelled --no-expiry", "agent", "add", "a2", "--allow", "team/api", "--ttl", "0")
	must("agent", "add", "a3", "--allow", "team/*", "--source", "10.0.0.0/8", "--can-mint")
	st, _ = OpenStore(dir)
	a := st.ListAgents()[0]
	if a.Expires == nil || time.Until(*a.Expires) > 24*time.Hour+time.Minute || time.Until(*a.Expires) < 23*time.Hour || !a.Mint || a.Sources[0] != "10.0.0.0/8" {
		t.Errorf("agent defaults: %+v", a)
	}
	// Team settings.
	must("settings", "origin", "https://kvault.example.com")
	fails("an origin with a path is not an origin", "settings", "origin", "https://kvault.example.com/x")
	fails("plain http is only for localhost", "settings", "origin", "http://kvault.example.com")
	must("settings", "oidc", "--issuer", "https://sso.example.com", "--client-id", "kvault", "--claim", "department")
	fails("an http issuer", "settings", "oidc", "--issuer", "http://sso.example.com", "--client-id", "kvault")
	must("settings", "role", "approver", "--members", "sec-approvers,root@example.com")
	fails("unknown role", "settings", "role", "superuser", "--members", "x")
	must("settings", "grant", "department:infra", "--allow", "infra/*,team/api")
	must("settings", "workload", "deploy", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--match", "sub=system:serviceaccount:ci:deployer", "--allow", "team/api")
	fails("a workload with no --match accepts any token from the issuer", "settings", "workload", "open", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "team/api")
	fails("a wildcard-only match is no match", "settings", "workload", "open", "--issuer", "https://k8s.example.com", "--audience", "kvault", "--allow", "team/api", "--match", "sub=*")
	must("settings", "anomaly", "--denials", "50", "--secrets", "20")
	fails("webhooks must be https", "settings", "notify", "http://chat.example.com/hook")
	must("freeze", "user:mallory@example.com")
	st, _ = OpenStore(dir)
	s := st.Settings()
	if s.OIDC == nil || s.OIDC.ExtraClaims[0] != "department" || len(s.Roles["approver"]) != 2 || s.Grants["department:infra"][0] != "infra/*" ||
		s.Workloads["deploy"] == nil || s.MaxDenials != 50 || !s.frozen("user:mallory@example.com") {
		t.Errorf("settings as stored: %+v", s)
	}
	must("unfreeze", "user:mallory@example.com")
	must("settings", "show")
	must("secret", "ls")
	must("agent", "ls")
}
