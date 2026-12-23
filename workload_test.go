package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkloadIdentity(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		te := setupTeam(t, split)
		s := static("infra/deploy-key", "deploy-secret-value-123456", te.host)
		s.Header = "Authorization"
		mustSet(t, te.store, s)
		te.store.UpdateSettings(func(st *Settings) error {
			st.Workloads = map[string]*Workload{"deploy": {
				Issuer: te.idp.srv.URL, Audience: "kvault", Allow: []string{"infra/deploy-key"},
				Match: map[string]string{"sub": "system:serviceaccount:ci:deployer", "namespace": "ci-prod"},
			}}
			return nil
		})
		jwt := func(mod func(map[string]any)) string {
			c := map[string]any{"iss": te.idp.srv.URL, "aud": "kvault", "sub": "system:serviceaccount:ci:deployer", "namespace": "ci-prod", "exp": time.Now().Add(5 * time.Minute).Unix()}
			if mod != nil {
				mod(c)
			}
			return te.idp.sign(c)
		}
		mint := func(tok, workload string) (int, map[string]any) {
			return te.call(t, tok, "POST", "/v1/workload/session", map[string]string{"workload": workload, "label": "run-1"})
		}
		code, out := mint(jwt(nil), "deploy")
		if code != 201 {
			t.Fatalf("mint: %d %v", code, out)
		}
		if !te.reaches(out["token"].(string)) {
			t.Fatal("workload session refused")
		}
		exp, _ := time.Parse(time.RFC3339, out["expires_at"].(string))
		if time.Until(exp) > 5*time.Minute+time.Second {
			t.Errorf("session outlives the platform token: %s", time.Until(exp))
		}
		if !strings.Contains(te.audit.String(), `"agent":"workload:deploy/run-1"`) {
			t.Error("workload use not attributed in the audit log")
		}
		for name, tok := range map[string]string{
			"another service account": jwt(func(c map[string]any) { c["sub"] = "system:serviceaccount:ci:other" }),
			"another namespace":       jwt(func(c map[string]any) { c["namespace"] = "dev" }),
			"another audience":        jwt(func(c map[string]any) { c["aud"] = "something-else" }),
			"another issuer":          jwt(func(c map[string]any) { c["iss"] = "https://evil.example" }),
			"expired":                 jwt(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }),
			"unsigned":                "eyJhbGciOiJub25lIn0." + strings.Split(jwt(nil), ".")[1] + ".",
			"a person's login token":  te.login(t, "alice@corp.test", "infra"),
			"nothing":                 "",
		} {
			if c, _ := mint(tok, "deploy"); c == 201 {
				t.Errorf("a token from %s was accepted", name)
			}
		}
		if c, _ := mint(jwt(nil), "no-such-workload"); c != 403 {
			t.Errorf("unknown workload: %d", c)
		}
		// Freezing the workload stops new sessions and live ones.
		te.store.UpdateSettings(func(st *Settings) error { st.Frozen = []string{"workload:deploy"}; return nil })
		if c, _ := mint(jwt(nil), "deploy"); c == 201 {
			t.Error("a frozen workload minted a session")
		}
		if te.reaches(out["token"].(string)) {
			t.Error("a frozen workload's session still works")
		}
	})
}

func TestSecretFetchedFromElsewhere(t *testing.T) {
	e := setupProxy(t, envOpts{})
	marker := filepath.Join(t.TempDir(), "calls")
	cmd := "echo x >> " + marker + "; printf 'fetched-from-secret-manager-42'"
	mustSet(t, e.store, SecretSpec{Name: "api", Value: []byte(cmd), Hosts: []string{e.host}, Header: "Authorization", Format: "Bearer {}", From: "command"})
	mustSet(t, e.store, SecretSpec{Name: "broken", Value: []byte("exit 3"), Hosts: []string{"elsewhere.example.com"}, Header: "Authorization", From: "command"})
	tok := mustAgent(t, e.store, "bot", "", "*")
	for i := 0; i < 3; i++ {
		code, body, _ := e.do(t, tok, "GET", "/", nil)
		if code != 200 {
			t.Fatalf("status %d %s", code, body)
		}
		if got := <-e.seen; got.Header.Get("Authorization") != "Bearer fetched-from-secret-manager-42" {
			t.Errorf("upstream Authorization = %q", got.Header.Get("Authorization"))
		}
		if strings.Contains(body, "fetched-from-secret-manager-42") {
			t.Error("fetched secret reached the agent")
		}
	}
	if calls, _ := os.ReadFile(marker); strings.Count(string(calls), "x") != 1 {
		t.Errorf("source fetched %d times for 3 requests, want 1 (cached briefly)", strings.Count(string(calls), "x"))
	}
	raw, _ := os.ReadFile(e.store.path)
	if strings.Contains(string(raw), "fetched-from-secret-manager-42") || strings.Contains(string(raw), "printf") {
		t.Error("the secret or its fetch command is readable in the store file")
	}
}

func TestSTSTemporaryCredentials(t *testing.T) {
	e := setupProxy(t, envOpts{})
	val, _ := json.Marshal(stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-never-signs-requests", Region: "us-east-1", Service: "ec2",
		RoleARN: "arn:aws:iam::123456789012:role/qa-devops", Endpoint: "https://" + e.host + "/sts"})
	mustSet(t, e.store, SecretSpec{Name: "aws/qa", Kind: "sts", Value: val, Hosts: []string{e.host}})
	alice := mustAgent(t, e.store, "alice-agent", "", "aws/*")
	bob := mustAgent(t, e.store, "bob-agent", "", "aws/*")
	for i, tok := range []string{alice, alice, bob} {
		code, body, _ := e.do(t, tok, "GET", "/?Action=DescribeInstances", map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=DUMMY/x"})
		if code != 200 {
			t.Fatalf("request %d: status %d %s", i, code, body)
		}
		got := <-e.seen
		auth := got.Header.Get("Authorization")
		if !strings.Contains(auth, "Credential=ASIATEMP") || strings.Contains(auth, "AKIABASE") || strings.Contains(auth, "DUMMY") {
			t.Errorf("request %d signed with %q", i, auth)
		}
		if !strings.HasPrefix(got.Header.Get("X-Amz-Security-Token"), "temporary-session-token-") {
			t.Errorf("request %d has no session token", i)
		}
		for _, leak := range []string{"temporary-secret-key", "temporary-session-token", "base-secret-key"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s reached the agent", leak)
			}
		}
	}
	e.state.mu.Lock()
	calls := append([]string(nil), e.state.stsCalls...)
	e.state.mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("STS called %d times, want 2 (once per agent)", len(calls))
	}
	if !strings.HasPrefix(calls[0], "alice-agent|") || !strings.HasPrefix(calls[1], "bob-agent|") {
		t.Errorf("role sessions are not named after the agents: %v", calls)
	}
	if !strings.Contains(calls[0], "Credential=AKIABASE/") || !strings.Contains(calls[0], "/sts/aws4_request") {
		t.Errorf("AssumeRole was not signed with the base identity: %s", calls[0])
	}
}

func TestAnomalyFreezeAndAuditForward(t *testing.T) {
	te := setupTeam(t, false)
	var fwd syncBuffer
	te.core.Audit.Forward = &fwd
	s := static("api", testSecret, te.host)
	s.Header = "Authorization"
	r, _ := parseRule("GET /ok allow")
	s.Rules = []Rule{r}
	mustSet(t, te.store, s)
	te.store.UpdateSettings(func(st *Settings) error { st.MaxDenials = 3; return nil })
	tok := mustAgent(t, te.store, "sweeper", "", "api")
	if code, _, _ := te.do(t, tok, "GET", "/ok", nil); code != 200 {
		t.Fatalf("status %d", code)
	}
	<-te.seen
	for i := 0; i < 4; i++ { // probing for paths it may not use
		te.do(t, tok, "GET", "/admin", nil)
	}
	if te.reaches(tok) {
		t.Error("an agent that kept getting refused was not frozen")
	}
	alerted := false
	for i := 0; i < 20 && !alerted; i++ {
		select {
		case h := <-te.hooks:
			alerted = h["event"] == "anomaly"
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !alerted {
		t.Error("no alert for the automatic freeze")
	}
	if !strings.Contains(te.audit.String(), `"decision":"freeze"`) {
		t.Error("the freeze is not in the audit log")
	}
	if fwd.String() != te.audit.String() {
		t.Error("the forwarded audit copy differs from the local log")
	}
}
