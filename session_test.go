package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func mintSession(t *testing.T, e *proxyEnv, parent string, req sessionRequest) (int, map[string]string) {
	t.Helper()
	body, _ := json.Marshal(req)
	r, _ := http.NewRequest("POST", e.kvault.URL+"/v1/sessions", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+parent)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]string{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *proxyEnv) reaches(token string) bool {
	req, _ := http.NewRequest("GET", "https://"+e.host+"/", nil)
	resp, err := e.client(token, e.caPool).Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		<-e.seen
	}
	return resp.StatusCode == 200
}

func TestSourceBinding(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header = "Authorization"
		mustSet(t, e.store, api)
		here, err := e.store.AddAgentWith(AgentSpec{Name: "here", Allow: []string{"api"}, Sources: []string{"127.0.0.0/8", "::1"}})
		if err != nil {
			t.Fatal(err)
		}
		elsewhere, _ := e.store.AddAgentWith(AgentSpec{Name: "elsewhere", Allow: []string{"api"}, Sources: []string{"10.20.30.40"}})
		if !e.reaches(here) {
			t.Error("token refused from an address it is bound to")
		}
		if e.reaches(elsewhere) {
			t.Error("a token bound to another address was accepted: a stolen token would work anywhere")
		}
		// The gateway path enforces it too.
		r, _ := http.NewRequest("GET", e.kvault.URL+"/gw/"+e.host+"/", nil)
		r.Header.Set("Authorization", "Bearer "+elsewhere)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("gateway with a token bound elsewhere: status %d, want 401", resp.StatusCode)
		}
		e.noUpstreamCall(t, "a request from a disallowed address")
		if _, err := e.store.AddAgentWith(AgentSpec{Name: "bad", Allow: []string{"api"}, Sources: []string{"not-an-ip"}}); err == nil {
			t.Error("malformed source accepted")
		}
	})
}

func TestSessionTokens(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header = "Authorization"
		mustSet(t, e.store, api)
		mustSet(t, e.store, static("extra", "extra-secret-value-9999", e.host))
		parent, _ := e.store.AddAgentWith(AgentSpec{Name: "worker", Allow: []string{"api", "extra"}, Mint: true, Rate: "1000/m"})
		plain := mustAgent(t, e.store, "plain", "", "api")

		// A session limited to one of the parent's two secrets.
		status, s := mintSession(t, e, parent, sessionRequest{TTLSeconds: 60, Allow: []string{"api"}, Label: "turn-1"})
		if status != 201 || !strings.HasPrefix(s["token"], tokenPrefix) || s["id"] == "" {
			t.Fatalf("mint: status %d %v", status, s)
		}
		if !e.reaches(s["token"]) {
			t.Fatal("session token refused")
		}
		if code, _, _ := e.do(t, s["token"], "GET", "/", map[string]string{"X-Custom": "{{kvault:extra}}"}); code != 403 {
			t.Errorf("session used a secret outside its grant: status %d", code)
		}
		if !strings.Contains(e.audit.String(), `"agent":"worker/turn-1"`) {
			t.Error("session use not attributed in the audit log")
		}
		if strings.Contains(e.audit.String(), s["token"]) {
			t.Error("session token written to the audit log")
		}

		// What must be refused.
		if code, _ := mintSession(t, e, plain, sessionRequest{}); code != 403 {
			t.Errorf("an agent without --can-mint minted a session: status %d", code)
		}
		if code, _ := mintSession(t, e, s["token"], sessionRequest{}); code != 401 {
			t.Errorf("a session minted a session: status %d", code)
		}
		if code, _ := mintSession(t, e, parent, sessionRequest{Allow: []string{"not-granted"}}); code != 403 {
			t.Errorf("a session was granted more than its parent has: status %d", code)
		}
		if code, _ := mintSession(t, e, parent, sessionRequest{Allow: []string{"*"}}); code != 403 {
			t.Errorf("a wildcard session from a non-wildcard parent: status %d", code)
		}
		if code, _ := mintSession(t, e, parent, sessionRequest{TTLSeconds: 7 * 86400}); code != 400 {
			t.Errorf("a week-long session was accepted: status %d", code)
		}
		if code, _ := mintSession(t, e, "kva_bogus", sessionRequest{}); code != 401 {
			t.Errorf("mint without a valid token: status %d", code)
		}

		// A session bound to another address is useless here.
		_, far := mintSession(t, e, parent, sessionRequest{Sources: []string{"10.9.8.7"}})
		if e.reaches(far["token"]) {
			t.Error("a session bound to another address was accepted")
		}

		// Explicit revocation.
		r, _ := http.NewRequest("DELETE", e.kvault.URL+"/v1/sessions/"+s["id"], nil)
		r.Header.Set("Authorization", "Bearer "+parent)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 204 || e.reaches(s["token"]) {
			t.Errorf("revoked session still works (delete status %d)", resp.StatusCode)
		}

		// Expiry.
		_, short := mintSession(t, e, parent, sessionRequest{TTLSeconds: 1})
		if !e.reaches(short["token"]) {
			t.Fatal("fresh session refused")
		}
		time.Sleep(1100 * time.Millisecond)
		if e.reaches(short["token"]) {
			t.Error("an expired session still works")
		}

		// A session dies with its parent.
		_, child := mintSession(t, e, parent, sessionRequest{})
		if !e.reaches(child["token"]) {
			t.Fatal("fresh session refused")
		}
		if err := e.store.DeleteAgent("worker"); err != nil {
			t.Fatal(err)
		}
		if e.reaches(child["token"]) {
			t.Error("a session outlived the agent that minted it")
		}
		if _, _, err := VerifyAudit(strings.NewReader(e.audit.String()), e.store.auditKey); err != nil {
			t.Errorf("audit chain: %v", err)
		}
	})
}

func TestSessionsShareParentRateLimit(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	parent, _ := e.store.AddAgentWith(AgentSpec{Name: "worker", Allow: []string{"api"}, Mint: true, Rate: "3/m"})
	ok := 0
	for i := 0; i < 6; i++ { // a fresh session per request must not reset the count
		_, s := mintSession(t, e, parent, sessionRequest{})
		if e.reaches(s["token"]) {
			ok++
		}
	}
	if ok != 3 {
		t.Errorf("%d requests got through a 3/m limit by using a new session each time", ok)
	}
}
