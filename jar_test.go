package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCookieSessionIsHeldForTheAgent(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		mustSet(t, e.store, SecretSpec{Name: "jira-session", Kind: "cookies", Value: []byte("sid=login-session-0001; theme=dark"), Hosts: []string{e.host}})
		tok := mustAgent(t, e.store, "bot", "", "jira-session")
		want := "login-session-0001"
		for i := 0; i < 3; i++ {
			code, body, hdr := e.do(t, tok, "GET", "/site", map[string]string{"Cookie": "sid=what-the-agent-made-up"})
			if code != 200 {
				t.Fatalf("visit %d: status %d %s", i, code, body)
			}
			got := <-e.seen
			if sid, _ := got.Cookie("sid"); sid == nil || sid.Value != want {
				t.Fatalf("visit %d: upstream saw sid=%v, want %s", i, sid, want)
			}
			if hdr.Get("Set-Cookie") != "" {
				t.Errorf("visit %d: the rotated cookie was handed to the agent: %q", i, hdr.Get("Set-Cookie"))
			}
			if strings.Contains(body, "login-session") {
				t.Errorf("visit %d: session value reached the agent: %q", i, body)
			}
			want += "x" // the site rotated it; kvault must send the new one next time
		}
		// The rotated session survives a restart, still encrypted.
		plain, err := e.store.Reveal(e.store.ListSecrets()[0])
		if err != nil || !strings.Contains(string(plain), "sid="+want) || !strings.Contains(string(plain), "theme=dark") {
			t.Errorf("stored jar = %q, %v", plain, err)
		}
	})
}

func TestApprovalWindowForUnattendedJobs(t *testing.T) {
	te := setupTeam(t, false)
	deploy := static("infra/deploy", "deploy-secret-value-123456", te.host)
	deploy.Tier, deploy.Header = "high", "Authorization"
	mustSet(t, te.store, deploy)
	payout := static("infra/payout", "payout-secret-value-123456", "pay.example.com")
	payout.Tier = "critical"
	mustSet(t, te.store, payout)
	job := mustAgent(t, te.store, "nightly-deploy", "", "infra/deploy")
	other := mustAgent(t, te.store, "something-else", "", "infra/deploy")
	bob := te.login(t, "bob@corp.test", "ops", "approvers")
	carol := te.login(t, "carol@corp.test", "ops")
	bobKey := newSoftKey()
	te.enroll(t, bob, bobKey)

	open := map[string]any{"agent": "nightly-deploy", "secrets": []string{"infra/deploy"}, "minutes": 30, "uses": 2}
	if c, _ := te.call(t, carol, "POST", "/v1/windows", open); c != 403 {
		t.Errorf("a non-approver opened a window: %d", c)
	}
	if c, _ := te.call(t, bob, "POST", "/v1/windows", map[string]any{"agent": "nightly-deploy", "secrets": []string{"infra/payout"}, "minutes": 30, "uses": 1}); c != 403 {
		t.Errorf("a two-person secret was pre-approved by one person: %d", c)
	}
	if c, _ := te.call(t, bob, "POST", "/v1/windows", map[string]any{"agent": "*", "secrets": []string{"infra/deploy"}, "minutes": 30, "uses": 1}); c != 400 {
		t.Errorf("a window for every agent was accepted: %d", c)
	}
	code, out := te.call(t, bob, "POST", "/v1/windows", open)
	if code != 202 {
		t.Fatalf("open window: %d %v", code, out)
	}
	// Requesting it is not enough: nothing is pre-approved until the touch.
	short := &http.Client{Timeout: 400 * time.Millisecond, Transport: te.client(job, te.caPool).Transport}
	if resp, err := short.Get("https://" + te.host + "/"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("the window took effect before the approver touched a key")
		}
	}
	for len(te.core.Approvals.List()) > 1 { // let the abandoned request leave the queue
		time.Sleep(20 * time.Millisecond)
	}
	if c, o := te.touch(t, bob, bobKey, out["id"].(string)); c != 200 || o["done"] != true {
		t.Fatalf("touch: %d %v", c, o)
	}
	for i := 0; i < 2; i++ {
		if !te.reaches(job) {
			t.Fatalf("pre-approved request %d was held", i+1)
		}
	}
	if !strings.Contains(te.audit.String(), "pre-approved by bob@corp.test") {
		t.Error("the audit log does not say who pre-approved")
	}
	// The window covered two requests and one agent.
	for name, tok := range map[string]string{"a third request": job, "another agent": other} {
		c := &http.Client{Timeout: 400 * time.Millisecond, Transport: te.client(tok, te.caPool).Transport}
		if resp, err := c.Get("https://" + te.host + "/"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				t.Errorf("%s went through on the window", name)
			}
		}
	}
}
