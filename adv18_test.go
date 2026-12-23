package main

// Round 18: timing. Every test here provokes an interleaving and fails when
// the outcome breaks a security or integrity property: an action taken
// without its precondition holding at that moment, a counter off by any
// amount, a lost update, a deadlock or a panic.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ---------- helpers ----------

type a18Env struct {
	st    *Store
	dir   string
	core  *Core
	audit *syncBuffer
}

const a18Host = "api.a18.test"

func a18Reply(code int, body string, hdr ...string) (*http.Response, error) {
	h := http.Header{}
	for i := 0; i+1 < len(hdr); i += 2 {
		h.Add(hdr[i], hdr[i+1])
	}
	return &http.Response{StatusCode: code, Status: fmt.Sprint(code), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}, nil
}

// a18New builds a Core with no listener: requests are handed to Forward
// directly and everything it sends goes to rt.
func a18New(t *testing.T, approval time.Duration, rt func(*http.Request) (*http.Response, error)) *a18Env {
	t.Helper()
	st, dir := newTestStore(t)
	e := &a18Env{st: st, dir: dir, audit: &syncBuffer{}}
	e.core = NewCore(st, NewAudit(e.audit, st.auditKey), NewApprovals(approval), false)
	t.Cleanup(e.core.Close)
	e.core.Transport = r2RT(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
		return rt(r)
	})
	return e
}

// cli opens the store a second time, the way the command line does from
// another process.
func (e *a18Env) cli(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (e *a18Env) fwdReq(tok string, r *http.Request) (rec *httptest.ResponseRecorder) {
	rec = httptest.NewRecorder()
	defer func() {
		if p := recover(); p != nil && p != http.ErrAbortHandler {
			panic(p)
		}
	}()
	e.core.Forward(rec, r, Caller{Token: tok, Remote: "127.0.0.1:4000"}, a18Host+":443", "mitm")
	return rec
}

func (e *a18Env) fwd(tok, method, path, body string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	return e.fwdReq(tok, httptest.NewRequest(method, "https://"+a18Host+path, rd))
}

func (e *a18Env) static(t *testing.T, name string, mod func(*SecretSpec)) {
	t.Helper()
	s := static(name, "a18-static-"+name+"-0123456789", a18Host)
	s.Header, s.Format = "Authorization", "Bearer {}"
	if mod != nil {
		mod(&s)
	}
	mustSet(t, e.st, s)
}

func (e *a18Env) mint(t *testing.T, parent, label string) (id, tok string) {
	t.Helper()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/sessions", strings.NewReader(`{"label":"`+label+`"}`))
	e.core.Sessions(rec, r, Caller{Token: parent, Remote: "127.0.0.1:4000"})
	var out map[string]string
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 201 || out["token"] == "" {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body.String())
	}
	return out["id"], out["token"]
}

func (e *a18Env) revoke(parent, id string) int {
	rec := httptest.NewRecorder()
	e.core.Sessions(rec, httptest.NewRequest("DELETE", "/v1/sessions/"+id, nil), Caller{Token: parent, Remote: "127.0.0.1:4000"})
	return rec.Code
}

func a18Agent(t *testing.T, st *Store, name, rate string, mint bool, allow ...string) string {
	t.Helper()
	tok, err := st.AddAgentWith(AgentSpec{Name: name, Allow: allow, Rate: rate, Mint: mint})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func a18Rule(t *testing.T, s string) Rule {
	t.Helper()
	r, err := parseRule(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// a18HoldLock takes store.json.lock the way another process would.
func a18HoldLock(t *testing.T, dir string) (release func()) {
	t.Helper()
	lf, err := os.OpenFile(filepath.Join(dir, storeFile+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			lf.Close()
		})
	}
}

func a18Wait(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return cond()
}

func a18Stacks() string {
	buf := make([]byte, 1<<20)
	return string(buf[:runtime.Stack(buf, true)])
}

// ---------- 1. approvals ----------

// A decision that lands at the very moment the wait times out.
func TestAdv18_ApproveRacingTimeout(t *testing.T) {
	toldDoneButTimedOut, approvedWithoutDecision := 0, 0
	for i := 0; i < 200; i++ {
		a := NewApprovals(8 * time.Millisecond)
		p := &Pending{Agent: "x"}
		res := make(chan string, 1)
		go func() { res <- a.Wait(context.Background(), p) }()
		if !a18Wait(time.Second, func() bool { return len(a.List()) == 1 }) {
			<-res
			continue
		}
		time.Sleep(time.Duration(4500+rand.Intn(4500)) * time.Microsecond)
		done, err := a.DecideAs(a.List0ID(), "op", true)
		got := <-res
		if got == "approved" && err != nil {
			approvedWithoutDecision++
		}
		if got != "approved" && done && err == nil {
			toldDoneButTimedOut++
		}
		a.mu.Lock()
		left := len(a.m)
		a.mu.Unlock()
		if left != 0 {
			t.Fatalf("item left behind after Wait returned: %d", left)
		}
	}
	if approvedWithoutDecision > 0 {
		t.Errorf("Wait returned approved %d times although the decision was refused", approvedWithoutDecision)
	}
	t.Logf("approver told 'done' while the request had already timed out (fails closed): %d of 200", toldDoneButTimedOut)
}

// List0ID returns the ID of the only pending item, or "".
func (a *Approvals) List0ID() string {
	if l := a.List(); len(l) > 0 {
		return l[0].ID
	}
	return ""
}

// The client hangs up at the moment the operator approves. Nothing may be
// sent that was not approved, and nothing may stay parked.
func TestAdv18_ApproveRacingDisconnect(t *testing.T) {
	var sent atomic.Int32
	e := a18New(t, 2*time.Second, func(r *http.Request) (*http.Response, error) {
		sent.Add(1)
		return a18Reply(200, "ok")
	})
	e.static(t, "gate", func(s *SecretSpec) { s.Rules = []Rule{a18Rule(t, "* * approve")} })
	tok := a18Agent(t, e.st, "a", "", false, "gate")
	var okDecides atomic.Int32
	var wg sync.WaitGroup
	cancels := make(chan context.CancelFunc, 1)
	e.core.OnPending = func(p *Pending) {
		cancel := <-cancels
		wg.Add(2)
		go func() { defer wg.Done(); runtime.Gosched(); cancel() }()
		go func() {
			defer wg.Done()
			if e.core.Approvals.Decide(p.ID, true) == nil {
				okDecides.Add(1)
			}
		}()
	}
	for i := 0; i < 150; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancels <- cancel
		e.fwdReq(tok, httptest.NewRequest("GET", "https://"+a18Host+"/x", nil).WithContext(ctx))
		cancel()
	}
	wg.Wait()
	if sent.Load() > okDecides.Load() {
		t.Errorf("%d requests were sent but only %d approvals were accepted", sent.Load(), okDecides.Load())
	}
	e.core.Approvals.mu.Lock()
	left := len(e.core.Approvals.m)
	e.core.Approvals.mu.Unlock()
	if left != 0 {
		t.Errorf("%d items still parked after every waiter left", left)
	}
	t.Logf("sent=%d approvals accepted=%d of 150 (the rest lost to the disconnect)", sent.Load(), okDecides.Load())
}

// One person, many spellings, many goroutines, on an item that needs two.
func TestAdv18_TwoPersonItemOnePersonStorm(t *testing.T) {
	for round := 0; round < 20; round++ {
		a := NewApprovals(time.Second)
		p := &Pending{Agent: "x", Need: 2}
		res := make(chan string, 1)
		go func() { res <- a.Wait(context.Background(), p) }()
		a18Wait(time.Second, func() bool { return len(a.List()) == 1 })
		id := a.List0ID()
		var wg sync.WaitGroup
		var dones atomic.Int32
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				name := []string{"alice@corp.test", "Alice@corp.test", "ALICE@CORP.TEST", "alice@Corp.Test"}[i%4]
				if done, _ := a.DecideAs(id, name, true); done {
					dones.Add(1)
				}
			}(i)
		}
		wg.Wait()
		select {
		case got := <-res:
			t.Fatalf("a two-person item completed (%s) with one person approving 64 times", got)
		case <-time.After(20 * time.Millisecond):
		}
		if dones.Load() != 0 {
			t.Fatalf("DecideAs reported done %d times for one person", dones.Load())
		}
		// Now two more people at once: exactly one of them completes it.
		for _, n := range []string{"bob@corp.test", "carol@corp.test"} {
			wg.Add(1)
			go func() { defer wg.Done(); a.DecideAs(id, n, true) }()
		}
		wg.Wait()
		if got := <-res; got != "approved" {
			t.Fatalf("second person did not complete the item: %s", got)
		}
		seen := map[string]bool{}
		for _, u := range p.Approved {
			if seen[strings.ToLower(u)] {
				t.Fatalf("the same person is listed twice: %v", p.Approved)
			}
			seen[strings.ToLower(u)] = true
		}
		if len(p.Approved) < 2 {
			t.Fatalf("completed with %v", p.Approved)
		}
	}
}

// A parked item's action (enrol a key, open a window) under a storm of
// approvals arriving as it expires: at most once, never after a refusal.
func TestAdv18_OnApproveOnceAndNotAfterExpiry(t *testing.T) {
	twice, mismatch := 0, 0
	for round := 0; round < 300; round++ {
		a := NewApprovals(time.Second)
		var ran atomic.Int32
		p := &Pending{Kind: "window", Subject: "a@corp.test"}
		if !a.Park(p, 4*time.Millisecond, func() error { ran.Add(1); return nil }) {
			t.Fatal("park refused")
		}
		time.Sleep(time.Duration(3000+rand.Intn(1500)) * time.Microsecond)
		var wg sync.WaitGroup
		var oks atomic.Int32
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if done, err := a.DecideAs(p.ID, "a@corp.test", true); done && err == nil {
					oks.Add(1)
				}
			}()
		}
		wg.Wait()
		if ran.Load() > 1 {
			twice++
		}
		if ran.Load() != oks.Load() {
			mismatch++
		}
	}
	if twice > 0 {
		t.Errorf("onApprove ran more than once in %d of 300 rounds", twice)
	}
	if mismatch > 0 {
		t.Errorf("onApprove runs and accepted approvals disagree in %d of 300 rounds", mismatch)
	}
}

// Notify runs inside Wait, after the item is already decidable. The webhook
// payload is marshalled from the live item while a decision may append to
// its Approved list. Only the race detector can see this one.
func TestAdv18_NotifyMarshalsLiveItemWhileDecided(t *testing.T) {
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	e.core.NotifyClient = &http.Client{Transport: r2RT(func(r *http.Request) (*http.Response, error) {
		io.Copy(io.Discard, r.Body)
		return a18Reply(200, "")
	})}
	if err := e.st.UpdateSettings(func(s *Settings) error { s.Notify = []string{"https://hook.a18.test/h"}; return nil }); err != nil {
		t.Fatal(err)
	}
	e.static(t, "gate", func(s *SecretSpec) { s.Rules = []Rule{a18Rule(t, "* * approve")} })
	tok := a18Agent(t, e.st, "a", "", false, "gate")
	var wg sync.WaitGroup
	e.core.OnPending = func(p *Pending) {
		wg.Add(1)
		go func() { defer wg.Done(); e.core.Approvals.Decide(p.ID, true) }()
		runtime.Gosched()
	}
	for i := 0; i < 300; i++ {
		e.fwd(tok, "GET", "/x", "")
	}
	wg.Wait()
}

// The per-identity cap on parked requests, with every session of one
// service asking at once.
func TestAdv18_PendingCapExactAcrossSessions(t *testing.T) {
	e := a18New(t, 400*time.Millisecond, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	e.static(t, "gate", func(s *SecretSpec) { s.Rules = []Rule{a18Rule(t, "* * approve")} })
	parent := a18Agent(t, e.st, "svc", "", true, "gate")
	var toks []string
	for i := 0; i < 16; i++ {
		_, tk := e.mint(t, parent, fmt.Sprintf("s%d", i))
		toks = append(toks, tk)
	}
	var parked atomic.Int32
	e.core.OnPending = func(*Pending) { parked.Add(1) }
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); e.fwd(toks[i%16], "GET", "/x", "") }(i)
	}
	a18Wait(300*time.Millisecond, func() bool { return parked.Load() >= maxPendingPerAgent })
	time.Sleep(30 * time.Millisecond)
	if n := parked.Load(); n != maxPendingPerAgent {
		t.Errorf("%d requests of one service were parked at once; the cap is %d", n, maxPendingPerAgent)
	}
	wg.Wait()
}

// ---------- 2. sessions and revocation ----------

// A session is revoked (and the revocation acknowledged) while its request
// is between the token check and the send. The gap here is a secret fetched
// with --from-command: the command takes a while.
func TestAdv18_RevokedSessionStillInjectsAfterSlowFetch(t *testing.T) {
	var sentAt atomic.Int64
	var sawCred atomic.Bool
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		sentAt.Store(time.Now().UnixNano())
		sawCred.Store(r.Header.Get("Authorization") == "Bearer fetched-secret-value-18")
		return a18Reply(200, "ok")
	})
	mustSet(t, e.st, SecretSpec{Name: "ext", From: "command", Value: []byte("sleep 0.7; echo fetched-secret-value-18"),
		Hosts: []string{a18Host}, Header: "Authorization", Format: "Bearer {}"})
	parent := a18Agent(t, e.st, "svc", "", true, "ext")
	id, tok := e.mint(t, parent, "task")
	done := make(chan int, 1)
	go func() { done <- e.fwd(tok, "POST", "/pay", "").Code }()
	time.Sleep(200 * time.Millisecond)
	if code := e.revoke(parent, id); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	revokedAt := time.Now().UnixNano()
	code := <-done
	if sentAt.Load() > revokedAt {
		t.Errorf("BROKEN: the session was revoked (204) and %v later kvault still sent its request with the credential (status %d, credential injected: %v): the token is checked once at the start of Forward and never again before sending",
			time.Duration(sentAt.Load()-revokedAt).Round(time.Millisecond), code, sawCred.Load())
	}
}

// `kvault agent rm` from the CLI while the agent's request waits for a
// dynamic credential to be minted.
func TestAdv18_AgentRemovedDuringMintStillSends(t *testing.T) {
	gate, started := make(chan struct{}), make(chan struct{})
	var sent, revoked atomic.Int32
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "mint.a18.test" && r.URL.Path == "/mint":
			close(started)
			<-gate
			return a18Reply(200, `{"token":"minted-credential-18"}`)
		case r.URL.Host == "mint.a18.test":
			revoked.Add(1)
			return a18Reply(200, "")
		}
		sent.Add(1)
		return a18Reply(200, "ok")
	})
	spec, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://mint.a18.test/mint"}, Revoke: &httpSpec{URL: "https://mint.a18.test/revoke/{token}"}})
	mustSet(t, e.st, SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{a18Host}})
	tok := a18Agent(t, e.st, "a", "", false, "db")
	done := make(chan int, 1)
	go func() { done <- e.fwd(tok, "GET", "/x", "").Code }()
	<-started
	if err := e.cli(t).DeleteAgent("a"); err != nil {
		t.Fatal(err)
	}
	close(gate)
	code := <-done
	if sent.Load() != 0 {
		t.Errorf("BROKEN: `agent rm` had returned, and the removed agent's request was then sent with a freshly minted credential (status %d)", code)
	}
	// The lease must not outlive the agent: the next sweep revokes it.
	e.core.Store.Refresh()
	e.core.Minter.sweep(false)
	if !a18Wait(time.Second, func() bool { return revoked.Load() == 1 }) {
		t.Errorf("the credential minted for the removed agent was not revoked by the sweep (revocations: %d)", revoked.Load())
	}
}

// Approved, re-checked, and then frozen from the CLI while the secret is
// being fetched: the approval path has the same gap after its re-check.
func TestAdv18_FrozenAfterApprovalRecheckStillSends(t *testing.T) {
	var sent atomic.Int32
	e := a18New(t, 3*time.Second, func(r *http.Request) (*http.Response, error) {
		sent.Add(1)
		return a18Reply(200, "ok")
	})
	mustSet(t, e.st, SecretSpec{Name: "ext", From: "command", Value: []byte("sleep 0.7; echo fetched-secret-value-18"),
		Hosts: []string{a18Host}, Header: "Authorization", Format: "Bearer {}", Rules: []Rule{a18Rule(t, "* * approve")}})
	tok := a18Agent(t, e.st, "a", "", false, "ext")
	e.core.OnPending = func(p *Pending) { go e.core.Approvals.Decide(p.ID, true) }
	done := make(chan int, 1)
	go func() { done <- e.fwd(tok, "POST", "/pay", "").Code }()
	// Wait until the decision is on record: the re-check has then passed or
	// is about to, and the fetch is what remains.
	if !a18Wait(2*time.Second, func() bool { return strings.Contains(e.audit.String(), `"decision":"allow"`) }) {
		t.Fatal("request never got to its allow record")
	}
	if err := e.cli(t).UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, "a"); return nil }); err != nil {
		t.Fatal(err)
	}
	code := <-done
	if sent.Load() != 0 {
		t.Errorf("BROKEN: `kvault freeze a` had returned while the approved request was fetching its secret; it was sent anyway (status %d)", code)
	}
}

// The live-session cap with 64 mints racing for the last ten places.
func TestAdv18_SessionCapExact(t *testing.T) {
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	e.static(t, "s", nil)
	parent := a18Agent(t, e.st, "svc", "", true, "s")
	exp := time.Now().Add(time.Hour)
	e.core.sessMu.Lock()
	for i := 0; i < sessionsPerParent-10; i++ {
		h := fmt.Sprintf("fake-%d", i)
		e.core.sessions[h] = &session{id: h, minter: "svc", parentHash: hashToken(parent), agent: &Agent{Name: "svc/" + h, TokenHash: h, Expires: &exp, parent: "svc"}}
	}
	e.core.sessMu.Unlock()
	var ok, refused atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := httptest.NewRecorder()
			e.core.Sessions(rec, httptest.NewRequest("POST", "/v1/sessions", nil), Caller{Token: parent, Remote: "127.0.0.1:1"})
			if rec.Code == 201 {
				ok.Add(1)
			} else {
				refused.Add(1)
			}
		}(i)
	}
	wg.Wait()
	e.core.sessMu.Lock()
	live := len(e.core.sessions)
	e.core.sessMu.Unlock()
	if ok.Load() != 10 || live != sessionsPerParent {
		t.Errorf("cap is %d: %d mints succeeded where 10 places were left; %d sessions live", sessionsPerParent, ok.Load(), live)
	}
}

// Sessions minted while the parent is being removed: none may work once the
// removal has returned.
func TestAdv18_MintRacingParentRemoval(t *testing.T) {
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	e.static(t, "s", nil)
	for round := 0; round < 10; round++ {
		name := fmt.Sprintf("svc%d", round)
		parent := a18Agent(t, e.st, name, "", true, "s")
		var mu sync.Mutex
		var toks []string
		var wg sync.WaitGroup
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				e.core.Sessions(rec, httptest.NewRequest("POST", "/v1/sessions", nil), Caller{Token: parent, Remote: "127.0.0.1:1"})
				var out map[string]string
				if json.Unmarshal(rec.Body.Bytes(), &out); out["token"] != "" {
					mu.Lock()
					toks = append(toks, out["token"])
					mu.Unlock()
				}
			}()
		}
		runtime.Gosched()
		if err := e.cli(t).DeleteAgent(name); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		for _, tk := range toks {
			if code := e.fwd(tk, "GET", "/x", "").Code; code == 200 {
				t.Fatalf("round %d: a session minted during the parent's removal still works", round)
			}
		}
	}
}

// DELETE racing 64 uses of the session: every request that starts after
// the 204 is refused.
func TestAdv18_RevokeRacingUse(t *testing.T) {
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	e.static(t, "s", nil)
	parent := a18Agent(t, e.st, "svc", "", true, "s")
	for round := 0; round < 30; round++ {
		id, tok := e.mint(t, parent, fmt.Sprintf("r%d", round))
		var revokedAt atomic.Int64
		var late atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now().UnixNano()
				at := revokedAt.Load()
				if code := e.fwd(tok, "GET", "/x", "").Code; code == 200 && at != 0 && start > at {
					late.Add(1)
				}
			}()
		}
		if e.revoke(parent, id) != 204 {
			t.Fatal("revoke failed")
		}
		revokedAt.Store(time.Now().UnixNano())
		wg.Wait()
		if late.Load() > 0 || e.fwd(tok, "GET", "/x", "").Code == 200 {
			t.Fatalf("round %d: %d requests that began after the revocation was acknowledged were served", round, late.Load())
		}
	}
}

// ---------- 3. limits, quotas, windows, slots ----------

func TestAdv18_RateAndQuotaExactAcrossSessions(t *testing.T) {
	var sent atomic.Int32
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		sent.Add(1)
		return a18Reply(200, "ok")
	})
	e.static(t, "s", func(s *SecretSpec) { s.Quota = "7/h" })
	e.static(t, "other", func(s *SecretSpec) { s.Hosts = []string{"other.a18.test"} })
	parent := a18Agent(t, e.st, "svc", "23/h", true, "s")
	toks := []string{parent}
	for i := 0; i < 7; i++ {
		_, tk := e.mint(t, parent, fmt.Sprintf("s%d", i))
		toks = append(toks, tk)
	}
	codes := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 128; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := e.fwd(toks[i%len(toks)], "GET", "/x", "").Code
			mu.Lock()
			codes[c]++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	if sent.Load() != 7 || codes[200] != 7 {
		t.Errorf("quota 7/h shared by a service and its sessions: %d requests were sent (%v)", sent.Load(), codes)
	}
	// 23 got past the rate limit, 7 of those past the quota: 16 quota refusals
	// and 105 rate refusals, both 429.
	if codes[429] != 121 {
		t.Errorf("want 121 refusals with 429, got %v", codes)
	}
	e.core.limits.mu.Lock()
	n := e.core.limits.m["svc"].count
	e.core.limits.mu.Unlock()
	if n != 23 {
		t.Errorf("rate window counted %d, the limit is 23", n)
	}
}

// Two windows for one agent, used from 64 goroutines while the approver
// loses the role: exact use counts, never negative, nothing after the
// role is gone.
func TestAdv18_WindowUsesExactAndVoidOnRoleLoss(t *testing.T) {
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	h := &Human{Email: "ap@corp.test", Exp: time.Now().Add(time.Hour).Unix()}
	if err := e.st.UpdateSettings(func(s *Settings) error {
		// (A window also needs logins to be configured: it ends when they are turned off.)
		s.Roles, s.OIDC = map[string][]string{"approver": {"ap@corp.test"}}, &OIDCConfig{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.core.winMu.Lock()
	e.core.windows["w1"] = &approvalWindow{id: "w1", agent: "job", secrets: []string{"k"}, until: time.Now().Add(time.Hour), uses: 11, by: h.Email, human: h}
	e.core.windows["w2"] = &approvalWindow{id: "w2", agent: "job", secrets: []string{"k"}, until: time.Now().Add(time.Hour), uses: 6, by: h.Email, human: h}
	e.core.winMu.Unlock()
	var used atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if e.core.useWindow(namedAgent([]string{"job", "job/s1", "job/s2"}[i%3]), []string{"k"}) != "" {
				used.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if used.Load() != 17 {
		t.Errorf("windows of 11 and 6 uses granted %d", used.Load())
	}
	e.core.winMu.Lock()
	for id, w := range e.core.windows {
		if w.uses < 0 {
			t.Errorf("window %s has %d uses left", id, w.uses)
		}
	}
	e.core.windows["w3"] = &approvalWindow{id: "w3", agent: "job", secrets: []string{"k"}, until: time.Now().Add(time.Hour), uses: 1000, by: h.Email, human: h}
	e.core.winMu.Unlock()
	var removedAt atomic.Int64
	var after atomic.Int32
	stop := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				start := time.Now().UnixNano()
				at := removedAt.Load()
				if e.core.useWindow(namedAgent("job"), []string{"k"}) != "" && at != 0 && start > at {
					after.Add(1)
				}
			}
		}()
	}
	time.Sleep(5 * time.Millisecond)
	e.st.UpdateSettings(func(s *Settings) error { s.Roles = nil; return nil })
	removedAt.Store(time.Now().UnixNano())
	time.Sleep(20 * time.Millisecond)
	close(stop)
	wg.Wait()
	if after.Load() > 0 {
		t.Errorf("%d uses of the window began after its approver lost the role", after.Load())
	}
}

// Every way a signed request can fail while it holds (or waits for) a body
// slot, all at once. Afterwards no slot may still be taken.
func TestAdv18_SigningSlotsReturnOnEveryErrorPath(t *testing.T) {
	e := a18New(t, time.Second, nil)
	var mode atomic.Int32
	e.core.Transport = r2RT(func(r *http.Request) (*http.Response, error) {
		switch mode.Add(1) % 5 {
		case 0: // never reads or closes the body
			return nil, errors.New("dial failed")
		case 1:
			io.Copy(io.Discard, r.Body)
			return a18Reply(200, "ok")
		case 2: // response body breaks off: relay aborts the handler
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			resp, _ := a18Reply(200, "")
			resp.Body = io.NopCloser(io.MultiReader(strings.NewReader("part"), a18ErrReader{}))
			return resp, nil
		case 3:
			r.Body.Close()
			r.Body.Close() // a transport that closes twice
			return a18Reply(206, "partial")
		default:
			return a18Reply(101, "") // switches protocols unasked
		}
	})
	spec, _ := json.Marshal(sigv4Spec{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret-access-key-18", Region: "us-east-1", Service: "s3"})
	mustSet(t, e.st, SecretSpec{Name: "aws", Kind: "sigv4", Value: spec, Hosts: []string{a18Host}})
	tok := a18Agent(t, e.st, "a", "", false, "aws")
	mid := strings.Repeat("m", 200<<10)
	big := strings.Repeat("b", (1<<20)+4096)
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var r *http.Request
			switch i % 6 {
			case 0:
				r = httptest.NewRequest("PUT", "https://"+a18Host+"/o", strings.NewReader(mid))
			case 1:
				r = httptest.NewRequest("PUT", "https://"+a18Host+"/o", strings.NewReader(big))
			case 2: // chunked, grows through the stages
				r = httptest.NewRequest("PUT", "https://"+a18Host+"/o", io.MultiReader(strings.NewReader(big)))
				r.ContentLength = -1
			case 3: // declared large, breaks off after the slot is taken
				r = httptest.NewRequest("PUT", "https://"+a18Host+"/o", io.MultiReader(strings.NewReader(mid), a18ErrReader{}))
				r.ContentLength = 2 << 20
			case 4: // declared mid, arrives short
				r = httptest.NewRequest("PUT", "https://"+a18Host+"/o", io.MultiReader(strings.NewReader("short")))
				r.ContentLength = 100 << 10
			default: // the client leaves while waiting for a slot
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1+i%7)*time.Millisecond)
				defer cancel()
				r = httptest.NewRequest("PUT", "https://"+a18Host+"/o", strings.NewReader(big)).WithContext(ctx)
			}
			e.fwdReq(tok, r)
		}(i)
	}
	wg.Wait()
	if !a18Wait(2*time.Second, func() bool { return len(e.core.signSem) == 0 && len(e.core.midSem) == 0 }) {
		t.Errorf("slots still held after every request ended: large %d/%d, medium %d/%d (a leaked slot never comes back)",
			len(e.core.signSem), cap(e.core.signSem), len(e.core.midSem), cap(e.core.midSem))
	}
}

type a18ErrReader struct{}

func (a18ErrReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// ---------- 4. the store ----------

// The server and the CLI (a second Store on the same directory) write as
// fast as they can. Nothing either wrote may be missing at the end.
func TestAdv18_TwoWritersNoLostUpdates(t *testing.T) {
	st, dir := newTestStore(t)
	mustSet(t, st, static("jar", "sid=aaaaaaaa", "j.a18.test"))
	cli, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	pk := &Passkey{ID: []byte("key-id"), X: []byte{1}, Y: []byte{2}}
	if err := st.SetPasskey("p@corp.test", pk); err != nil {
		t.Fatal(err)
	}
	const n = 40
	var wg sync.WaitGroup
	fail := make(chan error, 8*n)
	run := func(f func(i int) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < n; i++ {
				if err := f(i); err != nil {
					fail <- err
				}
			}
		}()
	}
	run(func(i int) error { // server: anomaly freeze
		return st.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, fmt.Sprintf("srv-%d", i)); return nil })
	})
	run(func(i int) error { // CLI: freeze
		return cli.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, fmt.Sprintf("cli-%d", i)); return nil })
	})
	run(func(i int) error {
		_, err := cli.AddAgent(fmt.Sprintf("cli-agent-%d", i), []string{"jar"}, 0, "")
		return err
	})
	run(func(i int) error { return st.BumpPasskey("p@corp.test", []byte("key-id"), uint32(i+1)) })
	run(func(i int) error { return st.Reseal("jar", []byte(fmt.Sprintf("sid=rotated%04d", i))) })
	run(func(i int) error {
		return cli.SetSecret(static(fmt.Sprintf("cli-secret-%d", i), "value-0123456789", "x.a18.test"))
	})
	run(func(i int) error {
		return cli.SetRules("jar", []Rule{{Methods: []string{"GET"}, Path: fmt.Sprintf("/r%d", i), Action: "allow"}})
	})
	wg.Wait()
	close(fail)
	for err := range fail {
		t.Errorf("a write failed: %v", err)
	}
	final, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("store does not verify after concurrent writers: %v", err)
	}
	fs := final.Settings()
	for i := 0; i < n; i++ {
		if !fs.frozen(fmt.Sprintf("srv-%d", i)) || !fs.frozen(fmt.Sprintf("cli-%d", i)) {
			t.Fatalf("lost update: freeze %d of the server or the CLI is missing (%d of %d present)", i, len(fs.Frozen), 2*n)
		}
	}
	if len(final.ListAgents()) != n || len(final.ListSecrets()) != n+1 {
		t.Errorf("lost update: %d agents and %d secrets, want %d and %d", len(final.ListAgents()), len(final.ListSecrets()), n, n+1)
	}
	if got := final.Passkey("p@corp.test"); got == nil || got.SignCount != n {
		t.Errorf("lost update: passkey counter is %+v, want %d", got, n)
	}
	for _, sec := range final.ListSecrets() {
		if sec.Name == "jar" {
			v, err := final.Reveal(sec)
			if err != nil || string(v) != fmt.Sprintf("sid=rotated%04d", n-1) || len(sec.Rules) != 1 || sec.Rules[0].Path != fmt.Sprintf("/r%d", n-1) {
				t.Errorf("lost update on the secret: value %q (%v), rules %+v", v, err, sec.Rules)
			}
		}
	}
}

// Readers refresh while another process replaces store.json by rename, a
// few thousand times. No reader may ever see an error or a half state.
func TestAdv18_RefreshRacingRename(t *testing.T) {
	st, dir := newTestStore(t)
	tok := mustAgent(t, st, "keep", "", "s")
	mustSet(t, st, static("s", "value-0123456789", "x.a18.test"))
	cli, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Int32
	var firstErr atomic.Value
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := st.Refresh(); err != nil {
					bad.Add(1)
					firstErr.CompareAndSwap(nil, err.Error())
				}
				ag := st.Authenticate(tok)
				if ag == nil || len(st.Resolve(ag, "x.a18.test:443")) != 1 {
					bad.Add(1)
					firstErr.CompareAndSwap(nil, "agent or secret vanished")
				}
			}
		}()
	}
	for i := 0; i < 1500; i++ {
		if err := cli.UpdateSettings(func(s *Settings) error { s.MaxDenials = i + 1; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if bad.Load() > 0 {
		t.Errorf("%d reads failed while the file was being replaced; first: %v", bad.Load(), firstErr.Load())
	}
	st.Refresh()
	if got := st.Settings().MaxDenials; got != 1500 {
		t.Errorf("server ended on a stale copy: max_denials %d, the file says 1500", got)
	}
}

// Change detection is the file's mtime and nothing else. On a filesystem
// whose timestamps are coarser than the time between two writes (ext4 and
// others stamp with the kernel tick), a CLI write can carry the mtime the
// server already remembers. This machine's APFS never produced that, so the
// collision is made with Chtimes: the test shows what follows from it.
func TestAdv18_SameMtimeWriteIsNeverSeen(t *testing.T) {
	st, dir := newTestStore(t)
	mustSet(t, st, static("s", "value-0123456789", "x.a18.test"))
	tok := mustAgent(t, st, "victim", "", "s")
	path := filepath.Join(dir, storeFile)
	fi, _ := os.Stat(path)
	remembered := fi.ModTime()
	cli, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.DeleteAgent("victim"); err != nil { // kvault agent rm victim
		t.Fatal(err)
	}
	if err := os.Chtimes(path, remembered, remembered); err != nil { // same tick as the server's last write
		t.Fatal(err)
	}
	st.Refresh()
	stale := st.Authenticate(tok) != nil
	// The server's next write of its own (an anomaly freeze, a rotated cookie).
	if err := st.UpdateSettings(func(s *Settings) error { s.Frozen = append(s.Frozen, "someone"); return nil }); err != nil {
		t.Fatal(err)
	}
	after, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	resurrected := after.Authenticate(tok) != nil
	if stale || resurrected {
		t.Errorf("BROKEN (needs two writes with one mtime; simulated here): after `agent rm`, the server still accepts the token: %v; after the server's next write the removed agent is back in store.json: %v. Refresh and begin compare mtime only",
			stale, resurrected)
	}
}

// An OAuth provider rotates the refresh token while the operator replaces
// the secret from the CLI. The rotation is written back as the WHOLE value
// that the request decrypted before the operator's change.
func TestAdv18_OAuthRotationOverwritesOperatorsNewSecret(t *testing.T) {
	var e *a18Env
	var cli *Store
	newSpec, _ := json.Marshal(credSpec{TokenURL: "https://idp-new.a18.test/token", ClientID: "new-client", ClientSecret: "new-client-secret", RefreshToken: "new-refresh-token"})
	e = a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "idp-old.a18.test" {
			// While the old provider answers, the operator stores the new one.
			if err := cli.SetSecret(SecretSpec{Name: "oa", Kind: "oauth", Value: newSpec, Hosts: []string{a18Host}}); err != nil {
				t.Error(err)
			}
			return a18Reply(200, `{"access_token":"old-access-token","expires_in":3600,"refresh_token":"old-refresh-rotated"}`)
		}
		return a18Reply(200, "ok")
	})
	oldSpec, _ := json.Marshal(credSpec{TokenURL: "https://idp-old.a18.test/token", ClientID: "old-client", ClientSecret: "old-client-secret", RefreshToken: "old-refresh-token"})
	mustSet(t, e.st, SecretSpec{Name: "oa", Kind: "oauth", Value: oldSpec, Hosts: []string{a18Host}})
	tok := a18Agent(t, e.st, "a", "", false, "oa")
	cli = e.cli(t)
	e.fwd(tok, "GET", "/x", "")
	final := e.cli(t)
	for _, sec := range final.ListSecrets() {
		if sec.Name != "oa" {
			continue
		}
		v, err := final.Reveal(sec)
		if err != nil {
			t.Fatal(err)
		}
		var got credSpec
		json.Unmarshal(v, &got)
		if got.ClientID != "new-client" || got.RefreshToken != "new-refresh-token" {
			t.Errorf("BROKEN: the operator replaced the secret during a token refresh and the server wrote the old one back over it: stored client_id=%q token_url=%q refresh_token=%q",
				got.ClientID, got.TokenURL, got.RefreshToken)
		}
	}
}

// The same for a cookie session: the site rotates a cookie in its response
// while the operator stores a fresh login from the CLI.
func TestAdv18_CookieRotationOverwritesOperatorsNewSession(t *testing.T) {
	var cli *Store
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		// The operator re-stores the session (the old one was compromised).
		if err := cli.SetSecret(SecretSpec{Name: "site", Kind: "cookies", Value: []byte("sid=NEW-LOGIN-SESSION; csrf=NEW-CSRF-VALUE"), Hosts: []string{a18Host}}); err != nil {
			t.Error(err)
		}
		return a18Reply(200, "ok", "Set-Cookie", "csrf=rotated-by-site-1234; Path=/")
	})
	mustSet(t, e.st, SecretSpec{Name: "site", Kind: "cookies", Value: []byte("sid=OLD-LOGIN-SESSION; csrf=OLD-CSRF-VALUE"), Hosts: []string{a18Host}})
	tok := a18Agent(t, e.st, "a", "", false, "site")
	cli = e.cli(t)
	if code := e.fwd(tok, "GET", "/x", "").Code; code != 200 {
		t.Fatalf("request: %d", code)
	}
	final := e.cli(t)
	for _, sec := range final.ListSecrets() {
		v, _ := final.Reveal(sec)
		if strings.Contains(string(v), "OLD-LOGIN-SESSION") {
			t.Errorf("BROKEN: the operator stored a new session during a request; the response's cookie rotation wrote the OLD session back: %q", v)
		}
	}
}

// Another process holds store.json.lock for longer than the five seconds a
// writer waits. What do the server's own writers do with the error?
func TestAdv18_LockDeadlineDropsServerWrites(t *testing.T) {
	var refreshSeen []string
	var mu sync.Mutex
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "idp.a18.test":
			return a18Reply(200, `{"access_token":"access-token-after-rotation","expires_in":3600,"refresh_token":"refresh-2"}`)
		case "site.a18.test":
			return a18Reply(200, "ok", "Set-Cookie", "sid=rotated-session-2; Path=/")
		}
		return a18Reply(200, "ok")
	})
	// Record which refresh token the provider is shown.
	inner := e.core.Transport
	e.core.Transport = r2RT(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "idp.a18.test" {
			b, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(b))
			mu.Lock()
			refreshSeen = append(refreshSeen, string(b))
			mu.Unlock()
		}
		return inner.RoundTrip(r)
	})
	spec, _ := json.Marshal(credSpec{TokenURL: "https://idp.a18.test/token", ClientID: "c", ClientSecret: "client-secret", RefreshToken: "refresh-1"})
	mustSet(t, e.st, SecretSpec{Name: "oa", Kind: "oauth", Value: spec, Hosts: []string{a18Host}})
	mustSet(t, e.st, SecretSpec{Name: "site", Kind: "cookies", Value: []byte("sid=original-session-1"), Hosts: []string{"site.a18.test"}})
	mustSet(t, e.st, SecretSpec{Name: "trap", Value: []byte("decoy-value-0123456789"), Hosts: []string{"trap.a18.test"}, Header: "Authorization", Decoy: true})
	oaTok := a18Agent(t, e.st, "oauth-user", "", false, "oa")
	siteTok := a18Agent(t, e.st, "site-user", "", false, "site")
	thief := a18Agent(t, e.st, "thief", "", false, "trap")
	call := func(tok, host string) int {
		rec := httptest.NewRecorder()
		e.core.Forward(rec, httptest.NewRequest("GET", "https://"+host+"/x", nil), Caller{Token: tok, Remote: "127.0.0.1:1"}, host+":443", "mitm")
		return rec.Code
	}

	release := a18HoldLock(t, e.dir)
	var wg sync.WaitGroup
	var oaCode, siteCode, trapCode int
	wg.Add(3)
	go func() { defer wg.Done(); oaCode = call(oaTok, a18Host) }()
	go func() { defer wg.Done(); siteCode = call(siteTok, "site.a18.test") }()
	go func() { defer wg.Done(); trapCode = call(thief, "trap.a18.test") }()
	wg.Wait()
	release()

	t.Run("OAuthRotatedRefreshTokenLost", func(t *testing.T) {
		// The provider has rotated: refresh-1 is spent. What does kvault
		// present next time?
		call(oaTok, a18Host)
		mu.Lock()
		defer mu.Unlock()
		if len(refreshSeen) >= 2 && strings.Contains(refreshSeen[1], "refresh_token=refresh-1") {
			t.Errorf("BROKEN: the provider rotated the refresh token, the store lock could not be had within 5s, the request failed (%d) and the new token was dropped; kvault now presents the spent refresh-1 again: the secret is dead until an operator stores a new one", oaCode)
		}
	})
	t.Run("CookieRotationLostSilently", func(t *testing.T) {
		for _, sec := range e.cli(t).ListSecrets() {
			if sec.Name == "site" {
				if v, _ := e.st.Reveal(sec); string(v) == "sid=original-session-1" {
					t.Errorf("BROKEN: the site rotated the session cookie, the response was passed on (status %d) and the rotation was not saved: absorb ignores Reseal's error. kvault keeps sending the cookie the site just retired", siteCode)
				}
			}
		}
	})
	t.Run("DecoyFreezeLostButReportedDone", func(t *testing.T) {
		e.st.Refresh()
		// The freeze holds in memory from the moment it is made, and is
		// written down as soon as the store allows.
		frozen := e.core.isFrozen("thief")
		logged := strings.Contains(e.audit.String(), "used a decoy secret; froze thief")
		if !frozen && logged {
			t.Errorf("BROKEN: a caller used the decoy (status %d); the audit log and the alert say it was frozen, but UpdateSettings failed on the lock and its error was ignored: the caller is NOT frozen and keeps its access", trapCode)
		}
	})
}

// ---------- 5. minter, STS and source caches ----------

func TestAdv18_ConcurrentMintsMintOnce(t *testing.T) {
	var mints, tokens atomic.Int32
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "mint.a18.test":
			time.Sleep(30 * time.Millisecond)
			return a18Reply(200, fmt.Sprintf(`{"token":"minted-credential-%d"}`, mints.Add(1)))
		case "idp.a18.test":
			time.Sleep(30 * time.Millisecond)
			return a18Reply(200, fmt.Sprintf(`{"access_token":"access-token-%d","expires_in":3600}`, tokens.Add(1)))
		}
		return a18Reply(200, "ok")
	})
	dyn, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://mint.a18.test/mint"}})
	mustSet(t, e.st, SecretSpec{Name: "db", Kind: "dynamic", Value: dyn, Hosts: []string{a18Host}})
	oa, _ := json.Marshal(credSpec{TokenURL: "https://idp.a18.test/token", ClientID: "c", ClientSecret: "client-secret"})
	mustSet(t, e.st, SecretSpec{Name: "oa", Kind: "oauth", Value: oa, Hosts: []string{"o.a18.test"}})
	var toks []string
	for i := 0; i < 4; i++ {
		toks = append(toks, a18Agent(t, e.st, fmt.Sprintf("a%d", i), "", false, "db", "oa"))
	}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e.fwd(toks[i%4], "GET", "/x", "")
			rec := httptest.NewRecorder()
			e.core.Forward(rec, httptest.NewRequest("GET", "https://o.a18.test/x", nil), Caller{Token: toks[i%4], Remote: "127.0.0.1:1"}, "o.a18.test:443", "mitm")
		}(i)
	}
	wg.Wait()
	if mints.Load() != 4 {
		t.Errorf("4 agents, 64 concurrent requests: %d dynamic credentials were minted (want one per agent)", mints.Load())
	}
	if tokens.Load() != 1 {
		t.Errorf("one shared oauth secret: %d token requests (want 1)", tokens.Load())
	}
}

// Shutdown: the servers are closed (which does not wait for handlers), then
// Core.Close revokes every lease. A request that reaches the minter after
// that sweep mints a credential nothing will ever revoke.
func TestAdv18_MintAfterCloseIsNeverRevoked(t *testing.T) {
	st, _ := newTestStore(t)
	var mints, revokes atomic.Int32
	rt := r2RT(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/revoke/") {
			revokes.Add(1)
			return a18Reply(200, "")
		}
		return a18Reply(200, fmt.Sprintf(`{"token":"minted-credential-%d"}`, mints.Add(1)))
	})
	spec, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://mint.a18.test/mint"}, Revoke: &httpSpec{URL: "https://mint.a18.test/revoke/{token}"}, TTLSeconds: 3600})
	mustSet(t, st, SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{a18Host}})
	tok := mustAgent(t, st, "a", "", "db")
	ag := st.Authenticate(tok)
	sec := st.Resolve(ag, a18Host+":443")[0]
	plain, _ := st.Reveal(sec)

	// The realistic order: a request is in flight (here: about to ask for
	// its credential) when the process is told to stop.
	m := NewMinter(st, func() http.RoundTripper { return rt })
	if _, err := m.Token(sec, plain, ag.TokenHash); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if revokes.Load() != 1 {
		t.Fatalf("Close revoked %d leases, want 1", revokes.Load())
	}
	if _, err := m.Token(sec, plain, ag.TokenHash); err != nil {
		t.Logf("a mint after Close is refused: %v", err)
		return
	}
	time.Sleep(50 * time.Millisecond)
	if mints.Load() == 2 && revokes.Load() == 1 {
		t.Errorf("BROKEN: a handler still running after Core.Close (http.Server.Close does not wait for handlers) minted credential #2, valid for an hour upstream; the sweeper has stopped, so it is never revoked")
	}
}

// The secret is replaced while a credential is being minted for it: the
// lease is filed under the old secret's key. It must still be revoked.
func TestAdv18_SecretReplacedDuringMintLeaseStillRevoked(t *testing.T) {
	gate, started := make(chan struct{}), make(chan struct{})
	var revoked atomic.Int32
	var once sync.Once
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "mint.a18.test" && r.URL.Path == "/mint" {
			first := false
			once.Do(func() { first = true })
			if first {
				close(started)
				<-gate
				return a18Reply(200, `{"token":"minted-under-old-secret"}`)
			}
			return a18Reply(200, `{"token":"minted-under-new-secret"}`)
		}
		if strings.HasPrefix(r.URL.Path, "/revoke/minted-under-old-secret") {
			revoked.Add(1)
		}
		return a18Reply(200, "ok")
	})
	spec, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://mint.a18.test/mint"}, Revoke: &httpSpec{URL: "https://mint.a18.test/revoke/{token}"}, TTLSeconds: 3600})
	mk := SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{a18Host}}
	mustSet(t, e.st, mk)
	tok := a18Agent(t, e.st, "a", "", false, "db")
	done := make(chan struct{})
	go func() { e.fwd(tok, "GET", "/x", ""); close(done) }()
	<-started
	time.Sleep(2 * time.Millisecond) // a different Created
	if err := e.cli(t).SetSecret(mk); err != nil {
		t.Fatal(err)
	}
	close(gate)
	<-done
	e.fwd(tok, "GET", "/x", "") // now served from the new secret
	e.core.Minter.sweep(true)
	if !a18Wait(time.Second, func() bool { return revoked.Load() == 1 }) {
		t.Errorf("the credential minted under the replaced secret was revoked %d times at shutdown (want 1)", revoked.Load())
	}
}

// One STS endpoint is slow. Requests for a DIFFERENT sts secret, whose
// temporary credentials are already cached, should not notice.
func TestAdv18_SlowSTSBlocksUnrelatedCachedSecret(t *testing.T) {
	slowStarted := make(chan struct{})
	var once sync.Once
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		creds := func(n string) string {
			return fmt.Sprintf(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA%s</AccessKeyId><SecretAccessKey>temporary-secret-key-%s</SecretAccessKey><SessionToken>temporary-session-token-%s</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
				n, n, n, time.Now().Add(30*time.Minute).UTC().Format(time.RFC3339))
		}
		switch r.URL.Host {
		case "sts-slow.a18.test":
			once.Do(func() { close(slowStarted) })
			time.Sleep(1500 * time.Millisecond)
			return a18Reply(200, creds("SLOW"))
		case "sts-fast.a18.test":
			return a18Reply(200, creds("FAST"))
		}
		return a18Reply(200, "ok")
	})
	mk := func(name, host, endpoint string) {
		v, _ := json.Marshal(stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-18", Region: "us-east-1", Service: "ec2",
			RoleARN: "arn:aws:iam::123456789012:role/" + name, Endpoint: endpoint})
		mustSet(t, e.st, SecretSpec{Name: name, Kind: "sts", Value: v, Hosts: []string{host}})
	}
	mk("slow", "slow.a18.test", "https://sts-slow.a18.test/")
	mk("fast", "fast.a18.test", "https://sts-fast.a18.test/")
	slowTok := a18Agent(t, e.st, "team-a", "", false, "slow")
	fastTok := a18Agent(t, e.st, "team-b", "", false, "fast")
	call := func(tok, host string) (int, time.Duration) {
		t0 := time.Now()
		rec := httptest.NewRecorder()
		e.core.Forward(rec, httptest.NewRequest("GET", "https://"+host+"/x", nil), Caller{Token: tok, Remote: "127.0.0.1:1"}, host+":443", "mitm")
		return rec.Code, time.Since(t0)
	}
	if code, _ := call(fastTok, "fast.a18.test"); code != 200 { // warm team-b's cache
		t.Fatalf("warm-up: %d", code)
	}
	go call(slowTok, "slow.a18.test")
	<-slowStarted
	code, took := call(fastTok, "fast.a18.test")
	if took > 500*time.Millisecond {
		t.Errorf("BROKEN: team-b's request (status %d), whose credentials were already cached, waited %v behind team-a's slow STS endpoint: one mutex is held across the AssumeRole call for every sts secret (the call may take 20s)",
			code, took.Round(10*time.Millisecond))
	}
}

// A cold --from-command secret, 32 requests at once. How many shells?
func TestAdv18_FromCommandThunderingHerd(t *testing.T) {
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	counter := filepath.Join(t.TempDir(), "runs")
	cmd := fmt.Sprintf("echo run >> %s; sleep 0.4; echo fetched-secret-value-18", counter)
	mustSet(t, e.st, SecretSpec{Name: "ext", From: "command", Value: []byte(cmd), Hosts: []string{a18Host}, Header: "Authorization", Format: "Bearer {}"})
	tok := a18Agent(t, e.st, "a", "", false, "ext")
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); e.fwd(tok, "GET", "/x", "") }()
	}
	wg.Wait()
	b, _ := os.ReadFile(counter)
	if runs := strings.Count(string(b), "run"); runs > 1 {
		t.Errorf("BROKEN: 32 concurrent requests on a cold cache ran the fetch command %d times at once (each a shell and a call to the secret manager, each up to 15s); nothing collapses them into one", runs)
	}
}

// One sts secret, one identity, 48 requests at once: one AssumeRole.
func TestAdv18_AssumeRoleOncePerIdentity(t *testing.T) {
	var calls atomic.Int32
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "sts.a18.test" {
			n := calls.Add(1)
			time.Sleep(20 * time.Millisecond)
			return a18Reply(200, fmt.Sprintf(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA%d</AccessKeyId><SecretAccessKey>temporary-secret-key-%d</SecretAccessKey><SessionToken>temporary-session-token-%d</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
				n, n, n, time.Now().Add(30*time.Minute).UTC().Format(time.RFC3339)))
		}
		return a18Reply(200, "ok")
	})
	v, _ := json.Marshal(stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-18", Region: "us-east-1", Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Endpoint: "https://sts.a18.test/"})
	mustSet(t, e.st, SecretSpec{Name: "aws", Kind: "sts", Value: v, Hosts: []string{a18Host}})
	parent := a18Agent(t, e.st, "svc", "", true, "aws")
	toks := []string{parent}
	for i := 0; i < 5; i++ {
		_, tk := e.mint(t, parent, fmt.Sprintf("s%d", i))
		toks = append(toks, tk)
	}
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 48; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if e.fwd(toks[i%len(toks)], "GET", "/x", "").Code == 200 {
				ok.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if calls.Load() != 1 || ok.Load() != 48 {
		t.Errorf("a service and five of its sessions: %d AssumeRole calls (want 1), %d of 48 requests served", calls.Load(), ok.Load())
	}
}

// ---------- 6. audit ----------

type a18SlowWriter struct {
	w     io.Writer
	calls atomic.Int32
}

func (s *a18SlowWriter) Write(p []byte) (int, error) {
	if s.calls.Add(1)%7 == 0 {
		time.Sleep(300 * time.Microsecond)
	}
	runtime.Gosched()
	return s.w.Write(p)
}

func TestAdv18_AuditChainUnder200Writers(t *testing.T) {
	var buf syncBuffer
	key := []byte("audit-key-a18")
	a := NewAudit(&a18SlowWriter{w: &buf}, key)
	var wg sync.WaitGroup
	for g := 0; g < 200; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if err := a.Log(&AuditEntry{Agent: fmt.Sprintf("g%d", g), Mode: "mitm", Decision: "allow", Path: fmt.Sprint(i)}); err != nil {
					t.Error(err)
				}
			}
		}(g)
	}
	wg.Wait()
	n, _, err := VerifyAudit(strings.NewReader(buf.String()), key)
	if err != nil || n != 2000 {
		t.Errorf("chain after 200 concurrent writers: %d entries, %v", n, err)
	}
}

// A writer that refuses every third write outright (nothing written).
type a18FlakyWriter struct {
	w      io.Writer
	calls  atomic.Int32
	failed atomic.Int32
}

func (f *a18FlakyWriter) Write(p []byte) (int, error) {
	if f.calls.Add(1)%3 == 0 {
		f.failed.Add(1)
		return 0, errors.New("disk says no")
	}
	return f.w.Write(p)
}

func TestAdv18_AuditChainSurvivesRefusedWrites(t *testing.T) {
	a18Quiet(t)
	var buf syncBuffer
	key := []byte("audit-key-a18")
	fw := &a18FlakyWriter{w: &buf}
	a := NewAudit(fw, key)
	var okN, errN atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 200; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				if a.Log(&AuditEntry{Agent: fmt.Sprintf("g%d", g), Mode: "mitm", Decision: "allow"}) == nil {
					okN.Add(1)
				} else {
					errN.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	n, _, err := VerifyAudit(strings.NewReader(buf.String()), key)
	if err != nil || int32(n) != okN.Load() || errN.Load() != fw.failed.Load() {
		t.Errorf("chain with refused writes: %d entries verify (%v); Log said ok %d times and failed %d times; the writer refused %d",
			n, err, okN.Load(), errN.Load(), fw.failed.Load())
	}
}

// a18Quiet keeps the expected "AUDIT WRITE FAILED" lines off the terminal.
func a18Quiet(t *testing.T) {
	old := os.Stderr
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	os.Stderr = null
	t.Cleanup(func() { os.Stderr = old; null.Close() })
}

// A disk that fills while a line is being written takes part of the line
// and then fails. kvault keeps running; space comes back; the next entry is
// appended. What is the log worth at the next start?
type a18ShortWriter struct {
	f    *os.File
	fail atomic.Bool
}

func (s *a18ShortWriter) Write(p []byte) (int, error) {
	if s.fail.CompareAndSwap(true, false) {
		n, _ := s.f.Write(p[:len(p)/2])
		return n, syscall.ENOSPC
	}
	return s.f.Write(p)
}

func TestAdv18_AuditPartialWriteThenRecoveryBreaksTheLog(t *testing.T) {
	a18Quiet(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	key := []byte("audit-key-a18")
	a, f, err := OpenAudit(path, key)
	if err != nil {
		t.Fatal(err)
	}
	sw := &a18ShortWriter{f: f}
	a.w = sw
	var wg sync.WaitGroup
	var failed atomic.Int32
	for g := 0; g < 50; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 4; i++ {
				if g == 25 && i == 1 {
					sw.fail.Store(true) // the disk is full for exactly one write
				}
				if a.Log(&AuditEntry{Agent: fmt.Sprintf("g%d", g), Mode: "mitm", Decision: "allow"}) != nil {
					failed.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	f.Close()
	if failed.Load() != 1 {
		t.Fatalf("expected exactly one failed write, got %d", failed.Load())
	}
	// In memory the chain went on correctly (seq and prev were not advanced
	// by the failed entry). On disk:
	raw, _ := os.ReadFile(path)
	n, _, verr := VerifyAudit(bytes.NewReader(raw), key)
	_, f2, oerr := OpenAudit(path, key)
	if f2 != nil {
		f2.Close()
	}
	if verr != nil || oerr != nil {
		t.Errorf("BROKEN: one write failed half-way (disk full), kvault carried on and appended the next entry onto the fragment. `audit verify` now stops at entry %d of 199 (%v) and kvault refuses to start (%v): only a torn LAST line is repaired, and the running process never ends the line it tore",
			n, verr, oerr != nil)
	}
}

// The window for refusals of unidentified callers: exactly anonPerMinute
// written, every other one counted, and the count reported once.
func TestAdv18_AnonymousWindowExactUnderConcurrency(t *testing.T) {
	var buf syncBuffer
	key := []byte("audit-key-a18")
	a := NewAudit(&buf, key)
	var wg sync.WaitGroup
	for g := 0; g < 100; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				a.Log(&AuditEntry{Mode: "mitm", Decision: "deny", Reason: "no token"})
			}
		}()
	}
	wg.Wait()
	n, _, err := VerifyAudit(strings.NewReader(buf.String()), key)
	a.mu.Lock()
	dropped := a.dropped
	a.anon.start = time.Now().Add(-2 * time.Minute) // the next minute
	a.mu.Unlock()
	if err != nil || n != anonPerMinute || dropped != 2000-anonPerMinute {
		t.Errorf("2000 anonymous refusals: %d written (want %d), %d counted as dropped (want %d), %v", n, anonPerMinute, dropped, 2000-anonPerMinute, err)
	}
	a.Log(&AuditEntry{Mode: "mitm", Decision: "deny", Reason: "no token"})
	if !strings.Contains(buf.String(), fmt.Sprintf("and %d more refusals", 2000-anonPerMinute)) {
		t.Errorf("the dropped count was not reported in the next window")
	}
}

// The entry that carries "and N more refusals, not recorded" fails to be
// written. Is N still known afterwards?
func TestAdv18_DroppedCountLostWhenItsEntryFails(t *testing.T) {
	a18Quiet(t)
	var buf syncBuffer
	var failNext atomic.Bool
	a := NewAudit(r2Writer(func(p []byte) (int, error) {
		if failNext.CompareAndSwap(true, false) {
			return 0, errors.New("disk says no")
		}
		return buf.Write(p)
	}), []byte("k"))
	for i := 0; i < anonPerMinute+50; i++ {
		a.Log(&AuditEntry{Mode: "mitm", Decision: "deny", Reason: "no token"})
	}
	a.mu.Lock()
	a.anon.start = time.Now().Add(-2 * time.Minute)
	a.mu.Unlock()
	failNext.Store(true)
	a.Log(&AuditEntry{Mode: "mitm", Decision: "deny", Reason: "no token"}) // carries the count; fails
	a.Log(&AuditEntry{Mode: "mitm", Decision: "deny", Reason: "no token"})
	if !strings.Contains(buf.String(), "and 50 more refusals") {
		t.Errorf("BROKEN (low): 50 refusals went unrecorded; the entry that should have said so failed to write, and the count was reset before the write: the log never mentions them")
	}
}

type r2Writer func([]byte) (int, error)

func (f r2Writer) Write(p []byte) (int, error) { return f(p) }

// ---------- 7. the front ----------

type a18Front struct {
	front *Front
	srv   *httptest.Server
	env   *a18Env
	tok   string
}

func a18NewFront(t *testing.T) *a18Front {
	t.Helper()
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	e.static(t, "s", nil)
	ca, err := LoadOrCreateCA(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	f := NewFront(e.core, ca)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &a18Front{front: f, srv: srv, env: e, tok: a18Agent(t, e.st, "a", "", false, "s")}
}

func (f *a18Front) connect(t *testing.T, tok string) net.Conn {
	c, err := net.Dial("tcp", f.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: Basic %s\r\n\r\n", a18Host, a18Host,
		base64.StdEncoding.EncodeToString([]byte("kvault:"+tok)))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	if !strings.Contains(line, "200") {
		c.Close()
		return nil
	}
	br.ReadString('\n')
	c.SetReadDeadline(time.Time{})
	return c
}

func (f *a18Front) counts() (each, total int) {
	f.front.hsMu.Lock()
	defer f.front.hsMu.Unlock()
	for _, n := range f.front.hsEach {
		each += n
	}
	return each, len(f.front.hs)
}

// CONNECTs that never say hello, that send garbage, that hang up at once:
// the per-token count never passes its cap and everything returns to zero.
func TestAdv18_HandshakeCountersUnderAbortStorm(t *testing.T) {
	f := a18NewFront(t)
	defer f.front.Close()
	var maxEach atomic.Int32
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			each, _ := f.counts()
			if int32(each) > maxEach.Load() {
				maxEach.Store(int32(each))
			}
			time.Sleep(200 * time.Microsecond)
		}
	}()
	var wg sync.WaitGroup
	var held []net.Conn
	var mu sync.Mutex
	for i := 0; i < 120; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := f.connect(t, f.tok)
			if c == nil {
				return
			}
			switch i % 4 {
			case 0:
				c.Close()
			case 1:
				c.Write([]byte("this is not a TLS hello\r\n\r\n"))
				c.Close()
			case 2: // half a hello, then reset
				c.Write([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01})
				if tc, ok := c.(*net.TCPConn); ok {
					tc.SetLinger(0)
				}
				c.Close()
			default: // say nothing for a while
				mu.Lock()
				held = append(held, c)
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	each, _ := f.counts()
	if each > handshakesEach {
		t.Errorf("%d handshakes in progress for one token; the cap is %d", each, handshakesEach)
	}
	for _, c := range held {
		c.Close()
	}
	close(stop)
	if !a18Wait(3*time.Second, func() bool { e, tot := f.counts(); return e == 0 && tot == 0 }) {
		e, tot := f.counts()
		t.Errorf("after every connection closed: %d per-token and %d global handshake slots still held (leaked slots lock the token out)", e, tot)
	}
	if m := maxEach.Load(); m > handshakesEach {
		t.Errorf("per-token handshakes peaked at %d; the cap is %d", m, handshakesEach)
	}
	t.Logf("per-token handshakes peaked at %d (cap %d)", maxEach.Load(), handshakesEach)
	// And the token still works.
	c := f.connect(t, f.tok)
	if c == nil {
		t.Fatal("token locked out after the storm")
	}
	c.Close()
}

// Handshakes that complete after the front was closed: their goroutines
// must not stay behind trying to hand the connection to a dead listener.
func TestAdv18_HandshakeCompletingAfterFrontClose(t *testing.T) {
	f := a18NewFront(t)
	var conns []net.Conn
	for i := 0; i < 12; i++ {
		if c := f.connect(t, f.tok); c != nil {
			conns = append(conns, c)
		}
	}
	if len(conns) == 0 {
		t.Fatal("no CONNECT accepted")
	}
	before := runtime.NumGoroutine()
	f.front.Close()
	f.front.Close() // closing twice must not panic
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: a18Host})
			tc.SetDeadline(time.Now().Add(2 * time.Second))
			tc.Handshake()
			tc.Close()
		}(c)
	}
	wg.Wait()
	if !a18Wait(3*time.Second, func() bool { e, tot := f.counts(); return e == 0 && tot == 0 && runtime.NumGoroutine() <= before }) {
		e, tot := f.counts()
		t.Errorf("after Close: %d/%d handshake slots held, goroutines %d -> %d\n%s", e, tot, before, runtime.NumGoroutine(), a18GoroutinesIn("handleConnect"))
	}
}

func a18GoroutinesIn(fn string) string {
	var out []string
	for _, g := range strings.Split(a18Stacks(), "\n\n") {
		if strings.Contains(g, fn) {
			out = append(out, g)
		}
	}
	return strings.Join(out, "\n\n")
}

// The connection limiter with clients opening and closing at once, some
// closed twice, some refused.
func TestAdv18_LimitListenerCountsReturnToZero(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitListener(raw).(*limitListener)
	var peak atomic.Int32
	var accepted []net.Conn
	var mu sync.Mutex
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ln.mu.Lock()
			if int32(ln.total) > peak.Load() {
				peak.Store(int32(ln.total))
			}
			ln.mu.Unlock()
			mu.Lock()
			accepted = append(accepted, c)
			mu.Unlock()
		}
	}()
	var clients []net.Conn
	var cmu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 300; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", raw.Addr().String())
			if err != nil {
				return
			}
			cmu.Lock()
			clients = append(clients, c)
			cmu.Unlock()
		}()
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond)
	ln.mu.Lock()
	total := ln.total
	ln.mu.Unlock()
	if total > maxConnsPerIP || int(peak.Load()) > maxConnsPerIP {
		t.Errorf("one address holds %d connections (peak %d); the cap is %d", total, peak.Load(), maxConnsPerIP)
	}
	mu.Lock()
	for _, c := range accepted {
		wg.Add(2)
		go func(c net.Conn) { defer wg.Done(); c.Close() }(c)
		go func(c net.Conn) { defer wg.Done(); c.Close() }(c) // closed from two places at once
	}
	mu.Unlock()
	wg.Wait()
	for _, c := range clients {
		c.Close()
	}
	raw.Close()
	<-acceptDone
	// Connections accepted between the snapshot and the close.
	mu.Lock()
	for _, c := range accepted {
		c.Close()
	}
	mu.Unlock()
	ln.mu.Lock()
	defer ln.mu.Unlock()
	if ln.total != 0 || len(ln.perIP) != 0 {
		t.Errorf("after every connection closed (some twice): total %d, per address %v", ln.total, ln.perIP)
	}
}

// pipe with both ends closing in the same instant, many times.
func TestAdv18_PipeBothEndsCloseAtOnce(t *testing.T) {
	before := runtime.NumGoroutine()
	for i := 0; i < 200; i++ {
		a1, a2 := net.Pipe()
		b1, b2 := net.Pipe()
		pipe(a2, b1)
		go a1.Write([]byte("hello"))
		go b2.Write([]byte("world"))
		runtime.Gosched()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); a1.Close() }()
		go func() { defer wg.Done(); b2.Close() }()
		wg.Wait()
	}
	if !a18Wait(3*time.Second, func() bool { return runtime.NumGoroutine() <= before+2 }) {
		t.Errorf("goroutines left behind by pipe: %d -> %d", before, runtime.NumGoroutine())
	}
}

// WebSocket splice: both sides close at once, and the agent is revoked
// while frames are in flight.
func TestAdv18_SpliceCloseStormAndRevocation(t *testing.T) {
	e := setupProxy(t, envOpts{})
	ws := static("ws", "ws-secret-value-0123456789", e.host)
	ws.Header, ws.Format, ws.Upgrade = "Authorization", "Bearer {}", true
	mustSet(t, e.store, ws)
	tok := mustAgent(t, e.store, "sock", "", "ws")
	open := func() (*tls.Conn, *bufio.Reader) {
		raw := adv11Connect(t, e.kvault.Listener.Addr().String(), e.host, tok)
		tc := adv11TLS(t, raw, hostOnly(e.host), e.caPool)
		fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", e.host)
		br := bufio.NewReader(tc)
		tc.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("upgrade: %v", err)
			}
			if line == "\r\n" {
				break
			}
		}
		return tc, br
	}
	base := runtime.NumGoroutine()
	// Close storm: the client hangs up while it is still writing and the
	// upstream is still echoing.
	for i := 0; i < 15; i++ {
		tc, _ := open()
		go func() {
			for j := 0; j < 50; j++ {
				if _, err := fmt.Fprintf(tc, "line %d\n", j); err != nil {
					return
				}
			}
		}()
		runtime.Gosched()
		tc.Close()
	}
	for len(e.seen) > 0 {
		<-e.seen
	}
	// Revocation with traffic flowing on eight connections.
	type live struct {
		tc *tls.Conn
		br *bufio.Reader
	}
	var conns []live
	for i := 0; i < 8; i++ {
		tc, br := open()
		conns = append(conns, live{tc, br})
	}
	for len(e.seen) > 0 {
		<-e.seen
	}
	if err := e.store.DeleteAgent("sock"); err != nil {
		t.Fatal(err)
	}
	revokedAt := time.Now()
	var wg sync.WaitGroup
	var worst atomic.Int64
	for _, c := range conns {
		wg.Add(1)
		go func(c live) {
			defer wg.Done()
			defer c.tc.Close()
			c.tc.SetDeadline(time.Now().Add(6 * time.Second))
			for {
				if _, err := fmt.Fprintf(c.tc, "ping\n"); err != nil {
					break
				}
				if _, err := c.br.ReadString('\n'); err != nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if d := int64(time.Since(revokedAt)); d > worst.Load() {
				worst.Store(d)
			}
		}(c)
	}
	wg.Wait()
	if d := time.Duration(worst.Load()); d > 2500*time.Millisecond {
		t.Errorf("an upgraded connection of a removed agent kept relaying for %v (the promise is about a second)", d.Round(10*time.Millisecond))
	}
	if !a18Wait(5*time.Second, func() bool { return runtime.NumGoroutine() <= base+6 }) {
		t.Errorf("goroutines after every upgraded connection ended: %d -> %d\n%s", base, runtime.NumGoroutine(), a18GoroutinesIn("splice"))
	}
}

// ---------- 3b. anomaly and decoy under concurrency ----------

func TestAdv18_DecoyAndAnomalyFreezeOnceUnderConcurrency(t *testing.T) {
	e := a18New(t, time.Second, func(r *http.Request) (*http.Response, error) { return a18Reply(200, "ok") })
	e.static(t, "trap", func(s *SecretSpec) { s.Decoy = true })
	e.static(t, "real", func(s *SecretSpec) { s.Hosts = []string{"real.a18.test"} })
	if err := e.st.UpdateSettings(func(s *Settings) error { s.MaxDenials = 5; return nil }); err != nil {
		t.Fatal(err)
	}
	thief := a18Agent(t, e.st, "thief", "", false, "trap")
	noisy := a18Agent(t, e.st, "noisy", "", false, "real")
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); e.fwd(thief, "GET", "/x", "") }()
		go func() { defer wg.Done(); e.fwd(noisy, "GET", "/x", "") }() // wrong host for it: 403
	}
	wg.Wait()
	count := map[string]int{}
	for _, f := range e.cli(t).Settings().Frozen {
		count[f]++
	}
	if count["thief"] != 1 || count["noisy"] != 1 {
		t.Errorf("after 64 concurrent decoy uses and 64 concurrent refusals (threshold 5): frozen list %v", count)
	}
	if e.fwd(thief, "GET", "/x", "").Code == 200 || e.fwd(noisy, "GET", "/x", "").Code == 200 {
		t.Errorf("a frozen caller was served")
	}
}

// ---------- 8. soak ----------

// Everything at once from 100 goroutines for 20 seconds. A watchdog fails
// the test, with every goroutine's stack, if nothing completes for 5s.
func TestAdv18_DeadlockSoak(t *testing.T) {
	if testing.Short() {
		t.Skip("soak")
	}
	a18Quiet(t)
	var mints atomic.Int32
	e := a18New(t, 150*time.Millisecond, func(r *http.Request) (*http.Response, error) {
		if rand.Intn(50) == 0 {
			time.Sleep(time.Duration(rand.Intn(20)) * time.Millisecond)
		}
		switch r.URL.Host {
		case "mint.a18.test":
			if r.URL.Path != "/mint" {
				return a18Reply(200, "")
			}
			return a18Reply(200, fmt.Sprintf(`{"token":"minted-credential-%d"}`, mints.Add(1)))
		case "idp.a18.test":
			return a18Reply(200, fmt.Sprintf(`{"access_token":"access-token-%d","expires_in":1,"refresh_token":"refresh-%d"}`, rand.Int(), rand.Int()))
		case "sts.a18.test":
			return a18Reply(200, fmt.Sprintf(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAX</AccessKeyId><SecretAccessKey>temporary-secret-key-x</SecretAccessKey><SessionToken>temporary-session-token-x</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
				time.Now().Add(61*time.Second).UTC().Format(time.RFC3339)))
		}
		if rand.Intn(3) == 0 {
			return a18Reply(200, "ok", "Set-Cookie", fmt.Sprintf("sid=rotated-%d; Path=/", rand.Int()))
		}
		return a18Reply(200, "ok")
	})
	hosts := map[string]string{}
	add := func(name string, s SecretSpec) {
		s.Name = name
		s.Hosts = []string{name + ".a18.test"}
		hosts[name] = s.Hosts[0]
		mustSet(t, e.st, s)
	}
	add("plain", SecretSpec{Value: []byte("plain-value-0123456789"), Header: "Authorization", Format: "Bearer {}", Quota: "100000/h"})
	add("gated", SecretSpec{Value: []byte("gated-value-0123456789"), Header: "Authorization", Rules: []Rule{a18Rule(t, "* * approve")}})
	add("jar", SecretSpec{Kind: "cookies", Value: []byte("sid=initial-session-value")})
	dyn, _ := json.Marshal(credSpec{Mint: &httpSpec{URL: "https://mint.a18.test/mint"}, Revoke: &httpSpec{URL: "https://mint.a18.test/revoke/{token}"}, TTLSeconds: 1})
	add("dyn", SecretSpec{Kind: "dynamic", Value: dyn})
	oa, _ := json.Marshal(credSpec{TokenURL: "https://idp.a18.test/token", ClientID: "c", ClientSecret: "client-secret", RefreshToken: "refresh-0"})
	add("oa", SecretSpec{Kind: "oauth", Value: oa})
	sts, _ := json.Marshal(stsSpec{AccessKeyID: "AKIABASE", SecretAccessKey: "base-secret-key-18", Region: "us-east-1", Service: "ec2", RoleARN: "arn:aws:iam::1:role/r", Endpoint: "https://sts.a18.test/"})
	add("sts", SecretSpec{Kind: "sts", Value: sts})
	add("cmd", SecretSpec{From: "command", Value: []byte("echo fetched-secret-value-18"), Header: "Authorization", Format: "Bearer {}"})
	add("trap", SecretSpec{Value: []byte("decoy-value-0123456789"), Header: "Authorization", Decoy: true})
	names := []string{"plain", "gated", "jar", "dyn", "oa", "sts", "cmd"}
	parent := a18Agent(t, e.st, "svc", "100000/m", true, names...)
	if err := e.st.UpdateSettings(func(s *Settings) error { s.MaxDenials = 1000000; return nil }); err != nil {
		t.Fatal(err)
	}
	e.core.OnPending = func(p *Pending) {
		if rand.Intn(3) > 0 {
			go func() {
				time.Sleep(time.Duration(rand.Intn(160)) * time.Millisecond)
				e.core.Approvals.Decide(p.ID, rand.Intn(2) == 0)
			}()
		}
	}
	cli := e.cli(t)
	var completed atomic.Int64
	var sessMu sync.Mutex
	type sess struct{ id, tok string }
	var sessions []sess
	pick := func() (sess, bool) {
		sessMu.Lock()
		defer sessMu.Unlock()
		if len(sessions) == 0 {
			return sess{}, false
		}
		return sessions[rand.Intn(len(sessions))], true
	}
	call := func(tok, name string) {
		host := hosts[name]
		ctx, cancel := context.WithCancel(context.Background())
		if rand.Intn(10) == 0 {
			go func() { time.Sleep(time.Duration(rand.Intn(30)) * time.Millisecond); cancel() }()
		}
		defer cancel()
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if p := recover(); p != nil && p != http.ErrAbortHandler {
					panic(p)
				}
			}()
			e.core.Forward(rec, httptest.NewRequest("POST", "https://"+host+"/x", strings.NewReader("a=1")).WithContext(ctx), Caller{Token: tok, Remote: "127.0.0.1:1"}, host+":443", "mitm")
		}()
	}
	ops := []func(i int){
		func(i int) { call(parent, names[rand.Intn(len(names))]) },
		func(i int) {
			if s, ok := pick(); ok {
				call(s.tok, names[rand.Intn(len(names))])
			}
		},
		func(i int) {
			rec := httptest.NewRecorder()
			e.core.Sessions(rec, httptest.NewRequest("POST", "/v1/sessions", nil), Caller{Token: parent, Remote: "127.0.0.1:1"})
			var out map[string]string
			if json.Unmarshal(rec.Body.Bytes(), &out); out["token"] != "" {
				sessMu.Lock()
				sessions = append(sessions, sess{out["id"], out["token"]})
				if len(sessions) > 200 {
					sessions = sessions[100:]
				}
				sessMu.Unlock()
			}
		},
		func(i int) {
			if s, ok := pick(); ok {
				e.revoke(parent, s.id)
			}
		},
		func(i int) {
			e.core.Check(Caller{Token: parent, Remote: "127.0.0.1:1"}, hosts["plain"]+":443", "connect")
		},
		func(i int) { e.core.Minter.sweep(false) },
		func(i int) { e.core.Approvals.List() },
		func(i int) { // the CLI: change settings, add and remove an agent, touch a secret
			switch rand.Intn(5) {
			case 0:
				cli.UpdateSettings(func(s *Settings) error { s.MaxSecrets = rand.Intn(5) + 1000; return nil })
			case 1:
				n := fmt.Sprintf("tmp-%d-%d", i, rand.Int())
				if tok, err := cli.AddAgent(n, []string{"trap", "plain"}, 0, ""); err == nil {
					call(tok, "trap") // springs the decoy: a server-side settings write
					cli.DeleteAgent(n)
				}
			case 2:
				cli.SetRules("gated", []Rule{a18Rule(t, "* * approve")})
			case 3:
				cli.Reseal("plain", []byte("plain-value-0123456789"))
			default:
				cli.UpdateSettings(func(s *Settings) error {
					if len(s.Frozen) > 50 {
						s.Frozen = nil
					}
					return nil
				})
			}
		},
		func(i int) { e.core.Audit.Log(&AuditEntry{Mode: "mitm", Decision: "deny", Reason: "anon"}) },
	}
	deadline := time.Now().Add(20 * time.Second)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 100; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				ops[rand.Intn(len(ops))](g*1000000 + i)
				completed.Add(1)
				if rand.Intn(4) == 0 {
					time.Sleep(time.Duration(rand.Intn(2000)) * time.Microsecond)
				}
			}
		}(g)
	}
	stalled := ""
	last, lastAt := int64(0), time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		if n := completed.Load(); n != last {
			last, lastAt = n, time.Now()
		} else if time.Since(lastAt) > 5*time.Second {
			stalled = a18Stacks()
			break
		}
	}
	close(stop)
	if stalled != "" {
		t.Fatalf("DEADLOCK: no operation completed for 5s after %d operations\n%s", last, stalled)
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(15 * time.Second):
		t.Fatalf("DEADLOCK: workers did not finish within 15s of being told to stop\n%s", a18Stacks())
	}
	t.Logf("%d operations completed in 20s", completed.Load())
	// The state that must be consistent at rest.
	if len(e.core.signSem) != 0 || len(e.core.midSem) != 0 {
		t.Errorf("signing slots held at rest: %d, %d", len(e.core.signSem), len(e.core.midSem))
	}
	a18Wait(time.Second, func() bool {
		e.core.Approvals.mu.Lock()
		defer e.core.Approvals.mu.Unlock()
		return len(e.core.Approvals.m) == 0
	})
	e.core.Approvals.mu.Lock()
	if n := len(e.core.Approvals.m); n != 0 {
		t.Errorf("%d approval items parked with nobody waiting", n)
	}
	e.core.Approvals.mu.Unlock()
	if n, _, err := VerifyAudit(strings.NewReader(e.audit.String()), e.st.auditKey); err != nil {
		t.Errorf("audit chain broken after the soak at entry %d: %v", n, err)
	}
	if _, err := OpenStore(e.dir); err != nil {
		t.Errorf("store does not verify after the soak: %v", err)
	}
}
