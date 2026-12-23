package main

// Tests for the availability bounds added after the third batch of
// adversarial rounds.

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRound3_AnonymousRefusalsAreRateLimited(t *testing.T) {
	var buf syncBuffer
	a := NewAudit(&buf, []byte("k"))
	for i := 0; i < anonPerMinute+500; i++ {
		a.Log(&AuditEntry{Mode: "gateway", Decision: "deny", Reason: "missing token"})
	}
	if n := strings.Count(buf.String(), "\n"); n != anonPerMinute {
		t.Errorf("%d refusals of unidentified callers were written in one minute, want %d", n, anonPerMinute)
	}
	// An identified agent's entries are never dropped.
	a.Log(&AuditEntry{Mode: "mitm", Agent: "bot", Decision: "deny"})
	if !strings.Contains(buf.String(), `"agent":"bot"`) {
		t.Error("an identified agent's entry was dropped")
	}
	if _, _, err := VerifyAudit(strings.NewReader(buf.String()), []byte("k")); err != nil {
		t.Errorf("chain after dropping: %v", err)
	}
}

func TestRound3_SilentUpstreamIsCut(t *testing.T) {
	old := upstreamIdle
	upstreamIdle = 300 * time.Millisecond
	defer func() { upstreamIdle = old }()
	release := make(chan struct{})
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("first bytes"))
		w.(http.Flusher).Flush()
		<-release // then nothing
	}))
	defer close(release)
	tok := e.bindStatic(t)
	start := time.Now()
	resp, err := e.client(tok).Get("https://" + e.host + "/")
	if err == nil {
		buf := make([]byte, 64)
		for err == nil {
			_, err = resp.Body.Read(buf)
		}
		resp.Body.Close()
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a silent upstream held the request for %s", d)
	}
}

func TestRound3_ConnectionsPerAddressAreCapped(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := newLimitListener(base)
	defer ln.Close()
	accepted := make(chan net.Conn, 1024)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var conns []net.Conn
	for i := 0; i < maxConnsPerIP+50; i++ {
		if c, err := net.Dial("tcp", base.Addr().String()); err == nil {
			conns = append(conns, c)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(accepted); n != maxConnsPerIP {
		t.Errorf("%d connections from one address were accepted, want %d", n, maxConnsPerIP)
	}
	// Closing one frees a place.
	(<-accepted).Close()
	c, _ := net.Dial("tcp", base.Addr().String())
	time.Sleep(200 * time.Millisecond)
	if n := len(accepted); n != maxConnsPerIP {
		t.Errorf("after one closed, %d are held, want %d again", n, maxConnsPerIP)
	}
	for _, c := range append(conns, c) {
		if c != nil {
			c.Close()
		}
	}
}

// namedAgent stands in for an authenticated caller with this name, as the
// window lookup sees one: a session when the name has a parent part.
func namedAgent(name string) *Agent {
	a := &Agent{Name: name}
	if rootOf(name) != name {
		a.parent = rootOf(name)
	}
	return a
}

func TestRound4_WindowEndsWithTheApproversLogin(t *testing.T) {
	te := setupTeam(t, false)
	bob := &Human{Email: "bob@corp.test", Groups: []string{"approvers"}}
	te.store.UpdateSettings(func(st *Settings) error {
		st.Roles = map[string][]string{"approver": {"approvers"}}
		return nil
	})
	open := func(id, login string) {
		te.core.winMu.Lock()
		te.core.windows[id] = &approvalWindow{id: id, agent: "job", secrets: []string{"k"}, uses: 5,
			until: time.Now().Add(time.Hour), opened: time.Now(), by: bob.Email, human: bob, login: login}
		te.core.winMu.Unlock()
	}
	job := &Agent{Name: "job"}
	open("w1", hashToken("bobs-login"))
	if te.core.useWindow(job, []string{"k"}) == "" {
		t.Fatal("a live window was not honoured; the test proves nothing")
	}
	// Bob signs out.
	te.core.apiMu.Lock()
	te.core.api.revoked[hashToken("bobs-login")] = time.Now().Add(time.Hour)
	te.core.apiMu.Unlock()
	if by := te.core.useWindow(job, []string{"k"}); by != "" {
		t.Errorf("the window outlived the approver's sign-out: %s", by)
	}
	// Logins are turned off altogether.
	open("w2", hashToken("another-login"))
	te.store.UpdateSettings(func(st *Settings) error { st.OIDC = nil; return nil })
	if by := te.core.useWindow(job, []string{"k"}); by != "" {
		t.Errorf("the window outlived the identity provider being turned off: %s", by)
	}
}

func TestRound4_SecondInstanceStopsBeforeTouchingTheAuditLog(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockInstance(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A log whose last line is torn, as the running instance might have it
	// for an instant in the middle of a write.
	log := dir + "/audit.log"
	const torn = "{\"seq\":1,\"half"
	os.WriteFile(log, []byte(torn), 0o600)
	if _, err := lockInstance(dir); err == nil {
		t.Fatal("a second instance took the directory while the first held it")
	}
	if b, _ := os.ReadFile(log); string(b) != torn {
		t.Errorf("the audit log was changed by an instance that should not have started: %q", b)
	}
	unlock()
	again, err := lockInstance(dir)
	if err != nil {
		t.Fatalf("the directory stayed locked after the first instance let go: %v", err)
	}
	again()
}

func TestRound4_InspectedBodiesTakeASlotAndADeadline(t *testing.T) {
	st, _ := newTestStore(t)
	c := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(time.Second), false)
	t.Cleanup(c.Close)
	read := func(body string, length int64) ([]byte, func(), int) {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.ContentLength = length
		b, rel, code, _ := c.inspectBody(httptest.NewRecorder(), r, "inspect")
		return b, rel, code
	}
	// Small: no slot, whether its length is declared or not.
	for _, n := range []int64{5, -1} {
		b, rel, code := read("hello", n)
		if code != 0 || string(b) != "hello" || len(c.midSem) != 0 {
			t.Errorf("small body (length %d): code %d body %q slots %d", n, code, b, len(c.midSem))
		}
		rel()
	}
	// Over 64 KB: one slot while it is held, given back after; again both ways.
	big := strings.Repeat("x", 200<<10)
	for _, n := range []int64{int64(len(big)), -1} {
		b, rel, code := read(big, n)
		if code != 0 || len(b) != len(big) || len(c.midSem) != 1 {
			t.Errorf("200 KB body (length %d): code %d read %d slots %d", n, code, len(b), len(c.midSem))
		}
		rel()
		rel() // releasing twice must not free someone else's slot
		if len(c.midSem) != 0 {
			t.Errorf("slot not returned: %d held", len(c.midSem))
		}
	}
	// Over 1 MB: refused, and nothing is left held.
	for _, n := range []int64{2 << 20, -1} {
		_, rel, code := read(strings.Repeat("y", 2<<20), n)
		rel()
		if code != http.StatusRequestEntityTooLarge || len(c.midSem) != 0 {
			t.Errorf("2 MB body (length %d): code %d slots %d", n, code, len(c.midSem))
		}
	}
}
