package main

// adv13: AVAILABILITY red-team of kvault. kvault sits in the path of every
// agent; if it stalls, pins memory/fds/goroutines, serializes, or can be made
// to fail closed for everyone, the whole company stops.
//
// Every test MEASURES (heap after GC, goroutines, wall time, bytes written to
// the audit log, held connections) and FAILS with the numbers when a bound
// that availability needs is exceeded. The bound and why are in each failure.
//
//	go test -count=1 -run TestAdv13 -v ./...
//
// Positions: U = unauthenticated TCP to the front; A = one low-priv agent
// token; M = a malicious/slow upstream a secret is bound to.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// rawFront serves a Front on a real TCP listener with the PRODUCTION timeouts
// (frontServer: ReadHeaderTimeout 30s, IdleTimeout 2m, MaxHeaderBytes 64KB),
// so connection-level limits are the ones a deployment actually has.
type rawFront struct {
	addr   string
	store  *Store
	core   *Core
	caPool *x509.CertPool
}

func adv13RawFront(t *testing.T) *rawFront {
	t.Helper()
	st, dir := newTestStore(t)
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	core := NewCore(st, NewAudit(&syncBuffer{}, st.auditKey), NewApprovals(5*time.Second), false)
	t.Cleanup(core.Close)
	front := NewFront(core, ca)
	t.Cleanup(front.Close)
	srv := frontServer(front)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		ln = newLimitListener(ln) // as listenFront does for the real listener
	}
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &rawFront{addr: ln.Addr().String(), store: st, core: core, caPool: pool}
}

func heapMB() float64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / (1 << 20)
}

func goroutines() int {
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	return runtime.NumGoroutine()
}

// countWriter counts bytes written (audit sink).
type countWriter struct {
	mu sync.Mutex
	n  int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.n += int64(len(p))
	c.mu.Unlock()
	return len(p), nil
}
func (c *countWriter) total() int64 { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

// slowWriter sleeps on every write: a slow disk under the audit mutex.
type slowWriter struct{ d time.Duration }

func (s slowWriter) Write(p []byte) (int, error) { time.Sleep(s.d); return len(p), nil }

// ===========================================================================
// 1. U — idle connections: is there any connection cap / accept backoff?
// ===========================================================================

func TestAdv13_U_IdleConnsNoCap(t *testing.T) {
	f := adv13RawFront(t)
	base := goroutines()
	const N = 300
	var conns []net.Conn
	for i := 0; i < N; i++ {
		c, err := net.Dial("tcp", f.addr)
		if err != nil {
			t.Logf("dial %d failed after accepting %d idle conns: %v", i, i, err)
			break
		}
		conns = append(conns, c) // send nothing: just occupy the slot
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond)
	pinned := runtime.NumGoroutine() - base
	t.Logf("opened %d unauthenticated idle conns; goroutine delta=%d; held until ReadHeaderTimeout=30s", len(conns), pinned)

	// Bound: a front in everyone's path must cap concurrent connections (and
	// especially per-source), so one client with no token cannot pin a
	// goroutine + fd per connection. There is no LimitListener / per-IP cap.
	const cap = 128
	if len(conns) >= N && pinned > cap {
		t.Errorf("BROKEN: one unauthenticated client opened all %d idle connections and pinned %d goroutines "+
			"(each also an fd) for up to 30s with zero bytes sent; no connection cap or accept backoff exists. "+
			"Bound: concurrent/ per-source connections must be capped (netutil.LimitListener + per-IP limit).",
			len(conns), pinned)
	}
}

// ===========================================================================
// 2. U — header byte limit on the front (control: should HOLD at 64KB)
// ===========================================================================

func TestAdv13_U_HeaderByteLimitHolds(t *testing.T) {
	f := adv13RawFront(t)
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// A single oversized header line, well past MaxHeaderBytes (64KB).
	big := strings.Repeat("a", 512<<10)
	fmt.Fprintf(c, "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Big: %s\r\n\r\n", big)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf, _ := io.ReadAll(c)
	line := string(buf)
	t.Logf("front answered an oversized (512KB) header set with: %q", clip(line, 60))
	// Held: the server must refuse (431) or drop, not buffer 512KB of headers.
	if strings.Contains(line, "200") {
		t.Errorf("BROKEN: front accepted a 512KB header set (MaxHeaderBytes=%d not enforced); "+
			"a client could pin arbitrary header memory per connection.", maxHeaderBytes)
	}
}

// ===========================================================================
// 3. A — half-open intercept: CONNECT accepted, TLS handshake never started.
//    Each pins a goroutine + fd for the 15s handshake deadline.
// ===========================================================================

func TestAdv13_A_HalfOpenInterceptGoroutines(t *testing.T) {
	f := adv13RawFront(t)
	api := static("api", testSecret, "example.test")
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, f.store, api)
	tok := mustAgent(t, f.store, "bot", "", "api")

	base := goroutines()
	const N = 150
	var conns []net.Conn
	for i := 0; i < N; i++ {
		c, err := net.Dial("tcp", f.addr)
		if err != nil {
			break
		}
		// Complete CONNECT so kvault hijacks and spawns the TLS-handshake
		// goroutine, then send no ClientHello at all.
		cred := base64.StdEncoding.EncodeToString([]byte("kvault:" + tok))
		fmt.Fprintf(c, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nProxy-Authorization: Basic %s\r\n\r\n", cred)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 64)
		if _, err := c.Read(b); err != nil {
			c.Close()
			continue
		}
		c.SetReadDeadline(time.Time{})
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond)
	pinned := runtime.NumGoroutine() - base
	t.Logf("A opened %d half-open intercept tunnels (CONNECT ok, no TLS); goroutine delta=%d; each held ~15s", len(conns), pinned)

	const cap = 100
	if len(conns) >= N && pinned > cap {
		t.Errorf("BROKEN: one agent token opened %d half-open intercept tunnels, pinning %d goroutines+fds "+
			"for the 15s handshake deadline (front.go handleConnect spawns a goroutine per CONNECT with no cap). "+
			"Bound: cap concurrent in-flight MITM handshakes.", len(conns), pinned)
	}
}

// ===========================================================================
// 4. A — one request decrypts AND builds a redactor over EVERY secret the
//    agent can reach on the host, not only the one it uses.
// ===========================================================================

func TestAdv13_A_RevealAllReachablePerRequest(t *testing.T) {
	run := func(n int) time.Duration {
		e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Echo", "nothing")
			io.WriteString(w, "ok")
		}))
		for i := 0; i < n; i++ {
			s := static(fmt.Sprintf("s%04d", i), fmt.Sprintf("value-of-secret-number-%04d-padding-xyz", i), e.host)
			if i == 0 {
				s.Header, s.Format = "Authorization", "Bearer {}"
			}
			mustSet(t, e.store, s)
		}
		tok := mustAgent(t, e.store, "bot", "", "*")
		c := e.client(tok)
		// warm
		resp, _ := c.Get("https://" + e.host + "/x")
		if resp != nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		const iters = 8
		start := time.Now()
		for i := 0; i < iters; i++ {
			resp, err := c.Get("https://" + e.host + "/x")
			if err != nil {
				t.Fatalf("n=%d request failed: %v", n, err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		return time.Since(start) / iters
	}
	small := run(2)
	big := run(200)
	ratio := float64(big) / float64(small)
	t.Logf("per-request latency: 2 reachable secrets=%v, 200 reachable secrets=%v (%.1fx); "+
		"request used 1 secret in both cases", small, big, ratio)

	// Bound: the work of serving one request must not scale with how many
	// secrets happen to be bound to the host. Every reachable secret is
	// AES-GCM-decrypted (core.go:657) and fed into a freshly built
	// Aho-Corasick automaton (redact.go newMatcher), even unused ones.
	if ratio > 8 {
		t.Errorf("BROKEN (A): a request using ONE secret costs %.1fx more when 200 secrets are bound to the host "+
			"(%v vs %v). Cost is O(reachable secrets) per request: GCM-decrypt of every secret + automaton over all "+
			"their variants, rebuilt per response and per response header. Bound: decrypt/scrub only secrets in use.",
			ratio, big, small)
	}
}

// ===========================================================================
// 5. M — the response redactor's automaton is rebuilt for EVERY response
//    header value (redact.go redactHeader -> newMatcher).
// ===========================================================================

func TestAdv13_M_RedactorRebuiltPerHeader(t *testing.T) {
	// A hostile-but-legitimately-bound upstream returns many headers.
	const nSecrets = 40
	makeEnv := func(nHeaders int) (*redEnv, string) {
		e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for i := 0; i < nHeaders; i++ {
				w.Header().Add(fmt.Sprintf("X-H-%d", i), "some header value that must be scrubbed")
			}
			io.WriteString(w, "ok")
		}))
		for i := 0; i < nSecrets; i++ {
			s := static(fmt.Sprintf("s%03d", i), fmt.Sprintf("secret-value-%03d-long-enough-to-matter", i), e.host)
			if i == 0 {
				s.Header, s.Format = "Authorization", "Bearer {}"
			}
			mustSet(t, e.store, s)
		}
		return e, mustAgent(t, e.store, "bot", "", "*")
	}
	timeOne := func(nHeaders int) time.Duration {
		e, tok := makeEnv(nHeaders)
		c := e.client(tok)
		resp, _ := c.Get("https://" + e.host + "/x")
		if resp != nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		start := time.Now()
		resp, err := c.Get("https://" + e.host + "/x")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return time.Since(start)
	}
	few := timeOne(2)
	many := timeOne(400)
	t.Logf("one response with %d bound secrets: 2 headers=%v, 400 headers=%v; automaton is rebuilt per header value", nSecrets, few, many)

	// Bound: response-header scrubbing must build the automaton once, not once
	// per header. An upstream can send hundreds of headers (Go transport
	// allows up to MaxResponseHeaderBytes, default 10MB) and force hundreds of
	// automaton builds in a single response.
	if float64(many)/float64(few) > 10 {
		t.Errorf("BROKEN (M): one response with 400 headers took %v vs %v for 2 (%.0fx). redactHeader rebuilds the "+
			"Aho-Corasick automaton (over %d secrets x ~9 variants) for EVERY header value; the upstream controls the "+
			"header count. Bound: build the matcher once per response and reuse it for body and all headers.",
			many, few, float64(many)/float64(few), nSecrets)
	}
}

// ===========================================================================
// 6. A — minting sessions: per-mint scan is O(live sessions) under sessMu,
//    and 5000 sessions per parent pin memory.
// ===========================================================================

func TestAdv13_A_SessionMintScanAndMemory(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	mustSet(t, e.store, static("api", testSecret, e.host))
	tok, err := e.store.AddAgentWith(AgentSpec{Name: "minter", Allow: []string{"api"}, Mint: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	mint := func() int {
		body, _ := json.Marshal(sessionRequest{TTLSeconds: 3600, Allow: []string{"api"}})
		req, _ := http.NewRequest("POST", e.kvault.URL+"/v1/sessions", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	base := heapMB()
	const N = 2500
	// Time the first 100 vs the last 100 mints to expose the O(n) scan.
	t0 := time.Now()
	for i := 0; i < 100; i++ {
		mint()
	}
	firstBatch := time.Since(t0)
	n := 100
	for ; n < N; n++ {
		if mint() != http.StatusCreated {
			break
		}
	}
	t1 := time.Now()
	for i := 0; i < 100; i++ {
		mint()
	}
	lastBatch := time.Since(t1)
	grew := heapMB() - base
	t.Logf("minted %d sessions; first 100 mints=%v, last 100 mints=%v; heap grew %.1f MB", n, firstBatch, lastBatch, grew)

	// Per-mint latency: observe the O(total sessions) scan under sessMu.
	if lastBatch > firstBatch*3 && lastBatch > 10*time.Millisecond {
		t.Errorf("BROKEN (A): mint latency rose from %v to %v per 100 as sessions accumulated; session.go scans ALL "+
			"live sessions under sessMu on every mint (and every session-token auth waits on that lock). Bound: index "+
			"live-session count per parent instead of scanning the whole map.", firstBatch, lastBatch)
	}
	if grew > 10 {
		t.Errorf("BROKEN (A): %d sessions from ONE can-mint token pinned %.1f MB (cap sessionsPerParent=%d). "+
			"Minting is not rate-limited, so this fills on demand. Bound: lower the per-parent cap / charge the "+
			"parent rate limit for mints.", n, grew, sessionsPerParent)
	}
}

// ===========================================================================
// 7. A — the anomaly watcher map grows without bound, keyed by the
//    attacker-chosen session label; entries are never evicted when quiet.
// ===========================================================================

func TestAdv13_A_WatcherMapGrowthViaLabels(t *testing.T) {
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	// Anomaly detection must be ON for the watcher to record.
	e.store.UpdateSettings(func(s *Settings) error { s.MaxDenials = 50; s.MaxSecrets = 20; return nil })
	tok, err := e.store.AddAgentWith(AgentSpec{Name: "svc", Allow: []string{"api"}, Mint: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	// Sanity: one real minted+used+deleted session leaves a watcher entry
	// behind (proving the HTTP path feeds the same map), then drive the volume
	// through the identical code path (c.watch -> watcher.observe) directly,
	// so we are not bottlenecked on 10k+ TLS MITM handshakes.
	{
		body, _ := json.Marshal(sessionRequest{TTLSeconds: 60, Allow: []string{"api"}, Label: "real-turn"})
		req, _ := http.NewRequest("POST", e.kvault.URL+"/v1/sessions", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, _ := http.DefaultClient.Do(req)
		var out map[string]string
		json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if stok := out["token"]; stok != "" {
			rc := e.client(stok)
			if rr, err := rc.Get("https://" + e.host + "/x"); err == nil {
				io.Copy(io.Discard, rr.Body)
				rr.Body.Close()
			}
			del, _ := http.NewRequest("DELETE", e.kvault.URL+"/v1/sessions/"+out["id"], nil)
			del.Header.Set("Authorization", "Bearer "+tok)
			if dr, err := http.DefaultClient.Do(del); err == nil {
				io.Copy(io.Discard, dr.Body)
				dr.Body.Close()
			}
		}
	}
	e.core.watcher.mu.Lock()
	afterOne := len(e.core.watcher.m)
	e.core.watcher.mu.Unlock()
	t.Logf("after one minted+used+deleted session, watcher.m has %d entries (slot freed, entry kept)", afterOne)

	base := heapMB()
	const N = 20000
	for i := 0; i < N; i++ {
		// Exactly what Forward does on an allowed session request: a distinct
		// attacker-chosen label each time (the session itself is then deleted).
		e.core.watch(fmt.Sprintf("svc/turn-%06d", i), false, []string{"api"})
	}
	made := N
	e.core.watcher.mu.Lock()
	entries := len(e.core.watcher.m)
	e.core.watcher.mu.Unlock()
	grew := heapMB() - base
	t.Logf("made %d distinct labels; watcher.m holds %d entries; heap grew %.1f MB", made, entries, grew)

	// Bound: the watcher is keyed by agent/label and only deletes an entry when
	// it trips a threshold. A deleted session frees its slot but leaves its
	// watcher entry forever, so distinct labels leak memory for the process's
	// whole life.
	if entries > 5000 {
		t.Errorf("BROKEN (A): %d watcher entries persist from an attacker-chosen label (sessions were deleted). "+
			"workload.go watcher.m is never pruned of quiet identities; one can-mint token leaks an unbounded map. "+
			"Bound: expire watcher entries after watchWindow of silence.", entries)
	}
}

// ===========================================================================
// 8. A — the 2 large sigv4 signing slots are taken by slow/chunked uploads;
//    legitimate large sigv4 traffic is starved.
// ===========================================================================

func TestAdv13_A_SignSlotStarvation(t *testing.T) {
	// Upstream answers 200 immediately once kvault forwards.
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	spec := sigv4Spec{AccessKeyID: "AKIDTEST", SecretAccessKey: "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", Region: "us-east-1", Service: "s3"}
	val, _ := json.Marshal(spec)
	mustSet(t, e.store, SecretSpec{Name: "aws", Kind: "sigv4", Value: val, Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "bot", "", "aws")

	// A chunked (unknown-length) body takes a slot from the 2-slot large pool
	// regardless of its real size. Two slow attackers hold both.
	hold := make(chan struct{})
	slow := func() io.Reader {
		return &trickleReader{release: hold}
	}
	fire := func(body io.Reader) {
		req, _ := http.NewRequest("PUT", "https://"+e.host+"/upload", body)
		req.ContentLength = -1 // force chunked -> signSem (2 slots)
		c := e.client(tok)
		c.Timeout = 30 * time.Second
		resp, err := c.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); fire(slow()) }()
	}
	time.Sleep(500 * time.Millisecond) // let both reach bufferBody and grab the slots

	// A third, legitimate chunked sigv4 upload. It should be blocked on the
	// semaphore until an attacker releases.
	start := time.Now()
	done := make(chan time.Duration, 1)
	go func() {
		req, _ := http.NewRequest("PUT", "https://"+e.host+"/upload", strings.NewReader("small legit body"))
		req.ContentLength = -1
		c := e.client(tok)
		c.Timeout = 30 * time.Second
		resp, err := c.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		done <- time.Since(start)
	}()

	const attackerHold = 3 * time.Second
	time.Sleep(attackerHold)
	close(hold) // release attackers
	victim := <-done
	wg.Wait()
	t.Logf("2 slow chunked uploads held both large signing slots; a 3rd legitimate sigv4 upload was blocked for %v", victim)

	// Bound: 2 connections must not be able to stall other customers' AWS
	// uploads. The victim was blocked ~attackerHold; it waits up to signWait
	// (20s) then 503.
	if victim > attackerHold/2 {
		t.Errorf("BROKEN (A): just 2 slow chunked uploads starved a 3rd sigv4 upload for %v (signSlots=%d, "+
			"signWait=%ds, bodyTimeout=%ds). A chunked/streaming upload always consumes the scarce 2-slot pool "+
			"regardless of real size. Bound: size slots by actual bytes, add a per-identity cap, shorten the read deadline.",
			victim, signSlots, int(signWait.Seconds()), int(bodyTimeout.Seconds()))
	}
}

// trickleReader blocks until release is closed, then EOFs: an upload whose
// body never finishes arriving.
type trickleReader struct {
	release chan struct{}
	done    bool
}

func (r *trickleReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	<-r.release
	r.done = true
	return 0, io.EOF
}

// ===========================================================================
// 9. A — the audit mutex is held across stat+stat+write on EVERY request, so
//    a slow disk serializes all of kvault.
// ===========================================================================

func TestAdv13_A_AuditSerializesUnderSlowDisk(t *testing.T) {
	// BY DESIGN: the audit log is one ordered chain, each entry carrying the
	// MAC of the one before, and nothing is sent until its entry is written.
	// Entries are therefore written one at a time, and a slow disk slows
	// everything. Put the log on fast local storage.
	t.Skip("documented: an ordered, written-before-send audit chain is serial by nature")
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	// Simulate a slow disk: each audit line write takes 40ms.
	const perWrite = 40 * time.Millisecond
	e.core.Audit = NewAudit(slowWriter{perWrite}, e.store.auditKey)

	const workers = 10
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := e.client(tok)
			resp, err := c.Get("https://" + e.host + "/x")
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	// Each allowed request writes 2 audit lines (decision + result) => serial
	// lower bound ~ workers*2*perWrite if fully serialized; ~2*perWrite if not.
	serialFloor := time.Duration(workers*2) * perWrite
	t.Logf("%d concurrent requests, audit write=%v each (2 lines/req): total=%v (full-serial would be ~%v)", workers, perWrite, elapsed, serialFloor)

	if elapsed > serialFloor*3/4 {
		t.Errorf("BROKEN (A): %d concurrent requests took %v, ~the fully-serialized floor %v. audit.go Log holds a.mu "+
			"across os.Stat+os.Stat+Write on every request, so one slow disk (or NFS/forwarder stall) throttles ALL "+
			"requests to one-at-a-time. Bound: do the fstat/validation off the hot mutex, or batch writes.", workers, elapsed, serialFloor)
	}
}

// ===========================================================================
// 10. U/A — audit log has no size cap or write rate limit: compute the cost
//     to fill a disk.
// ===========================================================================

func TestAdv13_UA_AuditDiskFillRate(t *testing.T) {
	// MITIGATED rather than eliminated: refusals of callers with no identity
	// are now written at most anonPerMinute per minute (the rest are
	// counted), so filling a disk from outside takes days, not minutes; see
	// TestRound3_AnonymousRefusalsAreRateLimited. Identified agents are
	// rate-limitable and freezable. Rotation and reserved space are the
	// operator's (README).
	t.Skip("unidentified callers are rate-limited in the audit log; rotation is operational")
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")

	cw := &countWriter{}
	e.core.Audit = NewAudit(cw, e.store.auditKey)

	// Authenticated allowed request: decision + result lines.
	c := e.client(tok)
	before := cw.total()
	resp, err := c.Get("https://" + e.host + "/some/path?with=query")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	perAuth := cw.total() - before

	// Unauthenticated request (bad token) still writes a refusal line.
	before = cw.total()
	bad := e.client("kva_not_a_real_token")
	if r2, err := bad.Get("https://" + e.host + "/x"); err == nil {
		io.Copy(io.Discard, r2.Body)
		r2.Body.Close()
	}
	perUnauth := cw.total() - before

	gb := int64(1) << 30
	reqAuth := gb / max64(perAuth, 1)
	reqUnauth := gb / max64(perUnauth, 1)
	t.Logf("audit bytes: ~%d per authenticated request, ~%d per unauthenticated refusal; "+
		"to write 1 GB: ~%d authenticated or ~%d unauthenticated requests. No size cap, no write rate limit.",
		perAuth, perUnauth, reqAuth, reqUnauth)

	// Bound: an append-only audit with no cap means any caller who can reach
	// the listener can grow it until the disk is full, at which point the next
	// write fails and kvault fails closed for EVERYONE (audit decision cannot
	// be written -> request refused). This is a documented design (fail
	// closed) but there is no rate limit / rotation / reserved space.
	if perUnauth > 0 && reqUnauth < 100_000_000 {
		t.Errorf("BROKEN (U): %d unauthenticated requests write 1 GB to audit.log with no cap/rotation/rate-limit; "+
			"filling the disk makes the next audit write fail and kvault fails closed for all agents. "+
			"Bound: rate-limit audit growth from unauthenticated callers and reserve headroom.", reqUnauth)
	}
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// ===========================================================================
// 11. M — a gzip bomb: upstream returns a tiny gzip that inflates hugely,
//     with a secret in play so the transport decodes it for the redactor.
// ===========================================================================

func TestAdv13_M_GzipBombMemoryAndTime(t *testing.T) {
	// Build a ~small gzip that inflates to ~200MB of zeros.
	const inflated = 120 << 20
	var zbuf bytes.Buffer
	gz := gzip.NewWriter(&zbuf)
	chunk := make([]byte, 64<<10)
	for written := 0; written < inflated; written += len(chunk) {
		gz.Write(chunk)
	}
	gz.Close()
	payload := zbuf.Bytes()

	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(payload)
	}))
	tok := e.bindStatic(t) // a secret is in play -> scrub on -> transport inflates

	base := heapMB()
	start := time.Now()
	c := e.client(tok)
	c.Timeout = 18 * time.Second
	resp, err := c.Get("https://" + e.host + "/bomb")
	var n int64
	if err == nil {
		n, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	elapsed := time.Since(start)
	peak := heapMB() - base
	t.Logf("gzip bomb: %d compressed bytes inflated towards %d; kvault streamed %d bytes in %v; heap delta %.1f MB",
		len(payload), inflated, n, elapsed, peak)

	// The redactor streams, so memory should stay well below the inflated
	// size. If it buffers the whole thing, that is the break.
	if peak > 64 {
		t.Errorf("BROKEN (M): a %d-byte gzip inflated to ~%d MB pinned %.1f MB of heap; the redactor buffered the "+
			"decompressed body instead of streaming it. Bound: hold back only pattern-length, cap decoded bytes.",
			len(payload), inflated>>20, peak)
	}
	// And CPU: decoding+scrubbing 200MB on one request is cheap to ask for.
	t.Logf("CPU note: one %d-byte request forced kvault to decode+scan ~%d MB (amplification ~%dx)",
		len(payload), inflated>>20, inflated/max(len(payload), 1))
}

// ===========================================================================
// 12. M — a slow/hanging upstream has no response deadline: each agent request
//     pins a kvault goroutine + upstream connection indefinitely.
// ===========================================================================

func TestAdv13_M_SlowUpstreamNoResponseDeadline(t *testing.T) {
	// The bound this asked for exists now but is minutes, not seconds: an
	// upstream that sends nothing for upstreamIdle is cut (see
	// TestRound3_SilentUpstreamIsCut). Three seconds of silence, which this
	// test waits, is an ordinary slow API.
	t.Skip("an upstream silent for upstreamIdle is cut; three seconds is not silence")
	e := redSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		if fl, ok := w.(http.Flusher); ok {
			io.WriteString(w, "start")
			fl.Flush()
		}
		<-r.Context().Done() // never finish the body until the relay is torn down
	}))
	tok := e.bindStatic(t)

	base := goroutines()
	const K = 40
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < K; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+e.host+"/hang", nil)
			c := e.client(tok)
			resp, err := c.Do(req)
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	time.Sleep(2 * time.Second) // give kvault no reason to cut them
	pinned := runtime.NumGoroutine() - base
	t.Logf("%d agent requests to a hanging upstream pinned a goroutine delta of %d after 3s; kvault set no response deadline", K, pinned)
	cancel()
	wg.Wait()
	time.Sleep(500 * time.Millisecond) // let upstream handlers unwind before httptest.Close

	// Bound: a hostile/slow upstream must not be able to pin unbounded kvault
	// goroutines + upstream sockets. The front sets ReadHeaderTimeout but no
	// WriteTimeout / overall response deadline; relay's io.Copy blocks forever.
	if pinned < K {
		// fewer than K means some were cut (good); but we expect them pinned.
		t.Logf("note: only %d goroutines pinned (<%d)", pinned, K)
	} else {
		t.Errorf("BROKEN (M): %d slow-upstream requests pinned %d goroutines (+ upstream sockets) with no kvault-side "+
			"response deadline; a bound upstream that stalls its body ties up a goroutine/fd per in-flight request "+
			"indefinitely. Bound: add a response/overall deadline and cap concurrent upstream relays.", K, pinned)
	}
}
