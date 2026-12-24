package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// hookCollector stands in for the notification webhooks: it records every
// event kvault posts, so a test can wait for one and read its fields.
type hookCollector struct {
	mu     sync.Mutex
	events []map[string]any
}

func (h *hookCollector) client() *http.Client {
	return &http.Client{Transport: p5RT(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		h.mu.Lock()
		h.events = append(h.events, m)
		h.mu.Unlock()
		return &http.Response{StatusCode: 200, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
}

func (h *hookCollector) count(event string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, e := range h.events {
		if e["event"] == event {
			n++
		}
	}
	return n
}

// waitFor polls until the predicate holds or the deadline passes. Webhooks
// are posted from their own goroutines, so a test cannot read them inline.
func waitFor(d time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return cond()
}

func wireHook(e *p5Env) *hookCollector {
	h := &hookCollector{}
	e.core.NotifyClient = h.client()
	if err := e.store.UpdateSettings(func(s *Settings) error { s.Notify = []string{"https://hook.test/h"}; return nil }); err != nil {
		panic(err)
	}
	return h
}

// plantDecoy stores a decoy secret with a known value, bound to a sentinel
// host so it never touches real traffic. The value is what gets watched.
func plantDecoy(t *testing.T, e *p5Env, value string) {
	t.Helper()
	mustSet(t, e.store, SecretSpec{Name: "decoy/trap", Value: []byte(value), Hosts: []string{"trap.decoy.invalid"}, Decoy: true})
}

const decoyVal = "planted-decoy-value-DO-NOT-USE-0123456789"

// ---------- the planted value, used anywhere, freezes the caller ----------

func TestDecoy_ValueInHeaderFreezes(t *testing.T) {
	e := newP5(t, "block", SecretSpec{})
	plantDecoy(t, e, decoyVal)
	h := wireHook(e)
	status, _ := e.send(t, "GET", "/x", map[string]string{"X-Note": decoyVal}, nil)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if !e.core.isFrozen("bot") {
		t.Error("the caller was not frozen after using a decoy")
	}
	if len(e.sent()) != 0 {
		t.Errorf("a request carrying a decoy reached the upstream: %q", e.sent())
	}
	if !waitFor(time.Second, func() bool { return h.count("decoy") == 1 }) {
		t.Error("no decoy webhook was sent")
	}
}

func TestDecoy_ValueInBodyFreezes(t *testing.T) {
	e := newP5(t, "block", SecretSpec{})
	plantDecoy(t, e, decoyVal)
	status, _ := e.send(t, "POST", "/x", nil, strings.NewReader("payload="+decoyVal))
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if !e.core.isFrozen("bot") {
		t.Error("the caller was not frozen after exfiltrating a decoy in a body")
	}
	if strings.Contains(string(e.sent()), decoyVal) {
		t.Error("the decoy value reached the upstream")
	}
}

// A decoy is a tripwire, not a policy preference: it fires even when the
// scan is only set to report ordinary leaks.
func TestDecoy_FiresEvenInReportMode(t *testing.T) {
	e := newP5(t, "report", SecretSpec{})
	plantDecoy(t, e, decoyVal)
	status, _ := e.send(t, "GET", "/x", map[string]string{"X-Note": decoyVal}, nil)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 in report mode", status)
	}
	if !e.core.isFrozen("bot") {
		t.Error("report mode let a decoy through without freezing")
	}
}

// The value tripwire rides on the outbound scan. With scanning off, a
// planted value bound to a sentinel host is not watched — an honest
// boundary, and the reason the docs say to keep scanning on.
func TestDecoy_ValueNotWatchedWhenScanOff(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	plantDecoy(t, e, decoyVal)
	status, _ := e.send(t, "GET", "/x", map[string]string{"X-Note": decoyVal}, nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (scan off: value not watched)", status)
	}
	if e.core.isFrozen("bot") {
		t.Error("the caller was frozen with scanning off")
	}
}

// A request to a decoy's own bound host trips through the plan, with no scan
// involved at all: the pre-existing path, confirmed still to work.
func TestDecoy_BoundHostTripsWithoutScan(t *testing.T) {
	spec := SecretSpec{Name: "decoy/host", Value: []byte("whatever-is-in-here-0123456789"), Decoy: true, Header: "X-Api-Key", Format: "{}"}
	e := newP5(t, "", spec) // spec becomes the only secret, bound to e.host
	status, _ := e.send(t, "GET", "/x", nil, nil)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if !e.core.isFrozen("bot") {
		t.Error("reaching a decoy's host did not freeze the caller")
	}
}

// ---------- egress alerting ----------

func TestEgressAlert_ThrottledAndOptIn(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	h := wireHook(e)

	// Off by default: nothing is sent.
	e.core.egressAlert("bot", "evil.example.com:443")
	if waitFor(200*time.Millisecond, func() bool { return h.count("egress") > 0 }) {
		t.Fatal("an egress alert fired while the setting was off")
	}

	if err := e.store.UpdateSettings(func(s *Settings) error { s.EgressAlert = true; return nil }); err != nil {
		t.Fatal(err)
	}
	e.core.egressAlert("bot", "evil.example.com:443")
	e.core.egressAlert("bot", "evil.example.com:443") // same host: throttled
	if !waitFor(time.Second, func() bool { return h.count("egress") == 1 }) {
		t.Fatalf("want exactly one egress alert for a repeated host, got %d", h.count("egress"))
	}
	e.core.egressAlert("bot", "other.example.com:443") // a different host is its own signal
	if !waitFor(time.Second, func() bool { return h.count("egress") == 2 }) {
		t.Fatalf("a new host did not raise a fresh alert, got %d", h.count("egress"))
	}
}

func TestEgressAlert_RefusedUnboundHost(t *testing.T) {
	e := setupProxy(t, envOpts{})
	tok := mustAgent(t, e.store, "bot", "", "*")
	h := &hookCollector{}
	e.core.NotifyClient = h.client()
	if err := e.store.UpdateSettings(func(s *Settings) error {
		s.Notify = []string{"https://hook.test/h"}
		s.EgressAlert = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if code := advGW(e, tok, "unbound.example.com/x"); code != http.StatusForbidden {
		t.Fatalf("gateway to an unbound host: code %d, want 403", code)
	}
	if !waitFor(time.Second, func() bool { return h.count("egress") == 1 }) {
		t.Errorf("a refused unbound host raised no egress alert, got %d", h.count("egress"))
	}
}

// ---------- the seed command ----------

func TestDecoySeed_PlantsSecretsAndBaitFile(t *testing.T) {
	_, dir := newTestStore(t)
	t.Setenv("KVAULT_HOME", dir)
	work := t.TempDir()
	path := filepath.Join(work, ".env")

	// A dry run writes nothing and stores nothing.
	if err := run([]string{"decoy", "seed", "--dir", work, "--kinds", "aws,github", "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("--dry-run created the bait file")
	}

	if err := run([]string{"decoy", "seed", "--dir", work, "--kinds", "aws,github"}); err != nil {
		t.Fatal(err)
	}
	st, _ := OpenStore(dir)
	for _, name := range []string{"decoy/AWS_ACCESS_KEY_ID", "decoy/AWS_SECRET_ACCESS_KEY", "decoy/GITHUB_TOKEN"} {
		if !st.HasSecret(name) {
			t.Errorf("decoy %s was not stored", name)
		}
	}
	// Every stored decoy is marked as one, so nobody uses it by mistake and
	// its value is watched on the way out.
	for _, s := range st.ListSecrets() {
		if strings.HasPrefix(s.Name, "decoy/") && !s.Decoy {
			t.Errorf("%s is not marked as a decoy", s.Name)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	for _, key := range []string{"AWS_ACCESS_KEY_ID=", "AWS_SECRET_ACCESS_KEY=", "GITHUB_TOKEN="} {
		if !strings.Contains(body, key) {
			t.Errorf("bait file is missing %s", key)
		}
	}
	// The bait file is not world-readable.
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("bait file mode = %v, want 0600", fi.Mode().Perm())
	}

	// A second seed refuses to clobber the bait file.
	if err := run([]string{"decoy", "seed", "--dir", work, "--kinds", "aws"}); err == nil {
		t.Error("a second seed overwrote the bait file without --force")
	}
	if b, _ := os.ReadFile(path); string(b) != body {
		t.Error("the bait file was changed by a refused second seed")
	}
}

func TestDecoySeed_UnknownKind(t *testing.T) {
	_, dir := newTestStore(t)
	t.Setenv("KVAULT_HOME", dir)
	if err := run([]string{"decoy", "seed", "--dir", t.TempDir(), "--kinds", "nope"}); err == nil {
		t.Error("an unknown kind was accepted")
	}
}

// The forged values look like the real thing: random, mixed, the right
// prefix and length — so they survive a glance, and so the outbound scan
// recognises their shape too.
func TestDecoySeed_ForgedValuesLookReal(t *testing.T) {
	shapes := map[string]*regexp.Regexp{
		"AWS_ACCESS_KEY_ID":     regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`),
		"AWS_SECRET_ACCESS_KEY": regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`),
		"GITHUB_TOKEN":          regexp.MustCompile(`^ghp_[A-Za-z0-9]{36}$`),
		"OPENAI_API_KEY":        regexp.MustCompile(`^sk-[A-Za-z0-9]{48}$`),
		"STRIPE_SECRET_KEY":     regexp.MustCompile(`^sk_live_[A-Za-z0-9]{24}$`),
	}
	byEnv := map[string]decoyBait{}
	for _, b := range decoyBaits {
		byEnv[b.env] = b
	}
	for env, re := range shapes {
		b, ok := byEnv[env]
		if !ok {
			t.Errorf("no bait for %s", env)
			continue
		}
		for i := 0; i < 50; i++ {
			v := b.gen()
			if !re.MatchString(v) {
				t.Errorf("%s produced %q, which does not match %v", env, v, re)
				break
			}
			if len(v) < keptMin {
				t.Errorf("%s value %q is too short to be watched", env, v)
				break
			}
		}
	}
}

func TestDecoyHost_IsUnresolvableSentinel(t *testing.T) {
	for _, name := range []string{"decoy/AWS_ACCESS_KEY_ID", "decoy/x", "plain"} {
		h := decoyHost(name)
		if !strings.HasSuffix(h, decoyHostSuffix) {
			t.Errorf("decoyHost(%q) = %q, want a %s host", name, h, decoyHostSuffix)
		}
		if !validHost(h) {
			t.Errorf("decoyHost(%q) = %q is not a valid host", name, h)
		}
	}
}
