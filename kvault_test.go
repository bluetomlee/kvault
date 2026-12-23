package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSecret = "sk-live-0123456789abcdefSECRET"

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	t.Setenv(masterKeyEnv, "")
	dir := t.TempDir()
	st, err := InitStore(dir, Config{KeySource: "file"})
	if err != nil {
		t.Fatal(err)
	}
	return st, dir
}

func static(name, value string, hosts ...string) SecretSpec {
	return SecretSpec{Name: name, Value: []byte(value), Hosts: hosts}
}

func mustSet(t *testing.T, st *Store, s SecretSpec) {
	t.Helper()
	if err := st.SetSecret(s); err != nil {
		t.Fatal(err)
	}
}

func mustAgent(t *testing.T, st *Store, name, rate string, allow ...string) string {
	t.Helper()
	tok, err := st.AddAgent(name, allow, 0, rate)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// ---------- storage ----------

func TestStoreRoundTripAndTamper(t *testing.T) {
	st, dir := newTestStore(t)
	spec := static("api", testSecret, "api.example.com")
	spec.Header, spec.Format = "Authorization", "Bearer {}"
	spec.Rules = []Rule{{Methods: []string{"GET"}, Path: "/v1/*", Action: "allow"}}
	mustSet(t, st, spec)
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	if bytes.Contains(raw, []byte(testSecret)) {
		t.Fatal("plaintext secret found on disk")
	}

	st2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	sec := st2.ListSecrets()[0]
	if got, err := st2.Reveal(sec); err != nil || string(got) != testSecret {
		t.Fatalf("reveal = %q, %v", got, err)
	}

	// Changing any part of the policy must break decryption.
	evil := *sec
	evil.Hosts = []string{"evil.example.net"}
	if _, err := st2.Reveal(&evil); err == nil {
		t.Fatal("secret decrypted after its host binding was changed")
	}
	evil = *sec
	evil.Rules = nil
	if _, err := st2.Reveal(&evil); err == nil {
		t.Fatal("secret decrypted after its rules were removed")
	}
	evil = *sec
	evil.Header = "X-Leak"
	if _, err := st2.Reveal(&evil); err == nil {
		t.Fatal("secret decrypted after its header was changed")
	}

	// SetRules through the API keeps the value readable.
	if err := st2.SetRules("api", nil); err != nil {
		t.Fatal(err)
	}
	if got, err := st2.Reveal(st2.ListSecrets()[0]); err != nil || string(got) != testSecret {
		t.Fatalf("reveal after SetRules = %q, %v", got, err)
	}

	// Editing the file must fail the integrity check.
	raw, _ = os.ReadFile(filepath.Join(dir, storeFile))
	tampered := bytes.Replace(raw, []byte("api.example.com"), []byte("evl.example.com"), 1)
	if err := os.WriteFile(filepath.Join(dir, storeFile), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir); err == nil {
		t.Fatal("tampered store was accepted")
	}
}

func TestKeySourceCommand(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	dir := t.TempDir()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	t.Setenv(keyCommandEnv, "printf %s "+key)
	st, err := InitStore(dir, Config{KeySource: "command"})
	if err != nil {
		t.Fatal(err)
	}
	mustSet(t, st, static("api", testSecret, "api.example.com"))
	if _, err := os.Stat(filepath.Join(dir, masterKeyFile)); err == nil {
		t.Fatal("master key written to disk although the source is a command")
	}
	if _, err := OpenStore(dir); err != nil {
		t.Fatal(err)
	}
	// A different key from the command must not open the store.
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	t.Setenv(keyCommandEnv, "printf %s "+other)
	if _, err := OpenStore(dir); err == nil {
		t.Fatal("store opened with the wrong master key")
	}
	// The command must never come from the unauthenticated config file.
	marker := filepath.Join(dir, "pwned")
	t.Setenv(keyCommandEnv, "")
	os.WriteFile(filepath.Join(dir, configFile), []byte(`{"key_source":"command","key_command":"touch `+marker+`"}`), 0o600)
	OpenStore(dir)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a command planted in config.json was executed")
	}
}

func TestKeySourceKeychain(t *testing.T) {
	if os.Getenv("KVAULT_TEST_KEYCHAIN") == "" {
		t.Skip("set KVAULT_TEST_KEYCHAIN=1 to write a test item to the login keychain")
	}
	t.Setenv(masterKeyEnv, "")
	dir := t.TempDir()
	st, err := InitStore(dir, Config{KeySource: "keychain"})
	if err != nil {
		t.Fatal(err)
	}
	defer keychainDelete(dir)
	mustSet(t, st, static("api", testSecret, "api.example.com"))
	if _, err := os.Stat(filepath.Join(dir, masterKeyFile)); err == nil {
		t.Fatal("master key written to disk although the source is the keychain")
	}
	st2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := st2.Reveal(st2.ListSecrets()[0]); string(got) != testSecret {
		t.Fatal("round trip through the keychain failed")
	}
}

func TestAgentTokens(t *testing.T) {
	st, _ := newTestStore(t)
	tok := mustAgent(t, st, "bot", "", "api")
	if a := st.Authenticate(tok); a == nil || a.Name != "bot" {
		t.Fatal("valid token rejected")
	}
	if st.Authenticate(tok+"x") != nil || st.Authenticate("") != nil {
		t.Fatal("invalid token accepted")
	}
	old, _ := st.AddAgent("old", []string{"*"}, time.Nanosecond, "")
	time.Sleep(time.Millisecond)
	if st.Authenticate(old) != nil {
		t.Fatal("expired token accepted")
	}
	if _, err := st.AddAgent("bad", []string{"*"}, 0, "fast"); err == nil {
		t.Fatal("malformed rate accepted")
	}
}

// ---------- pure functions ----------

func TestHostMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"api.example.com", "api.example.com:443", true},
		{"api.example.com", "API.example.com:443", true},
		{"api.example.com", "api.example.com:8443", false},
		{"api.example.com:8443", "api.example.com:8443", true},
		{"api.example.com", "api.example.com.evil.net:443", false},
		{"*.example.com", "a.example.com:443", true},
		{"*.example.com", "example.com:443", false},
		{"*.example.com", "notexample.com:443", false},
	}
	for _, c := range cases {
		if got := hostMatch(c.pattern, c.host); got != c.want {
			t.Errorf("hostMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestRules(t *testing.T) {
	var rules []Rule
	for _, s := range []string{"GET,HEAD /repos/* allow", "POST /repos/*/issues approve", "delete * deny"} {
		r, err := parseRule(s)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	cases := []struct{ method, path, want string }{
		{"GET", "/repos/a/b", "allow"},
		{"HEAD", "/repos/", "allow"},
		{"GET", "/user", "deny"},
		{"POST", "/repos/a/b/issues", "approve"},
		{"POST", "/repos/a/b/pulls", "deny"},
		{"DELETE", "/repos/a/b", "deny"},
		{"PATCH", "/anything", "deny"},
	}
	for _, c := range cases {
		if got := evalRules(rules, c.method, c.path, nil); got != c.want {
			t.Errorf("%s %s = %s, want %s", c.method, c.path, got, c.want)
		}
	}
	if evalRules(nil, "DELETE", "/x", nil) != "allow" {
		t.Error("a secret without rules must allow")
	}
	for _, bad := range []string{"GET /x", "GET x allow", "GET /x maybe", " /x allow"} {
		if _, err := parseRule(bad); err == nil {
			t.Errorf("parseRule(%q) accepted", bad)
		}
	}
	for _, p := range []string{"/a/../b", "/a/./b", "/a//b", "/a/%2e%2e/b", "/a%2Fb", "/a/..", `/a\b`} {
		if !suspiciousPath(p) {
			t.Errorf("suspiciousPath(%q) = false", p)
		}
	}
	for _, p := range []string{"/a/b", "/a/b.json", "/a/..b/c", "/v1/messages"} {
		if suspiciousPath(p) {
			t.Errorf("suspiciousPath(%q) = true", p)
		}
	}
}

func TestRedactorAcrossChunks(t *testing.T) {
	used := []usedSecret{{"api", []byte(testSecret)}}
	body := "before " + testSecret + " middle " + testSecret + " after sk-live-0123 tail"
	for size := 1; size <= len(body); size++ {
		var out bytes.Buffer
		r := newRedactor(&out, used)
		for i := 0; i < len(body); i += size {
			r.Write([]byte(body[i:min(i+size, len(body))]))
		}
		r.Close()
		want := "before [REDACTED:api] middle [REDACTED:api] after sk-live-0123 tail"
		if out.String() != want {
			t.Fatalf("chunk size %d: got %q", size, out.String())
		}
	}
}

// ---------- audit chain ----------

func TestAuditChain(t *testing.T) {
	key := []byte("audit-key")
	path := filepath.Join(t.TempDir(), "audit.log")
	a, f, err := OpenAudit(path, key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		a.Log(&AuditEntry{Agent: "bot", Mode: "mitm", Decision: "allow", Path: fmt.Sprint("/", i), Secrets: []string{"api"}})
	}
	f.Close()

	// Reopening continues the same chain.
	a, f, err = OpenAudit(path, key)
	if err != nil {
		t.Fatal(err)
	}
	a.Log(&AuditEntry{Agent: "bot", Mode: "mitm", Decision: "deny"})
	f.Close()

	good, _ := os.ReadFile(path)
	verify := func(b []byte, k []byte) (uint64, error) {
		n, _, err := VerifyAudit(bytes.NewReader(b), k)
		return n, err
	}
	if n, err := verify(good, key); err != nil || n != 4 {
		t.Fatalf("intact log: n=%d err=%v", n, err)
	}
	lines := bytes.SplitAfter(bytes.TrimRight(good, "\n"), []byte("\n"))

	if _, err := verify(bytes.Replace(good, []byte(`"allow"`), []byte(`"deny"`), 1), key); err == nil {
		t.Error("edited entry not detected")
	}
	if _, err := verify(bytes.Join([][]byte{lines[0], lines[2], lines[3]}, nil), key); err == nil {
		t.Error("deleted entry not detected")
	}
	if _, err := verify(bytes.Join([][]byte{lines[1], lines[0], lines[2], lines[3]}, nil), key); err == nil {
		t.Error("reordered entries not detected")
	}
	if _, err := verify(good, []byte("someone-elses-key")); err == nil {
		t.Error("log verified under the wrong key")
	}
	// A tampered log must not be extended.
	os.WriteFile(path, bytes.Replace(good, []byte(`"allow"`), []byte(`"deny"`), 1), 0o600)
	if _, _, err := OpenAudit(path, key); err == nil {
		t.Error("tampered log was reopened for appending")
	}
}

// ---------- end to end ----------

type upstreamState struct {
	mu          sync.Mutex
	tokenCalls  int
	mintCalls   int
	lastRefresh string
	revoked     []string
	stsCalls    []string
}

type proxyEnv struct {
	upstream *httptest.Server
	kvault   *httptest.Server
	store    *Store
	core     *Core
	audit    *syncBuffer
	host     string // upstream host:port
	seen     chan *http.Request
	caPool   *x509.CertPool
	state    *upstreamState
}

type envOpts struct {
	guard       bool // keep the private-address guard on
	passthrough bool
	split       bool
	approval    time.Duration
}

func setupProxy(t *testing.T, o envOpts) *proxyEnv {
	t.Helper()
	e := &proxyEnv{seen: make(chan *http.Request, 32), audit: &syncBuffer{}, state: &upstreamState{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		e.state.mu.Lock()
		e.state.tokenCalls++
		n := e.state.tokenCalls
		e.state.lastRefresh = r.Form.Get("refresh_token")
		e.state.mu.Unlock()
		if r.Form.Get("client_secret") != "oauth-client-secret" {
			http.Error(w, "bad client", 401)
			return
		}
		fmt.Fprintf(w, `{"access_token":"access-token-number-%d","expires_in":3600,"refresh_token":"refresh-token-rotated-%d"}`, n, n)
	})
	mux.HandleFunc("/mint", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer bootstrap-credential-xyz" {
			http.Error(w, "bad bootstrap", 401)
			return
		}
		e.state.mu.Lock()
		e.state.mintCalls++
		n := e.state.mintCalls
		e.state.mu.Unlock()
		fmt.Fprintf(w, `{"data":{"token":"dynamic-credential-%d"}}`, n)
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		e.state.mu.Lock()
		e.state.revoked = append(e.state.revoked, r.Header.Get("X-Revoke"))
		e.state.mu.Unlock()
	})
	// A site with a login session that rotates its cookie on every visit.
	mux.HandleFunc("/site", func(w http.ResponseWriter, r *http.Request) {
		e.seen <- r.Clone(r.Context())
		sid, _ := r.Cookie("sid")
		if sid == nil {
			http.Error(w, "not logged in", 401)
			return
		}
		next := sid.Value + "x"
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: next, HttpOnly: true})
		fmt.Fprintf(w, "hello, your session is %s and will be %s", sid.Value, next)
	})
	// A stand-in for AWS STS.
	mux.HandleFunc("/sts", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		e.state.mu.Lock()
		e.state.stsCalls = append(e.state.stsCalls, r.Form.Get("RoleSessionName")+"|"+r.Header.Get("Authorization"))
		n := len(e.state.stsCalls)
		e.state.mu.Unlock()
		fmt.Fprintf(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIATEMP%d</AccessKeyId><SecretAccessKey>temporary-secret-key-%d</SecretAccessKey><SessionToken>temporary-session-token-%d</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
			n, n, n, time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339))
	})
	// A bare-bones upgrade endpoint: 101, then echo every line back.
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		e.seen <- r.Clone(r.Context())
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Saw: %s\r\n\r\n", r.Header.Get("Authorization"))
		brw.Flush()
		for {
			line, err := brw.ReadString('\n')
			if err != nil {
				return
			}
			fmt.Fprintf(brw, "echo:%s", line)
			brw.Flush()
		}
	})
	// Everything else echoes the credential it received, like a careless API.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		e.seen <- r.Clone(r.Context())
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		fmt.Fprintf(w, "you sent %s and %s", r.Header.Get("Authorization"), r.Header.Get("X-Custom"))
	})
	e.upstream = httptest.NewTLSServer(mux)
	t.Cleanup(e.upstream.Close)
	u, _ := url.Parse(e.upstream.URL)
	e.host = u.Host

	st, dir := newTestStore(t)
	e.store = st
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.caPool = x509.NewCertPool()
	e.caPool.AddCert(ca.cert)

	if o.approval == 0 {
		o.approval = 5 * time.Second
	}
	e.core = NewCore(st, NewAudit(e.audit, st.auditKey), NewApprovals(o.approval), o.passthrough)
	t.Cleanup(e.core.Close)
	up := x509.NewCertPool()
	up.AddCert(e.upstream.Certificate())
	e.core.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: up}}

	var backend Backend = e.core
	if o.split {
		sockDir, err := os.MkdirTemp("", "kv")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(sockDir) })
		sock := filepath.Join(sockDir, "k.sock")
		ln, err := listenUnix(sock, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		ks := &http.Server{Handler: keeperHandler(e.core)}
		go ks.Serve(ln)
		t.Cleanup(func() { ks.Close() })
		backend = newKeeperClient(sock)
	}
	front := NewFront(backend, ca)
	front.AllowPrivate = !o.guard // the test upstream lives on 127.0.0.1
	t.Cleanup(front.Close)
	e.kvault = httptest.NewServer(front)
	t.Cleanup(e.kvault.Close)
	return e
}

// client returns an HTTP client that uses kvault as its HTTPS proxy.
func (e *proxyEnv) client(token string, roots *x509.CertPool) *http.Client {
	pu, _ := url.Parse(e.kvault.URL)
	pu.User = url.UserPassword("kvault", token)
	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
}

func (e *proxyEnv) do(t *testing.T, token, method, path string, hdr map[string]string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, "https://"+e.host+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client(token, e.caPool).Do(req)
	if err != nil {
		// A token refused at CONNECT never gets as far as a response.
		if strings.Contains(err.Error(), "Proxy Authentication Required") {
			return http.StatusProxyAuthRequired, "", http.Header{}
		}
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func (e *proxyEnv) noUpstreamCall(t *testing.T, what string) {
	t.Helper()
	select {
	case r := <-e.seen:
		t.Errorf("%s reached the upstream: %s %s", what, r.Method, r.URL.Path)
	default:
	}
}

func bothModes(t *testing.T, fn func(t *testing.T, split bool)) {
	t.Run("single-process", func(t *testing.T) { fn(t, false) })
	t.Run("split-keeper-front", func(t *testing.T) { fn(t, true) })
}

func TestProxyInjectsAndRedacts(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header, api.Format = "Authorization", "Bearer {}"
		mustSet(t, e.store, api)
		mustSet(t, e.store, static("manual", "manual-secret-value-5678", e.host))
		tok := mustAgent(t, e.store, "bot", "", "api", "manual")

		status, body, hdr := e.do(t, tok, "GET", "/v1/things", map[string]string{
			"Authorization": "Bearer whatever-the-agent-made-up",
			"X-Custom":      "key={{kvault:manual}}",
			"X-Kvault-Host": "evil.example.net:443", // forged internal header
		})
		if status != 200 {
			t.Fatalf("status %d: %s", status, body)
		}
		got := <-e.seen
		if got.Header.Get("Authorization") != "Bearer "+testSecret {
			t.Errorf("upstream Authorization = %q", got.Header.Get("Authorization"))
		}
		if got.Header.Get("X-Custom") != "key=manual-secret-value-5678" {
			t.Errorf("upstream X-Custom = %q", got.Header.Get("X-Custom"))
		}
		for _, h := range []string{"Proxy-Authorization", "X-Kvault-Token", "X-Kvault-Host"} {
			if split && got.Header.Get(h) != "" {
				t.Errorf("internal header %s reached the upstream", h)
			}
		}
		if got.Header.Get("Proxy-Authorization") != "" {
			t.Error("agent token leaked upstream")
		}
		all := body + hdr.Get("X-Echo")
		if strings.Contains(all, testSecret) || strings.Contains(all, "manual-secret-value-5678") {
			t.Errorf("secret reached the agent: %q", all)
		}
		if want := "you sent Bearer [REDACTED:api] and key=[REDACTED:manual]"; body != want {
			t.Errorf("body = %q, want %q", body, want)
		}

		log := e.audit.String()
		var entry AuditEntry
		// The connection to a host with a secret, then two lines for the
		// request: the decision and the result.
		lines := strings.Split(strings.TrimSpace(log), "\n")
		if len(lines) != 3 || !strings.Contains(lines[0], `"mode":"connect"`) || !strings.Contains(lines[2], `"decision":"result"`) || !strings.Contains(lines[2], `"status":200`) {
			t.Fatalf("audit log = %q", log)
		}
		if err := json.Unmarshal([]byte(lines[1]), &entry); err != nil {
			t.Fatalf("audit log: %v (%q)", err, log)
		}
		if entry.Agent != "bot" || entry.Decision != "allow" || len(entry.Secrets) != 2 || entry.Path != "/v1/things" {
			t.Errorf("audit entry = %+v", entry)
		}
		if strings.Contains(log, testSecret) || strings.Contains(log, tok) {
			t.Error("secret or agent token written to the audit log")
		}
		if _, _, err := VerifyAudit(strings.NewReader(log), e.store.auditKey); err != nil {
			t.Errorf("audit chain: %v", err)
		}
	})
}

func TestProxyDenies(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header = "Authorization"
		mustSet(t, e.store, api)
		mustSet(t, e.store, static("manual", "manual-secret-value-5678", e.host))
		mustSet(t, e.store, static("other", "other-secret-value-1234", "elsewhere.example.com"))
		apiOnly := mustAgent(t, e.store, "api-only", "", "api")
		nothing := mustAgent(t, e.store, "nothing", "", "unrelated")
		all := mustAgent(t, e.store, "all", "", "*")

		get := func(token string) error {
			req, _ := http.NewRequest("GET", "https://"+e.host+"/", nil)
			_, err := e.client(token, e.caPool).Do(req)
			return err
		}
		if get("kva_bogus") == nil {
			t.Error("request with a bad token succeeded")
		}
		if get(nothing) == nil {
			t.Error("agent without access reached the host")
		}
		if status, _, _ := e.do(t, apiOnly, "GET", "/", map[string]string{"X-Custom": "{{kvault:manual}}"}); status != 403 {
			t.Errorf("placeholder for a secret the agent may not use: status %d", status)
		}
		if status, _, _ := e.do(t, all, "GET", "/", map[string]string{"X-Custom": "{{kvault:other}}"}); status != 403 {
			t.Errorf("placeholder for a secret bound to another host: status %d", status)
		}
		e.noUpstreamCall(t, "a denied request")

		// Revoking the agent takes effect on the next request.
		if err := e.store.DeleteAgent("api-only"); err != nil {
			t.Fatal(err)
		}
		if get(apiOnly) == nil {
			t.Error("revoked agent still has access")
		}
	})
}

func TestPassthroughTunnelIsNotIntercepted(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "nothing", "", "unrelated")
	// With no usable secret the agent sees the upstream's own certificate,
	// so it must verify against the upstream root, not the kvault CA.
	up := x509.NewCertPool()
	up.AddCert(e.upstream.Certificate())
	resp, err := e.client(tok, up).Get("https://" + e.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if r := <-e.seen; r.Header.Get("Authorization") != "" {
		t.Errorf("secret injected into a passthrough tunnel: %q", r.Header.Get("Authorization"))
	}
}

func TestGateway(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header, api.Format = "Authorization", "Bearer {}"
		mustSet(t, e.store, api)
		tok := mustAgent(t, e.store, "bot", "", "api")

		// The SDK sends the agent token as if it were the API key.
		req, _ := http.NewRequest("POST", e.kvault.URL+"/gw/"+e.host+"/v1/messages?beta=1", strings.NewReader(`{"a":1}`))
		req.Header.Set("X-Api-Key", tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		got := <-e.seen
		if got.Header.Get("Authorization") != "Bearer "+testSecret {
			t.Errorf("upstream Authorization = %q", got.Header.Get("Authorization"))
		}
		if got.URL.Path != "/v1/messages" || got.URL.RawQuery != "beta=1" || got.Method != "POST" {
			t.Errorf("upstream saw %s %s?%s", got.Method, got.URL.Path, got.URL.RawQuery)
		}
		if got.Header.Get("X-Api-Key") != "" {
			t.Error("agent token forwarded upstream")
		}
		if strings.Contains(string(body), testSecret) {
			t.Error("secret reached the agent through the gateway")
		}

		status := func(url string, hdr map[string]string) int {
			req, _ := http.NewRequest("GET", url, nil)
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		// A host with no bound secret is refused: the gateway is not an open relay.
		if s := status(e.kvault.URL+"/gw/unbound.example.com/x", map[string]string{"Authorization": "Bearer " + tok}); s != 403 {
			t.Errorf("unbound gateway host: status %d", s)
		}
		if s := status(e.kvault.URL+"/gw/"+e.host+"/x", nil); s != 401 {
			t.Errorf("gateway without token: status %d", s)
		}
		// Userinfo tricks must not redirect the request to another host.
		if s := status(e.kvault.URL+"/gw/"+e.host+"@evil.example.net/x", map[string]string{"Authorization": "Bearer " + tok}); s == 200 {
			t.Errorf("userinfo in gateway host accepted")
		}
		e.noUpstreamCall(t, "a refused gateway request")
	})
}

func TestRulesEndToEnd(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header = "Authorization"
		for _, s := range []string{"GET /repos/* allow", "DELETE * deny"} {
			r, _ := parseRule(s)
			api.Rules = append(api.Rules, r)
		}
		mustSet(t, e.store, api)
		tok := mustAgent(t, e.store, "bot", "", "api")

		if status, _, _ := e.do(t, tok, "GET", "/repos/a/b", nil); status != 200 {
			t.Errorf("allowed request: status %d", status)
		}
		<-e.seen
		for _, c := range []struct{ method, path string }{
			{"DELETE", "/repos/a/b"},       // explicit deny
			{"GET", "/user"},               // matches no rule
			{"POST", "/repos/a/b"},         // method not listed
			{"GET", "/repos/a/%2e%2e/b"},   // encoded dot segment
			{"GET", "/repos/..%2Fadmin"},   // encoded slash
			{"GET", "/repos//admin/users"}, // doubled slash
		} {
			if status, _, _ := e.do(t, tok, c.method, c.path, nil); status != 403 {
				t.Errorf("%s %s: status %d, want 403", c.method, c.path, status)
			}
		}
		e.noUpstreamCall(t, "a request blocked by rules")
	})
}

func TestApproval(t *testing.T) {
	e := setupProxy(t, envOpts{approval: 300 * time.Millisecond})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	for _, s := range []string{"GET * allow", "POST /transfer approve"} {
		r, _ := parseRule(s)
		api.Rules = append(api.Rules, r)
	}
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")

	// The operator decides through the admin socket, as the CLI does.
	sockDir, _ := os.MkdirTemp("", "kv")
	defer os.RemoveAll(sockDir)
	sock := filepath.Join(sockDir, "a.sock")
	ln, err := listenUnix(sock, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	as := &http.Server{Handler: adminHandler(e.core.Approvals, e.store)}
	go as.Serve(ln)
	defer as.Close()
	admin := unixClient(sock)

	decide := func(action string) {
		for i := 0; i < 100; i++ {
			resp, err := admin.Get("http://admin/approvals")
			if err != nil {
				t.Error(err)
				return
			}
			var list []Pending
			json.NewDecoder(resp.Body).Decode(&list)
			resp.Body.Close()
			if len(list) == 1 {
				if list[0].Agent != "bot" || list[0].Method != "POST" || list[0].Path != "/transfer" {
					t.Errorf("pending = %+v", list[0])
				}
				r, _ := admin.Post("http://admin/decide?action="+action+"&id="+list[0].ID, "", nil)
				r.Body.Close()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Error("request never showed up as pending")
	}

	go decide("approve")
	if status, _, _ := e.do(t, tok, "POST", "/transfer", nil); status != 200 {
		t.Errorf("approved request: status %d", status)
	}
	<-e.seen

	go decide("deny")
	if status, body, _ := e.do(t, tok, "POST", "/transfer", nil); status != 403 || !strings.Contains(body, "denied") {
		t.Errorf("denied request: status %d %q", status, body)
	}
	// Nobody answers: the request must fail closed.
	if status, body, _ := e.do(t, tok, "POST", "/transfer", nil); status != 403 || !strings.Contains(body, "timeout") {
		t.Errorf("unanswered request: status %d %q", status, body)
	}
	e.noUpstreamCall(t, "an unapproved request")
	if !strings.Contains(e.audit.String(), `"approval":"approved by local-operator"`) || !strings.Contains(e.audit.String(), `"approval":"timeout"`) {
		t.Error("approval outcome missing from the audit log")
	}
}

func TestRateLimit(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header = "Authorization"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "2/m", "api")
	other := mustAgent(t, e.store, "other", "", "api")
	for i, want := range []int{200, 200, 429, 429} {
		if status, _, _ := e.do(t, tok, "GET", "/", nil); status != want {
			t.Errorf("request %d: status %d, want %d", i+1, status, want)
		}
	}
	if status, _, _ := e.do(t, other, "GET", "/", nil); status != 200 {
		t.Errorf("one agent's limit affected another: status %d", status)
	}
}

func TestOAuthSecret(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec, _ := json.Marshal(credSpec{
		TokenURL: "https://" + e.host + "/oauth/token", ClientID: "cid",
		ClientSecret: "oauth-client-secret", RefreshToken: "refresh-token-original",
	})
	mustSet(t, e.store, SecretSpec{Name: "google", Kind: "oauth", Value: spec, Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "bot", "", "google")

	for i := 0; i < 3; i++ {
		status, body, _ := e.do(t, tok, "GET", "/calendar", nil)
		if status != 200 {
			t.Fatalf("status %d: %s", status, body)
		}
		if got := <-e.seen; got.Header.Get("Authorization") != "Bearer access-token-number-1" {
			t.Errorf("upstream Authorization = %q", got.Header.Get("Authorization"))
		}
		if strings.Contains(body, "access-token-number") {
			t.Errorf("access token reached the agent: %q", body)
		}
	}
	e.state.mu.Lock()
	calls, sent := e.state.tokenCalls, e.state.lastRefresh
	e.state.mu.Unlock()
	if calls != 1 {
		t.Errorf("token endpoint called %d times, want 1 (cached)", calls)
	}
	if sent != "refresh-token-original" {
		t.Errorf("refresh token sent = %q", sent)
	}
	// The rotated refresh token must be persisted, still encrypted.
	plain, err := e.store.Reveal(e.store.ListSecrets()[0])
	if err != nil || !strings.Contains(string(plain), "refresh-token-rotated-1") {
		t.Errorf("rotated refresh token not stored: %v", err)
	}
	raw, _ := os.ReadFile(e.store.path)
	if bytes.Contains(raw, []byte("refresh-token")) || bytes.Contains(raw, []byte("oauth-client-secret")) {
		t.Error("OAuth material found in plaintext on disk")
	}
}

func TestDynamicSecret(t *testing.T) {
	e := setupProxy(t, envOpts{})
	spec, _ := json.Marshal(credSpec{
		Mint:       &httpSpec{URL: "https://" + e.host + "/mint", Headers: map[string]string{"Authorization": "Bearer bootstrap-credential-xyz"}},
		TokenField: "data.token",
		Revoke:     &httpSpec{Method: "POST", URL: "https://" + e.host + "/revoke", Headers: map[string]string{"X-Revoke": "{token}"}},
	})
	mustSet(t, e.store, SecretSpec{Name: "db", Kind: "dynamic", Value: spec, Hosts: []string{e.host}})
	a := mustAgent(t, e.store, "a", "", "db")
	b := mustAgent(t, e.store, "b", "", "db")

	seenBy := map[string]string{}
	for _, c := range []struct{ name, tok string }{{"a", a}, {"b", b}, {"a", a}} {
		status, body, _ := e.do(t, c.tok, "GET", "/query", nil)
		if status != 200 {
			t.Fatalf("status %d: %s", status, body)
		}
		got := (<-e.seen).Header.Get("Authorization")
		if prev, ok := seenBy[c.name]; ok && prev != got {
			t.Errorf("agent %s got a second credential within its lease", c.name)
		}
		seenBy[c.name] = got
		if strings.Contains(body, "dynamic-credential") || strings.Contains(body, "bootstrap") {
			t.Errorf("credential reached the agent: %q", body)
		}
	}
	if seenBy["a"] == seenBy["b"] || !strings.HasPrefix(seenBy["a"], "Bearer dynamic-credential-") {
		t.Errorf("agents must get separate credentials: %v", seenBy)
	}
	// Shutting down revokes what was handed out.
	e.core.Minter.sweep(true)
	e.state.mu.Lock()
	revoked := strings.Join(e.state.revoked, ",")
	e.state.mu.Unlock()
	for _, v := range seenBy {
		if !strings.Contains(revoked, strings.TrimPrefix(v, "Bearer ")) {
			t.Errorf("%s was not revoked (revoked: %s)", v, revoked)
		}
	}
}
