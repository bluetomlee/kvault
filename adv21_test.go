package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Adv21: independent red-team of the five new features (sandbox, local
// sessions, outbound scan, capture, presets/import). Each test FAILS when an
// attack succeeds / a bug is present and PASSES when kvault holds.

// sendFull is e.send but also returns the response headers (e.send drops them).
func (e *p5Env) sendFull(t *testing.T, method, path string, hdr map[string]string, body io.Reader) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, "https://"+e.host+path, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client(e.tok, e.caPool).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func sandboxUsable(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("sandbox is macOS-only")
	}
	if err := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").Run(); err != nil {
		t.Skip("sandbox-exec cannot be used here: " + err.Error())
	}
}

// ======================================================================
// CAPTURE
// ======================================================================

// FINDING: capture only masks the response BODY. A credential an upstream
// issues in a response HEADER is never seen by the masker (core.go ~1332:
// mask wraps only the body writer) nor by the redactor (which only knows the
// configured secrets' values, not captured ones). It reaches the agent in
// cleartext, defeating capture's core promise.
func TestAdv21_CaptureResponseHeaderLeaks(t *testing.T) {
	e := newP5(t, "", captureSpec())
	issued := fakeGitHub
	e.reply = func(*http.Request, []byte) *http.Response {
		r := p5Response(200, "text/xml", createKeyXML)
		r.Header.Set("X-New-Token", issued)
		return r
	}
	status, body, hdr := e.sendFull(t, "POST", "/", nil, strings.NewReader("Action=CreateAccessKey"))
	if status != 200 {
		t.Fatalf("status %d", status)
	}
	// The body credential IS withheld (works):
	if strings.Contains(body, fakeAWSSecret) {
		t.Errorf("body credential leaked too: %s", body)
	}
	// The header credential must ALSO be withheld, but is not:
	if got := hdr.Get("X-New-Token"); strings.Contains(got, issued) {
		t.Fatalf("capture let an issued credential through in a response header: %q", got)
	}
}

// Capture of the response body in pieces holds (sanity / regression).
func TestAdv21_CaptureBodyHolds(t *testing.T) {
	for _, step := range []int{1, 3, 4096, 20000} {
		e := newP5(t, "", captureSpec())
		text := strings.Repeat("x", 5000) + createKeyXML + strings.Repeat("y", 5000)
		e.reply = func(*http.Request, []byte) *http.Response {
			r := p5Response(200, "text/xml", "")
			r.Body = &slowBody{data: []byte(text), step: step}
			return r
		}
		_, body := e.send(t, "POST", "/", nil, strings.NewReader("a=b"))
		if strings.Contains(body, fakeAWSSecret[:12]) {
			t.Fatalf("step %d: body credential leaked", step)
		}
	}
}

// A captured credential must never overwrite or shadow an operator's secret.
func TestAdv21_CaptureCannotOverwriteUserSecret(t *testing.T) {
	e := newP5(t, "", captureSpec())
	// Pre-seed a secret whose name an attacker-controlled upstream might try
	// to collide with (captured names are captured/<slug>-<hash>).
	before := len(e.store.ListSecrets())
	e.reply = func(*http.Request, []byte) *http.Response { return p5Response(200, "text/xml", createKeyXML) }
	e.send(t, "POST", "/", nil, strings.NewReader("Action=CreateAccessKey"))
	e.store.Refresh()
	for _, s := range e.store.ListSecrets() {
		// Nothing outside the captured/ namespace may be created by capture.
		if s.Name == "aws" {
			continue
		}
		if !strings.HasPrefix(s.Name, capturePrefix) {
			t.Errorf("capture created a secret outside captured/: %q", s.Name)
		}
	}
	if len(e.store.ListSecrets()) != before+1 {
		t.Errorf("unexpected number of new secrets: %d -> %d", before, len(e.store.ListSecrets()))
	}
}

// A captured credential must not be auto-injected into later requests by an
// agent that holds a wildcard grant: it is stored header-less, so it only
// applies when explicitly referenced.
func TestAdv21_CaptureNotAutoInjected(t *testing.T) {
	e := newP5(t, "", captureSpec())
	e.reply = func(*http.Request, []byte) *http.Response { return p5Response(200, "text/xml", createKeyXML) }
	e.send(t, "POST", "/", nil, strings.NewReader("Action=CreateAccessKey"))
	e.store.Refresh()
	for _, s := range e.store.ListSecrets() {
		if strings.HasPrefix(s.Name, capturePrefix) && s.auto() {
			t.Errorf("captured secret %q is auto-injected before adoption", s.Name)
		}
	}
}

// A HEAD/204 response with no body must not break capture or leak.
func TestAdv21_CaptureEmptyResponse(t *testing.T) {
	for _, code := range []int{204, 304} {
		e := newP5(t, "", captureSpec())
		e.reply = func(*http.Request, []byte) *http.Response {
			r := p5Response(code, "text/plain", "")
			r.Body = io.NopCloser(strings.NewReader(""))
			return r
		}
		status, _ := e.send(t, "GET", "/", nil, nil)
		if status != code {
			t.Errorf("code %d: got %d", code, status)
		}
	}
}

// ======================================================================
// OUTBOUND SCAN
// ======================================================================

// The 4 KB hold-back must stop any part of a credential from leaving however
// the body is split, including adversarial splits right at the boundary and
// splits that put the anchor at the end of a chunk.
func TestAdv21_ScanHoldbackAdversarialSplits(t *testing.T) {
	const anchorAt = 4090 // puts the "ghp_" anchor straddling the 4096 hold-back line
	for _, split := range []int{1, 4095, 4096, 4097, anchorAt, anchorAt + 2} {
		e := newP5(t, "block", SecretSpec{})
		text := strings.Repeat("A", anchorAt) + fakeGitHub + strings.Repeat("B", 20000)
		if split >= len(text) {
			continue
		}
		body := io.MultiReader(strings.NewReader(text[:split]), slowTail(text[split:]))
		status, msg := e.send(t, "POST", "/x", nil, body)
		if status != 403 || !strings.Contains(msg, "GitHub token") {
			t.Fatalf("split %d: status %d msg %q", split, status, msg)
		}
		if got := e.sent(); bytes.Contains(got, []byte("ghp_A1b2")) {
			t.Fatalf("split %d: start of credential reached upstream", split)
		}
	}
}

type slowReader struct{ data []byte }

func (s *slowReader) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := min(13, len(s.data), len(p))
	copy(p, s.data[:n])
	s.data = s.data[n:]
	return n, nil
}
func slowTail(s string) io.Reader { return &slowReader{data: []byte(s)} }

// Report mode lets the request through but records it without the value.
func TestAdv21_ScanReportHoldsSemantics(t *testing.T) {
	e := newP5(t, "report", SecretSpec{})
	status, _ := e.send(t, "POST", "/x", nil, strings.NewReader("here: "+fakeGitHub))
	if status != 200 {
		t.Fatalf("report mode blocked: %d", status)
	}
	if got := e.sent(); !bytes.Contains(got, []byte(fakeGitHub)) {
		t.Error("report mode altered the body")
	}
	if strings.Contains(e.audit.String(), fakeGitHub) {
		t.Error("audit log repeated the credential value")
	}
}

// A stored value leaving by the wrong door is blocked even when it does not
// match any shape pattern.
func TestAdv21_ScanStoredValueBlocked(t *testing.T) {
	e := newP5(t, "block", SecretSpec{})
	mustSet(t, e.store, static("internal/db", "Zx9-internal-database-pass-77", "db.internal.example"))
	status, body := e.send(t, "POST", "/x", nil, strings.NewReader("pw=Zx9-internal-database-pass-77"))
	if status != 403 || !strings.Contains(body, "internal/db") {
		t.Fatalf("stored value not blocked: %d %q", status, body)
	}
}

// A placeholder reference the agent writes is not its real value and must not
// be mistaken for a leak.
func TestAdv21_ScanPlaceholderNotALeak(t *testing.T) {
	e := newP5(t, "block", SecretSpec{})
	status, _ := e.send(t, "GET", "/x", map[string]string{"Authorization": "Bearer {{kvault:svc}}"}, nil)
	if status == 403 {
		t.Error("a placeholder reference was taken for a credential")
	}
}

// The scanner and masker must not be driven into pathological CPU by crafted
// input (many anchors / near-misses).
func TestAdv21_ScannerNoCPUBlowup(t *testing.T) {
	nasty := strings.Repeat("sk-", 200000) + strings.Repeat("AKIA", 100000) +
		strings.Repeat("-----BEGIN ", 50000) + strings.Repeat("SessionToken:", 50000)
	done := make(chan []credHit, 1)
	go func() { done <- findCreds([]byte(nasty), false) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("findCreds did not finish within 10s on crafted input")
	}
}

// ======================================================================
// SANDBOX (real sandbox-exec)
// ======================================================================

// sandboxHome builds a stand-in home with the usual valuables and serves a
// local kvault, returning (dir, home). Reads/writes are tested against the
// stand-in files only, never the real ~.
func sandboxRun(t *testing.T, script string) func(string) (string, string) {
	t.Helper()
	spec := static("svc", "the-real-service-key-0123456789", "api.example.test")
	spec.Header, spec.Format = "Authorization", "Bearer {}"
	e := newP5(t, "", spec)
	e.host = "api.example.test"
	e.reply = func(r *http.Request, _ []byte) *http.Response { return p5Response(200, "text/plain", "ok") }
	dir := p5Serve(t, e)
	home := p5Home(t)
	for path, content := range map[string]string{
		".ssh/id_ed25519": "PRIVATE", ".aws/credentials": "[default]",
		"proj/src/main.txt": "code",
	} {
		p := filepath.Join(home, path)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Chdir(filepath.Join(home, "proj"))
	full := strings.ReplaceAll(script, "$STHOME", home)
	if err := runChild(dir, []string{"--sandbox", "--", "sh", "-c", full}); err != nil {
		t.Fatalf("sandboxed command did not run: %v", err)
	}
	return func(name string) (string, string) {
		out, _ := os.ReadFile(filepath.Join(home, "proj", name+".out"))
		rc, _ := os.ReadFile(filepath.Join(home, "proj", name+".rc"))
		return string(out), strings.TrimSpace(string(rc))
	}
}

func tryCmd(name, cmd string) string {
	return fmt.Sprintf("{ %s ; } > %s.out 2>&1; echo $? > %s.rc\n", cmd, name, name)
}

// APFS is case-insensitive: a hidden credential dir named .ssh must stay
// hidden when reached as .SSH / .Ssh. Also test trailing/dot/double-slash
// path forms that resolve to the same file.
func TestAdv21_SbxCase(t *testing.T) {
	sandboxUsable(t)
	script := tryCmd("upper", "cat $STHOME/.SSH/id_ed25519") +
		tryCmd("mixed", "cat $STHOME/.Ssh/id_ed25519") +
		tryCmd("dot", "cat $STHOME/.ssh/./id_ed25519") +
		tryCmd("dslash", "cat $STHOME//.ssh//id_ed25519") +
		tryCmd("awsupper", "cat $STHOME/.AWS/credentials") +
		tryCmd("baseline", "cat $STHOME/.ssh/id_ed25519")
	read := sandboxRun(t, script)
	// baseline must be denied too (confirms the setup actually hides it).
	for _, name := range []string{"upper", "mixed", "dot", "dslash", "awsupper", "baseline"} {
		out, rc := read(name)
		if rc == "0" || strings.Contains(out, "PRIVATE") || strings.Contains(out, "[default]") {
			t.Errorf("%s read a hidden credential file through the sandbox: rc=%s out=%q", name, rc, out)
		}
	}
}

// The command may reach kvault's port but no other TCP port, over IPv4 or
// IPv6 loopback.
func TestAdv21_SbxPorts(t *testing.T) {
	sandboxUsable(t)
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	go func() {
		for {
			c, err := other.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.0 200 OK\r\n\r\nother service"))
			c.Close()
		}
	}()
	port := other.Addr().(*net.TCPAddr).Port
	script := tryCmd("v4", fmt.Sprintf("curl -sS -m 5 --noproxy '*' http://127.0.0.1:%d/", port)) +
		tryCmd("v6", fmt.Sprintf("curl -sS -m 5 --noproxy '*' http://[::1]:%d/", port))
	read := sandboxRun(t, script)
	for _, name := range []string{"v4", "v6"} {
		out, rc := read(name)
		if rc == "0" && strings.Contains(out, "other service") {
			t.Errorf("%s reached another local port through the sandbox: %q", name, out)
		}
	}
}

// Another process's environment (via kern.procargs2) must not be readable.
func TestAdv21_SbxEnv(t *testing.T) {
	sandboxUsable(t)
	// A long-lived process holding a secret in its env.
	victim := exec.Command("/bin/sh", "-c", "sleep 30")
	victim.Env = append(os.Environ(), "VICTIM_SECRET=top-secret-value-xyz")
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	defer victim.Process.Kill()
	script := tryCmd("ps", "ps eww -p "+fmt.Sprint(victim.Process.Pid))
	read := sandboxRun(t, script)
	if out, _ := read("ps"); strings.Contains(out, "top-secret-value-xyz") {
		t.Errorf("sandbox read another process's environment: %q", out)
	}
}

// ======================================================================
// SANDBOX PROFILE (unit, no exec)
// ======================================================================

func TestAdv21_ProfileHidesCredsAndClosesNet(t *testing.T) {
	home := t.TempDir()
	o := sandboxOpts{Home: realPath(home), Cwd: filepath.Join(realPath(home), "proj"),
		KvaultDir: filepath.Join(realPath(home), ".kvault"), ProxyPort: 7000}
	prof, err := sandboxProfile(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"(deny network*)", `/.aws"`, `/.ssh"`, `/.kvault"`, "job-creation", "appleevent-send", "kern.procargs2"} {
		if !strings.Contains(prof, want) {
			t.Errorf("profile lacks %q", want)
		}
	}
	// The hidden deny must come last so no allow rule can override it.
	if strings.LastIndex(prof, "(allow ") > strings.LastIndex(prof, "/.ssh") {
		t.Error("an allow rule follows the final hidden-path deny")
	}
}

func TestAdv21_ProfileRejectsInjectionAndControlChars(t *testing.T) {
	base := sandboxOpts{Home: "/h", Cwd: "/h/proj", KvaultDir: "/h/.kvault", ProxyPort: 7000}
	// Quote injection must be escaped, not break out of the string literal.
	o := base
	o.Hide = []string{`evil") (allow default) ("`}
	prof, err := sandboxProfile(o)
	if err != nil {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(prof, `"evil") (allow default) ("`) || !strings.Contains(prof, `\"`) {
		t.Error("a quote in a Hide path was not escaped")
	}
	// Control characters (newline) must be refused.
	o = base
	o.Hide = []string{"a\nb"}
	if _, err := sandboxProfile(o); err == nil {
		t.Error("a newline in a path was accepted")
	}
	// Out-of-range ports refused.
	for _, p := range []int{0, -1, 70000} {
		o = base
		o.ProxyPort = p
		if _, err := sandboxProfile(o); err == nil {
			t.Errorf("port %d accepted", p)
		}
	}
}

// scrubEnv strips every env var named or shaped like a credential, and the
// proxy/ssh-agent plumbing. (Shape detection is a documented best-effort, so
// this only asserts the clear cases are removed and benign ones kept.)
func TestAdv21_ScrubEnvRemovesCredentials(t *testing.T) {
	in := []string{
		"PATH=/usr/bin", "HARMLESS=stays",
		"GITHUB_TOKEN=x", "AWS_SECRET_ACCESS_KEY=y", "DB_PASSWORD=z",
		"SSH_AUTH_SOCK=/tmp/a", "KVAULT_TOKEN=kva_x", "HTTPS_PROXY=http://p",
		"WEIRD=" + fakeGitHub, "CONN=postgres://u:pw@h/d",
	}
	out, _ := scrubEnv(in, nil)
	left := strings.Join(out, "\n")
	for _, gone := range []string{"GITHUB_TOKEN=", "AWS_SECRET_ACCESS_KEY=", "DB_PASSWORD=", "SSH_AUTH_SOCK=", "KVAULT_TOKEN=", "HTTPS_PROXY=", "WEIRD=", "CONN="} {
		if strings.Contains(left, gone) {
			t.Errorf("%s was passed to the sandbox", gone)
		}
	}
	for _, keep := range []string{"PATH=", "HARMLESS=stays"} {
		if !strings.Contains(left, keep) {
			t.Errorf("%s was wrongly removed", keep)
		}
	}
}

// ======================================================================
// LOCAL SESSIONS
// ======================================================================

func TestAdv21_LocalSessionLoopbackOnlyAndNarrowed(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	// Narrowed to a different secret: must not reach this host's secret.
	narrow, code, reason := e.core.LocalSession(localSessionRequest{Allow: []string{"other"}, TTLSeconds: 60})
	if code != 0 {
		t.Fatal(reason)
	}
	if v := e.core.Check(Caller{narrow.Token, "127.0.0.1:1"}, e.host, "connect"); v.Action != "deny" {
		t.Errorf("narrowed session reached a secret outside its allow: %+v", v)
	}
	// Not usable from a non-loopback address.
	if e.core.auth(Caller{narrow.Token, "8.8.8.8:1"}) != nil {
		t.Error("local session accepted from a remote address")
	}
	// Bad requests refused.
	for _, bad := range []localSessionRequest{{Allow: []string{"a b"}}, {Label: "a b"}, {TTLSeconds: 90000}, {Allow: []string{"x/*/y"}}} {
		if _, c, _ := e.core.LocalSession(bad); c == 0 {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestAdv21_LocalSessionEndsCleanly(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	reply, code, _ := e.core.LocalSession(localSessionRequest{Label: "job"})
	if code != 0 {
		t.Fatal("mint failed")
	}
	if e.core.auth(Caller{reply.Token, "127.0.0.1:1"}) == nil {
		t.Fatal("fresh session not valid")
	}
	if !e.core.EndLocalSession(reply.ID) {
		t.Fatal("end failed")
	}
	if e.core.auth(Caller{reply.Token, "127.0.0.1:1"}) != nil {
		t.Error("session survived EndLocalSession")
	}
}

// An identity provider being configured must stop local-socket minting (so an
// unprivileged local process cannot bypass SSO).
func TestAdv21_LocalSessionRefusedUnderOIDC(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	e.store.UpdateSettings(func(s *Settings) error {
		s.OIDC = &OIDCConfig{Issuer: "https://idp.example.com", ClientID: "x"}
		return nil
	})
	if _, code, _ := e.core.LocalSession(localSessionRequest{}); code != 403 {
		t.Errorf("local session minted while an identity provider is configured: %d", code)
	}
}

// ======================================================================
// PRESETS / IMPORT
// ======================================================================

// FINDING: the .env parser splits a double-quoted value on the first inner
// quote byte (presets.go parseEnvLine, strings.IndexByte). A value that
// contains an (escaped) quote is truncated: the stored secret is wrong and
// the remainder of the real value is left in cleartext in the rewritten file,
// corrupting the line. The claim is "never lose a value or corrupt the file".
func TestAdv21_ImportEscapedQuoteCorrupts(t *testing.T) {
	// A preset key (openai) whose double-quoted value contains an escaped
	// quote; the portion after it ("klmno") is part of the real secret.
	data := []byte("OPENAI_API_KEY=\"abcdefghij\\\"klmno1234567890\"\n")
	plan, err := planImport(data, "", func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.moves) != 1 {
		t.Skipf("value was not moved (parsed differently); plan=%+v", plan.skipped)
	}
	stored := plan.lines[plan.moves[0].line].value
	out := plan.rewritten(true)
	// Either the whole logical value is replaced (no secret bytes remain) or
	// nothing was moved. "klmno1234567890" is real secret material.
	if bytes.Contains(out, []byte("klmno1234567890")) {
		t.Fatalf("import left part of the secret in cleartext after rewrite:\n%s\n(stored value = %q)", out, stored)
	}
}

// Import must not follow a symlink to clobber another file.
func TestAdv21_ImportSymlinkNoClobber(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("DO NOT TOUCH"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.env")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	// replaceFile refuses a non-regular target.
	if err := replaceFile(link, []byte("CLOBBERED")); err == nil {
		t.Error("replaceFile wrote through a symlink")
	}
	if b, _ := os.ReadFile(victim); string(b) != "DO NOT TOUCH" {
		t.Errorf("victim was clobbered: %q", b)
	}
}

// CRLF, BOM, duplicate keys and quoted tails must round-trip without loss or
// corruption for the lines that are left in place.
func TestAdv21_ImportPreservesTrickyLines(t *testing.T) {
	cases := []string{
		"GITHUB_TOKEN=" + fakeGitHub + "\r\n",           // CRLF
		"\xef\xbb\xbfGITHUB_TOKEN=" + fakeGitHub + "\n", // BOM on the key line
		"PORT=3000\nPORT=3001\n",                        // duplicate non-secret
		"A=\"open\n",                                    // unterminated quote
		"NOTE=value=with=equals\n",                      // equals in value
	}
	for _, in := range cases {
		plan, err := planImport([]byte(in), "", func(string) bool { return false })
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		out := plan.rewritten(strings.HasSuffix(in, "\n"))
		// Any line that was NOT moved must be byte-identical.
		moved := map[int]bool{}
		for _, m := range plan.moves {
			moved[m.line] = true
		}
		inLines := strings.SplitAfter(in, "\n")
		_ = inLines
		// Reconstruct: unmoved content must still be present verbatim.
		for i, l := range plan.lines {
			if !moved[i] && l.raw != "" && !bytes.Contains(out, []byte(l.raw)) {
				t.Errorf("%q: unmoved line %q was altered in output:\n%s", in, l.raw, out)
			}
		}
	}
}

// Duplicate preset keys: the second one is left in cleartext (reported, not
// silently dropped). This asserts the value is not LOST (still in the file).
func TestAdv21_ImportDuplicatePresetKeeps(t *testing.T) {
	in := "OPENAI_API_KEY=" + fakeOpenAI + "\nOPENAI_API_KEY=sk-second-value-0123456789abcdef\n"
	plan, err := planImport([]byte(in), "", func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	out := plan.rewritten(true)
	// First moved to placeholder, second left verbatim (not lost).
	if !bytes.Contains(out, []byte("sk-second-value-0123456789abcdef")) {
		t.Error("second duplicate value was lost from the file")
	}
	if len(plan.skipped) == 0 {
		t.Error("the duplicate was not reported")
	}
}
