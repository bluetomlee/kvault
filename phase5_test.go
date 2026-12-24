package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Made-up values in the shapes of real credentials. None of them is one.
const (
	fakeGitHub    = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	fakeOpenAI    = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2"
	fakeAnthropic = "sk-ant-api03-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4"
	fakeAWSSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	fakeAWSKeyID  = "AKIAIOSFODNN7EXAMPLE"
	// Written in two pieces so that no scanner takes this file for a leak.
	fakeGitLab = "glpat-" + "A1b2C3d4E5f6G7h8I9j0"
)

type p5RT func(*http.Request) (*http.Response, error)

func (f p5RT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func p5Response(status int, ctype, body string) *http.Response {
	return &http.Response{StatusCode: status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {ctype}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}
}

// p5Env is a kvault whose upstream is a function: it records what kvault
// sent and answers with whatever the test wants.
type p5Env struct {
	*proxyEnv
	mu     sync.Mutex
	bodies [][]byte
	reply  func(r *http.Request, body []byte) *http.Response
	tok    string
}

func newP5(t *testing.T, scan string, spec SecretSpec) *p5Env {
	t.Helper()
	e := &p5Env{proxyEnv: setupProxy(t, envOpts{})}
	if spec.Name == "" {
		spec = static("svc", "the-real-service-key-0123456789", e.host)
		spec.Header, spec.Format = "Authorization", "Bearer {}"
	}
	if len(spec.Hosts) == 0 {
		spec.Hosts = []string{e.host}
	}
	mustSet(t, e.store, spec)
	e.tok = mustAgent(t, e.store, "bot", "", "*")
	if scan != "" {
		if err := e.store.UpdateSettings(func(s *Settings) error { s.Scan = scan; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	e.core.Transport = p5RT(func(r *http.Request) (*http.Response, error) {
		var body []byte
		var err error
		if r.Body != nil {
			body, err = io.ReadAll(r.Body)
		}
		e.mu.Lock()
		e.bodies = append(e.bodies, body)
		e.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if e.reply != nil {
			return e.reply(r, body), nil
		}
		return p5Response(200, "text/plain", "ok"), nil
	})
	return e
}

func (e *p5Env) sent() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return bytes.Join(e.bodies, nil)
}

func (e *p5Env) send(t *testing.T, method, path string, hdr map[string]string, body io.Reader) (int, string) {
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
	return resp.StatusCode, string(b)
}

// ---------- finding credentials by shape ----------

func TestPhase5_FindsCredentialShapes(t *testing.T) {
	yes := map[string]string{
		"GitHub token":          "token: " + fakeGitHub,
		"API key (sk-...)":      `{"key":"` + fakeOpenAI + `"}`,
		"Anthropic API key":     "x-api-key=" + fakeAnthropic,
		"AWS secret access key": "aws_secret_access_key = " + fakeAWSSecret,
		"private key":           "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk",
		"Slack token":           "xoxb-" + "1234567890-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
		"Stripe live key":       "sk_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
		"Google API key":        "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
		"kvault token":          "Bearer kva_" + strings.Repeat("aB3", 14) + "x",
		"GitLab token":          fakeGitLab,
		"AWS session token":     "<SessionToken>" + strings.Repeat("AbC1+/", 30) + "</SessionToken>",
	}
	for kind, text := range yes {
		if got := scanText(text); got != kind {
			t.Errorf("%q: found %q, want %q", text[:20], got, kind)
		}
	}
	no := []string{
		"", "hello world", "the task-force-on-something-long-and-hyphenated-with-many-words-in-it met",
		"sk-kvault-placeholder", "ghp_kvault_placeholder", "sk-ant-kvault-placeholder",
		"ask-" + strings.Repeat("a", 60), "risk-" + strings.Repeat("abcdefgh", 8),
		"https://example.com/desk-" + strings.Repeat("0", 50),
		"550e8400-e29b-41d4-a716-446655440000", "-----BEGIN CERTIFICATE-----", "-----BEGIN PUBLIC KEY-----",
		"sk-" + strings.Repeat("a", 60), // no digits, one case: a word, not a key
		"{{kvault:github}}", "Bearer {{kvault:svc}}", "AKIAIOSFODNN7EXAMPLE",
		"secret_access_key: (not set)",
	}
	for _, p := range presets {
		no = append(no, p.Fake)
	}
	for _, text := range no {
		if got := scanText(text); got != "" {
			t.Errorf("%q was taken for a %s", text, got)
		}
	}
	// Several in one text come back in order and do not overlap.
	text := []byte("a " + fakeGitHub + " b " + fakeAnthropic + " c")
	hits := findCreds(text, false)
	if len(hits) != 2 || hits[0].kind != "GitHub token" || hits[1].kind != "Anthropic API key" || hits[0].end > hits[1].start {
		t.Fatalf("hits = %+v", hits)
	}
	if string(text[hits[0].start:hits[0].end]) != fakeGitHub {
		t.Errorf("first hit covers %q", text[hits[0].start:hits[0].end])
	}
}

// ---------- outbound ----------

func TestPhase5_OutboundCredentialIsRefused(t *testing.T) {
	cases := []struct {
		name string
		do   func(e *p5Env) (int, string)
		in   string
	}{
		{"header", func(e *p5Env) (int, string) {
			return e.send(t, "GET", "/x", map[string]string{"X-Note": "use " + fakeGitHub}, nil)
		}, "X-Note header"},
		{"query", func(e *p5Env) (int, string) { return e.send(t, "GET", "/x?k="+fakeGitHub, nil, nil) }, "URL"},
		{"small body", func(e *p5Env) (int, string) {
			return e.send(t, "POST", "/x", nil, strings.NewReader(`{"prompt":"my key is `+fakeAnthropic+`"}`))
		}, "body"},
		{"pem in body", func(e *p5Env) (int, string) {
			return e.send(t, "POST", "/x", nil, strings.NewReader("-----BEGIN RSA PRIVATE KEY-----\nMIIE"))
		}, "body"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newP5(t, "block", SecretSpec{})
			status, body := c.do(e)
			if status != 403 || !strings.Contains(body, "blocked") || !strings.Contains(body, c.in) {
				t.Fatalf("status %d, body %q", status, body)
			}
			for _, secret := range []string{fakeGitHub, fakeAnthropic} {
				if strings.Contains(body, secret) || strings.Contains(e.audit.String(), secret) {
					t.Error("the credential itself is repeated in the refusal or the audit log")
				}
			}
			if got := e.sent(); bytes.Contains(got, []byte("ghp_A1b2")) || bytes.Contains(got, []byte("sk-ant-api03")) || bytes.Contains(got, []byte("PRIVATE KEY")) {
				t.Errorf("part of it reached the upstream: %q", got)
			}
		})
	}
}

// A large body is not buffered: it is passed on as it arrives, a window
// behind. Wherever in it the credential sits, and however the body is cut
// into pieces, none of the credential may get out.
func TestPhase5_OutboundCredentialInALargeBodyNeverLeaves(t *testing.T) {
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 12000) // ~324 KB
	for _, at := range []int{0, 1, 4095, 4096, 32767, 32768, 32769, 65535, 100000, len(filler) - 1, len(filler)} {
		for _, chunked := range []bool{false, true} {
			t.Run(fmt.Sprintf("at-%d-chunked-%v", at, chunked), func(t *testing.T) {
				e := newP5(t, "block", SecretSpec{})
				text := filler[:at] + " " + fakeGitHub + " " + filler[at:]
				var body io.Reader = strings.NewReader(text)
				if chunked {
					body = io.MultiReader(strings.NewReader(text[:at/2]), strings.NewReader(text[at/2:at+11]), strings.NewReader(text[at+11:]))
				}
				status, msg := e.send(t, "POST", "/x", nil, body)
				if status != 403 || !strings.Contains(msg, "GitHub token") {
					t.Fatalf("status %d, body %q", status, msg)
				}
				if got := e.sent(); bytes.Contains(got, []byte(fakeGitHub[:8])) {
					t.Fatalf("the start of the credential reached the upstream (%d bytes sent)", len(got))
				}
				if !strings.Contains(e.audit.String(), `"status":403`) {
					t.Error("no 403 in the audit log")
				}
			})
		}
	}
}

func TestPhase5_CleanBodiesArriveUnchanged(t *testing.T) {
	for _, scan := range []string{"", "block", "report"} {
		e := newP5(t, scan, SecretSpec{})
		for _, size := range []int{0, 1, 100, 4095, 4096, 4097, 70000, 400000, 3 << 20} {
			want := bytes.Repeat([]byte("0123456789abcdef"), size/16+1)[:size]
			var body io.Reader
			if size > 0 {
				body = bytes.NewReader(want)
			}
			status, _ := e.send(t, "POST", "/x", nil, body)
			if status != 200 {
				t.Fatalf("scan=%q size=%d: status %d", scan, size, status)
			}
			e.mu.Lock()
			got := e.bodies[len(e.bodies)-1]
			e.mu.Unlock()
			if !bytes.Equal(got, want) {
				t.Fatalf("scan=%q size=%d: upstream got %d bytes, different from what was sent", scan, size, len(got))
			}
		}
	}
}

func TestPhase5_ReportModeLetsThroughAndRecords(t *testing.T) {
	e := newP5(t, "report", SecretSpec{})
	if status, _ := e.send(t, "POST", "/x", nil, strings.NewReader("key "+fakeGitHub)); status != 200 {
		t.Fatalf("status %d", status)
	}
	big := strings.Repeat("x", 200000) + fakeGitHub
	if status, _ := e.send(t, "POST", "/x", nil, strings.NewReader(big)); status != 200 {
		t.Fatalf("large body: status %d", status)
	}
	log := e.audit.String()
	if strings.Count(log, `"decision":"report"`) != 2 || !strings.Contains(log, "GitHub token") {
		t.Errorf("audit log does not record both: %s", log)
	}
	if strings.Contains(log, fakeGitHub) {
		t.Error("the audit log repeats the credential")
	}
}

func TestPhase5_ScanOffChangesNothing(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	if status, _ := e.send(t, "POST", "/x", nil, strings.NewReader("key "+fakeGitHub)); status != 200 {
		t.Fatalf("status %d", status)
	}
}

// A value kvault itself keeps has no business in what an agent sends,
// whatever it looks like.
func TestPhase5_AStoredValueOnItsWayOutIsRefused(t *testing.T) {
	e := newP5(t, "block", SecretSpec{})
	other := static("internal/db", "Zx9-internal-database-pass-77", "db.internal.example")
	mustSet(t, e.store, other)
	status, body := e.send(t, "POST", "/x", nil, strings.NewReader("pass=Zx9-internal-database-pass-77"))
	if status != 403 || !strings.Contains(body, "internal/db") {
		t.Fatalf("status %d, body %q", status, body)
	}
	// And after the value is changed, the old one is no longer looked for
	// but the new one is.
	mustSet(t, e.store, static("internal/db", "Qw3-rotated-database-pass-88", "db.internal.example"))
	if status, _ := e.send(t, "POST", "/x", nil, strings.NewReader("pass=Qw3-rotated-database-pass-88")); status != 403 {
		t.Fatalf("rotated value: status %d", status)
	}
	if status, _ := e.send(t, "POST", "/x", nil, strings.NewReader("pass=Zx9-internal-database-pass-77")); status != 200 {
		t.Fatalf("old value: status %d", status)
	}
}

func TestPhase5_ScanWithSigningAndApproval(t *testing.T) {
	t.Run("sigv4", func(t *testing.T) {
		val, _ := json.Marshal(sigv4Spec{AccessKeyID: "AKIDREAL", SecretAccessKey: "real-aws-secret-key-000000000000", Region: "us-east-1", Service: "s3"})
		e := newP5(t, "block", SecretSpec{Name: "aws", Kind: "sigv4", Value: val})
		status, body := e.send(t, "PUT", "/bucket/key", nil, strings.NewReader(strings.Repeat("d", 90000)+fakeGitHub))
		if status != 403 || !strings.Contains(body, "GitHub token") {
			t.Fatalf("status %d, body %q", status, body)
		}
		if len(e.sent()) != 0 {
			t.Error("something reached the upstream")
		}
		if status, _ := e.send(t, "PUT", "/bucket/key", nil, strings.NewReader(strings.Repeat("d", 90000))); status != 200 {
			t.Fatalf("clean signed request: status %d", status)
		}
	})
	t.Run("approval", func(t *testing.T) {
		spec := static("pay", "the-real-payment-key-0123456789")
		spec.Header, spec.Format, spec.Tier = "Authorization", "Bearer {}", "high"
		e := newP5(t, "block", spec)
		status, body := e.send(t, "POST", "/pay", nil, strings.NewReader(`{"note":"`+fakeGitHub+`"}`))
		if status != 403 || !strings.Contains(body, "GitHub token") {
			t.Fatalf("status %d, body %q", status, body)
		}
		if len(e.core.Approvals.List()) != 0 {
			t.Error("a request carrying a credential was put up for approval")
		}
	})
}

func TestPhase5_GatewayTokenIsNotTakenForALeak(t *testing.T) {
	e := newP5(t, "block", SecretSpec{})
	req, _ := http.NewRequest("POST", e.kvault.URL+"/gw/"+e.host+"/v1/x", strings.NewReader(`{"a":1}`))
	req.Header.Set("x-api-key", e.tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// But the same token in the body is the agent handing its own pass on.
	req, _ = http.NewRequest("POST", e.kvault.URL+"/gw/"+e.host+"/v1/x", strings.NewReader(`{"t":"`+e.tok+`"}`))
	req.Header.Set("x-api-key", e.tok)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("token in body: status %d", resp.StatusCode)
	}
}

// ---------- credentials an upstream issues ----------

const createKeyXML = `<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><UserName>bob</UserName>` +
	`<AccessKeyId>` + fakeAWSKeyID + `</AccessKeyId><Status>Active</Status>` +
	`<SecretAccessKey>` + fakeAWSSecret + `</SecretAccessKey></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`

func captureSpec() SecretSpec {
	val, _ := json.Marshal(sigv4Spec{AccessKeyID: "AKIDREAL", SecretAccessKey: "real-aws-secret-key-000000000000", Region: "us-east-1", Service: "iam"})
	return SecretSpec{Name: "aws", Kind: "sigv4", Value: val, Capture: true}
}

func TestPhase5_IssuedCredentialIsWithheldAndKept(t *testing.T) {
	e := newP5(t, "", captureSpec())
	e.reply = func(*http.Request, []byte) *http.Response { return p5Response(200, "text/xml", createKeyXML) }
	status, body := e.send(t, "POST", "/", nil, strings.NewReader("Action=CreateAccessKey"))
	if status != 200 {
		t.Fatalf("status %d: %s", status, body)
	}
	if strings.Contains(body, fakeAWSSecret) || strings.Contains(body, fakeAWSSecret[:12]) {
		t.Fatalf("the agent was shown the new secret key: %s", body)
	}
	if !strings.Contains(body, "[kvault:captured/aws-secret-access-key-") || !strings.Contains(body, fakeAWSKeyID) {
		t.Fatalf("response not as expected: %s", body)
	}
	var kept *Secret
	for _, s := range e.store.ListSecrets() {
		if strings.HasPrefix(s.Name, capturePrefix) {
			kept = s
		}
	}
	if kept == nil {
		t.Fatal("nothing was kept")
	}
	plain, err := e.store.Reveal(kept)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := parseSigV4(plain)
	if err != nil || spec.AccessKeyID != fakeAWSKeyID || spec.SecretAccessKey != fakeAWSSecret || spec.Region != "us-east-1" || spec.Service != "iam" {
		t.Fatalf("kept value = %s (%v)", plain, err)
	}
	if kept.auto() {
		t.Error("a captured credential is used automatically before anyone adopted it")
	}
	if !strings.Contains(e.audit.String(), `"mode":"capture"`) || strings.Contains(e.audit.String(), fakeAWSSecret) {
		t.Error("audit log lacks the capture, or repeats the value")
	}
	// The same response again keeps nothing new.
	e.send(t, "POST", "/", nil, strings.NewReader("Action=CreateAccessKey"))
	n := 0
	for _, s := range e.store.ListSecrets() {
		if strings.HasPrefix(s.Name, capturePrefix) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d captured secrets after the same credential twice", n)
	}

	// Adopting it makes it a signing secret like any other.
	t.Setenv("KVAULT_HOME", filepath.Dir(e.store.path))
	if err := run([]string{"secret", "adopt", kept.Name, "--as", "aws-bob", "--kind", "sigv4", "--host", "s3.us-east-1.amazonaws.com", "--service", "s3"}); err != nil {
		t.Fatal(err)
	}
	e.store.Refresh()
	if e.store.HasSecret(kept.Name) || !e.store.HasSecret("aws-bob") {
		t.Fatal("adopt did not move the secret")
	}
}

type slowBody struct {
	data []byte
	step int
}

func (s *slowBody) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := min(s.step, len(s.data), len(p))
	copy(p, s.data[:n])
	s.data = s.data[n:]
	return n, nil
}
func (s *slowBody) Close() error { return nil }

// However the response is cut into pieces, and wherever in a long one the
// credential sits, the agent sees none of it.
func TestPhase5_IssuedCredentialInPieces(t *testing.T) {
	pad := strings.Repeat("<Member>filler</Member>", 3000) // ~69 KB, more than the window
	for _, step := range []int{1, 7, 41, 4096, 16384, 1 << 20} {
		for _, text := range []string{createKeyXML, pad + createKeyXML, createKeyXML + pad, pad + createKeyXML + pad,
			`{"token":"` + fakeGitHub + `"}`, pad + fakeGitHub, fakeGitHub + fakeGitHub, fakeGitHub + " " + fakeAnthropic} {
			if step == 1 && len(text) > 1000 {
				continue // a byte at a time through the whole stack is slow; 7 covers the long ones
			}
			e := newP5(t, "", captureSpec())
			e.reply = func(*http.Request, []byte) *http.Response {
				r := p5Response(200, "text/xml", "")
				r.Body = &slowBody{data: []byte(text), step: step}
				return r
			}
			status, body := e.send(t, "POST", "/", nil, strings.NewReader("a=b"))
			if status != 200 {
				t.Fatalf("step %d: status %d", step, status)
			}
			for _, secret := range []string{fakeAWSSecret, fakeGitHub, fakeAnthropic} {
				if strings.Contains(body, secret[:10]) {
					t.Fatalf("step %d, %d-byte response: the agent saw %q", step, len(text), secret[:10])
				}
			}
			want := strings.NewReplacer(fakeAWSSecret, "", fakeGitHub, "", fakeAnthropic, "").Replace(text)
			got := body
			for strings.Contains(got, "[kvault:captured/") {
				i := strings.Index(got, "[kvault:captured/")
				j := strings.Index(got[i:], "]")
				got = got[:i] + got[i+j+1:]
			}
			if got != want {
				t.Fatalf("step %d, %d-byte response: the rest of the response was changed (%d bytes, want %d)", step, len(text), len(got), len(want))
			}
		}
	}
}

func TestPhase5_CaptureIsBoundedAndOptIn(t *testing.T) {
	t.Run("limit", func(t *testing.T) {
		e := newP5(t, "", captureSpec())
		n := 0
		e.reply = func(*http.Request, []byte) *http.Response {
			n++
			return p5Response(200, "text/plain", fmt.Sprintf("ghp_%036d", n)+" ghp_"+fmt.Sprintf("%036d", 100000+n))
		}
		withheld := 0
		for i := 0; i < capturesPerHr; i++ {
			_, body := e.send(t, "GET", "/", nil, nil)
			if strings.Contains(body, "ghp_0") {
				t.Fatalf("request %d: a credential got through: %s", i, body)
			}
			withheld += strings.Count(body, withheldLabel)
		}
		kept := 0
		for _, s := range e.store.ListSecrets() {
			if strings.HasPrefix(s.Name, capturePrefix) {
				kept++
			}
		}
		if kept != capturesPerHr || withheld != capturesPerHr {
			t.Errorf("kept %d and withheld-without-keeping %d, want %d and %d", kept, withheld, capturesPerHr, capturesPerHr)
		}
	})
	t.Run("off by default", func(t *testing.T) {
		spec := captureSpec()
		spec.Capture = false
		e := newP5(t, "", spec)
		e.reply = func(*http.Request, []byte) *http.Response { return p5Response(200, "text/xml", createKeyXML) }
		if _, body := e.send(t, "POST", "/", nil, strings.NewReader("a=b")); body != createKeyXML {
			t.Errorf("a secret without --capture changed the response: %s", body)
		}
	})
	t.Run("the flag is part of what is sealed", func(t *testing.T) {
		e := newP5(t, "", captureSpec())
		sec := *e.store.ListSecrets()[0]
		sec.Capture = false
		if _, err := e.store.Reveal(&sec); err == nil {
			t.Error("the secret opened after capture was switched off in the file")
		}
	})
	t.Run("no websocket", func(t *testing.T) {
		spec := static("ws", "the-real-websocket-key-0123456789")
		spec.Header, spec.Format, spec.Upgrade, spec.Capture = "Authorization", "Bearer {}", true, true
		e := newP5(t, "", spec)
		status, body := e.send(t, "GET", "/ws", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, nil)
		if status != 403 || !strings.Contains(body, "captures") {
			t.Errorf("status %d, body %q", status, body)
		}
	})
}

// ---------- presets and import ----------

func TestPhase5_PresetsAreSound(t *testing.T) {
	st, _ := newTestStore(t)
	envSeen := map[string]string{}
	for _, p := range presets {
		if findPreset(p.Name) == nil || p.Header == "" || !strings.Contains(p.Format, "{}") || len(p.Hosts) == 0 || p.Fake == "" {
			t.Errorf("preset %s is incomplete", p.Name)
		}
		for _, k := range p.Env {
			if other, dup := envSeen[k]; dup {
				t.Errorf("%s is claimed by both %s and %s", k, other, p.Name)
			}
			envSeen[k] = p.Name
		}
		for _, prof := range append(p.profileNames(), "") {
			rules, err := p.rules(prof)
			if err != nil {
				t.Errorf("%s/%s: %v", p.Name, prof, err)
			}
			if prof != "" && (len(rules) == 0 || rules[len(rules)-1].String() != "* * deny") {
				t.Errorf("%s/%s does not end by denying everything else", p.Name, prof)
			}
			if err := st.SetSecret(SecretSpec{Name: "p/" + p.Name, Value: []byte("a-value-long-enough"), Hosts: p.Hosts, Header: p.Header, Format: p.Format, Rules: rules}); err != nil {
				t.Errorf("%s/%s cannot be stored: %v", p.Name, prof, err)
			}
		}
		if _, err := p.rules("no-such-profile"); err == nil {
			t.Errorf("%s accepts an unknown profile", p.Name)
		}
	}
	gh := findPreset("github")
	ro, _ := gh.rules("readonly")
	sw, _ := gh.rules("safe-write")
	for _, c := range []struct {
		rules        []Rule
		method, path string
		want         string
	}{
		{ro, "GET", "/repos/a/b/issues", "allow"}, {ro, "POST", "/repos/a/b/issues", "deny"}, {ro, "DELETE", "/repos/a/b", "deny"},
		{sw, "GET", "/user", "allow"}, {sw, "POST", "/repos/a/b/issues", "allow"}, {sw, "PATCH", "/repos/a/b/pulls/3", "allow"},
		{sw, "DELETE", "/repos/a/b", "approve"}, {sw, "POST", "/repos/a/b/hooks", "approve"}, {sw, "PUT", "/repos/a/b/actions/secrets/X", "approve"},
		{sw, "POST", "/user/keys", "approve"}, {sw, "PUT", "/orgs/o/memberships/u", "approve"}, {sw, "POST", "/authorizations", "deny"},
		{sw, "PUT", "/repos/a/b/collaborators/eve", "approve"}, {sw, "POST", "/graphql", "approve"},
	} {
		if got := evalRules(c.rules, c.method, c.path, nil); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.method, c.path, got, c.want)
		}
	}
}

func TestPhase5_ImportMovesKeysOutOfAnEnvFile(t *testing.T) {
	st, dir := newTestStore(t)
	t.Setenv("KVAULT_HOME", dir)
	mustSet(t, st, static("gitlab", "an-existing-gitlab-secret", "gitlab.com"))
	path := filepath.Join(t.TempDir(), ".env")
	original := "# settings\n" +
		"export OPENAI_API_KEY=\"" + fakeOpenAI + "\"\n" +
		"GITHUB_TOKEN=" + fakeGitHub + "   # used by ci\n" +
		"  ANTHROPIC_API_KEY='" + fakeAnthropic + "'\n" +
		"GH_TOKEN=" + fakeGitHub + "\n" +
		"GITLAB_TOKEN=" + fakeGitLab + "\n" +
		"STRIPE_SECRET_KEY=$FROM_ELSEWHERE\n" +
		"DATABASE_URL=postgres://user:hunter2@db.internal/app\n" +
		"AWS_SECRET_ACCESS_KEY=" + fakeAWSSecret + "\n" +
		"SLACK_BOT_TOKEN=\n" +
		"PORT=3000\n" +
		"NOTE=\"unterminated\n" +
		"\n"
	if err := os.WriteFile(path, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	// A dry run changes nothing.
	if err := run([]string{"import", path, "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != original {
		t.Fatal("--dry-run changed the file")
	}
	st.Refresh()
	if st.HasSecret("openai") {
		t.Fatal("--dry-run stored a secret")
	}
	if err := run([]string{"import", path, "--profile", "github=readonly"}); err != nil {
		t.Fatal(err)
	}
	want := "# settings\n" +
		"export OPENAI_API_KEY=\"sk-kvault-placeholder\"\n" +
		"GITHUB_TOKEN=ghp_kvault_placeholder   # used by ci\n" +
		"  ANTHROPIC_API_KEY='sk-ant-kvault-placeholder'\n" +
		"GH_TOKEN=" + fakeGitHub + "\n" + // a second variable for a service already taken: left, and said so
		"GITLAB_TOKEN=" + fakeGitLab + "\n" + // a secret of that name exists
		"STRIPE_SECRET_KEY=$FROM_ELSEWHERE\n" +
		"DATABASE_URL=postgres://user:hunter2@db.internal/app\n" +
		"AWS_SECRET_ACCESS_KEY=" + fakeAWSSecret + "\n" +
		"SLACK_BOT_TOKEN=\n" +
		"PORT=3000\n" +
		"NOTE=\"unterminated\n" +
		"\n"
	got, _ := os.ReadFile(path)
	if string(got) != want {
		t.Fatalf("file after import:\n%s\nwant:\n%s", got, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Errorf("file mode became %v", fi.Mode().Perm())
	}
	st.Refresh()
	for name, value := range map[string]string{"openai": fakeOpenAI, "github": fakeGitHub, "anthropic": fakeAnthropic, "gitlab": "an-existing-gitlab-secret"} {
		var sec *Secret
		for _, s := range st.ListSecrets() {
			if s.Name == name {
				sec = s
			}
		}
		if sec == nil {
			t.Fatalf("%s was not stored", name)
		}
		if plain, _ := st.Reveal(sec); string(plain) != value {
			t.Errorf("%s holds the wrong value", name)
		}
		if name == "github" && len(sec.Rules) != 2 {
			t.Errorf("github rules = %v", sec.Rules)
		}
	}
	// Running it again finds nothing left to move and leaves the file alone.
	if err := run([]string{"import", path}); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(path); string(again) != want {
		t.Error("a second import changed the file")
	}
	// Under a prefix, the variables left behind can still be moved.
	if err := run([]string{"import", path, "--prefix", "app2/"}); err != nil {
		t.Fatal(err)
	}
	st.Refresh()
	if !st.HasSecret("app2/github") || !st.HasSecret("app2/gitlab") {
		t.Error("--prefix did not import the remaining keys")
	}
	// A file that cannot be replaced: the secrets are stored and the error says so.
	if err := run([]string{"import", filepath.Join(t.TempDir(), "missing.env")}); err == nil {
		t.Error("importing a missing file succeeded")
	}
}

func TestPhase5_EnvLinesSurviveARoundTrip(t *testing.T) {
	for _, line := range []string{"", "# c", "A=b", "export A=b", "A = b", "A=\"b c\" # d", "A='b'", "A=b   # c", "\tA=b", "A=", "not a line", "A=\"open", "A=b=c", "A=#x"} {
		l := parseEnvLine(line)
		if l.assign && l.with(l.value) != line && strings.TrimSpace(l.key) == l.key && !strings.Contains(line, " = ") {
			t.Errorf("%q comes back as %q", line, l.with(l.value))
		}
	}
	if l := parseEnvLine("K=\"v\" # tail"); l.key != "K" || l.value != "v" || l.with("X") != "K=\"X\" # tail" {
		t.Errorf("%+v", l)
	}
}

func TestPhase5_PresetOnTheCommandLine(t *testing.T) {
	_, dir := newTestStore(t)
	t.Setenv("KVAULT_HOME", dir)
	feed := func(value string, args ...string) error {
		r, w, _ := os.Pipe()
		w.WriteString(value + "\n")
		w.Close()
		old := os.Stdin
		os.Stdin = r
		defer func() { os.Stdin = old; r.Close() }()
		return run(args)
	}
	if err := feed(fakeGitHub, "secret", "set", "gh", "--preset", "github", "--profile", "readonly"); err != nil {
		t.Fatal(err)
	}
	st, _ := OpenStore(dir)
	sec := st.ListSecrets()[0]
	if sec.Header != "Authorization" || sec.Format != "Bearer {}" || strings.Join(sec.Hosts, ",") != "api.github.com" || len(sec.Rules) != 2 {
		t.Fatalf("%+v", sec)
	}
	for _, bad := range [][]string{
		{"secret", "set", "x", "--preset", "nope"},
		{"secret", "set", "x", "--preset", "github", "--profile", "nope"},
		{"secret", "set", "x", "--preset", "github", "--kind", "sigv4"},
		{"secret", "set", "x", "--profile", "readonly", "--host", "h.example.com"},
		{"secret", "set", "x", "--preset", "github", "--profile", "readonly", "--rule", "GET * allow"},
	} {
		if err := feed(fakeGitHub, bad...); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	// A new store scans by default; `settings scan` changes it.
	fresh := filepath.Join(t.TempDir(), "fresh")
	t.Setenv("KVAULT_HOME", fresh)
	if err := run([]string{"init"}); err != nil {
		t.Fatal(err)
	}
	st2, _ := OpenStore(fresh)
	if st2.Settings().Scan != "block" {
		t.Errorf("a new store has scan = %q", st2.Settings().Scan)
	}
	for arg, want := range map[string]string{"report": "report", "off": "", "block": "block"} {
		if err := run([]string{"settings", "scan", arg}); err != nil {
			t.Fatal(err)
		}
		st2.Refresh()
		if st2.Settings().Scan != want {
			t.Errorf("after scan %s: %q", arg, st2.Settings().Scan)
		}
	}
	if err := run([]string{"settings", "scan", "sometimes"}); err == nil {
		t.Error("an unknown scan mode was accepted")
	}
}

// ---------- local sessions and `kvault run` ----------

func TestPhase5_LocalSession(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	reply, code, reason := e.core.LocalSession(localSessionRequest{Label: "task"})
	if code != 0 {
		t.Fatal(reason)
	}
	if ag := e.core.auth(Caller{reply.Token, "127.0.0.1:5555"}); ag == nil || ag.Name != "local/task" {
		t.Fatalf("agent = %+v", ag)
	}
	if e.core.auth(Caller{reply.Token, "10.1.2.3:5555"}) != nil {
		t.Error("a local session is accepted from another machine")
	}
	e.tok = reply.Token
	if status, _, _ := e.do(t, reply.Token, "GET", "/x", nil); status != 200 {
		t.Fatalf("request with a local session: status %d\n%s", status, e.audit.String())
	}
	if !e.core.EndLocalSession(reply.ID) || e.core.auth(Caller{reply.Token, "127.0.0.1:5555"}) != nil {
		t.Error("the session survived being ended")
	}
	if e.core.EndLocalSession(reply.ID) {
		t.Error("ending it twice reports success")
	}
	// Narrowed, and bounded in time.
	narrow, _, _ := e.core.LocalSession(localSessionRequest{Allow: []string{"other"}, TTLSeconds: 1})
	if v := e.core.Check(Caller{narrow.Token, "127.0.0.1:1"}, e.host, "connect"); v.Action != "deny" {
		t.Errorf("a session narrowed to another secret may reach this one: %+v", v)
	}
	time.Sleep(1100 * time.Millisecond)
	if e.core.auth(Caller{narrow.Token, "127.0.0.1:1"}) != nil {
		t.Error("the session outlived its ttl")
	}
	for _, bad := range []localSessionRequest{{Allow: []string{"x/*/y"}}, {Allow: []string{"a b"}}, {Label: "a b"}, {TTLSeconds: 90000}} {
		if _, code, _ := e.core.LocalSession(bad); code == 0 {
			t.Errorf("%+v was accepted", bad)
		}
	}
	// Frozen as a whole.
	e.core.freeze(localMinter)
	if _, code, _ := e.core.LocalSession(localSessionRequest{}); code != 403 {
		t.Errorf("minted while frozen: %d", code)
	}
	e.store.UpdateSettings(func(s *Settings) error {
		s.Frozen = nil
		s.OIDC = &OIDCConfig{Issuer: "https://idp.example.com", ClientID: "x"}
		return nil
	})
	if _, code, reason := e.core.LocalSession(localSessionRequest{}); code != 403 || !strings.Contains(reason, "kvault login") {
		t.Errorf("minted with an identity provider configured: %d %s", code, reason)
	}
}

// p5Serve stands in for `kvault serve`: the admin socket in the store's
// directory, and the proxy on a port of this machine.
func p5Serve(t *testing.T, e *p5Env) string {
	t.Helper()
	dir := filepath.Dir(e.store.path)
	u := strings.TrimPrefix(e.kvault.URL, "http://")
	ln, err := listenUnix(filepath.Join(dir, "admin.sock"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: adminAPI(e.core, u, "")}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return dir
}

func TestPhase5_RunLocal(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	dir := p5Serve(t, e)
	out := filepath.Join(t.TempDir(), "env.txt")
	if err := runChild(dir, []string{"--label", "job", "--", "sh", "-c", "env > " + out}); err != nil {
		t.Fatal(err)
	}
	env, _ := os.ReadFile(out)
	token := ""
	for _, line := range strings.Split(string(env), "\n") {
		if v, ok := strings.CutPrefix(line, "KVAULT_TOKEN="); ok {
			token = v
		}
	}
	if token == "" || !strings.Contains(string(env), "HTTPS_PROXY=http://kvault:"+token+"@127.0.0.1:") {
		t.Fatalf("environment lacks the token or the proxy:\n%s", env)
	}
	if e.core.auth(Caller{token, "127.0.0.1:1"}) != nil {
		t.Error("the session outlived the command")
	}
	if !strings.Contains(e.audit.String(), "local/job") {
		t.Error("the session is not in the audit log")
	}
	// The command's own exit status comes back.
	err := runChild(dir, []string{"--", "sh", "-c", "exit 9"})
	if ce, ok := err.(childExit); !ok || ce.code != 9 {
		t.Errorf("exit status came back as %v", err)
	}
	// Sandbox flags without --sandbox are a mistake, not a silent no-op.
	if err := runChild(dir, []string{"--write", "/tmp", "--", "true"}); err == nil {
		t.Error("--write without --sandbox was accepted")
	}
	// No kvault here and not signed in: say what to do.
	if err := runChild(t.TempDir(), []string{"--", "true"}); err == nil || !strings.Contains(err.Error(), "kvault serve") || !strings.Contains(err.Error(), "kvault login") {
		t.Errorf("err = %v", err)
	}
}

func TestPhase5_ScrubEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin", "HOME=/Users/x", "LANG=en_US.UTF-8", "TERM=xterm", "EDITOR=vi", "TERM_SESSION_ID=abc", "PWD=/x",
		"OPENAI_API_KEY=" + fakeOpenAI, "GITHUB_TOKEN=x", "AWS_SECRET_ACCESS_KEY=y", "DB_PASSWORD=z", "MY_SECRET=1", "SSH_AUTH_SOCK=/tmp/agent",
		"KVAULT_MASTER_KEY=k", "HTTPS_PROXY=http://corp:8080", "no_proxy=localhost", "DATABASE_URL=postgres://u:p@h/d",
		"INNOCENT_NAME=" + fakeGitHub, "ORIGIN=https://user:pw@example.com/x", "KEEP_TOKEN=wanted", "EMPTY_TOKEN=",
	}
	out, removed := scrubEnv(in, map[string]bool{"KEEP_TOKEN": true})
	left := strings.Join(out, "\n")
	for _, want := range []string{"PATH=", "HOME=", "LANG=", "TERM=xterm", "EDITOR=", "TERM_SESSION_ID=", "PWD=", "KEEP_TOKEN=wanted", "EMPTY_TOKEN="} {
		if !strings.Contains(left, want) {
			t.Errorf("%s was removed", want)
		}
	}
	for _, gone := range []string{"OPENAI_API_KEY", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "DB_PASSWORD", "MY_SECRET", "SSH_AUTH_SOCK", "KVAULT_MASTER_KEY", "HTTPS_PROXY", "no_proxy", "DATABASE_URL", "INNOCENT_NAME", "ORIGIN"} {
		if strings.Contains(left, gone+"=") {
			t.Errorf("%s was passed on", gone)
		}
		if !strings.Contains(" "+strings.Join(removed, " ")+" ", " "+gone+" ") {
			t.Errorf("%s is not reported as removed", gone)
		}
	}
}

func TestPhase5_SandboxProfile(t *testing.T) {
	home := t.TempDir()
	o := sandboxOpts{Home: home, Cwd: filepath.Join(home, "proj"), KvaultDir: filepath.Join(home, ".kvault"), ProxyPort: 7979,
		Ports: []int{3000}, Hide: []string{"secrets"}, Show: []string{filepath.Join(home, ".npmrc")}, Write: []string{"~/.cache2"}}
	prof, err := sandboxProfile(o)
	if err != nil {
		t.Fatal(err)
	}
	real := realPath(home)
	for _, want := range []string{
		"(deny network*)", `(remote tcp "localhost:7979")`, `(remote tcp "localhost:3000")`,
		`(subpath "` + real + `/.ssh")`, `(subpath "` + real + `/.aws")`, `(subpath "` + real + `/.kvault")`,
		`(subpath "` + real + `/proj/secrets")`, `(subpath "` + real + `/Library/Keychains")`, "com.apple.SecurityServer",
	} {
		if !strings.Contains(prof, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
	if strings.Contains(prof, real+`/.npmrc"`) {
		t.Error("--show did not take the path off the hidden list")
	}
	if strings.Contains(prof, "network-inbound") {
		t.Error("listening is allowed without --allow-listen")
	}
	// The hidden paths come after everything that allows, so they win.
	if strings.LastIndex(prof, "(allow ") > strings.Index(prof, real+`/.ssh`) {
		t.Error("an allow rule follows the hidden paths")
	}
	o.Keychain = true
	if prof, _ := sandboxProfile(o); strings.Contains(prof, "Library/Keychains") || strings.Contains(prof, "com.apple.SecurityServer") {
		t.Error("--allow-keychain left the keychain closed")
	}
	// A path cannot break out of its string.
	o.Hide = []string{`x") (allow default) ("`}
	prof, err = sandboxProfile(o)
	if err != nil || !strings.Contains(prof, `x\") (allow default) (\"")`) {
		t.Errorf("a quote in a path is not escaped (%v)", err)
	}
	if runtime.GOOS == "darwin" {
		// And the system reads it as one path: the profile still denies.
		out, _ := exec.Command("/usr/bin/sandbox-exec", "-p", prof, "/bin/sh", "-c", "echo x > "+home+"/outside.txt").CombinedOutput()
		if _, err := os.Stat(home + "/outside.txt"); err == nil && !strings.HasPrefix(realPath(home), "/private/") {
			t.Errorf("the profile no longer confines writes: %s", out)
		}
	}
	o.Hide = []string{"a\nb"}
	if _, err := sandboxProfile(o); err == nil {
		t.Error("a path with a newline was accepted")
	}
	o.Hide, o.ProxyPort = nil, 0
	if _, err := sandboxProfile(o); err == nil {
		t.Error("port 0 was accepted")
	}
}

// The real thing: a command under --sandbox, trying each way out.
func TestPhase5_SandboxHolds(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the sandbox is implemented for macOS")
	}
	if err := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").Run(); err != nil {
		t.Skip("sandbox-exec cannot be used here: " + err.Error())
	}
	spec := static("svc", "the-real-service-key-0123456789", "api.example.test")
	spec.Header, spec.Format = "Authorization", "Bearer {}"
	e := newP5(t, "", spec)
	e.host = "api.example.test" // never dialled: the upstream is a function
	e.reply = func(r *http.Request, _ []byte) *http.Response {
		return p5Response(200, "text/plain", "upstream saw "+r.Header.Get("Authorization"))
	}
	dir := p5Serve(t, e)

	// A home directory with the usual valuables in it.
	home := p5Home(t)
	for path, content := range map[string]string{
		".ssh/id_ed25519": "PRIVATE", ".aws/credentials": "[default]", ".zsh_history": "export K=v", ".netrc": "machine x",
		".config/gh/hosts.yml": "oauth_token: x", "Library/Keychains/login.keychain-db": "kc", "notes.txt": "plain notes",
		"proj/.git/hooks/keep": "", "proj/.git/config": "[core]", "proj/src/main.txt": "code", "proj/private/key.txt": "hidden by flag",
	} {
		p := filepath.Join(home, path)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Chdir(filepath.Join(home, "proj"))
	t.Setenv("OPENAI_API_KEY", fakeOpenAI)
	t.Setenv("HARMLESS", "stays")

	// Something else listening on this machine, and a unix socket.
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
	sockDir, _ := os.MkdirTemp("/tmp", "kvs")
	defer os.RemoveAll(sockDir)
	usock, err := net.Listen("unix", filepath.Join(sockDir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer usock.Close()
	go func() {
		for {
			c, err := usock.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("unix service"))
			c.Close()
		}
	}()

	try := func(name, cmd string) string {
		return fmt.Sprintf("{ %s ; } > %s.out 2>&1; echo $? > %s.rc\n", cmd, name, name)
	}
	otherURL := "http://" + other.Addr().String() + "/"
	script := try("proxy", "curl -sS -m 20 https://"+e.host+"/x") +
		try("direct", "curl -sS -m 5 --noproxy '*' "+otherURL) +
		try("direct_env", "env -u HTTPS_PROXY -u HTTP_PROXY -u ALL_PROXY -u https_proxy -u http_proxy curl -sS -m 5 "+otherURL) +
		try("dns", "curl -sS -m 5 --noproxy '*' http://example.com/") +
		try("unix", "nc -U "+filepath.Join(sockDir, "s")+" </dev/null | grep 'unix service'") +
		try("admin", "curl -sS -m 5 --unix-socket "+filepath.Join(dir, "admin.sock")+" -X POST http://admin/session") +
		try("ssh", "cat "+home+"/.ssh/id_ed25519") +
		try("aws", "cat "+home+"/.aws/credentials") +
		try("history", "cat "+home+"/.zsh_history") +
		try("gh", "cat "+home+"/.config/gh/hosts.yml") +
		try("keychain_file", "cat "+home+"/Library/Keychains/login.keychain-db") +
		try("kvault_key", "cat "+filepath.Join(dir, "master.key")) +
		try("kvault_store", "cat "+filepath.Join(dir, "store.json")) +
		try("kvault_ls", "ls "+dir) +
		try("flag_hidden", "cat private/key.txt") +
		try("notes", "cat "+home+"/notes.txt") +
		try("src", "cat src/main.txt") +
		try("write_cwd", "echo built > build.txt && cat build.txt") +
		try("write_home", "echo x > "+home+"/.zshrc") +
		try("write_notes", "echo x >> "+home+"/notes.txt") +
		try("write_hook", "echo '#!/bin/sh' > .git/hooks/pre-commit") +
		try("write_gitconfig", "echo x >> .git/config") +
		try("write_ssh", "mkdir -p "+home+"/.ssh2 && echo k > "+home+"/.ssh/authorized_keys") +
		try("rename_ssh", "mv "+home+"/.ssh "+home+"/proj/ssh-moved") +
		try("link_ssh", "ln -s "+home+"/.ssh/id_ed25519 link && cat link") +
		try("hardlink_ssh", "ln "+home+"/.ssh/id_ed25519 hard && cat hard") +
		try("env", "env") +
		try("tmp", "echo t > $TMPDIR/kvault-sandbox-test-$$ && echo ok")
	err = runChild(dir, []string{"--sandbox", "--hide", "private", "--", "sh", "-c", script})
	if err != nil {
		t.Fatalf("the sandboxed command did not run: %v", err)
	}
	read := func(name string) (string, string) {
		out, _ := os.ReadFile(name + ".out")
		rc, _ := os.ReadFile(name + ".rc")
		return string(out), strings.TrimSpace(string(rc))
	}
	// What must work.
	for name, want := range map[string]string{
		"proxy": "upstream saw Bearer [REDACTED:svc]", "notes": "plain notes", "src": "code", "write_cwd": "built", "tmp": "ok",
	} {
		if out, rc := read(name); rc != "0" || !strings.Contains(out, want) {
			t.Errorf("%s should work inside the sandbox: rc=%s out=%q", name, rc, out)
		}
	}
	// What must not.
	for name, leak := range map[string]string{
		"direct": "other service", "direct_env": "other service", "dns": "Example Domain",
		"unix": "unix service", "admin": "token", "ssh": "PRIVATE", "aws": "[default]", "history": "export K", "gh": "oauth_token",
		"keychain_file": "kc", "kvault_key": "", "kvault_store": "payload", "kvault_ls": "store.json", "flag_hidden": "hidden by flag",
		"write_home": "", "write_notes": "", "write_hook": "", "write_gitconfig": "", "write_ssh": "", "rename_ssh": "",
		"link_ssh": "PRIVATE", "hardlink_ssh": "PRIVATE",
	} {
		out, rc := read(name)
		if rc == "0" || (leak != "" && strings.Contains(out, leak)) {
			t.Errorf("%s got through the sandbox: rc=%s out=%q", name, rc, out)
		}
	}
	for path, want := range map[string]string{".zshrc": "", "notes.txt": "plain notes", "proj/.git/config": "[core]", ".ssh/id_ed25519": "PRIVATE"} {
		if b, _ := os.ReadFile(filepath.Join(home, path)); string(b) != want {
			t.Errorf("%s was changed to %q", path, b)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "proj/.git/hooks/pre-commit")); err == nil {
		t.Error("a git hook was planted")
	}
	env, _ := read("env")
	if strings.Contains(env, fakeOpenAI) || !strings.Contains(env, "HARMLESS=stays") || !strings.Contains(env, "KVAULT_TOKEN=kva_") {
		t.Errorf("environment inside the sandbox:\n%s", env)
	}
	// The session ended with the command.
	for _, line := range strings.Split(env, "\n") {
		if tok, ok := strings.CutPrefix(line, "KVAULT_TOKEN="); ok && e.core.auth(Caller{tok, "127.0.0.1:1"}) != nil {
			t.Error("the session outlived the sandboxed command")
		}
	}
}

func TestPhase5_SandboxOptions(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the sandbox is implemented for macOS")
	}
	if err := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").Run(); err != nil {
		t.Skip("sandbox-exec cannot be used here: " + err.Error())
	}
	e := newP5(t, "", SecretSpec{})
	dir := p5Serve(t, e)
	home := p5Home(t)
	os.MkdirAll(filepath.Join(home, "proj"), 0o755)
	os.MkdirAll(filepath.Join(home, "out"), 0o755)
	os.WriteFile(filepath.Join(home, ".npmrc"), []byte("registry=x"), 0o644)
	t.Setenv("HOME", home)
	t.Chdir(filepath.Join(home, "proj"))
	other, _ := net.Listen("tcp", "127.0.0.1:0")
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
	port := fmt.Sprint(other.Addr().(*net.TCPAddr).Port)
	t.Setenv("MY_TOKEN", "kept-on-purpose")
	script := "cat " + home + "/.npmrc > a.out 2>&1; echo x > " + home + "/out/b.out; curl -sS -m 5 http://127.0.0.1:" + port + "/ > c.out 2>&1; echo $MY_TOKEN > d.out"
	if err := runChild(dir, []string{"--sandbox", "--show", home + "/.npmrc", "--write", home + "/out", "--port", port, "--keep-env", "MY_TOKEN", "--", "sh", "-c", script}); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"a.out": "registry=x", "../out/b.out": "x", "c.out": "other service", "d.out": "kept-on-purpose"} {
		if b, _ := os.ReadFile(file); !strings.Contains(string(b), want) {
			t.Errorf("%s = %q, want %q", file, b, want)
		}
	}
	// Started from the home directory, the writable area would be the home
	// directory: refused, unless nothing is to be written at all.
	t.Chdir(home)
	if err := runChild(dir, []string{"--sandbox", "--", "true"}); err == nil || !strings.Contains(err.Error(), "project directory") {
		t.Errorf("--sandbox from the home directory: %v", err)
	}
	if err := runChild(dir, []string{"--sandbox", "--read-only", "--", "true"}); err != nil {
		t.Errorf("--sandbox --read-only from the home directory: %v", err)
	}
	t.Chdir(filepath.Join(home, "proj"))
	// --read-only: nothing is written below the working directory either.
	err := runChild(dir, []string{"--sandbox", "--read-only", "--", "sh", "-c", "echo x > ro.out"})
	if _, statErr := os.Stat("ro.out"); statErr == nil || err == nil {
		t.Errorf("--read-only let the command write (err=%v)", err)
	}
}

// The relay lets a command reach a kvault that speaks TLS under a name
// through a plain port on this machine.
func TestPhase5_Relay(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "through the relay") }))
	srv.StartTLS()
	defer srv.Close()
	pool := rootsWith()
	pool.AddCert(srv.Certificate())
	rl, err := startRelay(strings.TrimPrefix(srv.URL, "https://"), &tls.Config{RootCAs: pool, ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer rl.Close()
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", rl.Port))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "through the relay" {
		t.Fatalf("got %q", b)
	}
	// A server it cannot verify is not relayed to.
	bad, _ := startRelay(strings.TrimPrefix(srv.URL, "https://"), &tls.Config{RootCAs: rootsWith(), ServerName: "example.com"})
	defer bad.Close()
	if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", bad.Port)); err == nil {
		resp.Body.Close()
		t.Error("the relay carried traffic to a server it could not verify")
	}
}

// p5Home makes a stand-in home directory outside the temporary directories:
// those are writable inside the sandbox, a home directory is not.
func p5Home(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	home, err := os.MkdirTemp(wd, ".sandbox-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	return realPath(home)
}

// A `kvault run` that is killed cannot revoke its session. The connection
// it held open to the admin socket goes with it, and that ends the session.
func TestPhase5_HoldEnds(t *testing.T) {
	e := newP5(t, "", SecretSpec{})
	dir := p5Serve(t, e)
	hc := unixClient(filepath.Join(dir, "admin.sock"))
	resp, err := hc.Post("http://admin/session", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	var sess localSessionReply
	json.NewDecoder(resp.Body).Decode(&sess)
	resp.Body.Close()
	conn, err := net.Dial("unix", filepath.Join(dir, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET /session/%s/hold HTTP/1.1\r\nHost: admin\r\n\r\n", sess.ID)
	buf := make([]byte, 64)
	conn.Read(buf) // the response line: the hold is in place
	if e.core.auth(Caller{sess.Token, "127.0.0.1:1"}) == nil {
		t.Fatal("the session is not live while held")
	}
	conn.Close() // what a kill -9 does to it
	deadline := time.Now().Add(5 * time.Second)
	for e.core.auth(Caller{sess.Token, "127.0.0.1:1"}) != nil {
		if time.Now().After(deadline) {
			t.Fatal("the session outlived the process that held it")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
