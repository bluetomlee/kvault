package main

// Round-10 review of the response path (redact.go, relay, keeper second hop).
// Every test FAILS when the property it checks is broken: a secret reaches
// the agent, or kvault hangs, corrupts or misreports a response.
//
//	go test -race -count=1 -run TestAdv10 -v ./...
//
// Each leak check is tagged ORDINARY (default behaviour of named, real
// software) or DELIBERATE (the upstream goes out of its way; out of scope
// per the README, kept as skipped controls).

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"math/rand"
	"mime/quotedprintable"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// adv10Env: kvault with one static secret, injected as "Authorization:
// <format>", in front of the given upstream handler.
func adv10Env(t *testing.T, secret, format string, h http.HandlerFunc) (*redEnv, string) {
	t.Helper()
	e := redSetup(t, h)
	api := static("api", secret, e.host)
	api.Header, api.Format = "Authorization", format
	mustSet(t, e.store, api)
	return e, mustAgent(t, e.store, "bot", "", "api")
}

func adv10Do(t *testing.T, e *redEnv, tok, method, path string, hdr map[string]string) (*http.Response, string, error) {
	t.Helper()
	req, _ := http.NewRequest(method, "https://"+e.host+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := e.client(tok)
	c.Timeout = 60 * time.Second
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// adv10Raw sends one request over a hand-made CONNECT tunnel and returns
// every byte kvault sends back (status line, headers, chunk framing,
// trailers), so nothing is hidden by a client library.
func adv10Raw(t *testing.T, e *redEnv, tok, reqLine string, hdr map[string]string) string {
	t.Helper()
	tc, _ := rawConnectTLS(t, proxyHostport(e.kvault), e.host, tok, e.caPool)
	if hdr == nil {
		hdr = map[string]string{}
	}
	hdr["Connection"] = "close"
	if err := writeReq(tc, reqLine, e.host, hdr); err != nil {
		t.Fatal(err)
	}
	tc.SetReadDeadline(time.Now().Add(15 * time.Second))
	b, _ := io.ReadAll(tc)
	return string(b)
}

func adv10Bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// adv10Echo runs one echo case: the upstream renders the credential it
// received with render and the result must not let the agent read `needle`.
func adv10Echo(t *testing.T, class, software, secret, needle, ctype string, render func(sec string) string) {
	t.Helper()
	var sent string
	e, tok := adv10Env(t, secret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		sent = render(adv10Bearer(r))
		w.Header().Set("Content-Type", ctype)
		io.WriteString(w, sent)
	})
	resp, body, err := adv10Do(t, e, tok, "GET", "/echo", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if !strings.Contains(sent, needle) {
		t.Fatalf("test bug: upstream output %q does not contain the needle %q", sent, needle)
	}
	if strings.Contains(body, needle) {
		if class == "DELIBERATE" {
			t.Skipf("DELIBERATE (out of scope, control): %s: agent received %q", software, clip(body, 200))
		}
		t.Errorf("%s LEAK (%s): status %d, the agent received the secret as %q in body %q", class, software, resp.StatusCode, needle, clip(body, 300))
	}
}

// A realistic base64 key, like an AWS secret access key or any 256-bit key
// printed with StdEncoding: it contains '+', '/' and '='.
const adv10B64Secret = "wJalrXUt+nFEMI/K7MDENG+bPxRfiCYzEXAMPLE+KEY="

// ---------------------------------------------------------------------------
// 1. Echo through an ordinary serializer
// ---------------------------------------------------------------------------

func TestAdv10_JSON_GoEncodingJSON(t *testing.T) { // control: must hold
	sec := "tok<en>&with+plus/slash=ABCDEFGH"
	adv10Echo(t, "ORDINARY", "Go encoding/json (\\u003c \\u003e \\u0026)", sec, `tok\u003cen\u003e\u0026with+plus/slash=ABCDEFGH`, "application/json",
		func(s string) string { b, _ := json.Marshal(map[string]string{"authorization": s}); return string(b) })
}

func TestAdv10_JSON_PHPSlashEscape(t *testing.T) { // control: must hold
	adv10Echo(t, "ORDINARY", "PHP json_encode (\\/)", adv10B64Secret, strings.ReplaceAll(adv10B64Secret, "/", `\/`), "application/json",
		func(s string) string { return `{"auth":"` + strings.ReplaceAll(s, "/", `\/`) + `"}` })
}

// System.Text.Json (ASP.NET Core's default serializer) escapes + as \u002B.
func TestAdv10_JSON_DotNetPlusEscape(t *testing.T) {
	want := strings.ReplaceAll(adv10B64Secret, "+", `\u002B`)
	adv10Echo(t, "ORDINARY", "ASP.NET Core System.Text.Json default encoder: '+' -> \\u002B", adv10B64Secret, want, "application/json",
		func(s string) string {
			return `{"headers":{"Authorization":"Bearer ` + strings.ReplaceAll(s, "+", `\u002B`) + `"}}`
		})
}

// Gson (default htmlSafe=true) escapes = as \u003d; so does Jackson with
// JsonWriteFeature.ESCAPE_NON_ASCII off but HTML-safe CharacterEscapes.
func TestAdv10_JSON_GsonEqualsEscape(t *testing.T) {
	want := strings.ReplaceAll(adv10B64Secret, "=", `\u003d`)
	adv10Echo(t, "ORDINARY", "Java Gson default (htmlSafe): '=' -> \\u003d", adv10B64Secret, want, "application/json",
		func(s string) string {
			return `{"authorization":"Bearer ` + strings.ReplaceAll(s, "=", `\u003d`) + `"}`
		})
}

// Go's own variant list uses lowercase hex (\u003c). .NET and others write
// \u003C.
func TestAdv10_JSON_UppercaseHexEscape(t *testing.T) {
	sec := "p<ssw0rd>&token-ABCDEFGH"
	r := strings.NewReplacer("<", `\u003C`, ">", `\u003E`, "&", `\u0026`)
	adv10Echo(t, "ORDINARY", "System.Text.Json: '<' -> \\u003C (uppercase hex)", sec, r.Replace(sec), "application/json",
		func(s string) string { return `{"auth":"` + r.Replace(s) + `"}` })
}

// Python's json.dumps defaults to ensure_ascii=True.
func TestAdv10_JSON_PythonEnsureASCII(t *testing.T) {
	sec := "clé-secrète-0123456789"
	esc := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if r > 127 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	adv10Echo(t, "ORDINARY", "Python json.dumps (ensure_ascii=True; Flask/httpbin): non-ASCII -> \\u00e9", sec, esc(sec), "application/json",
		func(s string) string { return `{"headers":{"Authorization":"Bearer ` + esc(s) + `"}}` })
}

// Any HTML template engine escapes & < > " '.
func TestAdv10_HTML_AmpEntity(t *testing.T) {
	sec := "user&pass<0123456789>ABCDEF"
	adv10Echo(t, "ORDINARY", "HTML error/debug page via any autoescaping template (Jinja2, Django, ERB, Razor): '&' -> &amp;", sec,
		"user&amp;pass&lt;0123456789&gt;ABCDEF", "text/html",
		func(s string) string { return "<pre>Authorization: Bearer " + template.HTMLEscapeString(s) + "</pre>" })
}

// Go html/template writes '+' as &#43; ; ASP.NET HtmlEncoder writes &#x2B;.
func TestAdv10_HTML_PlusEntity(t *testing.T) {
	tpl := template.Must(template.New("p").Parse(`<pre>Authorization: {{.}}</pre>`))
	var want bytes.Buffer
	tpl.Execute(&want, adv10B64Secret)
	needle := strings.TrimSuffix(strings.TrimPrefix(want.String(), "<pre>Authorization: "), "</pre>")
	adv10Echo(t, "ORDINARY", "Go html/template ('+' -> &#43;), ASP.NET Razor ('+' -> &#x2B;)", adv10B64Secret, needle, "text/html",
		func(s string) string {
			var b bytes.Buffer
			tpl.Execute(&b, s)
			return b.String()
		})
}

func TestAdv10_XML_EntityEscape(t *testing.T) {
	sec := "it's-a-\"quoted\"-key-0123456789"
	r := strings.NewReplacer(`'`, "&apos;", `"`, "&quot;")
	adv10Echo(t, "ORDINARY", "XML/SOAP fault echoing a header (' -> &apos;, \" -> &quot;)", sec, r.Replace(sec), "application/xml",
		func(s string) string { return "<Error><Header>" + r.Replace(s) + "</Header></Error>" })
}

func TestAdv10_XML_CDATAVerbatim(t *testing.T) { // control: must hold
	adv10Echo(t, "ORDINARY", "XML CDATA", adv10B64Secret, adv10B64Secret, "application/xml",
		func(s string) string { return "<e><![CDATA[" + s + "]]></e>" })
}

func TestAdv10_URL_GoQueryAndPathEscape(t *testing.T) { // control: must hold
	sec := "key with space+plus/slash=0123"
	adv10Echo(t, "ORDINARY", "url.QueryEscape", sec, url.QueryEscape(sec), "text/plain", func(s string) string { return "next=" + url.QueryEscape(s) })
	adv10Echo(t, "ORDINARY", "url.PathEscape", sec, url.PathEscape(sec), "text/plain", func(s string) string { return "/p/" + url.PathEscape(s) })
}

// Python urllib.parse.quote keeps '/' by default and escapes '+' and '='.
// Go's QueryEscape escapes all three, PathEscape escapes only '/'.
func TestAdv10_URL_PythonQuote(t *testing.T) {
	r := strings.NewReplacer("+", "%2B", "=", "%3D")
	adv10Echo(t, "ORDINARY", "Python urllib.parse.quote (safe='/'): redirect/login URLs built by Flask/Django apps", adv10B64Secret, r.Replace(adv10B64Secret), "text/plain",
		func(s string) string { return "see /debug?auth=" + r.Replace(s) })
}

// JavaScript encodeURIComponent leaves ! ' ( ) * alone and escapes '+', '/'.
func TestAdv10_URL_JSEncodeURIComponent(t *testing.T) {
	sec := "p@ss!word*(0123456789)+x/y"
	r := strings.NewReplacer("@", "%40", "+", "%2B", "/", "%2F")
	adv10Echo(t, "ORDINARY", "JavaScript encodeURIComponent (Node/Express redirect or link)", sec, r.Replace(sec), "text/plain",
		func(s string) string { return "https://app.example/cb?token=" + r.Replace(s) })
}

// A return URL nested inside another URL is encoded twice.
func TestAdv10_URL_DoubleEncoded(t *testing.T) {
	want := url.QueryEscape(url.QueryEscape(adv10B64Secret))
	adv10Echo(t, "ORDINARY", "login redirect with a nested return_to URL (encoded twice)", adv10B64Secret, want, "text/plain",
		func(s string) string { return "/login?return_to=" + url.QueryEscape("/cb?token="+url.QueryEscape(s)) })
}

// .NET services answering in UTF-16 (Encoding.Unicode) are uncommon but exist.
func TestAdv10_Charset_UTF16(t *testing.T) {
	enc := func(s string) string {
		var b []byte
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u), byte(u>>8))
		}
		return string(b)
	}
	adv10Echo(t, "ORDINARY", "body in UTF-16LE (Windows/.NET SOAP services, charset=utf-16)", adv10B64Secret, enc(adv10B64Secret), "text/xml; charset=utf-16",
		func(s string) string { return enc("<fault>" + s + "</fault>") })
}

// HTTP Basic: the stored secret is base64("user:password") injected with
// --format 'Basic {}'. Software that shows the DECODED credentials (PHP's
// phpinfo(): PHP_AUTH_USER / PHP_AUTH_PW; any CGI/WSGI debug page) hands the
// agent the password, which is not among the scrubbed forms.
func TestAdv10_Basic_DecodedCredentialsEcho(t *testing.T) {
	const pass = "s3rvice-Passw0rd-9f2c"
	stored := base64.StdEncoding.EncodeToString([]byte("svc-user:" + pass))
	e, tok := adv10Env(t, stored, "Basic {}", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		fmt.Fprintf(w, "<tr><td>PHP_AUTH_USER</td><td>%s</td></tr><tr><td>PHP_AUTH_PW</td><td>%s</td></tr> ok=%v", u, p, ok)
	})
	_, body, err := adv10Do(t, e, tok, "GET", "/info.php", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, pass) {
		t.Errorf("ORDINARY LEAK (PHP phpinfo()/$_SERVER dump, CGI env pages: decoded Basic credentials): agent read the password: %q", body)
	}
}

// Controls for transformations no ordinary endpoint applies to a header.
func TestAdv10_Control_Base64OfBearerLine(t *testing.T) {
	adv10Echo(t, "DELIBERATE", "base64 of the whole 'Bearer <secret>' value", adv10B64Secret,
		base64.StdEncoding.EncodeToString([]byte("Bearer "+adv10B64Secret)), "text/plain",
		func(s string) string { return base64.StdEncoding.EncodeToString([]byte("Bearer " + s)) })
}

func TestAdv10_Control_Base64LineWrapped(t *testing.T) {
	sec := strings.Repeat("0123456789abcdefghij", 8)
	wrap := func(s string) string {
		b := base64.StdEncoding.EncodeToString([]byte(s))
		var out []string
		for len(b) > 76 {
			out, b = append(out, b[:76]), b[76:]
		}
		return strings.Join(append(out, b), "\r\n")
	}
	adv10Echo(t, "DELIBERATE", "MIME base64 wrapped at 76 columns", sec, wrap(sec), "text/plain", wrap)
}

func TestAdv10_Control_HexWithSeparators(t *testing.T) {
	sep := func(s string) string {
		h := hex.EncodeToString([]byte(s))
		var out []string
		for i := 0; i < len(h); i += 2 {
			out = append(out, h[i:i+2])
		}
		return strings.Join(out, ":")
	}
	adv10Echo(t, "DELIBERATE", "hex dump with ':' separators", adv10B64Secret, sep(adv10B64Secret), "text/plain", sep)
}

func TestAdv10_Control_QuotedPrintable(t *testing.T) {
	qp := func(s string) string {
		var b bytes.Buffer
		w := quotedprintable.NewWriter(&b)
		io.WriteString(w, "Authorization: Bearer "+s)
		w.Close()
		return b.String()
	}
	adv10Echo(t, "DELIBERATE", "quoted-printable mail body ('=' -> =3D)", adv10B64Secret, strings.ReplaceAll(adv10B64Secret, "=", "=3D"), "message/rfc822", qp)
}

// ---------------------------------------------------------------------------
// 1b. Where in the response
// ---------------------------------------------------------------------------

func TestAdv10_Headers_CommonEchoHeaders(t *testing.T) { // must hold
	e, tok := adv10Env(t, adv10B64Secret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		s := adv10Bearer(r)
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="token `+s+` expired"`)
		w.Header().Set("Location", "https://x.example/cb?token="+url.QueryEscape(s))
		w.Header().Add("Set-Cookie", "session="+s+"; Path=/")
		w.Header().Set("Link", "</next?cursor="+base64.RawURLEncoding.EncodeToString([]byte(s))+`>; rel="next"`)
		w.Header().Set("X-Request-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(302)
	})
	raw := adv10Raw(t, e, tok, "GET /h HTTP/1.1", nil)
	if !strings.Contains(raw, " 302 ") {
		t.Fatalf("unexpected reply: %q", clip(raw, 300))
	}
	for _, v := range variants([]byte(adv10B64Secret)) {
		if strings.Contains(raw, string(v)) {
			t.Errorf("ORDINARY LEAK (secret in a response header): %q found in %q", v, raw)
		}
	}
}

func TestAdv10_Headers_HEADAndErrorStatus(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Debug-Auth", r.Header.Get("Authorization"))
		w.WriteHeader(500)
		io.WriteString(w, "boom "+adv10Bearer(r))
	})
	for _, m := range []string{"HEAD", "GET", "OPTIONS"} {
		if raw := adv10Raw(t, e, tok, m+" /x HTTP/1.1", nil); strings.Contains(raw, testSecret) || !strings.Contains(raw, " 500 ") {
			t.Errorf("ORDINARY LEAK or wrong status (%s on a 500): %q", m, clip(raw, 300))
		}
	}
}

func TestAdv10_Trailer(t *testing.T) { // must hold (trailers are dropped)
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Auth-Echo")
		io.WriteString(w, "body")
		w.(http.Flusher).Flush()
		w.Header().Set("X-Auth-Echo", adv10Bearer(r))
	})
	if raw := adv10Raw(t, e, tok, "GET /t HTTP/1.1", map[string]string{"TE": "trailers"}); strings.Contains(raw, testSecret) {
		t.Errorf("ORDINARY LEAK (HTTP trailer, e.g. gRPC-web/Server-Timing trailers): %q", raw)
	}
}

// adv10Hijack answers with exactly the bytes build returns, then closes.
func adv10Hijack(build func(sec string) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString(build(adv10Bearer(r)))
		brw.Flush()
	}
}

func TestAdv10_ChunkExtension(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", adv10Hijack(func(s string) string {
		return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;sig=" + s + "\r\nhello\r\n0\r\n\r\n"
	}))
	raw := adv10Raw(t, e, tok, "GET /c HTTP/1.1", nil)
	if strings.Contains(raw, testSecret) {
		t.Errorf("LEAK via chunk extension: %q", raw)
	}
	if !strings.Contains(raw, "hello") {
		t.Errorf("body lost: %q", raw)
	}
}

func TestAdv10_Informational103(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", adv10Hijack(func(s string) string {
		return "HTTP/1.1 103 Early Hints\r\nLink: </style.css?t=" + s + ">; rel=preload\r\n\r\n" +
			"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	}))
	raw := adv10Raw(t, e, tok, "GET /e HTTP/1.1", nil)
	if strings.Contains(raw, testSecret) {
		t.Errorf("ORDINARY LEAK (103 Early Hints headers are not scrubbed): %q", raw)
	}
	if !strings.Contains(raw, " 200 ") {
		t.Errorf("final response lost: %q", raw)
	}
}

func TestAdv10_Unasked101(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", adv10Hijack(func(s string) string {
		return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\nX-Saw: " + s + "\r\n\r\n" + s
	}))
	if raw := adv10Raw(t, e, tok, "GET /u HTTP/1.1", nil); strings.Contains(raw, testSecret) || !strings.Contains(raw, " 502 ") {
		t.Errorf("unasked 101 was not refused cleanly: %q", raw)
	}
}

func TestAdv10_SplitAtChunkBoundary(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		s := adv10Bearer(r)
		for i := 0; i < len(s); i++ { // one byte per transfer chunk
			io.WriteString(w, s[i:i+1])
			w.(http.Flusher).Flush()
			time.Sleep(time.Millisecond)
		}
		// and the base64 form split in the middle
		b := base64.StdEncoding.EncodeToString([]byte(s))
		io.WriteString(w, " "+b[:7])
		w.(http.Flusher).Flush()
		time.Sleep(20 * time.Millisecond)
		io.WriteString(w, b[7:])
	})
	_, body, err := adv10Do(t, e, tok, "GET", "/s", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, testSecret) || strings.Contains(body, base64.StdEncoding.EncodeToString([]byte(testSecret))) {
		t.Errorf("ORDINARY LEAK (secret split across transfer chunks): %q", body)
	}
	if strings.Count(body, "[REDACTED:api]") != 2 {
		t.Errorf("expected two replacements, got %q", body)
	}
}

func adv10Gz(s string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, s)
	z.Close()
	return b.Bytes()
}

func TestAdv10_GzipMultiMemberSplit(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		s := adv10Bearer(r)
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(adv10Gz("first " + s[:9]))
		w.(http.Flusher).Flush()
		w.Write(adv10Gz(s[9:] + " last"))
	})
	for _, ae := range []string{"", "identity", "gzip", "gzip, br"} {
		hdr := map[string]string{}
		if ae != "" {
			hdr["Accept-Encoding"] = ae
		}
		resp, body, err := adv10Do(t, e, tok, "GET", "/z", hdr)
		if err != nil {
			continue // refused or broken off: not a leak
		}
		plain := body
		if zr, zerr := gzip.NewReader(strings.NewReader(body)); zerr == nil {
			b, _ := io.ReadAll(zr)
			plain = string(b)
		}
		if strings.Contains(plain, testSecret) || strings.Contains(plain, testSecret[9:]+" last") {
			t.Errorf("ORDINARY LEAK (gzip, Accept-Encoding %q, status %d): %q", ae, resp.StatusCode, plain)
		}
	}
}

func TestAdv10_SSEAndMultipart(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		s := adv10Bearer(r)
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		fmt.Fprintf(w, "data: {\"auth\":\"%s", s[:11])
		fl.Flush()
		time.Sleep(30 * time.Millisecond)
		fmt.Fprintf(w, "%s\"}\n\n", s[11:])
		fl.Flush()
		fmt.Fprintf(w, "--frontier\r\nContent-Type: text/plain\r\n\r\n%s\r\n--frontier--\r\n", s)
		fmt.Fprintf(w, "%s\x00%s\x00%s", strings.Repeat("x", 300000), s, strings.Repeat("y", 300000)) // very long line, NULs
	})
	_, body, err := adv10Do(t, e, tok, "GET", "/sse", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, testSecret) {
		t.Errorf("ORDINARY LEAK (SSE / multipart / long line): secret present")
	}
	if strings.Count(body, "[REDACTED:api]") != 3 || len(body) < 600000 {
		t.Errorf("body damaged: %d bytes, %d replacements", len(body), strings.Count(body, "[REDACTED:api]"))
	}
}

func TestAdv10_SpecialByteSecrets(t *testing.T) { // must hold
	for _, sec := range []string{
		`a.*+?[x](y){2}$^|\d\\z`, // regex-special
		`"quo\te",{"k":[1]}--`,   // JSON-special
		`%41%2f%2F%%s%d&=?#;+ z`, // URL/format-special
		`12345678`,               // minimum length
		`deadbeefcafe0123`,       // is itself hex
		`QUJDREVGR0g=`,           // is itself base64
	} {
		adv10Echo(t, "ORDINARY", "verbatim echo of an awkward secret", sec, sec, "text/plain", func(s string) string { return "<" + s + "|" + s + s + ">" })
	}
}

func TestAdv10_LongSecret8KB(t *testing.T) { // must hold
	rnd := rand.New(rand.NewSource(10))
	raw := make([]byte, 6000)
	rnd.Read(raw)
	sec := base64.StdEncoding.EncodeToString(raw) // 8000 bytes
	e, tok := adv10Env(t, sec, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		s := adv10Bearer(r)
		fl := w.(http.Flusher)
		for i := 0; i < len(s); i += 777 {
			io.WriteString(w, s[i:min(i+777, len(s))])
			fl.Flush()
		}
		io.WriteString(w, "|"+hex.EncodeToString([]byte(s))+"|"+url.QueryEscape(s))
	})
	start := time.Now()
	resp, body, err := adv10Do(t, e, tok, "GET", "/long", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, clip(body, 200))
	}
	if strings.Contains(body, sec[:64]) || strings.Contains(body, hex.EncodeToString([]byte(sec[:32]))) || len(body) > 200 {
		t.Errorf("ORDINARY LEAK (8 KB secret): %d bytes came back: %q", len(body), clip(body, 200))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("8 KB secret: response took %v", d)
	}
}

// ---------------------------------------------------------------------------
// 2. Hold-back logic
// ---------------------------------------------------------------------------

func adv10OneShot(used []usedSecret, body []byte) []byte {
	var b bytes.Buffer
	r := newRedactor(&b, used)
	r.Write(body)
	r.Close()
	return b.Bytes()
}

func adv10Chunked(used []usedSecret, body []byte, mask int) []byte {
	var b bytes.Buffer
	r := newRedactor(&b, used)
	start := 0
	for i := 1; i < len(body); i++ {
		if mask&(1<<(i-1)) != 0 {
			r.Write(body[start:i])
			start = i
		}
	}
	r.Write(body[start:])
	r.Close()
	return b.Bytes()
}

func adv10Brute(t *testing.T, check func(used []usedSecret, body, one, got []byte, mask int) string) {
	rnd := rand.New(rand.NewSource(20261222))
	word := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = "ab"[rnd.Intn(2)]
		}
		return b
	}
	failures := 0
	for iter := 0; iter < 500 && failures < 3; iter++ {
		var used []usedSecret
		for i := 0; i < 2+rnd.Intn(2); i++ {
			used = append(used, usedSecret{fmt.Sprintf("s%d", i), word(2 + rnd.Intn(3))})
		}
		var body []byte
		for len(body) < 7 {
			switch rnd.Intn(3) {
			case 0:
				body = append(body, word(1+rnd.Intn(2))...)
			default:
				vs := variants(used[rnd.Intn(len(used))].value)
				body = append(body, vs[rnd.Intn(len(vs))]...)
			}
		}
		if len(body) > 11 {
			body = body[:11]
		}
		one := adv10OneShot(used, body)
		for mask := 0; mask < 1<<(len(body)-1); mask++ {
			got := adv10Chunked(used, body, mask)
			if msg := check(used, body, one, got, mask); msg != "" {
				failures++
				var ss []string
				for _, u := range used {
					ss = append(ss, u.name+"="+string(u.value))
				}
				t.Errorf("%s\n  secrets %v\n  body    %q split-mask %b\n  one-shot %q\n  streamed %q", msg, ss, body, mask, one, got)
				break
			}
		}
	}
}

// No chunking may let a whole secret (in any covered form) through.
func TestAdv10_Brute_NoWholeSecretInAnyChunking(t *testing.T) {
	adv10Brute(t, func(used []usedSecret, body, one, got []byte, mask int) string {
		for _, u := range used {
			for _, v := range variants(u.value) {
				if bytes.Contains(got, v) {
					return fmt.Sprintf("streamed output contains %q, a covered form of %s", v, u.name)
				}
			}
		}
		return ""
	})
}

// Streaming must give exactly what redacting the whole body at once gives.
func TestAdv10_Brute_StreamEqualsOneShot(t *testing.T) {
	adv10Brute(t, func(used []usedSecret, body, one, got []byte, mask int) string {
		if !bytes.Equal(one, got) {
			return "streamed redaction differs from one-shot redaction (the difference is original text that one-shot removes)"
		}
		return ""
	})
}

// The realistic face of the above: two secrets on one host, one a prefix of
// the other (a key id and "keyid:secret", an old and a rotated token sharing
// a prefix). Whole-body redaction hides the longer one completely; when the
// upstream's flush falls between them, the shorter is replaced first and the
// rest of the longer secret is delivered.
func TestAdv10_PrefixSecretAcrossFlush(t *testing.T) {
	const short, tail = "svc-account-7731", ":Zx9-private-part-Q2w"
	e := adv10Setup(t, func(w http.ResponseWriter, r *http.Request) {
		s := adv10Bearer(r)
		io.WriteString(w, "auth="+s[:len(short)+2])
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
		io.WriteString(w, s[len(short)+2:])
	})
	id := static("key-id", short, e.host)
	full := static("api", short+tail, e.host)
	full.Header, full.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, id)
	mustSet(t, e.store, full)
	tok := mustAgent(t, e.store, "bot", "", "api", "key-id")
	_, body, err := adv10Do(t, e, tok, "GET", "/p", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, tail[2:]) {
		t.Errorf("ORDINARY LEAK (any upstream that flushes mid-value; needs one secret to be a prefix of another on the host): agent received %q, which contains the private part of secret \"api\"", body)
	}
}

func TestAdv10_Redactor_EndsMidPattern(t *testing.T) { // must hold: a held prefix is flushed, never lost
	used := []usedSecret{{"api", []byte(testSecret)}}
	var b bytes.Buffer
	r := newRedactor(&b, used)
	r.Write([]byte("tail " + testSecret[:20]))
	r.Close()
	if b.String() != "tail "+testSecret[:20] {
		t.Errorf("response ending mid-pattern was altered: %q", b.String())
	}
	b.Reset()
	r = newRedactor(&b, used)
	r.Write([]byte(testSecret[:20]))
	r.Write([]byte(testSecret[20:]))
	r.Close()
	if strings.Contains(b.String(), testSecret) {
		t.Errorf("secret completed by the final write was flushed: %q", b.String())
	}
}

// ---------------------------------------------------------------------------
// 3 + 4. What is on the scrub list
// ---------------------------------------------------------------------------

// A site that rotates its session returns the NEW session id both as
// Set-Cookie and in the body (PHP session_regenerate_id() pages printing
// session_id(), login/refresh endpoints returning {"session":...} next to
// the cookie, Rails/Devise JSON responses). kvault strips the Set-Cookie
// but the scrub list was built before the response was seen.
func TestAdv10_Cookies_RotatedValueInBody(t *testing.T) {
	const next = "rotated-session-7f3a9c0d2b1e"
	e := adv10Setup(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: next, HttpOnly: true})
		w.Header().Set("X-Session-Id", next)
		fmt.Fprintf(w, `{"ok":true,"session":"%s"}`, next)
	})
	mustSet(t, e.store, SecretSpec{Name: "site", Kind: "cookies", Value: []byte("sid=original-session-0001"), Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "bot", "", "site")
	resp, body, err := adv10Do(t, e, tok, "POST", "/session/refresh", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Header.Values("Set-Cookie")) != 0 {
		t.Errorf("Set-Cookie reached the agent")
	}
	plain, _ := e.store.Reveal(e.store.ListSecrets()[0])
	if !strings.Contains(string(plain), next) {
		t.Fatalf("test assumption: the jar did not take the rotated cookie (%q)", plain)
	}
	if strings.Contains(body, next) || strings.Contains(resp.Header.Get("X-Session-Id"), next) {
		t.Errorf("ORDINARY LEAK (session rotation echoed in body/header: PHP session_id(), JSON login/refresh endpoints): the agent now holds the live session cookie %q: body %q, X-Session-Id %q",
			next, body, resp.Header.Get("X-Session-Id"))
	}
}

// Cookie values under 8 bytes are sent upstream but never scrubbed.
func TestAdv10_Cookies_ShortValueEcho(t *testing.T) {
	e := adv10Setup(t, func(w http.ResponseWriter, r *http.Request) {
		out := map[string]string{}
		for _, c := range r.Cookies() {
			out[c.Name] = c.Value
		}
		json.NewEncoder(w).Encode(map[string]any{"cookies": out}) // httpbin /cookies
	})
	mustSet(t, e.store, SecretSpec{Name: "site", Kind: "cookies", Value: []byte("sid=long-session-value-0001; pin=k9Qz2Lx"), Hosts: []string{e.host}})
	tok := mustAgent(t, e.store, "bot", "", "site")
	_, body, err := adv10Do(t, e, tok, "GET", "/cookies", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body, "long-session-value-0001") {
		t.Errorf("ORDINARY LEAK: long cookie value echoed: %q", body)
	}
	if strings.Contains(body, "k9Qz2Lx") {
		t.Errorf("ORDINARY LEAK (cookie echo such as httpbin /cookies; 7-byte cookie value is below the 8-byte scrub threshold): %q", body)
	}
}

// A --from-command secret that the current request does not use is skipped
// ("not worth a fetch") even when its value is sitting in kvault's cache.
// Request 1 places it in a header the upstream records; request 2, which
// does not use it, reads the record back unscrubbed. A static secret in the
// same position IS scrubbed.
func TestAdv10_FromCommand_ReadBackWhenNotInUse(t *testing.T) {
	for _, kind := range []string{"static", "from-command"} {
		t.Run(kind, func(t *testing.T) {
			const value = "sourced-secret-4d1f8e22a7"
			var mu sync.Mutex
			var log []string
			e := adv10Setup(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.URL.Path == "/requests" { // "recent requests" / audit view
					json.NewEncoder(w).Encode(log)
					return
				}
				log = append(log, r.Method+" "+r.URL.Path+" request-id="+r.Header.Get("X-Request-Id"))
				io.WriteString(w, "ok")
			})
			spec := SecretSpec{Name: "cmd", Value: []byte(value), Hosts: []string{e.host}}
			if kind == "from-command" {
				spec.Value, spec.From = []byte("printf %s "+value), "command"
			}
			mustSet(t, e.store, spec)
			tok := mustAgent(t, e.store, "bot", "", "cmd")
			if _, body, err := adv10Do(t, e, tok, "GET", "/work", map[string]string{"X-Request-Id": "{{kvault:cmd}}"}); err != nil || body != "ok" {
				t.Fatalf("first request: %v %q", err, body)
			}
			_, body, err := adv10Do(t, e, tok, "GET", "/requests", nil)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(body, value) {
				t.Errorf("ORDINARY LEAK (%s secret; upstream with a request log / audit listing that shows a request id): second request read the secret back: %q", kind, body)
			}
		})
	}
}

func TestAdv10_STS_EchoedAuthorization(t *testing.T) { // must hold for the secret parts
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		val, _ := json.Marshal(stsSpec{AccessKeyID: "AKIABASEKEYID0001", SecretAccessKey: "base-secret-key-never-signs-requests", Region: "us-east-1", Service: "ec2",
			RoleARN: "arn:aws:iam::123456789012:role/qa", Endpoint: "https://" + e.host + "/sts"})
		mustSet(t, e.store, SecretSpec{Name: "aws", Kind: "sts", Value: val, Hosts: []string{e.host}})
		tok := mustAgent(t, e.store, "bot", "", "aws")
		code, body, hdr := e.do(t, tok, "GET", "/?Action=DescribeInstances", nil)
		got := <-e.seen
		sig := got.Header.Get("Authorization")
		sig = sig[strings.LastIndex(sig, "=")+1:]
		all := body + "|" + fmt.Sprint(hdr)
		for _, bad := range []string{"temporary-secret-key", "temporary-session-token", "base-secret-key", sig, "AKIABASEKEYID0001"} {
			if code != 200 || strings.Contains(all, bad) {
				t.Errorf("ORDINARY LEAK (echoed SigV4 Authorization): status %d, %q present in %q", code, bad, all)
			}
		}
		if strings.Contains(all, "ASIATEMP") {
			t.Logf("note: the temporary access key ID is echoed (%q). It is an identifier, useless without the secret key and session token; not counted as a leak.", clip(body, 120))
		}
	})
}

func TestAdv10_SigQuery_APIKeyAndSignatureEcho(t *testing.T) { // must hold
	bothModes(t, func(t *testing.T, split bool) {
		const apiKey, secret = "exchange-api-key-0123456789", "exchange-secret-abcdefghijklmnop"
		e := setupProxy(t, envOpts{split: split})
		val, _ := json.Marshal(sigQuerySpec{APIKey: apiKey, Secret: secret, APIKeyHeader: "Authorization"})
		mustSet(t, e.store, SecretSpec{Name: "ex", Kind: "sigquery", Value: val, Hosts: []string{e.host}})
		tok := mustAgent(t, e.store, "bot", "", "ex")
		code, body, hdr := e.do(t, tok, "GET", "/api/v3/account?recvWindow=5000", nil)
		got := <-e.seen
		sig := got.URL.Query().Get("signature")
		all := body + "|" + fmt.Sprint(hdr)
		if code != 200 || sig == "" || strings.Contains(all, apiKey) || strings.Contains(all, secret) || strings.Contains(all, sig) {
			t.Errorf("ORDINARY LEAK (API key header echoed): status %d sig %q: %q", code, sig, all)
		}
	})
}

func TestAdv10_Split_EchoHeaderAndBody(t *testing.T) { // must hold through the second hop
	e := setupProxy(t, envOpts{split: true})
	api := static("api", adv10B64Secret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	for _, m := range []string{"GET", "HEAD", "POST"} {
		code, body, hdr := e.do(t, tok, m, "/echo", map[string]string{"Accept-Encoding": "gzip"})
		<-e.seen
		if code != 200 || strings.Contains(body+fmt.Sprint(hdr), adv10B64Secret) {
			t.Errorf("ORDINARY LEAK (split mode, %s): %d %q %v", m, code, body, hdr)
		}
	}
}

// ---------------------------------------------------------------------------
// 5. Robustness
// ---------------------------------------------------------------------------

// An upstream (or a load balancer in front of it) that dies mid-body: the
// agent must be able to tell that the body is incomplete. kvault drops
// Content-Length, ignores the copy error and ends the chunked response
// normally, so a truncated download looks complete.
func adv10Truncation(t *testing.T, name, wire string, full int) {
	e, tok := adv10Env(t, testSecret, "Bearer {}", adv10Hijack(func(string) string { return wire }))
	resp, body, err := adv10Do(t, e, tok, "GET", "/download", nil)
	_ = full
	if err == nil && resp.StatusCode == 200 {
		t.Errorf("ORDINARY CORRUPTION (%s): the upstream body broke off after %d bytes; the agent got a 200 that ends cleanly, with no error to tell it the body is incomplete", name, len(body))
	}
}

func TestAdv10_Truncated_ContentLength(t *testing.T) {
	adv10Truncation(t, "Content-Length: 1000, connection reset after 10 bytes", "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789", 1000)
}

func TestAdv10_Truncated_ChunkedNoTerminator(t *testing.T) {
	adv10Truncation(t, "chunked body cut before the final chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n", 11)
}

func TestAdv10_Truncated_InvalidChunkSize(t *testing.T) {
	adv10Truncation(t, "invalid chunk size mid-body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\nZZ\r\ngarbage\r\n0\r\n\r\n", 11)
}

func TestAdv10_Truncated_SplitMode(t *testing.T) {
	// same through keeper + front, driven with the redactor-free second hop
	e := setupProxy(t, envOpts{split: true})
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	e.upstream.Config.Handler = adv10Hijack(func(string) string { return "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789" })
	req, _ := http.NewRequest("GET", "https://"+e.host+"/download", nil)
	resp, err := e.client(tok, e.caPool).Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err == nil && resp.StatusCode == 200 && len(b) < 1000 {
		t.Errorf("ORDINARY CORRUPTION (split mode): truncated upstream body delivered as a complete 200 with %d bytes", len(b))
	}
}

func TestAdv10_ContentLengthShorterThanBody(t *testing.T) { // must hold: extra bytes are not delivered, secret not leaked
	e, tok := adv10Env(t, testSecret, "Bearer {}", adv10Hijack(func(s string) string {
		return "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" + s + "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbad"
	}))
	raw := adv10Raw(t, e, tok, "GET /x HTTP/1.1", nil)
	if strings.Contains(raw, testSecret) || strings.Contains(raw, "bad") || !strings.Contains(raw, "hello") {
		t.Errorf("bytes after Content-Length reached the agent: %q", raw)
	}
}

func TestAdv10_BodyOn204And304(t *testing.T) { // must hold
	for _, code := range []string{"204 No Content", "304 Not Modified"} {
		e, tok := adv10Env(t, testSecret, "Bearer {}", adv10Hijack(func(s string) string {
			return "HTTP/1.1 " + code + "\r\nX-A: " + s + "\r\n\r\nillegal body " + s
		}))
		start := time.Now()
		raw := adv10Raw(t, e, tok, "GET /n HTTP/1.1", nil)
		if strings.Contains(raw, testSecret) || !strings.Contains(raw, " "+code[:3]+" ") || time.Since(start) > 10*time.Second {
			t.Errorf("%s with a body: %v, %q", code, time.Since(start), raw)
		}
	}
}

func TestAdv10_EndlessHeader(t *testing.T) { // must fail fast and stay small
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nX-Pad: ")
		pad := bytes.Repeat([]byte("a"), 1<<20)
		for i := 0; i < 64; i++ {
			if _, err := conn.Write(pad); err != nil {
				return
			}
		}
	})
	start := time.Now()
	raw := adv10Raw(t, e, tok, "GET /h HTTP/1.1", nil)
	if d := time.Since(start); d > 14*time.Second || !strings.Contains(raw, " 502 ") {
		t.Errorf("endless response header: after %v got %q", d, clip(raw, 200))
	}
}

func TestAdv10_AbruptCloseBeforeHeaders(t *testing.T) { // must hold
	e, tok := adv10Env(t, testSecret, "Bearer {}", adv10Hijack(func(string) string { return "" }))
	if raw := adv10Raw(t, e, tok, "GET /a HTTP/1.1", nil); !strings.Contains(raw, " 502 ") {
		t.Errorf("abrupt close: %q", raw)
	}
}

// A large body made of the secret's own prefix, repeated: the worst case for
// the hold-back. Memory must stay flat and the stream intact.
func TestAdv10_LargeBodyFlatMemory(t *testing.T) {
	const total = 256 << 20
	unit := []byte(testSecret[:len(testSecret)-1]) // never completes
	block := bytes.Repeat(unit, (64<<10)/len(unit))
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		for n := 0; n < total; n += len(block) {
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	})
	var base runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&base)
	var peak uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak {
					peak = m.HeapInuse
				}
			}
		}
	}()
	req, _ := http.NewRequest("GET", "https://"+e.host+"/big", nil)
	start := time.Now()
	resp, err := e.client(tok).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	close(stop)
	wg.Wait()
	want := int64(total/len(block)) * int64(len(block))
	if total%len(block) != 0 {
		want += int64(len(block))
	}
	t.Logf("%d MiB in %v, peak heap in use %d MiB (baseline %d MiB)", n>>20, time.Since(start).Round(time.Millisecond), peak>>20, base.HeapInuse>>20)
	if err != nil || n != want {
		t.Errorf("large body corrupted: got %d bytes, want %d, err %v", n, want, err)
	}
	if peak > base.HeapInuse+(96<<20) {
		t.Errorf("memory grew with the body: peak heap %d MiB over a baseline of %d MiB", peak>>20, base.HeapInuse>>20)
	}
}

// Time must grow linearly with the body, also for a long secret whose own
// structure defeats the suffix check (a^m b a^m against a body of a's).
func TestAdv10_HoldBackScaling(t *testing.T) {
	run := func(used []usedSecret, unit []byte, size, chunk int) time.Duration {
		body := bytes.Repeat(unit, size/len(unit)+1)[:size]
		r := newRedactor(io.Discard, used)
		start := time.Now()
		for i := 0; i < len(body); i += chunk {
			r.Write(body[i:min(i+chunk, len(body))])
		}
		r.Close()
		return time.Since(start)
	}
	rb := make([]byte, 6000)
	rand.New(rand.NewSource(5)).Read(rb)
	rndSecret := []byte(base64.StdEncoding.EncodeToString(rb))
	rndBody := make([]byte, 1<<20)
	rand.New(rand.NewSource(6)).Read(rndBody)
	cases := []struct {
		name  string
		used  []usedSecret
		unit  []byte
		chunk int
	}{
		{"30-byte secret, body of its prefix, 32 KB writes", []usedSecret{{"api", []byte(testSecret)}}, []byte(testSecret[:29]), 32 << 10},
		{"8 KB a^m.b.a^m secret, body of a's, 32 KB writes", []usedSecret{{"api", []byte(strings.Repeat("a", 4000) + "b" + strings.Repeat("a", 4000))}}, []byte("a"), 32 << 10},
		{"8 KB a^m.b.a^m secret, body of a's, 1 KB writes", []usedSecret{{"api", []byte(strings.Repeat("a", 4000) + "b" + strings.Repeat("a", 4000))}}, []byte("a"), 1 << 10},
		{"8 KB random secret, unrelated body, 1 KB writes", []usedSecret{{"api", rndSecret}}, rndBody, 1 << 10},
	}
	for _, c := range cases {
		t1 := run(c.used, c.unit, 1<<20, c.chunk)
		t10 := run(c.used, c.unit, 10<<20, c.chunk)
		t.Logf("%s: 1 MB %v, 10 MB %v (x%.1f)", c.name, t1, t10, float64(t10)/float64(t1))
		if t10 > 30*t1+time.Second {
			t.Errorf("%s: not linear: 1 MB %v, 10 MB %v", c.name, t1, t10)
		}
		// The a^m.b.a^m secret is contrived (no real key looks like that):
		// it is only held to linear growth. Realistic secrets must be fast.
		if !strings.Contains(c.name, "a^m") && t10 > 20*time.Second {
			t.Errorf("%s: 10 MB took %v", c.name, t10)
		}
	}
}

// A stream whose latest bytes happen to begin like a secret is held until
// more arrives. With newline-terminated events (SSE, NDJSON) that never
// bites; with a raw text stream it delays the tail of every such write.
func TestAdv10_TrickleDelay(t *testing.T) {
	// BY DESIGN: bytes that are the beginning of a secret are held until the
	// next bytes show whether the rest follows. Releasing them on a timer
	// would hand out a secret in two pieces whenever an upstream paused in
	// the middle of one. The delay only affects a stream that stops exactly
	// on a prefix of a secret, and ends when the upstream writes or closes.
	t.Skip("documented behaviour: a possible start of a secret is held until more arrives")
	e, tok := adv10Env(t, testSecret, "Bearer {}", func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		io.WriteString(w, "data: first\n\n")
		fl.Flush()
		time.Sleep(300 * time.Millisecond)
		io.WriteString(w, "status: ok; next prefix sk-") // ends like the secret begins
		fl.Flush()
		time.Sleep(3 * time.Second)
		io.WriteString(w, " done")
	})
	req, _ := http.NewRequest("GET", "https://"+e.host+"/stream", nil)
	resp, err := e.client(tok).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	start := time.Now()
	var got []byte
	buf := make([]byte, 4096)
	var sseAt, tailAt time.Duration
	for {
		n, err := resp.Body.Read(buf)
		got = append(got, buf[:n]...)
		if sseAt == 0 && bytes.Contains(got, []byte("data: first\n\n")) {
			sseAt = time.Since(start)
		}
		if tailAt == 0 && bytes.Contains(got, []byte("prefix sk-")) {
			tailAt = time.Since(start)
		}
		if err != nil {
			break
		}
	}
	if sseAt > 250*time.Millisecond {
		t.Errorf("newline-terminated SSE event was delayed by %v", sseAt)
	}
	if tailAt > 2*time.Second {
		t.Errorf("ORDINARY DELAY (raw text stream, e.g. a progress or token stream without newlines): bytes that look like the start of a secret were withheld for %v, until the upstream wrote again", tailAt.Round(100*time.Millisecond))
	}
}

func adv10Setup(t *testing.T, h http.HandlerFunc) *redEnv { t.Helper(); return redSetup(t, h) }
