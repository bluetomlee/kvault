package main

// Tests for the team features: identity-provider login, roles and grants,
// security-key enrolment and approvals, tiers, freezing and decoys.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- a stand-in identity provider ----

type fakeIdP struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	who   map[string]any // claims for the next login
	codes map[string]string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &fakeIdP{key: key, codes: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize", "token_endpoint": p.srv.URL + "/token", "jwks_uri": p.srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "alg": "RS256", "n": b64(key.N.Bytes()), "e": b64([]byte{1, 0, 1})}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := randToken(8)
		p.mu.Lock()
		p.codes[code] = q.Get("nonce")
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+q.Get("state"), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		nonce, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		claims := map[string]any{"iss": p.srv.URL, "aud": "kvault-client", "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce}
		for k, v := range p.who {
			claims[k] = v
		}
		p.mu.Unlock()
		if !ok || r.Form.Get("code_verifier") == "" {
			http.Error(w, "bad code", 400)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"id_token": p.sign(claims)})
	})
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeIdP) sign(claims map[string]any) string {
	b64 := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1"})
	c, _ := json.Marshal(claims)
	signed := b64(h) + "." + b64(c)
	d := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, d[:])
	return signed + "." + b64(sig)
}

// ---- a software security key ----

type softKey struct {
	priv  *ecdsa.PrivateKey
	id    []byte
	count uint32
}

func newSoftKey() *softKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id)
	return &softKey{priv: k, id: id}
}

func (k *softKey) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	k.count++
	ad := append([]byte{}, h[:]...)
	flags := byte(0x01)
	if attested {
		flags |= 0x40
	}
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, k.count)
	if attested {
		ad = append(ad, make([]byte, 16)...)
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(k.id)))
		ad = append(ad, k.id...)
		cose := []byte{0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
		cose = append(cose, k.priv.X.FillBytes(make([]byte, 32))...)
		cose = append(cose, 0x22, 0x58, 0x20)
		cose = append(cose, k.priv.Y.FillBytes(make([]byte, 32))...)
		ad = append(ad, cose...)
	}
	return ad
}

func clientDataFor(typ, origin, challenge string) []byte {
	b, _ := json.Marshal(map[string]string{"type": typ, "challenge": challenge, "origin": origin})
	return b
}

// register answers a registration challenge as a browser plus key would.
func (k *softKey) register(origin, rpID, challenge string) map[string]string {
	ad := k.authData(rpID, true)
	att := []byte{0xA3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x58, byte(len(ad))}
	att = append(att, ad...)
	b64 := base64.RawURLEncoding.EncodeToString
	return map[string]string{"attestationObject": b64(att), "clientDataJSON": b64(clientDataFor("webauthn.create", origin, challenge)), "name": "soft"}
}

// assert answers an approval challenge: this is the "touch".
func (k *softKey) assert(origin, rpID, challenge string) map[string]any {
	ad := k.authData(rpID, false)
	cd := clientDataFor("webauthn.get", origin, challenge)
	cdh := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, d[:])
	b64 := base64.RawURLEncoding.EncodeToString
	return map[string]any{"approve": true, "authenticatorData": b64(ad), "clientDataJSON": b64(cd), "signature": b64(sig)}
}

// ---- harness ----

type teamEnv struct {
	*proxyEnv
	idp    *fakeIdP
	origin string
	rpID   string
	hooks  chan map[string]any
}

func setupTeam(t *testing.T, split bool) *teamEnv {
	e := setupProxy(t, envOpts{split: split, approval: 3 * time.Second})
	idp := newFakeIdP(t)
	e.core.IdPClient.Transport = idp.srv.Client().Transport
	te := &teamEnv{proxyEnv: e, idp: idp, origin: e.kvault.URL, hooks: make(chan map[string]any, 64)}
	u, _ := url.Parse(te.origin)
	te.rpID = u.Hostname()
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		te.hooks <- m
	}))
	t.Cleanup(hook.Close)
	e.core.NotifyClient = hook.Client()
	err := e.store.UpdateSettings(func(s *Settings) error {
		s.Origin = te.origin
		s.OIDC = &OIDCConfig{Issuer: idp.srv.URL, ClientID: "kvault-client", ExtraClaims: []string{"department"}}
		s.Roles = map[string][]string{"approver": {"approvers"}, "admin": {"root@corp.test"}}
		s.Grants = map[string][]string{"department:infra": {"infra/*"}, "eng": {"llm"}}
		s.Notify = []string{hook.URL}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return te
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// login walks the same redirects `kvault login` drives through a browser
// and returns the person's token.
func (te *teamEnv) login(t *testing.T, email, department string, groups ...string) string {
	t.Helper()
	tok, code := te.loginAs(t, map[string]any{"sub": "id-" + email, "email": email, "email_verified": true, "groups": groups, "department": department})
	if tok == "" {
		t.Fatalf("login as %s failed at a step that answered %d", email, code)
	}
	return tok
}

// loginAs logs in with arbitrary identity-provider claims. It returns the
// token, or "" and the status of the step that refused.
func (te *teamEnv) loginAs(t *testing.T, claims map[string]any) (string, int) {
	t.Helper()
	te.idp.mu.Lock()
	te.idp.who = claims
	te.idp.mu.Unlock()
	idpClient := te.idp.srv.Client()
	idpClient.CheckRedirect = noRedirect.CheckRedirect
	verifier := randToken(32)
	var cookies []*http.Cookie
	get := func(hc *http.Client, u string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", u, nil)
		if strings.HasPrefix(u, te.origin) {
			for _, ck := range cookies {
				req.AddCookie(ck)
			}
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if strings.HasPrefix(u, te.origin) {
			cookies = append(cookies, resp.Cookies()...)
		}
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, _ := get(noRedirect, te.origin+"/auth/login?port=5555&challenge="+s256(verifier))
	if resp.StatusCode != http.StatusFound {
		return "", resp.StatusCode
	}
	if resp, _ = get(idpClient, resp.Header.Get("Location")); resp.StatusCode != http.StatusFound {
		return "", resp.StatusCode
	}
	resp, page := get(noRedirect, resp.Header.Get("Location")) // the callback: a page asking to confirm
	m := confirmLinkRe.FindSubmatch(page)
	if resp.StatusCode != http.StatusOK || m == nil {
		return "", resp.StatusCode
	}
	if resp, _ = get(noRedirect, te.origin+html.UnescapeString(string(m[1]))); resp.StatusCode != http.StatusFound {
		return "", resp.StatusCode
	}
	cu, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || cu.Host != "127.0.0.1:5555" {
		t.Fatalf("login did not return to the CLI: %q", resp.Header.Get("Location"))
	}
	code, out := te.call(t, "", "POST", "/auth/token", map[string]string{"code": cu.Query().Get("code"), "verifier": verifier})
	tok, _ := out["token"].(string)
	if code == 200 {
		// The code is single-use, and useless without the verifier.
		if c, _ := te.call(t, "", "POST", "/auth/token", map[string]string{"code": cu.Query().Get("code"), "verifier": verifier}); c == 200 {
			t.Error("login code was accepted twice")
		}
	}
	return tok, code
}

func (te *teamEnv) loginOld(t *testing.T, email, department string, groups ...string) string {
	t.Helper()
	te.idp.mu.Lock()
	te.idp.who = map[string]any{"sub": "id-" + email, "email": email, "email_verified": true, "groups": groups, "department": department}
	te.idp.mu.Unlock()
	verifier := randToken(32)
	var cookies []*http.Cookie // the browser carries kvault's cookies between hops
	hop := func(hc *http.Client, u string) string {
		req, _ := http.NewRequest("GET", u, nil)
		if strings.HasPrefix(u, te.origin) {
			for _, ck := range cookies {
				req.AddCookie(ck)
			}
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if strings.HasPrefix(u, te.origin) {
			cookies = append(cookies, resp.Cookies()...)
		}
		if resp.StatusCode != http.StatusFound {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("GET %s: status %d %s", u, resp.StatusCode, b)
		}
		return resp.Header.Get("Location")
	}
	idpClient := te.idp.srv.Client()
	idpClient.CheckRedirect = noRedirect.CheckRedirect
	toIdP := hop(noRedirect, te.origin+"/auth/login?port=5555&challenge="+s256(verifier))
	toKvault := hop(idpClient, toIdP)
	toCLI := hop(noRedirect, te.confirmCLI(t, toKvault, cookies))
	cu, err := url.Parse(toCLI)
	if err != nil || cu.Host != "127.0.0.1:5555" {
		t.Fatalf("login did not return to the CLI: %q", toCLI)
	}
	code, out := te.call(t, "", "POST", "/auth/token", map[string]string{"code": cu.Query().Get("code"), "verifier": verifier})
	tok, _ := out["token"].(string)
	if code != 200 || !strings.HasPrefix(tok, humanPrefix) {
		t.Fatalf("token exchange: %d %v", code, out)
	}
	// The code is single-use, and useless without the verifier.
	if c, _ := te.call(t, "", "POST", "/auth/token", map[string]string{"code": cu.Query().Get("code"), "verifier": verifier}); c == 200 {
		t.Error("login code was accepted twice")
	}
	return tok
}

func (te *teamEnv) call(t *testing.T, token, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, te.origin+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if json.Unmarshal(raw, &out) != nil {
		out["raw"] = string(raw)
	}
	return resp.StatusCode, out
}

func (te *teamEnv) pending(t *testing.T, token, kind string) []map[string]any {
	t.Helper()
	req, _ := http.NewRequest("GET", te.origin+"/v1/pending", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var all, out []map[string]any
	json.NewDecoder(resp.Body).Decode(&all)
	for _, p := range all {
		if p["kind"] == kind {
			out = append(out, p)
		}
	}
	return out
}

// waitPending polls until an item of the given kind shows up for token.
func (te *teamEnv) waitPending(t *testing.T, token, kind string) map[string]any {
	t.Helper()
	for i := 0; i < 400; i++ {
		if l := te.pending(t, token, kind); len(l) > 0 {
			return l[0]
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no pending %s appeared", kind)
	return nil
}

// touch approves an item the way the page does: fetch the challenge, sign.
func (te *teamEnv) touch(t *testing.T, token string, key *softKey, id string) (int, map[string]any) {
	t.Helper()
	code, ch := te.call(t, token, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
	if code != 200 {
		return code, ch
	}
	return te.call(t, token, "POST", "/v1/pending/"+id+"/decide", key.assert(te.origin, te.rpID, ch["challenge"].(string)))
}

var confirmLinkRe = regexp.MustCompile(`href="(/auth/confirm\?c=[^"]+)"`)

// confirmCLI loads the callback as the person's browser would, reads the
// "sign in a command-line tool?" page and returns the link behind "yes".
func (te *teamEnv) confirmCLI(t *testing.T, callback string, cookies []*http.Cookie) string {
	t.Helper()
	req, _ := http.NewRequest("GET", callback, nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	m := confirmLinkRe.FindSubmatch(page)
	if resp.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("GET %s: status %d %s", callback, resp.StatusCode, page)
	}
	return te.origin + html.UnescapeString(string(m[1]))
}

// refuse turns an item down with a touch, as someone other than its owner must.
func (te *teamEnv) refuse(t *testing.T, token string, key *softKey, id string) (int, map[string]any) {
	t.Helper()
	code, ch := te.call(t, token, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
	if code != 200 {
		return code, ch
	}
	body := key.assert(te.origin, te.rpID, ch["challenge"].(string))
	body["approve"] = false
	return te.call(t, token, "POST", "/v1/pending/"+id+"/decide", body)
}

// enroll registers key for the person and has the local operator vouch.
func (te *teamEnv) enroll(t *testing.T, token string, key *softKey) {
	t.Helper()
	code, ch := te.call(t, token, "POST", "/v1/passkeys/challenge", map[string]string{})
	if code != 200 {
		t.Fatalf("registration challenge: %d %v", code, ch)
	}
	code, out := te.call(t, token, "POST", "/v1/passkeys", key.register(te.origin, te.rpID, ch["challenge"].(string)))
	if code != 202 {
		t.Fatalf("register: %d %v", code, out)
	}
	if err := te.core.Approvals.Decide(out["id"].(string), true); err != nil {
		t.Fatal(err)
	}
}

// ---- tests ----

func TestTeam_LoginRolesAndGrants(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		te := setupTeam(t, split)
		alice := te.login(t, "alice@corp.test", "infra", "eng")
		code, me := te.call(t, alice, "GET", "/v1/me", nil)
		if code != 200 || me["email"] != "alice@corp.test" || me["has_key"] != false {
			t.Fatalf("me: %d %v", code, me)
		}
		grants := fmt.Sprint(me["grants"])
		if !strings.Contains(grants, "infra/*") || !strings.Contains(grants, "llm") {
			t.Errorf("grants from group and department missing: %v", grants)
		}
		// Someone in another department gets none of it.
		mallory := te.login(t, "mallory@corp.test", "marketing")
		if _, m := te.call(t, mallory, "GET", "/v1/me", nil); fmt.Sprint(m["grants"]) != "[]" && m["grants"] != nil {
			t.Errorf("a person outside every granted group has grants: %v", m["grants"])
		}
		if c, _ := te.call(t, mallory, "POST", "/v1/sessions", sessionRequest{}); c != 403 {
			t.Errorf("a person with no grants minted a session: %d", c)
		}
		// Tokens are signed: editing one must not work.
		parts := strings.SplitN(strings.TrimPrefix(alice, humanPrefix), ".", 2)
		body, _ := base64.RawURLEncoding.DecodeString(parts[0])
		forged := humanPrefix + base64.RawURLEncoding.EncodeToString(bytes.Replace(body, []byte("alice@"), []byte("admin@"), 1)) + "." + parts[1]
		if c, _ := te.call(t, forged, "GET", "/v1/me", nil); c != 401 {
			t.Errorf("a tampered login token was accepted: %d", c)
		}
		if c, _ := te.call(t, "", "GET", "/v1/me", nil); c != 401 {
			t.Errorf("anonymous /v1/me: %d", c)
		}
		// A cookie without the CSRF header must not authorise a POST.
		req, _ := http.NewRequest("POST", te.origin+"/v1/passkeys/challenge", strings.NewReader("{}"))
		req.AddCookie(&http.Cookie{Name: "kvh", Value: alice})
		resp, _ := http.DefaultClient.Do(req)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("cross-site style POST with only a cookie: %d", resp.StatusCode)
		}
	})
}

func TestTeam_KeyEnrolmentNeedsAnotherPerson(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra", "approvers") // even an approver cannot vouch for herself
	bob := te.login(t, "bob@corp.test", "infra", "approvers")
	carol := te.login(t, "carol@corp.test", "infra")
	bobKey, aliceKey := newSoftKey(), newSoftKey()
	te.enroll(t, bob, bobKey) // the first key comes in through the operator

	_, ch := te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
	code, out := te.call(t, alice, "POST", "/v1/passkeys", aliceKey.register(te.origin, te.rpID, ch["challenge"].(string)))
	if code != 202 {
		t.Fatalf("register: %d %v", code, out)
	}
	id := out["id"].(string)
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Fatal("a key became active without anyone vouching for it")
	}
	if c, _ := te.call(t, alice, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c != 403 {
		t.Errorf("alice could start vouching for her own key: %d", c)
	}
	if c, _ := te.call(t, carol, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c != 403 {
		t.Errorf("someone without the approver role could vouch: %d", c)
	}
	// An attacker's key signing bob's challenge must fail.
	if c, _ := te.touch(t, bob, newSoftKey(), id); c != 403 {
		t.Errorf("an unregistered key was accepted as bob's: %d", c)
	}
	if c, res := te.touch(t, bob, bobKey, id); c != 200 || res["done"] != true {
		t.Fatalf("bob vouching: %d %v", c, res)
	}
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != true {
		t.Error("key not active after being vouched for")
	}
	// A second key cannot be added over the first.
	if c, _ := te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{}); c != 409 {
		t.Errorf("a second key could be registered: %d", c)
	}
	// Registration bound to another origin is refused.
	dave := te.login(t, "dave@corp.test", "infra")
	_, ch = te.call(t, dave, "POST", "/v1/passkeys/challenge", map[string]string{})
	if c, _ := te.call(t, dave, "POST", "/v1/passkeys", newSoftKey().register("https://evil.example", te.rpID, ch["challenge"].(string))); c != 400 {
		t.Errorf("a registration made on another origin was accepted: %d", c)
	}
}

func TestTeam_TiersAndApprovalBoundToContent(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		te := setupTeam(t, split)
		mk := func(name, tier string) {
			s := static(name, "secret-value-for-"+strings.ReplaceAll(name, "/", "-"), te.host)
			s.Tier = tier
			if tier == "" {
				s.Header = "Authorization"
			}
			mustSet(t, te.store, s)
		}
		mk("llm", "")
		mk("infra/deploy", "high")
		alice := te.login(t, "alice@corp.test", "infra", "eng")
		bob := te.login(t, "bob@corp.test", "infra", "approvers")
		aliceKey, bobKey := newSoftKey(), newSoftKey()

		// Low tier: a login is enough.
		code, low := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"llm"}, Label: "chat"})
		if code != 201 {
			t.Fatalf("low-tier session: %d %v", code, low)
		}
		if !te.reaches(low["token"].(string)) {
			t.Error("low-tier session token refused")
		}
		// Outside her grants: refused.
		if c, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"finance/payout"}}); c != 403 {
			t.Errorf("session for a secret outside her department: %d", c)
		}
		// Higher tier without a key: refused outright.
		if c, _ := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/deploy"}}); c != 403 {
			t.Errorf("tiered secret handed out without a security key: %d", c)
		}
		te.enroll(t, alice, aliceKey)
		te.enroll(t, bob, bobKey)

		// Now it waits for her touch; bob's touch must not count.
		type res struct {
			code int
			out  map[string]any
		}
		minted := make(chan res, 1)
		go func() {
			c, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/deploy"}, TTLSeconds: 7200, Label: "deploy"})
			minted <- res{c, o}
		}()
		item := te.waitPending(t, alice, "authorize")
		if c, _ := te.touch(t, bob, bobKey, item["id"].(string)); c != 403 {
			t.Errorf("bob authorised alice's agent: %d", c)
		}
		if c, o := te.touch(t, alice, aliceKey, item["id"].(string)); c != 200 {
			t.Fatalf("alice's touch: %d %v", c, o)
		}
		m := <-minted
		if m.code != 201 {
			t.Fatalf("tiered session after touch: %d %v", m.code, m.out)
		}
		exp, _ := time.Parse(time.RFC3339, m.out["expires_at"].(string))
		if time.Until(exp) > touchTTL+time.Minute {
			t.Errorf("a touched session lasts %s, more than the cap", time.Until(exp))
		}
		agent := m.out["token"].(string)

		// A high-tier request waits for approval, with the body's hash on show.
		body := `{"service":"api","version":"v2"}`
		sent := make(chan int, 1)
		go func() {
			req, _ := http.NewRequest("POST", "https://"+te.host+"/deploy?env=prod", strings.NewReader(body))
			req.Header.Set("X-Custom", "{{kvault:infra/deploy}}")
			resp, err := te.client(agent, te.caPool).Do(req)
			if err != nil {
				sent <- 0
				return
			}
			resp.Body.Close()
			sent <- resp.StatusCode
		}()
		reqItem := te.waitPending(t, alice, "request")
		sum := sha256.Sum256([]byte(body))
		if reqItem["body_sha256"] != fmt.Sprintf("%x", sum) || reqItem["query"] != "env=prod" || reqItem["path"] != "/deploy" {
			t.Errorf("approval item does not describe the request: %v", reqItem)
		}
		id := reqItem["id"].(string)
		// The chat notification carries the same code as the approval screen.
		found := false
		for i := 0; i < 20 && !found; i++ {
			select {
			case h := <-te.hooks:
				found = h["id"] == id && h["code"] == reqItem["code"]
			case <-time.After(100 * time.Millisecond):
			}
		}
		if !found {
			t.Error("no notification with the matching code was sent")
		}
		// A signature made for a different challenge must not approve this.
		_, other := te.call(t, alice, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
		stale := aliceKey.assert(te.origin, te.rpID, other["challenge"].(string))
		te.call(t, alice, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}) // a newer challenge replaces it
		if c, _ := te.call(t, alice, "POST", "/v1/pending/"+id+"/decide", stale); c != 403 {
			t.Errorf("a signature over a superseded challenge was accepted: %d", c)
		}
		te.noUpstreamCall(t, "a request with no valid approval")
		// A signature bound to another origin (a phishing page) must not either.
		_, ch := te.call(t, alice, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
		if c, _ := te.call(t, alice, "POST", "/v1/pending/"+id+"/decide", aliceKey.assert("https://evil.example", te.rpID, ch["challenge"].(string))); c != 403 {
			t.Errorf("a signature made on another origin was accepted: %d", c)
		}
		// The real touch. Replaying it afterwards must fail.
		_, ch = te.call(t, alice, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
		good := aliceKey.assert(te.origin, te.rpID, ch["challenge"].(string))
		if c, o := te.call(t, alice, "POST", "/v1/pending/"+id+"/decide", good); c != 200 {
			t.Fatalf("approval: %d %v", c, o)
		}
		if got := <-sent; got != 200 {
			t.Fatalf("approved request: status %d", got)
		}
		up := <-te.seen
		if up.Header.Get("X-Custom") != "secret-value-for-infra-deploy" {
			t.Errorf("upstream did not get the secret: %q", up.Header.Get("X-Custom"))
		}
		if c, _ := te.call(t, alice, "POST", "/v1/pending/"+id+"/decide", good); c == 200 {
			t.Error("an approval was replayed")
		}
		if !strings.Contains(te.audit.String(), `approved by alice@corp.test`) {
			t.Error("the approver is not named in the audit log")
		}
	})
}

func TestTeam_CriticalNeedsTwoPeople(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/withdraw", "secret-value-for-withdraw", te.host)
	s.Tier, s.Header = "critical", "Authorization"
	mustSet(t, te.store, s)
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "ops", "approvers")
	aliceKey, bobKey := newSoftKey(), newSoftKey()
	te.enroll(t, alice, aliceKey)
	te.enroll(t, bob, bobKey)

	minted := make(chan map[string]any, 1)
	go func() {
		_, o := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{Allow: []string{"infra/withdraw"}})
		minted <- o
	}()
	a := te.waitPending(t, alice, "authorize")
	te.touch(t, alice, aliceKey, a["id"].(string))
	agent, _ := (<-minted)["token"].(string)
	if agent == "" {
		t.Fatal("no session token")
	}
	sent := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", "https://"+te.host+"/withdraw", strings.NewReader("amount=1"))
		resp, err := te.client(agent, te.caPool).Do(req)
		if err != nil {
			sent <- 0
			return
		}
		resp.Body.Close()
		sent <- resp.StatusCode
	}()
	id := te.waitPending(t, alice, "request")["id"].(string)
	if c, o := te.touch(t, alice, aliceKey, id); c != 200 || o["done"] != false {
		t.Fatalf("first approval: %d %v", c, o)
	}
	te.noUpstreamCall(t, "a two-person request with one approval")
	if c, _ := te.touch(t, alice, aliceKey, id); c == 200 {
		t.Error("the same person counted twice")
	}
	te.noUpstreamCall(t, "a two-person request approved twice by one person")
	if c, o := te.touch(t, bob, bobKey, id); c != 200 || o["done"] != true {
		t.Fatalf("second approval: %d %v", c, o)
	}
	if got := <-sent; got != 200 {
		t.Errorf("request after two approvals: status %d", got)
	}
}

func TestTeam_FreezeAndDecoy(t *testing.T) {
	te := setupTeam(t, false)
	llm := static("llm", "secret-value-for-llm", te.host)
	llm.Header = "Authorization"
	mustSet(t, te.store, llm)
	trap := static("infra/old-root-key", "decoy-value-nobody-should-use", te.host)
	trap.Decoy = true
	mustSet(t, te.store, trap)
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	_, s := te.call(t, alice, "POST", "/v1/sessions", sessionRequest{})
	agent := s["token"].(string)
	if !te.reaches(agent) {
		t.Fatal("session refused")
	}
	// The agent reaches for the decoy.
	if code, _, _ := te.do(t, agent, "GET", "/", map[string]string{"X-Custom": "{{kvault:infra/old-root-key}}"}); code != 403 {
		t.Errorf("decoy use: status %d", code)
	}
	te.noUpstreamCall(t, "a request using a decoy")
	if te.reaches(agent) {
		t.Error("the agent still works after touching a decoy")
	}
	if c, _ := te.call(t, alice, "GET", "/v1/me", nil); c != 401 {
		t.Errorf("the person's login still works after their agent touched a decoy: %d", c)
	}
	alerted := false
	for i := 0; i < 20 && !alerted; i++ {
		select {
		case h := <-te.hooks:
			alerted = h["event"] == "decoy"
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !alerted {
		t.Error("no alert was sent for the decoy")
	}
	// Unfreezing is an explicit operator action.
	te.store.UpdateSettings(func(st *Settings) error { st.Frozen = nil; return nil })
	if !te.reaches(agent) {
		t.Error("unfreezing did not restore access")
	}
}

func TestTeam_OffByDefault(t *testing.T) {
	e := setupProxy(t, envOpts{})
	for _, p := range []string{"/auth/login", "/app"} {
		resp, err := noRedirect.Get(e.kvault.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s without an identity provider: %d, want 404", p, resp.StatusCode)
		}
	}
	// A tiered secret in single-user mode is approved from the terminal.
	s := static("deploy", testSecret, e.host)
	s.Tier, s.Header = "high", "Authorization"
	mustSet(t, e.store, s)
	tok := mustAgent(t, e.store, "bot", "", "deploy")
	go func() {
		for i := 0; i < 400; i++ {
			if l := e.core.Approvals.List(); len(l) == 1 {
				e.core.Approvals.Decide(l[0].ID, true)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if code, _, _ := e.do(t, tok, "GET", "/", nil); code != 200 {
		t.Errorf("single-user approval of a tiered secret: status %d", code)
	}
}
