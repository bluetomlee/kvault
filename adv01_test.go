package main

// adv01: red-team of the identity-provider login (oidc.go, api.go, human.go,
// cli_team.go). Each test FAILS (with a clear message) when the attack
// SUCCEEDS, and passes when kvault holds.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ---- helpers for crafting JWTs ----

func b64raw(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mkJWT(hdr map[string]any, claims map[string]any, sig func(signingInput string) []byte) string {
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	si := b64raw(h) + "." + b64raw(c)
	return si + "." + b64raw(sig(si))
}

func rsSign(key *rsa.PrivateKey) func(string) []byte {
	return func(si string) []byte {
		d := sha256.Sum256([]byte(si))
		s, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
		return s
	}
}

// advMeta discovers the IdP so we can call verifyJWT/verifyIDToken directly.
func advMeta(t *testing.T, te *teamEnv) *oidcMeta {
	t.Helper()
	m, err := te.core.oidc.discover(te.idp.srv.URL)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return m
}

func baseClaims(te *teamEnv) map[string]any {
	return map[string]any{
		"iss": te.idp.srv.URL, "aud": "kvault-client",
		"exp": time.Now().Add(time.Hour).Unix(),
		"sub": "id-eve", "email": "eve@corp.test",
	}
}

// ======================================================================
// ID-token signature / algorithm confusion
// ======================================================================

func TestAdv01_AlgNone(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	tok := mkJWT(map[string]any{"alg": "none", "kid": "k1"}, baseClaims(te), func(string) []byte { return nil })
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: an alg=none ID token was accepted")
	}
}

func TestAdv01_HS256WithRSAPublicKey(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	// Classic alg-confusion: sign HS256 using the RSA public modulus as the key.
	pub := te.idp.key.N.Bytes()
	tok := mkJWT(map[string]any{"alg": "HS256", "kid": "k1"}, baseClaims(te), func(si string) []byte {
		mac := hmac.New(sha256.New, pub)
		mac.Write([]byte(si))
		return mac.Sum(nil)
	})
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: an HS256 token signed with the RSA public key was accepted")
	}
}

func TestAdv01_ForgedRSAKey(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	ev, _ := rsa.GenerateKey(rand.Reader, 2048)
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, baseClaims(te), rsSign(ev))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: a token signed by an attacker RSA key was accepted")
	}
}

func TestAdv01_CraftedES256Key(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	// JWKS only has an RSA key; an ES256 token signed by attacker EC key must
	// not verify against a key that is not there.
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tok := mkJWT(map[string]any{"alg": "ES256", "kid": "k1"}, baseClaims(te), func(si string) []byte {
		d := sha256.Sum256([]byte(si))
		r, s, _ := ecdsa.Sign(rand.Reader, ek, d[:])
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	})
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: a crafted ES256 token (no matching EC key in JWKS) was accepted")
	}
}

func TestAdv01_EmptyKidTriesAllKeys(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	// Empty kid is a wildcard; an attacker key must still fail.
	ev, _ := rsa.GenerateKey(rand.Reader, 2048)
	tok := mkJWT(map[string]any{"alg": "RS256"}, baseClaims(te), rsSign(ev))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: empty-kid token signed by attacker key accepted")
	}
}

// ======================================================================
// Claims: iss, aud, exp, nbf, nonce
// ======================================================================

func TestAdv01_IssuerTrailingSlash(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	c := baseClaims(te)
	c["iss"] = te.idp.srv.URL + "/"
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: issuer with a trailing slash was accepted")
	}
}

func TestAdv01_IssuerCaseChange(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	c := baseClaims(te)
	c["iss"] = strings.ToUpper(te.idp.srv.URL)
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: issuer with changed case was accepted")
	}
}

func TestAdv01_AudArrayWithoutUsButAzp(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	c := baseClaims(te)
	c["aud"] = []any{"some-other-client"}
	c["azp"] = "kvault-client"
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: a token whose aud omits us (azp only) was accepted")
	}
}

func TestAdv01_AudWrongString(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	c := baseClaims(te)
	c["aud"] = "attacker-client"
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: a token for a different audience was accepted")
	}
}

func TestAdv01_MissingExp(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	c := baseClaims(te)
	delete(c, "exp")
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: a token with no exp was accepted")
	}
}

func TestAdv01_ExpAsString(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	c := baseClaims(te)
	c["exp"] = fmt.Sprint(time.Now().Add(time.Hour).Unix()) // string, not number
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: a token with a string exp was accepted (parsed as 0 / never)")
	}
}

func TestAdv01_Expired(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	c := baseClaims(te)
	c["exp"] = time.Now().Add(-time.Minute).Unix()
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyJWT(te.idp.srv.URL, "kvault-client", m, tok); err == nil {
		t.Fatal("BROKEN: an expired token was accepted")
	}
}

func TestAdv01_NonceMismatch(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	cfg := te.store.Settings().OIDC
	c := baseClaims(te)
	c["nonce"] = "attacker-chosen"
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyIDToken(cfg, m, tok, "the-real-login-nonce"); err == nil {
		t.Fatal("BROKEN: an ID token whose nonce does not match the login was accepted")
	}
}

func TestAdv01_EmptyLoginNonce(t *testing.T) {
	te := setupTeam(t, false)
	m := advMeta(t, te)
	cfg := te.store.Settings().OIDC
	c := baseClaims(te)
	// token carries no nonce; verifying against an empty stored nonce must fail.
	tok := mkJWT(map[string]any{"alg": "RS256", "kid": "k1"}, c, rsSign(te.idp.key))
	if _, err := te.core.oidc.verifyIDToken(cfg, m, tok, ""); err == nil {
		t.Fatal("BROKEN: an ID token was accepted for a login with an empty nonce")
	}
}

// ======================================================================
// kvh_ login-token integrity and token confusion
// ======================================================================

func TestAdv01_TamperExpiryInHumanToken(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	// Decode, extend expiry far into the future, re-attach the old signature.
	rest := strings.TrimPrefix(alice, humanPrefix)
	b64, sig, _ := strings.Cut(rest, ".")
	body, _ := base64.RawURLEncoding.DecodeString(b64)
	var h Human
	json.Unmarshal(body, &h)
	h.Exp = time.Now().Add(1000 * time.Hour).Unix()
	nb, _ := json.Marshal(h)
	forged := humanPrefix + base64.RawURLEncoding.EncodeToString(nb) + "." + sig
	if c, _ := te.call(t, forged, "GET", "/v1/me", nil); c == 200 {
		t.Fatal("BROKEN: a login token with a tampered expiry was accepted")
	}
}

func TestAdv01_HumanTokenDuplicateEmailKey(t *testing.T) {
	te := setupTeam(t, false)
	// A JSON body with two "email" keys; HMAC is over bytes so this must not
	// verify unless kvault itself produced it.
	body := []byte(`{"email":"eve@corp.test","email":"root@corp.test","sub":"x","exp":` +
		fmt.Sprint(time.Now().Add(time.Hour).Unix()) + `}`)
	// sign with a wrong key guess (attacker has none): any forgery must fail.
	mac := hmac.New(sha256.New, []byte("guessed-key"))
	mac.Write(body)
	forged := humanPrefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if h := te.store.verifyHuman(forged); h != nil {
		t.Fatal("BROKEN: a forged login token with duplicate email keys verified")
	}
}

func TestAdv01_AgentTokenAtPersonAPI(t *testing.T) {
	te := setupTeam(t, false)
	tok := mustAgent(t, te.store, "bot", "", "llm")
	if c, _ := te.call(t, tok, "GET", "/v1/me", nil); c == 200 {
		t.Fatalf("BROKEN: a kva_ agent token authenticated as a person at /v1/me")
	}
}

func TestAdv01_HumanTokenMintsSessionAsAgent(t *testing.T) {
	te := setupTeam(t, false)
	// A kvh_ person token is handled by minterFor as a person (fine); but it
	// must never be accepted by the agent proxy path. Confirm it is not a
	// known agent hash.
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	if te.core.knownHash(hashToken(alice)) {
		t.Fatal("BROKEN: a person token is treated as a known agent hash")
	}
}

// ======================================================================
// Flow: cookie CSRF, open redirect, CLI hand-off, login CSRF
// ======================================================================

func TestAdv01_CookieDeleteSessionNoCsrf(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	// A bare cookie (no CSRF header) on a state-changing DELETE must not work.
	req, _ := http.NewRequest("DELETE", te.origin+"/v1/sessions/deadbeef", nil)
	req.AddCookie(&http.Cookie{Name: "kvh", Value: alice})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// With no valid auth the minter is unauthorized (401); a 404 "no such
	// session" would mean the cookie authenticated the request.
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent {
		t.Fatalf("BROKEN: a bare cookie authorised a state-changing DELETE: %d", resp.StatusCode)
	}
}

func TestAdv01_ReturnOpenRedirect(t *testing.T) {
	te := setupTeam(t, false)
	te.idp.mu.Lock()
	te.idp.who = map[string]any{"sub": "id-a", "email": "a@corp.test", "groups": []string{}}
	te.idp.mu.Unlock()
	idpClient := te.idp.srv.Client()
	idpClient.CheckRedirect = noRedirect.CheckRedirect
	for _, payload := range []string{"//evil.example", "/\\evil.example", "https://evil.example", "/%2F%2Fevil.example"} {
		r1, err := noRedirect.Get(te.origin + "/auth/login?return=" + url.QueryEscape(payload))
		if err != nil {
			t.Fatal(err)
		}
		loc1 := r1.Header.Get("Location")
		r1.Body.Close()
		r2, err := idpClient.Get(loc1)
		if err != nil {
			t.Fatal(err)
		}
		loc2 := r2.Header.Get("Location")
		r2.Body.Close()
		r3, err := noRedirect.Get(loc2)
		if err != nil {
			t.Fatal(err)
		}
		loc3 := r3.Header.Get("Location")
		r3.Body.Close()
		// Resolve the redirect the way a browser would and check it stays on
		// the kvault origin. A literal "%2F" in the path is not an open
		// redirect: the browser keeps it same-origin.
		base, _ := url.Parse(te.origin)
		ref, perr := url.Parse(loc3)
		if perr != nil {
			continue
		}
		target := base.ResolveReference(ref)
		if target.Host != base.Host {
			t.Fatalf("BROKEN: return=%q produced an off-site redirect to %q (host %q)", payload, loc3, target.Host)
		}
	}
}

func TestAdv01_CliCodeWithoutVerifier(t *testing.T) {
	te := setupTeam(t, false)
	te.idp.mu.Lock()
	te.idp.who = map[string]any{"sub": "id-a", "email": "a@corp.test", "email_verified": true, "groups": []string{}}
	te.idp.mu.Unlock()
	verifier := randToken(32)
	idpClient := te.idp.srv.Client()
	idpClient.CheckRedirect = noRedirect.CheckRedirect
	r1, _ := noRedirect.Get(te.origin + "/auth/login?port=5555&challenge=" + s256(verifier))
	loc1 := r1.Header.Get("Location")
	r1.Body.Close()
	r2, _ := idpClient.Get(loc1)
	loc2 := r2.Header.Get("Location")
	r2.Body.Close()
	req3, _ := http.NewRequest("GET", loc2, nil)
	for _, ck := range r1.Cookies() { // the same browser returns from the identity provider
		req3.AddCookie(ck)
	}
	r3, _ := noRedirect.Do(req3)
	page, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	loc3 := r3.Header.Get("Location")
	if m := confirmLinkRe.FindSubmatch(page); m != nil { // say yes on the confirmation page
		req4, _ := http.NewRequest("GET", te.origin+html.UnescapeString(string(m[1])), nil)
		for _, ck := range r1.Cookies() {
			req4.AddCookie(ck)
		}
		r4, _ := noRedirect.Do(req4)
		loc3 = r4.Header.Get("Location")
		r4.Body.Close()
	}
	cu, _ := url.Parse(loc3)
	code := cu.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in CLI redirect: %q", loc3)
	}
	// Redeem the code with the WRONG verifier.
	if c, _ := te.call(t, "", "POST", "/auth/token", map[string]string{"code": code, "verifier": randToken(32)}); c == 200 {
		t.Fatal("BROKEN: a CLI one-time code was redeemed without the matching verifier")
	}
	// And with no verifier at all.
	if c, _ := te.call(t, "", "POST", "/auth/token", map[string]string{"code": code}); c == 200 {
		t.Fatal("BROKEN: a CLI one-time code was redeemed with an empty verifier")
	}
}

// browserLogin drives the cookie (no-port) flow and returns the login
// start response and the callback response.
func (te *teamEnv) browserLogin(t *testing.T, who map[string]any) (start, callback *http.Response) {
	t.Helper()
	te.idp.mu.Lock()
	te.idp.who = who
	te.idp.mu.Unlock()
	idpClient := te.idp.srv.Client()
	idpClient.CheckRedirect = noRedirect.CheckRedirect
	r1, err := noRedirect.Get(te.origin + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	loc1 := r1.Header.Get("Location")
	r2, err := idpClient.Get(loc1)
	if err != nil {
		t.Fatal(err)
	}
	loc2 := r2.Header.Get("Location")
	r2.Body.Close()
	r3, err := noRedirect.Get(loc2) // a fresh client: the "victim" browser
	if err != nil {
		t.Fatal(err)
	}
	return r1, r3
}

func TestAdv01_LoginCSRFNoBrowserBinding(t *testing.T) {
	te := setupTeam(t, false)
	start, cb := te.browserLogin(t, map[string]any{"sub": "id-attacker", "email": "attacker@corp.test", "groups": []string{}})
	defer start.Body.Close()
	defer cb.Body.Close()
	// The login start sets no state cookie, so the callback is bound to no
	// particular browser: a callback URL handed to a victim logs that victim
	// in as the attacker (login CSRF).
	startSetsStateCookie := false
	for _, ck := range start.Cookies() {
		startSetsStateCookie = true
		_ = ck
	}
	gotSession := false
	for _, ck := range cb.Cookies() {
		if ck.Name == "kvh" && ck.Value != "" {
			gotSession = true
		}
	}
	if gotSession && !startSetsStateCookie {
		t.Fatal("BROKEN: login CSRF — /auth/login sets no browser-bound state cookie, so any browser completing the callback is logged in as the attacker")
	}
}

// ======================================================================
// Group / e-mail / claim injection into roles and grants
// ======================================================================

func TestAdv01_GroupNamedLikeAdminEmail(t *testing.T) {
	te := setupTeam(t, false)
	// admin role is keyed on the e-mail root@corp.test. A user who is in a
	// GROUP named exactly like that e-mail must not gain the admin role.
	mallory := te.login(t, "mallory@corp.test", "marketing", "root@corp.test")
	_, me := te.call(t, mallory, "GET", "/v1/me", nil)
	roles := fmt.Sprint(me["roles"])
	if strings.Contains(roles, "admin") {
		t.Fatalf("BROKEN: a group named like an admin's e-mail granted the admin role: %v", roles)
	}
}

func TestAdv01_GroupImpersonatesExtraClaimGrant(t *testing.T) {
	te := setupTeam(t, false)
	// The grant department:infra -> infra/* is configured for the "department"
	// extra claim. A user in the marketing department, but in a plain GROUP
	// literally named "department:infra", must not receive infra/*.
	mallory := te.login(t, "mallory@corp.test", "marketing", "department:infra")
	_, me := te.call(t, mallory, "GET", "/v1/me", nil)
	grants := fmt.Sprint(me["grants"])
	if strings.Contains(grants, "infra/*") {
		t.Fatalf("BROKEN: a plain group impersonated the department:infra extra-claim grant: %v", grants)
	}
}

func TestAdv01_PreferredUsernameUnverifiedIdentity(t *testing.T) {
	te := setupTeam(t, false)
	// No email claim, no email_verified: preferred_username becomes the
	// identity used for role matching, with no verification at all. Setting it
	// to an admin's e-mail must not confer the admin role.
	_, cb := te.browserLogin(t, map[string]any{"sub": "id-eve", "preferred_username": "root@corp.test"})
	defer cb.Body.Close()
	var tok string
	for _, ck := range cb.Cookies() {
		if ck.Name == "kvh" {
			tok = ck.Value
		}
	}
	if tok == "" {
		return // login refused outright: kvault holds
	}
	_, me := te.call(t, tok, "GET", "/v1/me", nil)
	roles := fmt.Sprint(me["roles"])
	if strings.Contains(roles, "admin") {
		t.Fatalf("BROKEN: an unverified preferred_username equal to an admin e-mail gained admin: %v", roles)
	}
}

func TestAdv01_EmailVerifiedFalseRejected(t *testing.T) {
	te := setupTeam(t, false)
	_, cb := te.browserLogin(t, map[string]any{"sub": "id-eve", "email": "eve@corp.test", "email_verified": false, "groups": []string{}})
	defer cb.Body.Close()
	for _, ck := range cb.Cookies() {
		if ck.Name == "kvh" && ck.Value != "" {
			t.Fatal("BROKEN: a login with email_verified=false was accepted")
		}
	}
	if cb.StatusCode == http.StatusFound {
		// a 302 to the CLI/app with no cookie would be surprising; the real
		// signal is the cookie above. A 302 here is the IdP->callback hop only
		// if it carries the cookie, already checked.
	}
}

// ======================================================================
// Split mode (keeper + front) preserves the login checks
// ======================================================================

func TestAdv01_SplitCookieCsrfStripped(t *testing.T) {
	te := setupTeam(t, true)
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	// An attacker page cannot set X-Kvault-Csrf cross-site; but even if a
	// client does, the front must not let a bare cookie drive a POST. Here we
	// send cookie + CSRF header through the split front.
	req, _ := http.NewRequest("POST", te.origin+"/v1/passkeys/challenge", strings.NewReader("{}"))
	req.AddCookie(&http.Cookie{Name: "kvh", Value: alice})
	req.Header.Set("X-Kvault-Csrf", "1")
	req.Header.Set("X-Kvault-Remote", "10.0.0.9:1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// The front strips x-kvault-* from the client, so the keeper sees no CSRF
	// header and rejects the cookie-only POST.
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("BROKEN(split): a cookie POST with a client-supplied X-Kvault-Csrf was honoured: %d", resp.StatusCode)
	}
}

func TestAdv01_SplitBearerStillWorks(t *testing.T) {
	te := setupTeam(t, true)
	alice := te.login(t, "alice@corp.test", "infra", "eng")
	if c, _ := te.call(t, alice, "GET", "/v1/me", nil); c != 200 {
		t.Fatalf("sanity: bearer auth through split front failed: %d", c)
	}
}
