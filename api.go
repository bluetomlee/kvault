package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The people-facing API. Everything here is off until an identity provider
// is configured (kvault settings oidc ...); a single-user installation
// never touches it.
//
//	GET  /auth/login            start a login (browser, or CLI with ?port=&challenge=)
//	GET  /auth/callback         the identity provider returns here
//	POST /auth/token            CLI: trade the one-time code for a login token
//	GET  /app                   the page for enrolling a key and approving things
//	GET  /v1/me
//	POST /v1/passkeys/challenge, POST /v1/passkeys
//	GET  /v1/pending
//	POST /v1/pending/<id>/challenge, POST /v1/pending/<id>/decide
//	POST /v1/sessions, DELETE /v1/sessions/<id>

type loginState struct {
	nonce, verifier, cliChallenge, ret string
	browser                            string // hash of the cookie that started this login
	cliPort                            int
	exp                                time.Time
}

type cliConfirm struct {
	token, challenge, browser, email string
	port                             int
	exp                              time.Time
}

type cliCode struct {
	token, challenge string
	exp              time.Time
}

type apiState struct {
	confirm map[string]*cliConfirm // CLI logins waiting for the person to say yes
	revoked map[string]time.Time   // signed-out login tokens, until they expire
	logins  map[string]*loginState
	codes   map[string]*cliCode
	chal    map[string][]byte // "<pending id>|<email>" or "reg|<email>" -> challenge
	chalAt  map[string]time.Time
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func s256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	return err == nil && json.Unmarshal(b, v) == nil
}

func unb64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	return b
}

// requestToken finds the caller's token: an Authorization header, or the
// login cookie. A cookie only counts on a state-changing request when the
// page's own script added the CSRF header, which another site cannot do.
type peerKey struct{}

// loginEnded reports whether the login with this token hash was signed out.
func (c *Core) loginEnded(hash string) bool {
	c.apiMu.Lock()
	defer c.apiMu.Unlock()
	_, out := c.api.revoked[hash]
	return out
}

// cookieName gives a cookie the __Host- prefix on an https origin. A
// browser then only accepts it from this exact host over TLS, so a sibling
// subdomain cannot plant one.
func cookieName(origin, name string) string {
	if strings.HasPrefix(origin, "https://") {
		return "__Host-" + name
	}
	return name
}

// oneCookie returns the cookie of that name, or "" if it is missing or
// present more than once (two would mean someone planted one).
func oneCookie(r *http.Request, name string) string {
	val, n := "", 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			val = c.Value
			n++
		}
	}
	if n != 1 {
		return ""
	}
	return val
}

func (c *Core) requestToken(r *http.Request) string {
	if t := bearer(r); t != "" {
		return t
	}
	v := oneCookie(r, cookieName(c.Store.Settings().Origin, "kvh"))
	if v == "" {
		return ""
	}
	return cookieGuard(r, v)
}

// cookieGuard: a cookie only counts on a state-changing request when the
// page's own script added the CSRF header, which another site cannot do.
func cookieGuard(r *http.Request, value string) string {
	if r.Method != http.MethodGet && r.Header.Get("X-Kvault-Csrf") != "1" {
		return ""
	}
	return value
}

// human returns the logged-in person, or nil.
func (c *Core) human(r *http.Request) *Human {
	st := c.Store.Settings()
	if st.OIDC == nil {
		return nil // logins end when the identity provider is removed
	}
	tok := c.requestToken(r)
	h := c.Store.verifyHuman(tok)
	peer, _ := r.Context().Value(peerKey{}).(string)
	if h == nil || c.isFrozen("user:"+h.Email) || c.signedOut(tok) || !h.here(peer) {
		return nil
	}
	return h
}

func (c *Core) setChallenge(key string, ch []byte) {
	c.apiMu.Lock()
	defer c.apiMu.Unlock()
	for k, at := range c.api.chalAt {
		if time.Since(at) > 2*time.Minute {
			delete(c.api.chal, k)
			delete(c.api.chalAt, k)
		}
	}
	c.api.chal[key], c.api.chalAt[key] = ch, time.Now()
}

// takeChallenge returns a challenge once.
func (c *Core) takeChallenge(key string) []byte {
	c.apiMu.Lock()
	defer c.apiMu.Unlock()
	ch, at := c.api.chal[key], c.api.chalAt[key]
	delete(c.api.chal, key)
	delete(c.api.chalAt, key)
	if time.Since(at) > 2*time.Minute {
		return nil
	}
	return ch
}

func (c *Core) signedOut(token string) bool {
	c.apiMu.Lock()
	defer c.apiMu.Unlock()
	_, out := c.api.revoked[hashToken(token)]
	return out
}

// API serves the people-facing endpoints.
func (c *Core) API(w http.ResponseWriter, r *http.Request, remote string) {
	c.Store.Refresh()
	r = r.WithContext(context.WithValue(r.Context(), peerKey{}, remote))
	secureHeaders(w) // on every response: pages, JSON, errors and redirects alike
	p := r.URL.Path
	switch {
	case p == "/v1/sessions" || strings.HasPrefix(p, "/v1/sessions/"):
		c.Sessions(w, r, Caller{Token: c.requestToken(r), Remote: remote})
	case p == "/auth/confirm" && r.Method == http.MethodGet:
		c.apiConfirm(w, r)
	case p == "/auth/logout" && r.Method == http.MethodPost:
		c.apiLogout(w, r)
	case p == "/v1/windows" && r.Method == http.MethodPost:
		c.apiWindow(w, r)
	case p == "/v1/workload/session" && r.Method == http.MethodPost:
		c.apiWorkload(w, r, remote)
	case p == "/auth/login" && r.Method == http.MethodGet:
		c.apiLogin(w, r)
	case p == "/auth/callback" && r.Method == http.MethodGet:
		c.apiCallback(w, r)
	case p == "/auth/token" && r.Method == http.MethodPost:
		c.apiToken(w, r)
	case p == "/app" && r.Method == http.MethodGet:
		c.apiPage(w, r)
	case strings.HasPrefix(p, "/static/") && r.Method == http.MethodGet:
		c.apiStatic(w, p)
	case p == "/v1/me" && r.Method == http.MethodGet:
		c.apiMe(w, r)
	case p == "/v1/passkeys/challenge" && r.Method == http.MethodPost:
		c.apiRegChallenge(w, r)
	case p == "/v1/passkeys" && r.Method == http.MethodPost:
		c.apiRegister(w, r)
	case p == "/v1/pending" && r.Method == http.MethodGet:
		c.apiPending(w, r)
	case strings.HasPrefix(p, "/v1/pending/") && r.Method == http.MethodPost:
		id, action, _ := strings.Cut(strings.TrimPrefix(p, "/v1/pending/"), "/")
		switch action {
		case "challenge":
			c.apiChallenge(w, r, id)
		case "decide":
			c.apiDecide(w, r, id)
		default:
			apiError(w, http.StatusNotFound, "not found")
		}
	default:
		apiError(w, http.StatusNotFound, "not found")
	}
}

func (c *Core) idpConfigured(w http.ResponseWriter) (Settings, bool) {
	st := c.Store.Settings()
	if st.OIDC == nil || st.Origin == "" {
		apiError(w, http.StatusNotFound, "no identity provider is configured on this kvault")
		return st, false
	}
	return st, true
}

func (c *Core) apiLogin(w http.ResponseWriter, r *http.Request) {
	st, ok := c.idpConfigured(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	ls := &loginState{nonce: randToken(16), verifier: randToken(32), ret: "/app", exp: time.Now().Add(10 * time.Minute)}
	if ps := q.Get("port"); ps != "" {
		port, err := strconv.Atoi(ps)
		if err != nil || port < 1024 || port > 65535 || len(q.Get("challenge")) != 43 {
			apiError(w, http.StatusBadRequest, "port and challenge are malformed")
			return
		}
		ls.cliPort, ls.cliChallenge = port, q.Get("challenge")
	} else if ret := q.Get("return"); strings.HasPrefix(ret, "/") && !strings.HasPrefix(ret, "//") && !strings.Contains(ret, "\\") && printable(ret) && !strings.Contains(ret, " ") {
		// Printable only: browsers drop tabs and newlines from a URL, which
		// would turn "/<tab>/evil.example" into "//evil.example".
		ls.ret = ret
	}
	// Tie the login to the browser that started it. Without this, someone
	// could start a login as themselves and get a victim's browser to
	// finish it, leaving the victim signed in to the attacker's account.
	binding := randToken(24)
	ls.browser = s256(binding)
	http.SetCookie(w, &http.Cookie{Name: cookieName(st.Origin, "kvs"), Value: binding, Path: "/", HttpOnly: true, MaxAge: 600,
		SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(st.Origin, "https://")})
	state := randToken(16)
	u, err := c.oidc.authURL(st.OIDC, st.Origin+"/auth/callback", state, ls.nonce, s256(ls.verifier))
	if err != nil {
		apiError(w, http.StatusBadGateway, err.Error())
		return
	}
	c.apiMu.Lock()
	for k, v := range c.api.logins {
		if time.Now().After(v.exp) {
			delete(c.api.logins, k)
		}
	}
	if len(c.api.logins) > 10000 {
		c.apiMu.Unlock()
		apiError(w, http.StatusTooManyRequests, "too many logins in progress")
		return
	}
	c.api.logins[state] = ls
	c.apiMu.Unlock()
	http.Redirect(w, r, u, http.StatusFound)
}

func (c *Core) apiCallback(w http.ResponseWriter, r *http.Request) {
	st, ok := c.idpConfigured(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	c.apiMu.Lock()
	ls := c.api.logins[q.Get("state")]
	delete(c.api.logins, q.Get("state"))
	c.apiMu.Unlock()
	e := &AuditEntry{Mode: "login", Path: "/auth/callback"}
	fail := func(code int, reason string) {
		e.Decision, e.Status, e.Reason = "deny", code, reason
		c.Audit.Log(e)
		apiError(w, code, reason)
	}
	if ls == nil || time.Now().After(ls.exp) || q.Get("code") == "" {
		fail(http.StatusBadRequest, "this login was not started here, or it expired")
		return
	}
	binding := oneCookie(r, cookieName(st.Origin, "kvs"))
	if binding == "" || s256(binding) != ls.browser {
		fail(http.StatusBadRequest, "this login was started in a different browser")
		return
	}
	secret := ""
	if len(st.OIDC.SecretCipher) > 0 {
		b, err := c.Store.openBlob("oidc-client-secret", st.OIDC.SecretNonce, st.OIDC.SecretCipher)
		if err != nil {
			fail(http.StatusInternalServerError, "identity provider configuration is damaged")
			return
		}
		secret = string(b)
	}
	h, err := c.oidc.exchange(st.OIDC, secret, st.Origin+"/auth/callback", q.Get("code"), ls.verifier, ls.nonce)
	if err != nil {
		fail(http.StatusForbidden, err.Error())
		return
	}
	if !st.OIDC.Roaming {
		peer, _ := r.Context().Value(peerKey{}).(string)
		if host, _, err := net.SplitHostPort(peer); err == nil {
			peer = host
		}
		if net.ParseIP(peer) != nil {
			h.Addr = peer
		}
	}
	e.Agent = "user:" + h.Email
	if st.frozen("user:" + h.Email) {
		fail(http.StatusForbidden, "this account is frozen")
		return
	}
	token := c.Store.signHuman(*h)
	e.Decision = "allow"
	if c.Audit.Log(e) != nil {
		apiError(w, http.StatusInternalServerError, "audit log unavailable")
		return
	}
	if ls.cliPort != 0 {
		// A link can start this flow as easily as the CLI can, and single
		// sign-on would carry it through without a click. So before a
		// program on this computer is handed a login, the person is asked.
		id := randToken(24)
		c.apiMu.Lock()
		for k, v := range c.api.confirm {
			if time.Now().After(v.exp) {
				delete(c.api.confirm, k)
			}
		}
		c.api.confirm[id] = &cliConfirm{token: token, challenge: ls.cliChallenge, browser: ls.browser, email: h.Email, port: ls.cliPort, exp: time.Now().Add(2 * time.Minute)}
		c.apiMu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, confirmHTML, html.EscapeString(h.Email), ls.cliPort, url.QueryEscape(id))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(st.Origin, "kvs"), Path: "/", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(st.Origin, "kvh"), Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(st.Origin, "https://"), Expires: time.Unix(h.Exp, 0),
	})
	http.Redirect(w, r, ls.ret, http.StatusFound)
}

const confirmHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>kvault</title><link rel="stylesheet" href="/static/app.css"></head>
<body><main>
<h1>Sign in a command-line tool?</h1>
<p>A program on this computer is asking to be signed in to kvault as <strong>%s</strong>. It is listening on local port %d.</p>
<p>Continue only if you just ran <code>kvault login</code> yourself. If you got here by following a link, close this tab.</p>
<p><a class="go" href="/auth/confirm?c=%s">Yes, sign it in</a></p>
</main></body></html>`

// apiConfirm completes a CLI login after the person said yes, in the same
// browser that started it.
func (c *Core) apiConfirm(w http.ResponseWriter, r *http.Request) {
	st := c.Store.Settings()
	c.apiMu.Lock()
	cf := c.api.confirm[r.URL.Query().Get("c")]
	delete(c.api.confirm, r.URL.Query().Get("c"))
	c.apiMu.Unlock()
	binding := oneCookie(r, cookieName(st.Origin, "kvs"))
	if cf == nil || time.Now().After(cf.exp) || binding == "" || s256(binding) != cf.browser {
		apiError(w, http.StatusBadRequest, "nothing to confirm here, or it expired")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(st.Origin, "kvs"), Path: "/", MaxAge: -1})
	// Hand the CLI a one-time code, not the token: the token is only
	// released to whoever holds the PKCE verifier that started this.
	code := randToken(24)
	c.apiMu.Lock()
	c.api.codes[code] = &cliCode{token: cf.token, challenge: cf.challenge, exp: time.Now().Add(time.Minute)}
	c.apiMu.Unlock()
	http.Redirect(w, r, fmt.Sprintf("http://127.0.0.1:%d/cb?code=%s", cf.port, code), http.StatusFound)
}

// apiLogout ends a login: the cookie is cleared and the token is refused
// from now on, wherever it was copied to.
func (c *Core) apiLogout(w http.ResponseWriter, r *http.Request) {
	tok := c.requestToken(r)
	h := c.Store.verifyHuman(tok)
	if h == nil {
		apiError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	c.apiMu.Lock()
	for k, exp := range c.api.revoked {
		if time.Now().After(exp) {
			delete(c.api.revoked, k)
		}
	}
	c.api.revoked[hashToken(tok)] = time.Unix(h.Exp, 0)
	c.apiMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName(c.Store.Settings().Origin, "kvh"), Path: "/", MaxAge: -1})
	c.Audit.Log(&AuditEntry{Mode: "login", Agent: "user:" + h.Email, Decision: "allow", Reason: "signed out"})
	writeJSON(w, http.StatusOK, map[string]bool{"signed_out": true})
}

func (c *Core) apiToken(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code, Verifier string }
	if !readJSON(r, &in) {
		apiError(w, http.StatusBadRequest, "malformed request")
		return
	}
	c.apiMu.Lock()
	cc := c.api.codes[in.Code]
	delete(c.api.codes, in.Code)
	c.apiMu.Unlock()
	if cc == nil || time.Now().After(cc.exp) || s256(in.Verifier) != cc.challenge {
		apiError(w, http.StatusForbidden, "code is unknown, expired, or not yours")
		return
	}
	h := c.Store.verifyHuman(cc.token)
	if h == nil {
		apiError(w, http.StatusForbidden, "login expired")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": cc.token, "email": h.Email, "expires_at": time.Unix(h.Exp, 0).UTC().Format(time.RFC3339)})
}

func (c *Core) apiMe(w http.ResponseWriter, r *http.Request) {
	h := c.human(r)
	if h == nil {
		apiError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	st := c.Store.Settings()
	roles := []string{}
	for _, role := range []string{"admin", "approver", "auditor"} {
		if st.hasRole(h, role) {
			roles = append(roles, role)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email": h.Email, "groups": h.Groups, "roles": roles, "grants": st.grantsFor(h),
		"has_key": c.Store.Passkey(h.Email) != nil, "rp_id": st.rpID(),
	})
}

func (c *Core) apiRegChallenge(w http.ResponseWriter, r *http.Request) {
	h := c.human(r)
	if h == nil {
		apiError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	if c.Store.Passkey(h.Email) != nil {
		apiError(w, http.StatusConflict, "a security key is already registered for you; an administrator must remove it before another can be added")
		return
	}
	ch := make([]byte, 32)
	rand.Read(ch)
	c.setChallenge("reg|"+strings.ToLower(h.Email), ch)
	uid := sha256.Sum256([]byte(strings.ToLower(h.Email)))
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": base64.RawURLEncoding.EncodeToString(ch), "rp_id": c.Store.Settings().rpID(),
		"user_id": base64.RawURLEncoding.EncodeToString(uid[:16]), "user_name": h.Email,
	})
}

// apiRegister accepts a new security key. It does not become usable until
// someone else vouches for it: a login session alone (which can be stolen)
// must never be enough to bind a key to an account.
func (c *Core) apiRegister(w http.ResponseWriter, r *http.Request) {
	h := c.human(r)
	if h == nil {
		apiError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	var in struct{ AttestationObject, ClientDataJSON, Name string }
	if !readJSON(r, &in) {
		apiError(w, http.StatusBadRequest, "malformed request")
		return
	}
	st := c.Store.Settings()
	ch := c.takeChallenge("reg|" + strings.ToLower(h.Email))
	if ch == nil || c.Store.Passkey(h.Email) != nil {
		apiError(w, http.StatusBadRequest, "no registration in progress")
		return
	}
	pk, err := parseRegistration(unb64(in.AttestationObject), unb64(in.ClientDataJSON), st.Origin, st.rpID(), ch)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	pk.Name = plainText(clip(in.Name, 60))
	fp := sha256.Sum256(append(append([]byte(nil), pk.X...), pk.Y...))
	email := h.Email
	item := &Pending{Kind: "enroll", Subject: email, Detail: "security key " + hex.EncodeToString(fp[:6]) + " " + pk.Name}
	ok := c.Approvals.Park(item, 24*time.Hour, func() error {
		if c.Store.Passkey(email) != nil {
			return fmt.Errorf("%s already has a key", email)
		}
		return c.Store.SetPasskey(email, pk)
	})
	if !ok {
		apiError(w, http.StatusTooManyRequests, "a registration of yours is already waiting to be vouched for (or too many are waiting)")
		return
	}
	c.Audit.Log(&AuditEntry{Mode: "enroll", Agent: "user:" + email, Decision: "pending", Reason: item.Detail})
	writeJSON(w, http.StatusAccepted, map[string]string{"id": item.ID, "code": item.Code, "status": "waiting for someone to vouch for this key"})
}

// isMine reports whether an item concerns the person's own agent or key.
// Those they may turn down without a touch; anyone else's takes one, so a
// stolen login cannot go round denying other people's requests.
func isMine(h *Human, p *Pending) bool {
	return strings.EqualFold(h.Email, p.Subject) || (p.Owner != "" && strings.EqualFold(h.Email, p.Owner))
}

// mayDecide says whether a person may approve an item.
func mayDecide(st Settings, h *Human, p *Pending) bool {
	switch p.Kind {
	case "enroll": // never your own key
		return !strings.EqualFold(h.Email, p.Subject) && (st.hasRole(h, "approver") || st.hasRole(h, "admin"))
	case "authorize": // only your own agents
		return strings.EqualFold(h.Email, p.Subject)
	case "window": // the approver who asked for it, by touching their key
		return strings.EqualFold(h.Email, p.Subject) && st.hasRole(h, "approver")
	default:
		return st.hasRole(h, "approver") || (p.Owner != "" && strings.EqualFold(h.Email, p.Owner))
	}
}

func (c *Core) apiPending(w http.ResponseWriter, r *http.Request) {
	h := c.human(r)
	if h == nil {
		apiError(w, http.StatusUnauthorized, "not logged in")
		return
	}
	st := c.Store.Settings()
	type row struct {
		*Pending
		CanDecide bool `json:"can_decide"`
		Mine      bool `json:"mine"`
	}
	out := []row{}
	for _, p := range c.Approvals.List() {
		can := mayDecide(st, h, p)
		if can || strings.EqualFold(p.Subject, h.Email) || st.hasRole(h, "auditor") {
			out = append(out, row{p, can, isMine(h, p)})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// apiChallenge issues the security-key challenge for one item. It is the
// hash of everything the person is shown plus a fresh nonce, so the touch
// approves this item's exact content, once.
func (c *Core) apiChallenge(w http.ResponseWriter, r *http.Request, id string) {
	h := c.human(r)
	p := c.Approvals.Get(id)
	if h == nil || p == nil || !mayDecide(c.Store.Settings(), h, p) {
		apiError(w, http.StatusForbidden, "not found, or not yours to decide")
		return
	}
	pk := c.Store.Passkey(h.Email)
	if pk == nil {
		apiError(w, http.StatusForbidden, "register a security key first")
		return
	}
	nonce := make([]byte, 16)
	rand.Read(nonce)
	sum := sha256.Sum256(bytes.Join([][]byte{p.digest(), nonce, []byte("approve")}, nil))
	c.setChallenge(id+"|"+strings.ToLower(h.Email), sum[:])
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "rp_id": c.Store.Settings().rpID(),
		"credential_id": base64.RawURLEncoding.EncodeToString(pk.ID), "item": p,
	})
}

func (c *Core) apiDecide(w http.ResponseWriter, r *http.Request, id string) {
	h := c.human(r)
	p := c.Approvals.Get(id)
	st := c.Store.Settings()
	if h == nil || p == nil || !mayDecide(st, h, p) {
		apiError(w, http.StatusForbidden, "not found, or not yours to decide")
		return
	}
	var in struct {
		Approve                                      bool
		AuthenticatorData, ClientDataJSON, Signature string
	}
	if !readJSON(r, &in) {
		apiError(w, http.StatusBadRequest, "malformed request")
		return
	}
	e := &AuditEntry{Mode: "approval", Agent: "user:" + h.Email, Decision: "deny", Path: p.Path, Host: p.Host, Method: p.Method, Secrets: p.Secrets,
		Reason: fmt.Sprintf("%s %s %s", p.Kind, p.ID, p.Subject+p.Agent)}
	if in.Approve || !isMine(h, p) {
		pk := c.Store.Passkey(h.Email)
		ch := c.takeChallenge(id + "|" + strings.ToLower(h.Email))
		if pk == nil || ch == nil {
			apiError(w, http.StatusForbidden, "no challenge outstanding: ask for one and touch your key")
			return
		}
		count, err := verifyAssertion(pk, st.Origin, st.rpID(), ch, unb64(in.AuthenticatorData), unb64(in.ClientDataJSON), unb64(in.Signature))
		if err != nil {
			e.Reason += ": " + err.Error()
			c.Audit.Log(e)
			apiError(w, http.StatusForbidden, err.Error())
			return
		}
		if err := c.Store.BumpPasskey(h.Email, pk.ID, count); err != nil {
			e.Reason += ": " + err.Error()
			c.Audit.Log(e)
			apiError(w, http.StatusForbidden, err.Error())
			return
		}
	}
	if in.Approve {
		e.Decision = "allow"
	}
	// Record the decision before acting on it.
	if c.Audit.Log(e) != nil {
		apiError(w, http.StatusInternalServerError, "audit log unavailable")
		return
	}
	done, err := c.Approvals.DecideHuman(id, h, in.Approve)
	if err != nil {
		apiError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"done": done, "approved": in.Approve})
}

func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

func (c *Core) apiPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := c.idpConfigured(w); !ok {
		return
	}
	if c.human(r) == nil {
		http.Redirect(w, r, "/auth/login?return=/app", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, appHTML)
}

func (c *Core) apiStatic(w http.ResponseWriter, p string) {
	switch p {
	case "/static/app.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, appJS)
	case "/static/app.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		io.WriteString(w, appCSS)
	default:
		http.NotFound(w, nil)
	}
}

// notify tells the configured webhooks (a chat bot, typically) about an
// event. The code lets a person check that the chat message and the
// approval screen describe the same thing.
func (c *Core) notify(event string, p *Pending, text string) {
	st := c.Store.Settings()
	if len(st.Notify) == 0 {
		return
	}
	msg := map[string]any{"event": event, "text": text}
	if p != nil {
		// A copy taken under the lock: the item itself may be decided
		// while this is being written out.
		if cp := c.Approvals.Get(p.ID); cp != nil {
			p = cp
		}
		msg["id"], msg["kind"], msg["code"], msg["item"] = p.ID, p.Kind, p.Code, p
		if st.Origin != "" {
			msg["url"] = st.Origin + "/app"
		}
	}
	body, _ := json.Marshal(msg)
	for _, u := range st.Notify {
		go func(u string) {
			hc := *c.NotifyClient // never follow a redirect, however the client was set up
			hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			resp, err := hc.Post(u, "application/json", bytes.NewReader(body))
			if err == nil {
				resp.Body.Close()
			}
		}(u)
	}
}

// plainText makes a string safe to drop into a chat message: whatever a
// chat client might treat as markup, a link, a line break or a change of
// text direction becomes '?'. The fields it is used on come from agents and
// from people's browsers, and the reader is about to make a decision.
func plainText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case strings.ContainsRune(" ./:_@,=%&?+-", r):
			return r
		}
		return '?'
	}, clip(s, 200))
}

func describe(p *Pending) string {
	// Every secret, in full: a notification that named only the first few
	// would ask a person to agree to a list they cannot see.
	names := make([]string, 0, len(p.Secrets))
	for _, n := range p.Secrets {
		names = append(names, plainText(n))
	}
	secrets := strings.Join(names, ",")
	switch p.Kind {
	case "enroll":
		return fmt.Sprintf("%s wants to register %s. Someone who knows them must vouch for it. Code %s", plainText(p.Subject), plainText(p.Detail), p.Code)
	case "authorize":
		ref := ""
		if p.Reference != "" {
			ref = " Reference " + plainText(p.Reference) + "."
		}
		return fmt.Sprintf("%s: touch your security key to give your agent %s (%s).%s Code %s", plainText(p.Subject), secrets, plainText(p.Detail), ref, p.Code)
	case "window":
		return fmt.Sprintf("%s wants to pre-approve agent %s using %s: %s. Code %s", plainText(p.Subject), plainText(p.Agent), secrets, plainText(p.Detail), p.Code)
	}
	return fmt.Sprintf("Agent %s wants %s %s%s using %s. Needs %d approval(s). Code %s", plainText(p.Agent), plainText(p.Method), plainText(p.Host), plainText(clip(p.Path, 120)), secrets, p.Need, p.Code)
}

const appHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>kvault</title><link rel="stylesheet" href="/static/app.css"></head>
<body><main>
<h1>kvault</h1>
<p id="who" class="muted">Loading…</p>
<p><button id="out">Sign out</button></p>
<section id="key"></section>
<h2>Waiting for a decision</h2>
<p class="muted">Compare the code with the one in your chat notification before you touch your key. If they differ, deny.</p>
<div id="items"></div>
<p id="msg" role="status"></p>
</main><script src="/static/app.js"></script></body></html>`

const appCSS = `:root{color-scheme:light dark;--line:#c9d1d9;--accent:#0b6e63;--bad:#b3261e}
body{font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:0}
main{max-width:760px;margin:0 auto;padding:32px 20px}
h1{margin:0 0 4px}h2{margin-top:32px;font-size:18px}
.muted{opacity:.7;font-size:14px}
.item{border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:12px 0}
.item dl{display:grid;grid-template-columns:110px 1fr;gap:2px 12px;margin:8px 0;font-size:14px}
.item dt{opacity:.7}.item dd{margin:0;word-break:break-all;font-family:ui-monospace,Menlo,monospace}
.code{font:600 22px ui-monospace,Menlo,monospace;letter-spacing:.12em}
button{font:inherit;padding:7px 16px;border-radius:6px;border:1px solid var(--line);background:none;color:inherit;cursor:pointer;margin-right:8px}
button.go,a.go{background:var(--accent);border-color:var(--accent);color:#fff}
a.go{display:inline-block;padding:7px 16px;border-radius:6px;text-decoration:none}
button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
#msg{color:var(--bad);min-height:1.6em}`

const appJS = `"use strict";
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };
async function api(path, body) {
  const r = await fetch(path, {method: body === undefined ? "GET" : "POST", credentials: "same-origin",
    headers: {"Content-Type": "application/json", "X-Kvault-Csrf": "1"}, body: body === undefined ? undefined : JSON.stringify(body)});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || ("request failed: " + r.status));
  return j;
}
function say(m) { $("msg").textContent = m || ""; }
async function register() {
  try {
    say("");
    const o = await api("/v1/passkeys/challenge", {});
    const cred = await navigator.credentials.create({publicKey: {
      rp: {id: o.rp_id, name: "kvault"}, user: {id: unb64(o.user_id), name: o.user_name, displayName: o.user_name},
      challenge: unb64(o.challenge), pubKeyCredParams: [{type: "public-key", alg: -7}],
      authenticatorSelection: {userVerification: "discouraged", residentKey: "discouraged"}, attestation: "none", timeout: 60000}});
    const res = await api("/v1/passkeys", {attestationObject: b64(cred.response.attestationObject), clientDataJSON: b64(cred.response.clientDataJSON), name: navigator.platform || ""});
    say("Key submitted. Ask a colleague with the approver role to vouch for it. Code " + res.code);
    load();
  } catch (e) { say(e.message); }
}
async function decide(id, approve, mine) {
  try {
    say("");
    let body = {approve: false};
    if (approve || !mine) {
      const o = await api("/v1/pending/" + id + "/challenge", {});
      const a = await navigator.credentials.get({publicKey: {challenge: unb64(o.challenge), rpId: o.rp_id,
        allowCredentials: [{type: "public-key", id: unb64(o.credential_id)}], userVerification: "discouraged", timeout: 60000}});
      body = {approve: approve, authenticatorData: b64(a.response.authenticatorData), clientDataJSON: b64(a.response.clientDataJSON), signature: b64(a.response.signature)};
    }
    const res = await api("/v1/pending/" + id + "/decide", body);
    say(res.done ? "" : "Recorded. This one needs another person as well.");
    load();
  } catch (e) { say(e.message); }
}
function row(dl, k, v) { if (v === undefined || v === "" || v === null) return; dl.append(el("dt", k), el("dd", String(v))); }
async function load() {
  let me;
  try { me = await api("/v1/me"); } catch (e) { location.href = "/auth/login?return=/app"; return; }
  $("who").textContent = me.email + (me.roles.length ? " · " + me.roles.join(", ") : "");
  const key = $("key"); key.replaceChildren();
  if (!me.has_key) {
    key.append(el("p", "You have no security key registered here yet."));
    const b = el("button", "Register my security key", "go"); b.addEventListener("click", register); key.append(b);
  }
  const box = $("items"); box.replaceChildren();
  const list = await api("/v1/pending");
  if (!list.length) box.append(el("p", "Nothing is waiting.", "muted"));
  for (const p of list) {
    const d = el("div", null, "item");
    d.append(el("div", ({request: "Agent request", enroll: "New security key", authorize: "Hand secrets to your agent", window: "Approve in advance"})[p.kind] || p.kind));
    d.append(el("div", p.code, "code"));
    const dl = el("dl");
    row(dl, "agent", p.agent); row(dl, "works for", p.owner); row(dl, "person", p.subject); row(dl, "method", p.method); row(dl, "host", p.host);
    row(dl, "path", p.path); row(dl, "query", p.query); row(dl, "operation", p.target);
    if (p.kind === "request") { row(dl, "content type", p.content_type); row(dl, "body", p.body_bytes + " bytes"); row(dl, "body sha256", p.body_sha256); }
    for (const h of (Array.isArray(p.headers) ? p.headers : [])) row(dl, "header", h);
    row(dl, "secrets", (p.secrets || []).join(", ")); row(dl, "detail", p.detail);
    row(dl, "approvals", (Array.isArray(p.approved_by) ? p.approved_by : []).length + " of " + p.need);
    row(dl, "approved by", (Array.isArray(p.approved_by) ? p.approved_by : []).join(", "));
    row(dl, "reference", p.reference);
    row(dl, "needs a person because", p.reason);
    row(dl, "asked at", p.created); row(dl, "waits until", p.expires);
    d.append(dl);
    if (p.can_decide) {
      const yes = el("button", "Approve with my key", "go"); yes.addEventListener("click", () => decide(p.id, true, p.mine));
      const no = el("button", "Deny"); no.addEventListener("click", () => decide(p.id, false, p.mine));
      d.append(yes, no);
    }
    box.append(d);
  }
}
$("out").addEventListener("click", async () => { try { await api("/auth/logout", {}); } catch (e) {} location.href = "/auth/login?return=/app"; });
load(); setInterval(load, 5000);`
