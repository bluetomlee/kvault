package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// A small OpenID Connect client: authorization-code flow with PKCE, ID
// token verified against the provider's published keys. It works with any
// conforming provider (Okta, or an in-house SSO that speaks OIDC).

type oidcMeta struct {
	Issuer   string `json:"issuer"`
	AuthURL  string `json:"authorization_endpoint"`
	TokenURL string `json:"token_endpoint"`
	JWKSURL  string `json:"jwks_uri"`
}

type jwk struct {
	Kty, Kid, Alg, N, E, Crv, X, Y string
}

type oidcClient struct {
	hc   *http.Client
	mu   sync.Mutex
	meta map[string]*oidcMeta
	keys map[string][]jwk
	at   map[string]time.Time
}

func newOIDCClient(hc *http.Client) *oidcClient {
	return &oidcClient{hc: hc, meta: map[string]*oidcMeta{}, keys: map[string][]jwk{}, at: map[string]time.Time{}}
}

func (o *oidcClient) getJSON(u string, v any) error {
	if err := httpsOnly(u); err != nil {
		return err
	}
	resp, err := o.hc.Get(u)
	if err != nil {
		return errors.New("identity provider unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("identity provider returned status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// sameHostOrPublic refuses a URL taken from an issuer's metadata when it is
// on a different host than the issuer and that host is, or resolves to, an
// internal address.
func sameHostOrPublic(issuer, target string) error {
	a, err1 := url.Parse(issuer)
	b, err2 := url.Parse(target)
	if err1 != nil || err2 != nil {
		return errors.New("identity provider metadata is malformed")
	}
	if strings.EqualFold(a.Host, b.Host) {
		return nil
	}
	ips := []net.IP{net.ParseIP(b.Hostname())}
	if ips[0] == nil {
		var err error
		if ips, err = net.LookupIP(b.Hostname()); err != nil {
			return errors.New("identity provider metadata names a host that does not resolve")
		}
	}
	for _, ip := range ips {
		if internalIP(ip) {
			return errors.New("identity provider metadata points at an internal address on another host")
		}
	}
	return nil
}

func (o *oidcClient) discover(issuer string) (*oidcMeta, error) {
	o.mu.Lock()
	m := o.meta[issuer]
	o.mu.Unlock()
	if m != nil {
		return m, nil
	}
	m = &oidcMeta{}
	if err := o.getJSON(strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", m); err != nil {
		return nil, err
	}
	if m.Issuer != issuer {
		return nil, errors.New("identity provider metadata names a different issuer")
	}
	for _, u := range []string{m.AuthURL, m.TokenURL, m.JWKSURL} {
		if err := httpsOnly(u); err != nil {
			return nil, err
		}
	}
	// kvault itself fetches the keys and calls the token endpoint. An
	// issuer may keep those on another host, but its metadata must not be
	// able to point kvault at an address inside the network it runs in. (An
	// in-house provider with its keys on a second internal host is
	// configured with that URL explicitly.)
	for _, u := range []string{m.TokenURL, m.JWKSURL} {
		if err := sameHostOrPublic(issuer, u); err != nil {
			return nil, err
		}
	}
	o.mu.Lock()
	o.meta[issuer] = m
	o.mu.Unlock()
	return m, nil
}

func (o *oidcClient) jwks(m *oidcMeta, refresh bool) ([]jwk, error) {
	// Cached per key URL, not per issuer: two configurations may name the
	// same issuer and different key sets.
	o.mu.Lock()
	keys, at := o.keys[m.JWKSURL], o.at[m.JWKSURL]
	o.mu.Unlock()
	// Refetch on an unknown key id, but not more than once a minute.
	if keys != nil && (!refresh || time.Since(at) < time.Minute) {
		return keys, nil
	}
	var set struct{ Keys []jwk }
	if err := o.getJSON(m.JWKSURL, &set); err != nil {
		return nil, err
	}
	o.mu.Lock()
	o.keys[m.JWKSURL], o.at[m.JWKSURL] = set.Keys, time.Now()
	o.mu.Unlock()
	return set.Keys, nil
}

func b64int(s string) *big.Int {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return new(big.Int).SetBytes(b)
}

func verifyJWS(k jwk, alg string, signed, sig []byte) bool {
	digest := sha256.Sum256(signed)
	switch {
	case alg == "RS256" && k.Kty == "RSA":
		e := b64int(k.E)
		if !e.IsInt64() || k.N == "" {
			return false
		}
		pub := &rsa.PublicKey{N: b64int(k.N), E: int(e.Int64())}
		if pub.N.BitLen() < 2048 {
			return false
		}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil
	case alg == "ES256" && k.Kty == "EC" && k.Crv == "P-256" && len(sig) == 64:
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: b64int(k.X), Y: b64int(k.Y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return false
		}
		return ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

// verifyIDToken checks signature, issuer, audience, expiry and nonce, and
// returns the claims.
func (o *oidcClient) verifyIDToken(cfg *OIDCConfig, m *oidcMeta, token, nonce string) (map[string]any, error) {
	c, err := o.verifyJWT(cfg.Issuer, cfg.ClientID, m, token)
	if err != nil {
		return nil, err
	}
	if n, _ := c["nonce"].(string); nonce == "" || n != nonce {
		return nil, errors.New("ID token does not belong to this login")
	}
	return c, nil
}

// verifyJWT checks a token's signature against the issuer's published
// keys, and its issuer, audience and expiry.
func (o *oidcClient) verifyJWT(issuer, audience string, m *oidcMeta, token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("ID token is not a signed JWT")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	var hdr struct{ Alg, Kid string }
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &hdr) != nil {
		return nil, errors.New("ID token is malformed")
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return nil, fmt.Errorf("ID token signed with %q; only RS256 and ES256 are accepted", hdr.Alg)
	}
	ok := false
	for _, refresh := range []bool{false, true} {
		keys, err := o.jwks(m, refresh)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if (hdr.Kid == "" || k.Kid == hdr.Kid) && verifyJWS(k, hdr.Alg, []byte(parts[0]+"."+parts[1]), sig) {
				ok = true
			}
		}
		if ok {
			break
		}
	}
	if !ok {
		return nil, errors.New("ID token signature does not verify")
	}
	var c map[string]any
	if json.Unmarshal(pb, &c) != nil {
		return nil, errors.New("ID token is malformed")
	}
	if c["iss"] != issuer {
		return nil, errors.New("ID token is from a different issuer")
	}
	audOK := c["aud"] == audience
	if list, isList := c["aud"].([]any); isList {
		for _, a := range list {
			audOK = audOK || a == audience
		}
	}
	if !audOK {
		return nil, errors.New("ID token was issued to a different application")
	}
	if exp, _ := c["exp"].(float64); float64(time.Now().Unix()) >= exp {
		return nil, errors.New("ID token has expired")
	}
	if nbf, ok := c["nbf"].(float64); ok && float64(time.Now().Unix())+60 < nbf {
		return nil, errors.New("ID token is not valid yet")
	}
	return c, nil
}

func stringsOf(v any) []string {
	switch t := v.(type) {
	case string:
		if t != "" {
			return []string{t}
		}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (o *oidcClient) authURL(cfg *OIDCConfig, redirect, state, nonce, challenge string) (string, error) {
	m, err := o.discover(cfg.Issuer)
	if err != nil {
		return "", err
	}
	q := url.Values{
		"response_type": {"code"}, "client_id": {cfg.ClientID}, "redirect_uri": {redirect},
		"scope": {"openid email profile groups"}, "state": {state}, "nonce": {nonce},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(m.AuthURL, "?") {
		sep = "&"
	}
	return m.AuthURL + sep + q.Encode(), nil
}

// exchange trades the authorization code for an ID token and turns it into
// a Human. kvault asks for no refresh token and would ignore one: when the
// login expires the person logs in again.
func (o *oidcClient) exchange(cfg *OIDCConfig, clientSecret, redirect, code, verifier, nonce string) (*Human, error) {
	m, err := o.discover(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"client_id": {cfg.ClientID}, "code_verifier": {verifier},
	}
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	resp, err := o.hc.PostForm(m.TokenURL, form)
	if err != nil {
		return nil, errors.New("identity provider unreachable")
	}
	defer resp.Body.Close()
	var out struct {
		IDToken string `json:"id_token"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &out) != nil || out.IDToken == "" {
		return nil, fmt.Errorf("identity provider refused the login (status %d)", resp.StatusCode)
	}
	c, err := o.verifyIDToken(cfg, m, out.IDToken, nonce)
	if err != nil {
		return nil, err
	}
	h := &Human{Exp: time.Now().Add(humanTTL).Unix()}
	h.Sub, _ = c["sub"].(string)
	// The e-mail is the identity roles and grants hang on, so it has to be
	// one the provider vouches for. A display name a user can edit, such as
	// preferred_username, is not.
	h.Email, _ = c["email"].(string)
	if h.Sub == "" || h.Email == "" || !strings.Contains(h.Email, "@") || strings.ContainsAny(h.Email, ": /") {
		return nil, errors.New("ID token carries no usable subject and e-mail")
	}
	if v, present := c["email_verified"].(bool); (present && !v) || (!present && !cfg.TrustEmail) {
		return nil, errors.New("the identity provider has not marked this e-mail address as verified")
	}
	claim := cfg.GroupsClaim
	if claim == "" {
		claim = "groups"
	}
	// Plain group names may not contain ':' or '@': those shapes are
	// reserved for claim-derived groups ("department:infra") and e-mail
	// keys, which a self-named group must not be able to imitate.
	for _, g := range stringsOf(c[claim]) {
		if !strings.ContainsAny(g, ":@") {
			h.Groups = append(h.Groups, g)
		}
	}
	for _, extra := range cfg.ExtraClaims {
		for _, v := range stringsOf(c[extra]) {
			h.Groups = append(h.Groups, extra+":"+v)
		}
	}
	return h, nil
}
