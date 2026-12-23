package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// httpSpec describes one HTTP call kvault makes on its own behalf.
type httpSpec struct {
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// credSpec is the encrypted value of an "oauth" or "dynamic" secret.
//
// oauth: kvault holds the client secret and refresh token, exchanges them
// for a short-lived access token and injects that. Without a refresh token
// it uses the client-credentials grant.
//
// dynamic: kvault calls Mint with a bootstrap credential (kept in Headers
// or Body), reads the new credential from TokenField in the JSON response,
// gives each agent its own, and calls Revoke when the lease ends. In Revoke,
// "{token}" stands for the minted credential.
type credSpec struct {
	TokenURL     string `json:"token_url,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`

	Mint       *httpSpec `json:"mint,omitempty"`
	TokenField string    `json:"token_field,omitempty"`
	TTLSeconds int       `json:"ttl_seconds,omitempty"`
	Revoke     *httpSpec `json:"revoke,omitempty"`
}

func httpsOnly(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		shown := "that value"
		if err == nil && u.Host != "" {
			shown = u.Scheme + "://" + u.Host // never echo credentials or a query that may hold one
		}
		return fmt.Errorf("%s must be an https URL", shown)
	}
	return nil
}

func parseCredSpec(kind string, b []byte) (*credSpec, error) {
	var c credSpec
	if err := strictJSON(b, &c); err != nil {
		return nil, fmt.Errorf("%s secret must be a JSON object: %w", kind, err)
	}
	switch kind {
	case "oauth":
		if c.TokenURL == "" || c.ClientID == "" || (c.ClientSecret == "" && c.RefreshToken == "") {
			return nil, errors.New("oauth secret needs token_url, client_id and a client_secret or refresh_token")
		}
		return &c, httpsOnly(c.TokenURL)
	case "dynamic":
		if c.Mint == nil {
			return nil, errors.New("dynamic secret needs a mint request")
		}
		if err := httpsOnly(c.Mint.URL); err != nil {
			return nil, err
		}
		if c.Revoke != nil {
			if err := httpsOnly(strings.ReplaceAll(c.Revoke.URL, "{token}", "t")); err != nil {
				return nil, err
			}
		}
		if c.TokenField == "" {
			c.TokenField = "token"
		}
		if c.TTLSeconds <= 0 {
			c.TTLSeconds = 300
		}
		return &c, nil
	}
	return nil, fmt.Errorf("unknown secret kind %q", kind)
}

type lease struct {
	token     string
	exp       time.Time
	revoke    *httpSpec
	agentHash string
}

// slot serialises minting for one (secret, agent) pair, so a slow token
// endpoint stalls only the callers waiting for that credential.
type slot struct {
	mu sync.Mutex
	l  *lease
}

// Minter turns oauth and dynamic secrets into short-lived credentials and
// caches them until they expire.
type Minter struct {
	mu     sync.Mutex
	slots  map[string]*slot
	store  *Store
	rt     func() http.RoundTripper
	stop   chan struct{}
	closed atomic.Bool
	// known reports whether a token hash still belongs to a live agent or
	// session; leases of the ones that are gone get revoked.
	known func(hash string) bool
}

const (
	revokeGrace    = 10 * time.Second
	minMintedBytes = 8 // anything shorter is not a credential worth trusting
)

func NewMinter(store *Store, rt func() http.RoundTripper) *Minter {
	m := &Minter{slots: map[string]*slot{}, store: store, rt: rt, stop: make(chan struct{}), known: store.HasAgentHash}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				m.sweep(false)
			case <-m.stop:
				return
			}
		}
	}()
	return m
}

// Close revokes every outstanding dynamic credential.
func (m *Minter) Close() {
	m.closed.Store(true) // nothing is minted from here on: it would never be revoked
	close(m.stop)
	m.sweep(true)
}

// sweep revokes leases that expired or whose agent no longer exists. A
// slot is emptied and removed from the map while its lock is held, so a
// concurrent Token either sees the old lease or starts on a fresh slot;
// nothing can be minted into a slot the map no longer knows.
func (m *Minter) sweep(all bool) {
	m.mu.Lock()
	slots := make(map[string]*slot, len(m.slots))
	for k, s := range m.slots {
		slots[k] = s
	}
	m.mu.Unlock()
	for k, s := range slots {
		if all {
			s.mu.Lock() // at shutdown, wait for a mint in flight
		} else if !s.mu.TryLock() {
			continue
		}
		l := s.l
		gone := l != nil && l.agentHash != "" && !m.known(l.agentHash)
		if l != nil && !all && !gone && !time.Now().After(l.exp.Add(revokeGrace)) {
			s.mu.Unlock()
			continue
		}
		s.l = nil
		m.mu.Lock()
		if m.slots[k] == s {
			delete(m.slots, k)
		}
		m.mu.Unlock()
		s.mu.Unlock()
		if l != nil {
			m.revoke(l)
		}
	}
}

func (m *Minter) client() *http.Client {
	return &http.Client{
		Transport: m.rt(),
		Timeout:   20 * time.Second,
		// A redirect would replay the client secret, refresh token or
		// bootstrap credential to wherever the endpoint points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (m *Minter) revoke(l *lease) {
	if l.revoke == nil {
		return
	}
	sub := func(s string) string { return strings.ReplaceAll(s, "{token}", l.token) }
	spec := httpSpec{Method: l.revoke.Method, URL: sub(l.revoke.URL), Body: sub(l.revoke.Body), Headers: map[string]string{}}
	for k, v := range l.revoke.Headers {
		spec.Headers[k] = sub(v)
	}
	if spec.Method == "" {
		spec.Method = http.MethodDelete
	}
	if resp, err := m.do(spec); err == nil {
		resp.Body.Close()
	}
}

func (m *Minter) do(spec httpSpec) (*http.Response, error) {
	method := spec.Method
	if method == "" {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, spec.URL, strings.NewReader(spec.Body))
	if err != nil {
		return nil, err
	}
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}
	return m.client().Do(req)
}

// leaseKey scopes a lease. An oauth token is shared by the agents allowed
// to use the secret; a dynamic credential belongs to one agent token.
func leaseKey(sec *Secret, agentHash string) string {
	key := sec.Name + "|" + sec.Created.Format(time.RFC3339Nano)
	if sec.Kind == "dynamic" {
		key += "|" + agentHash
	}
	return key
}

func (m *Minter) slot(key string, create bool) *slot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.slots[key]
	if s == nil && create {
		s = &slot{}
		m.slots[key] = s
	}
	return s
}

// Cached returns the live credential for sec, if one was already minted. It
// never mints: it exists so responses can be scrubbed of a credential that
// an earlier request put into play.
func (m *Minter) Cached(sec *Secret, agentHash string) string {
	s := m.slot(leaseKey(sec, agentHash), false)
	if s == nil || !s.mu.TryLock() {
		return ""
	}
	defer s.mu.Unlock()
	if s.l == nil {
		return ""
	}
	return s.l.token
}

// Token returns the credential to inject for sec on behalf of an agent.
func (m *Minter) Token(sec *Secret, plain []byte, agentHash string) (string, error) {
	key := leaseKey(sec, agentHash)
	var s *slot
	for {
		s = m.slot(key, true)
		s.mu.Lock()
		if m.slot(key, false) == s {
			break
		}
		s.mu.Unlock() // swept between lookup and lock: take the new slot
	}
	defer s.mu.Unlock()
	if m.closed.Load() {
		return "", errors.New("kvault is shutting down")
	}
	if l := s.l; l != nil {
		if time.Now().Before(l.exp) {
			return l.token, nil
		}
		s.l = nil
		go m.revoke(l)
	}
	spec, err := parseCredSpec(sec.Kind, plain)
	if err != nil {
		return "", err
	}
	var l *lease
	if sec.Kind == "oauth" {
		l, err = m.oauth(sec, spec)
	} else {
		l, err = m.mint(spec)
	}
	if err == nil && len(l.token) < minMintedBytes {
		err = errors.New("endpoint returned an implausibly short credential")
	}
	if err != nil {
		return "", fmt.Errorf("could not obtain a credential for %q: %w", sec.Name, err)
	}
	if sec.Kind == "dynamic" {
		l.agentHash = agentHash
	}
	s.l = l
	return l.token, nil
}

func (m *Minter) oauth(sec *Secret, spec *credSpec) (*lease, error) {
	form := url.Values{"client_id": {spec.ClientID}}
	if spec.ClientSecret != "" {
		form.Set("client_secret", spec.ClientSecret)
	}
	if spec.RefreshToken != "" {
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", spec.RefreshToken)
	} else {
		form.Set("grant_type", "client_credentials")
	}
	if spec.Scope != "" {
		form.Set("scope", spec.Scope)
	}
	resp, err := m.do(httpSpec{URL: spec.TokenURL, Body: form.Encode(), Headers: map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
	}})
	if err != nil {
		return nil, errors.New("token endpoint unreachable")
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 || json.Unmarshal(body, &out) != nil || out.AccessToken == "" {
		return nil, fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}
	if out.RefreshToken != "" && out.RefreshToken != spec.RefreshToken {
		// The provider rotated the refresh token: persist it or the next
		// refresh fails.
		spec.RefreshToken = out.RefreshToken
		b, _ := json.Marshal(spec)
		if err := m.store.Rotate(sec.Name, sec.Created, b); err != nil && !errors.Is(err, errReplaced) {
			return nil, err
		}
	}
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > time.Minute {
		ttl -= 30 * time.Second
	}
	return &lease{token: out.AccessToken, exp: time.Now().Add(ttl)}, nil
}

func (m *Minter) mint(spec *credSpec) (*lease, error) {
	resp, err := m.do(*spec.Mint)
	if err != nil {
		return nil, errors.New("mint endpoint unreachable")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("mint endpoint returned status %d", resp.StatusCode)
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("mint endpoint did not return JSON")
	}
	for _, part := range strings.Split(spec.TokenField, ".") {
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field %q not found in the mint response", spec.TokenField)
		}
		doc = obj[part]
	}
	token, ok := doc.(string)
	if !ok || token == "" {
		return nil, fmt.Errorf("field %q not found in the mint response", spec.TokenField)
	}
	return &lease{token: token, exp: time.Now().Add(time.Duration(spec.TTLSeconds) * time.Second), revoke: spec.Revoke}, nil
}
