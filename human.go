package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

// Settings is the organisation-level configuration: where people log in,
// what they may do, and where approval requests are announced.
type Settings struct {
	// Origin is the public https URL of this kvault. It is the WebAuthn
	// origin, the OIDC redirect base and the link in notifications.
	Origin string      `json:"origin,omitempty"`
	OIDC   *OIDCConfig `json:"oidc,omitempty"`
	// Roles maps admin / approver / auditor to IdP groups or e-mails.
	Roles map[string][]string `json:"roles,omitempty"`
	// Grants maps an IdP group or e-mail to the secrets its members may
	// hand to their own agents.
	Grants map[string][]string `json:"grants,omitempty"`
	// Notify lists webhooks told about approvals and key enrolment.
	Notify []string `json:"notify,omitempty"`
	// Workloads lets unattended jobs (pipelines, cluster jobs) trade the
	// identity token their platform gives them for a session.
	Workloads map[string]*Workload `json:"workloads,omitempty"`
	// Anomaly thresholds; zero switches a check off.
	MaxDenials int `json:"max_denials,omitempty"` // refusals per agent in 10 minutes
	MaxSecrets int `json:"max_secrets,omitempty"` // distinct secrets per agent in 10 minutes
	// Frozen lists agents ("name") and people ("user:e-mail") whose tokens
	// are refused until someone unfreezes them.
	Frozen []string `json:"frozen,omitempty"`
	// Scan looks at what agents send for credentials that should not be
	// leaving: "block" refuses such a request, "report" only records it.
	Scan string `json:"scan,omitempty"`
	// EgressAlert, when on, tells the webhooks each time an agent is refused
	// a host that has no bound secret. Under a sandboxed run kvault is the
	// only way out, so a refused host is what a call home looks like.
	EgressAlert bool `json:"egress_alert,omitempty"`
}

func (st Settings) frozen(names ...string) bool {
	for _, f := range st.Frozen {
		for _, n := range names {
			if n != "" && strings.EqualFold(f, n) {
				return true
			}
		}
	}
	return false
}

// Workload describes which platform-issued tokens are accepted for one
// kind of job, and what such a job may use.
type Workload struct {
	Issuer   string            `json:"issuer"`
	JWKSURL  string            `json:"jwks_url,omitempty"` // when the issuer does not publish discovery
	Audience string            `json:"audience"`
	Match    map[string]string `json:"match"` // claim -> value, * allowed at the end
	Allow    []string          `json:"allow"`
	Sources  []string          `json:"sources,omitempty"`
	TTL      int               `json:"ttl_seconds,omitempty"`
}

type OIDCConfig struct {
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	GroupsClaim string `json:"groups_claim,omitempty"`
	// ExtraClaims turns other ID-token claims into groups: with
	// "department" listed, a token carrying department=risk puts its holder
	// in the group "department:risk".
	ExtraClaims []string `json:"extra_claims,omitempty"`
	// TrustEmail accepts the e-mail claim from a provider that does not
	// send email_verified at all. A provider that sends it as false is
	// never accepted.
	TrustEmail bool `json:"trust_email,omitempty"`
	// Roaming lets a login token be used from addresses other than the one
	// it was issued to. Off by default: the token sits in a file on the
	// person's machine, and one copied elsewhere should be worth nothing.
	Roaming      bool   `json:"roaming,omitempty"`
	SecretNonce  []byte `json:"secret_nonce,omitempty"` // client secret, encrypted
	SecretCipher []byte `json:"secret_cipher,omitempty"`
}

// Passkey is the public half of a person's security key.
type Passkey struct {
	ID        []byte    `json:"id"`
	X         []byte    `json:"x"`
	Y         []byte    `json:"y"`
	Name      string    `json:"name,omitempty"`
	SignCount uint32    `json:"sign_count"`
	Created   time.Time `json:"created"`
}

// Human is a person who logged in through the identity provider.
type Human struct {
	Email  string   `json:"email"`
	Sub    string   `json:"sub"`
	Groups []string `json:"groups,omitempty"`
	Exp    int64    `json:"exp"`
	Addr   string   `json:"addr,omitempty"` // where the login was made; "" if it may roam
}

// here reports whether the login may be used from the given peer address.
func (h *Human) here(remote string) bool {
	if h.Addr == "" {
		return true
	}
	host := remote
	if x, _, err := net.SplitHostPort(remote); err == nil {
		host = x
	}
	a, b := net.ParseIP(h.Addr), net.ParseIP(host)
	return a != nil && b != nil && a.Equal(b)
}

const (
	humanPrefix = "kvh_"
	humanTTL    = 12 * time.Hour
)

// isEmailKey reports whether a role or grant key names a person rather
// than a group. The two are never cross-matched: a key that looks like an
// e-mail is compared with the verified e-mail only, anything else with
// groups only. Otherwise whoever can name a group in the identity provider
// could name it after an administrator's address.
func isEmailKey(key string) bool {
	return strings.Contains(key, "@") && !strings.Contains(key, ":")
}

func (h *Human) member(names []string) bool {
	for _, n := range names {
		if isEmailKey(n) {
			if strings.EqualFold(n, h.Email) {
				return true
			}
			continue
		}
		for _, g := range h.Groups {
			if g == n {
				return true
			}
		}
	}
	return false
}

func (st Settings) hasRole(h *Human, role string) bool { return h != nil && h.member(st.Roles[role]) }

// grantsFor returns the secret patterns a person may delegate to agents.
func (st Settings) grantsFor(h *Human) []string {
	var out []string
	for who, patterns := range st.Grants {
		if h.member([]string{who}) {
			out = append(out, patterns...)
		}
	}
	return out
}

func (st Settings) rpID() string {
	u, err := url.Parse(st.Origin)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func (s *Store) Settings() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.p.Settings
}

// UpdateSettings changes the settings under the write lock.
func (s *Store) UpdateSettings(fn func(*Settings) error) error {
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	st := s.p.Settings
	if err := fn(&st); err != nil {
		return err
	}
	s.p.Settings = st
	return s.save()
}

func (s *Store) sealBlob(label string, v []byte) (nonce, ct []byte, err error) {
	aead, err := s.gcm()
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, v, []byte(label)), nil
}

func (s *Store) openBlob(label string, nonce, ct []byte) ([]byte, error) {
	aead, err := s.gcm()
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, []byte(label))
}

func (s *Store) Passkey(email string) *Passkey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.p.Passkeys[strings.ToLower(email)]
}

func (s *Store) Passkeys() map[string]*Passkey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]*Passkey{}
	for k, v := range s.p.Passkeys {
		out[k] = v
	}
	return out
}

// SetPasskey stores (pk != nil) or removes (pk == nil) a person's key.
func (s *Store) SetPasskey(email string, pk *Passkey) error {
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	if s.p.Passkeys == nil {
		s.p.Passkeys = map[string]*Passkey{}
	}
	email = strings.ToLower(email)
	if pk == nil {
		if _, ok := s.p.Passkeys[email]; !ok {
			return errors.New("no security key registered for " + email)
		}
		delete(s.p.Passkeys, email)
	} else {
		s.p.Passkeys[email] = pk
	}
	return s.save()
}

// BumpPasskey records a key's new signature counter, and only that. It
// fails if the key is no longer the one registered (it was removed or
// replaced while an approval was in flight), so a write made to record a
// counter can never bring a revoked key back.
func (s *Store) BumpPasskey(email string, id []byte, count uint32) error {
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	cur := s.p.Passkeys[strings.ToLower(email)]
	if cur == nil || !bytes.Equal(cur.ID, id) {
		return errors.New("this security key is no longer registered")
	}
	if (count != 0 || cur.SignCount != 0) && count <= cur.SignCount {
		return errors.New("signature counter did not advance")
	}
	upd := *cur
	upd.SignCount = count
	s.p.Passkeys[strings.ToLower(email)] = &upd
	return s.save()
}

// signHuman issues a login token. It is self-contained (any replica that
// holds the master key can verify it) and expires on its own.
func (s *Store) signHuman(h Human) string {
	body, _ := json.Marshal(h)
	mac := hmac.New(sha256.New, s.humanKey)
	mac.Write(body)
	return humanPrefix + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Store) verifyHuman(token string) *Human {
	rest, ok := strings.CutPrefix(token, humanPrefix)
	if !ok {
		return nil
	}
	b64, sig, ok := strings.Cut(rest, ".")
	if !ok {
		return nil
	}
	body, err1 := base64.RawURLEncoding.DecodeString(b64)
	got, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err1 != nil || err2 != nil {
		return nil
	}
	mac := hmac.New(sha256.New, s.humanKey)
	mac.Write(body)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return nil
	}
	var h Human
	if json.Unmarshal(body, &h) != nil || h.Email == "" || time.Now().Unix() >= h.Exp {
		return nil
	}
	return &h
}
