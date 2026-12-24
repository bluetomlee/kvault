package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	storeFile   = "store.json"
	tokenPrefix = "kva_"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// secretNameRe allows namespaces: team/payments/stripe, user/1234/chat.
var secretNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}(/[A-Za-z0-9_.-]{1,64}){0,4}$`)

// hostRe is the only shape of host name kvault will match a secret against:
// DNS names and IPv4 literals. IPv6 literals, zones, userinfo and anything
// else that a URL parser and a dialer might read differently are refused.
var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

func validHost(h string) bool {
	return hostRe.MatchString(h) && !strings.Contains(h, "..")
}

// validHostPort reports whether hostport is "name:port" with a name kvault
// accepts and a numeric port.
func validHostPort(hostport string) bool {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil || !validHost(strings.ToLower(h)) {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

// Secret is one stored credential. The value is never held in plaintext
// here: only Nonce and Cipher are persisted. Everything else is policy and
// is authenticated as AAD, so editing it in the file makes decryption fail.
//
// Kind is "" for a static value, "oauth" for a refresh-token or
// client-credentials grant, "dynamic" for a credential minted per agent.
type Secret struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind,omitempty"`
	Hosts   []string `json:"hosts"`
	Header  string   `json:"header,omitempty"`
	Format  string   `json:"format,omitempty"`
	Rules   []Rule   `json:"rules,omitempty"`
	Upgrade bool     `json:"upgrade,omitempty"` // may be used on WebSocket upgrades
	// Tier says how much human presence a secret demands. "" asks for
	// none. "medium": a person must touch their security key to hand it to
	// an agent. "high": every request needs an approval. "critical": every
	// request needs two people.
	Tier string `json:"tier,omitempty"`
	// Decoy marks a secret nobody should ever use. Using it freezes the
	// caller and raises an alarm.
	Decoy bool `json:"decoy,omitempty"`
	// Query injects the value as this query parameter, for APIs that take
	// their key in the URL.
	Query string `json:"query,omitempty"`
	// Quota caps how often one agent may use the secret, e.g. "500/d".
	Quota string `json:"quota,omitempty"`
	// From "command" means the stored value is not the secret but a shell
	// command that fetches it from wherever it really lives (an existing
	// secret manager). kvault then keeps no copy at rest.
	From string `json:"from,omitempty"`
	// Capture takes credentials the upstream issues out of its responses
	// before the agent sees them, and keeps them.
	Capture bool      `json:"capture,omitempty"`
	Nonce   []byte    `json:"nonce"`
	Cipher  []byte    `json:"cipher"`
	Created time.Time `json:"created"`
}

func (sec *Secret) aad() []byte {
	rules := "[]"
	if len(sec.Rules) > 0 {
		b, _ := json.Marshal(sec.Rules)
		rules = string(b)
	}
	parts := []string{
		"kvault-secret-v1", sec.Name, sec.Kind, strings.Join(sec.Hosts, ","), sec.Header, sec.Format, rules,
		strconv.FormatBool(sec.Upgrade), sec.Tier, strconv.FormatBool(sec.Decoy), sec.Query, sec.Quota, sec.From,
	}
	// Added later; left out when unset so that secrets sealed before it
	// existed still open.
	if sec.Capture {
		parts = append(parts, "capture")
	}
	return []byte(strings.Join(parts, "\x00"))
}

// auto reports whether the secret applies to every request to its hosts
// without the agent asking for it.
func (sec *Secret) auto() bool {
	return sec.Header != "" || sec.Query != "" || sec.Kind == "sigv4" || sec.Kind == "sts" || sec.Kind == "hmac" || sec.Kind == "sigquery" || sec.Kind == "cookies"
}

// Agent is a caller identity. Only the SHA-256 of its token is stored.
type Agent struct {
	Name      string     `json:"name"`
	TokenHash string     `json:"token_hash"`
	Allow     []string   `json:"allow"`
	Rate      string     `json:"rate,omitempty"`
	Expires   *time.Time `json:"expires,omitempty"`
	Created   time.Time  `json:"created"`
	// Sources limits where the token may be used from (CIDR blocks). A
	// token copied to another machine is then worthless.
	Sources []string `json:"sources,omitempty"`
	// Mint lets this agent issue short-lived session tokens that carry a
	// subset of its own grants.
	Mint bool `json:"mint,omitempty"`

	parent string // set on session tokens: the agent or person that minted it
	owner  string // set on a person's session tokens: their e-mail
	// For a person's session: who they were at login, and whether they
	// touched their security key for it. Both are checked again on every
	// request against the settings as they are now, so taking a grant away
	// or raising a secret's tier reaches sessions that already exist.
	human      *Human
	touched    bool
	touchedFor map[string]bool // the tiered secrets that touch covered
}

// from reports whether the agent may be used from the given peer address.
func (a *Agent) from(remote string) bool {
	if len(a.Sources) == 0 {
		return true
	}
	host := remote
	if h, _, err := net.SplitHostPort(remote); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, s := range a.Sources {
		if _, n, err := net.ParseCIDR(s); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// limitKey is the bucket the agent's requests are counted in. Sessions
// share their parent's, so minting more of them buys no extra quota.
func (a *Agent) limitKey() string {
	if a.parent != "" {
		return a.parent
	}
	return a.Name
}

// within reports whether every block in inner lies inside some block of
// outer. An empty outer places no restriction.
func within(inner, outer []string) bool {
	if len(outer) == 0 {
		return true
	}
	for _, in := range inner {
		ip, n, err := net.ParseCIDR(in)
		if err != nil {
			return false
		}
		ones, _ := n.Mask.Size()
		ok := false
		for _, out := range outer {
			if _, on, err := net.ParseCIDR(out); err == nil {
				oOnes, _ := on.Mask.Size()
				ok = ok || (on.Contains(ip) && oOnes <= ones)
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// normalizeSources turns addresses and CIDR blocks into CIDR blocks.
func normalizeSources(in []string) ([]string, error) {
	var out []string
	for _, s := range in {
		if ip := net.ParseIP(s); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			s = fmt.Sprintf("%s/%d", ip, bits)
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid source %q: want an IP address or CIDR block", s)
		}
		out = append(out, n.String())
	}
	return out, nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// AgentSpec is the input to AddAgentWith.
type AgentSpec struct {
	Name    string
	Allow   []string
	TTL     time.Duration // 0 means no expiry
	Rate    string
	Sources []string
	Mint    bool
}

type payload struct {
	Version int                `json:"version"`
	Secrets map[string]*Secret `json:"secrets"`
	Agents  map[string]*Agent  `json:"agents"`
	// Settings and Passkeys sit inside the MAC, unlike config.json: who may
	// log in, who may approve and which key a person approves with are
	// exactly what an attacker with file access would want to change.
	Settings Settings            `json:"settings"`
	Passkeys map[string]*Passkey `json:"passkeys,omitempty"` // by e-mail
}

type envelope struct {
	Payload json.RawMessage `json:"payload"`
	MAC     string          `json:"mac"`
}

// Store is the encrypted on-disk state.
type Store struct {
	mu       sync.RWMutex
	path     string
	encKey   []byte
	macKey   []byte
	auditKey []byte
	humanKey []byte
	warned   time.Time
	p        payload
	mtime    time.Time
	seen     os.FileInfo // the file last loaded or written
	carryMu  sync.Mutex
	carry    map[string]*carry // rotated values not yet written down
	gen      atomic.Uint64     // goes up whenever the contents change
}

func deriveKey(master []byte, label string) []byte {
	h := hmac.New(sha256.New, master)
	h.Write([]byte(label))
	return h.Sum(nil)
}

// InitStore creates the data directory, a master key and an empty store.
func InitStore(dir string, cfg Config) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// A directory others can write is one where others can plant files
	// before kvault creates its own.
	if fi, err := os.Stat(dir); err == nil && fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is writable by other users (mode %o); run: chmod 700 %s", dir, fi.Mode().Perm(), dir)
	}
	path := filepath.Join(dir, storeFile)
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s already exists", path)
	}
	if os.Getenv(masterKeyEnv) == "" || cfg.KeySource == "env" {
		if err := createMasterKey(dir, cfg); err != nil {
			return nil, err
		}
	}
	if err := saveConfig(dir, cfg); err != nil {
		return nil, err
	}
	master, err := masterKey(dir)
	if err != nil {
		return nil, err
	}
	s := newStore(path, master)
	return s, s.save()
}

// OpenStore loads and verifies an existing store.
func OpenStore(dir string) (*Store, error) {
	master, err := masterKey(dir)
	if err != nil {
		return nil, err
	}
	s := newStore(filepath.Join(dir, storeFile), master)
	return s, s.load()
}

func newStore(path string, master []byte) *Store {
	return &Store{
		path:     path,
		encKey:   deriveKey(master, "kvault enc v1"),
		macKey:   deriveKey(master, "kvault mac v1"),
		auditKey: deriveKey(master, "kvault audit v1"),
		humanKey: deriveKey(master, "kvault human v1"),
		p:        payload{Version: 1, Secrets: map[string]*Secret{}, Agents: map[string]*Agent{}},
	}
}

func (s *Store) mac(b []byte) []byte {
	h := hmac.New(sha256.New, s.macKey)
	h.Write(b)
	return h.Sum(nil)
}

func (s *Store) load() error {
	// Stat the handle that is read, so the remembered mtime always belongs
	// to the bytes that were loaded.
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	var env envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("store is corrupt: %w", err)
	}
	want, err := hex.DecodeString(env.MAC)
	if err != nil || !hmac.Equal(want, s.mac(env.Payload)) {
		return errors.New("store integrity check failed: wrong master key or the file was modified")
	}
	var p payload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return fmt.Errorf("store is corrupt: %w", err)
	}
	if p.Secrets == nil {
		p.Secrets = map[string]*Secret{}
	}
	if p.Agents == nil {
		p.Agents = map[string]*Agent{}
	}
	s.p, s.mtime, s.seen = p, fi.ModTime(), fi
	s.gen.Add(1)
	return nil
}

func (s *Store) save() error {
	raw, err := json.Marshal(s.p)
	if err != nil {
		return err
	}
	// No indentation: the MAC covers the payload bytes exactly as written.
	out, err := json.Marshal(envelope{Payload: raw, MAC: hex.EncodeToString(s.mac(raw))})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), "store-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(out)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp, s.path)
	}
	if werr != nil {
		os.Remove(tmp)
		return werr
	}
	s.gen.Add(1)
	if fi, err := os.Stat(s.path); err == nil {
		s.mtime, s.seen = fi.ModTime(), fi
	}
	return nil
}

// begin opens a write: it takes the cross-process file lock, then the
// in-memory lock, and brings the in-memory state up to date, so a write
// never puts back something another process (the CLI revoking an agent,
// say) has just removed. The file lock comes FIRST and has a deadline:
// while a writer waits for it, readers are not held up behind that writer.
func (s *Store) begin() (func(), error) {
	lf, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			lf.Close()
			return nil, errors.New("another process has held the store lock for more than 5 seconds")
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.mu.Lock()
	unlock := func() {
		s.mu.Unlock()
		syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		lf.Close()
	}
	if fi, err := os.Stat(s.path); err == nil && !s.unchanged(fi) {
		if err := s.load(); err != nil {
			unlock()
			return nil, err
		}
	}
	return unlock, nil
}

// Refresh reloads the store if another process (the CLI) changed it. A file
// that fails verification is ignored and the last good state stays in use.
func (s *Store) Refresh() error {
	fi, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	s.mu.RLock()
	same := s.unchanged(fi)
	s.mu.RUnlock()
	if same {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.load()
	if err != nil && time.Since(s.warned) > time.Minute {
		s.warned = time.Now()
		fmt.Fprintf(os.Stderr, "kvault: %s changed but does not verify (%v); still running on the last good copy, and a restart would fail\n", s.path, err)
	}
	return err
}

func (s *Store) gcm() (cipher.AEAD, error) {
	blk, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func (s *Store) seal(sec *Secret, value []byte) error {
	aead, err := s.gcm()
	if err != nil {
		return err
	}
	sec.Nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(sec.Nonce); err != nil {
		return err
	}
	sec.Cipher = aead.Seal(nil, sec.Nonce, value, sec.aad())
	return nil
}

// SecretSpec is the input to SetSecret.
type SecretSpec struct {
	Name   string
	Kind   string
	Value  []byte
	Hosts  []string
	Header string
	Format string
	Rules  []Rule
	// Upgrade allows the secret on WebSocket upgrades. Off by default:
	// nothing is scrubbed from a connection once it has been upgraded.
	Upgrade bool
	Tier    string
	Decoy   bool
	Query   string
	Quota   string
	From    string
	Capture bool
}

// SetSecret encrypts a value and binds it to hosts. If Header is set the
// secret is injected into that request header automatically, rendered
// through Format where "{}" stands for the value.
func (s *Store) SetSecret(in SecretSpec) error {
	if !secretNameRe.MatchString(in.Name) {
		return fmt.Errorf("invalid secret name %q", in.Name)
	}
	if in.From != "" && in.From != "command" {
		return fmt.Errorf("unknown secret source %q", in.From)
	}
	kind := in.Kind
	if in.From != "" {
		kind = "@" // the value is a command; its output is checked when used
		if len(bytes.TrimSpace(in.Value)) == 0 {
			return errors.New("a command is required")
		}
	}
	switch kind {
	case "@":
		if in.Header == "" && (in.Kind == "oauth" || in.Kind == "dynamic") {
			in.Header, in.Format = "Authorization", "Bearer {}"
		}
	case "":
		if len(in.Value) < 8 {
			return errors.New("secret value must be at least 8 bytes")
		}
	case "oauth", "dynamic":
		if _, err := parseCredSpec(in.Kind, in.Value); err != nil {
			return err
		}
		if in.Header == "" {
			in.Header, in.Format = "Authorization", "Bearer {}"
		}
	case "sigv4":
		if _, err := parseSigV4(in.Value); err != nil {
			return err
		}
		if in.Header != "" {
			return errors.New("a sigv4 secret signs the request; it takes no --header")
		}
	case "hmac":
		if _, err := parseHMAC(in.Value); err != nil {
			return err
		}
	case "cookies":
		if _, err := parseCookieLine(string(in.Value)); err != nil {
			return err
		}
		if in.Header != "" || in.Query != "" {
			return errors.New("a cookies secret is sent as the Cookie header; it takes no --header or --query-param")
		}
	case "sts":
		if _, err := parseSTS(in.Value); err != nil {
			return err
		}
		if in.Header != "" || in.Query != "" {
			return errors.New("an sts secret signs the request; it takes no --header or --query-param")
		}
	case "sigquery":
		if _, err := parseSigQuery(in.Value); err != nil {
			return err
		}
		if in.Header != "" || in.Query != "" {
			return errors.New("a sigquery secret places its own key and signature; it takes no --header or --query-param")
		}
	default:
		return fmt.Errorf("unknown secret kind %q", in.Kind)
	}
	if in.Quota != "" {
		if _, _, err := parseRate(in.Quota); err != nil {
			return err
		}
	}
	if in.Query != "" && !nameRe.MatchString(in.Query) {
		return fmt.Errorf("invalid query parameter name %q", in.Query)
	}
	switch in.Tier {
	case "", "medium", "high", "critical":
	case "low":
		in.Tier = ""
	default:
		return fmt.Errorf("unknown tier %q: want low, medium, high or critical", in.Tier)
	}
	if len(in.Hosts) == 0 {
		return errors.New("a secret must be bound to at least one host")
	}
	hosts := make([]string, 0, len(in.Hosts))
	for _, h := range in.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		name := strings.TrimPrefix(h, "*.")
		if a, p, err := net.SplitHostPort(name); err == nil {
			if n, err := strconv.Atoi(p); err != nil || n <= 0 || n > 65535 {
				return fmt.Errorf("invalid host binding %q", h)
			}
			name = a
		}
		if !validHost(name) {
			return fmt.Errorf("invalid host binding %q (want a DNS name or IPv4 address, optionally *.name or name:port)", h)
		}
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	if in.Header != "" {
		if in.Format == "" {
			in.Format = "{}"
		}
		if !strings.Contains(in.Format, "{}") {
			return errors.New(`format must contain "{}"`)
		}
	} else {
		in.Format = ""
	}
	sec := &Secret{
		Name: in.Name, Kind: in.Kind, Hosts: hosts, Header: in.Header, Format: in.Format,
		Rules: in.Rules, Upgrade: in.Upgrade, Tier: in.Tier, Decoy: in.Decoy, Query: in.Query, Quota: in.Quota, From: in.From, Capture: in.Capture, Created: time.Now().UTC(),
	}
	if len(sec.Rules) == 0 {
		sec.Rules = nil
	}
	if err := s.seal(sec, in.Value); err != nil {
		return err
	}
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	s.p.Secrets[in.Name] = sec
	return s.save()
}

// generation changes whenever the store's contents do.
func (s *Store) generation() uint64 { return s.gen.Load() }

// HasSecret reports whether a secret of that name exists.
func (s *Store) HasSecret(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.p.Secrets[name]
	return ok
}

// Reveal decrypts a secret. Only the core calls this; there is no CLI or
// network path that returns the result to a caller.
func (s *Store) Reveal(sec *Secret) ([]byte, error) {
	if v := s.carried(sec); v != nil {
		return v, nil
	}
	aead, err := s.gcm()
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, sec.Nonce, sec.Cipher, sec.aad())
}

// update re-seals a secret after fn changed its policy or value.
func (s *Store) update(name string, fn func(sec *Secret, value []byte) []byte) error {
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	old, ok := s.p.Secrets[name]
	if !ok {
		return fmt.Errorf("no secret named %q", name)
	}
	value, err := s.Reveal(old)
	if err != nil {
		return fmt.Errorf("secret %q failed its integrity check", name)
	}
	sec := *old
	value = fn(&sec, value)
	if err := s.seal(&sec, value); err != nil {
		return err
	}
	s.p.Secrets[name] = &sec
	return s.save()
}

// SetRules replaces the usage rules of a secret.
func (s *Store) SetRules(name string, rules []Rule) error {
	return s.update(name, func(sec *Secret, v []byte) []byte {
		sec.Rules = rules
		if len(rules) == 0 {
			sec.Rules = nil
		}
		return v
	})
}

// Reseal replaces the value of a secret and keeps its policy. Used when an
// OAuth provider rotates the refresh token.
func (s *Store) Reseal(name string, value []byte) error {
	return s.update(name, func(_ *Secret, _ []byte) []byte { return value })
}

// unchanged reports whether the file on disk is the one last loaded or
// written. The store is replaced by rename, so a new version is a new file
// even when its timestamp and size are the same as the old one's.
func (s *Store) unchanged(fi os.FileInfo) bool {
	return s.seen != nil && os.SameFile(fi, s.seen) && fi.ModTime().Equal(s.mtime) && fi.Size() == s.seen.Size()
}

// errReplaced means the secret was set again by someone else since the
// caller read it; what the caller wanted to write is about the old one.
var errReplaced = errors.New("the secret was replaced meanwhile")

type carry struct {
	created time.Time
	value   []byte
}

// carried returns a rotated value that could not be written down yet.
func (s *Store) carried(sec *Secret) []byte {
	s.carryMu.Lock()
	defer s.carryMu.Unlock()
	if c := s.carry[sec.Name]; c != nil && c.created.Equal(sec.Created) {
		return c.value
	}
	return nil
}

// Rotate stores the value an upstream rotated a secret to (a refresh token,
// a session cookie). It differs from an operator setting the secret in two
// ways. It never overwrites a secret that was set again after `created`:
// the operator's new value wins over a rotation of the old one. And it is
// not lost when the store cannot be written just now: the value is kept in
// memory, used from there, and written when the store allows.
func (s *Store) Rotate(name string, created time.Time, value []byte) error {
	err := s.rotate(name, created, value)
	if err == nil || errors.Is(err, errReplaced) {
		return err
	}
	s.carryMu.Lock()
	if s.carry == nil {
		s.carry = map[string]*carry{}
	}
	c := &carry{created, value}
	s.carry[name] = c
	s.carryMu.Unlock()
	fmt.Fprintf(os.Stderr, "kvault: WARNING: could not store the rotated value of %s (%v); keeping it in memory and retrying\n", name, err)
	go func() {
		for i := 0; i < 120; i++ {
			time.Sleep(5 * time.Second)
			s.carryMu.Lock()
			current := s.carry[name] == c
			s.carryMu.Unlock()
			if !current {
				return
			}
			if err := s.rotate(name, created, value); err == nil || errors.Is(err, errReplaced) {
				s.carryMu.Lock()
				if s.carry[name] == c {
					delete(s.carry, name)
				}
				s.carryMu.Unlock()
				return
			}
		}
	}()
	return nil
}

func (s *Store) rotate(name string, created time.Time, value []byte) error {
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	old, ok := s.p.Secrets[name]
	if !ok || !old.Created.Equal(created) {
		s.carryMu.Lock()
		delete(s.carry, name)
		s.carryMu.Unlock()
		return errReplaced
	}
	sec := *old
	if err := s.seal(&sec, value); err != nil {
		return err
	}
	s.p.Secrets[name] = &sec
	if err := s.save(); err != nil {
		s.p.Secrets[name] = old
		return err
	}
	s.carryMu.Lock()
	if c := s.carry[name]; c != nil && bytes.Equal(c.value, value) {
		delete(s.carry, name)
	}
	s.carryMu.Unlock()
	return nil
}

func (s *Store) DeleteSecret(name string) error {
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	if _, ok := s.p.Secrets[name]; !ok {
		return fmt.Errorf("no secret named %q", name)
	}
	delete(s.p.Secrets, name)
	return s.save()
}

func (s *Store) ListSecrets() []*Secret {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Secret, 0, len(s.p.Secrets))
	for _, v := range s.p.Secrets {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// AddAgent creates an agent and returns its token. The token is shown once
// and cannot be recovered afterwards.
func (s *Store) AddAgent(name string, allow []string, ttl time.Duration, rate string) (string, error) {
	return s.AddAgentWith(AgentSpec{Name: name, Allow: allow, TTL: ttl, Rate: rate})
}

// AddAgentWith creates an agent with every option available.
func (s *Store) AddAgentWith(in AgentSpec) (string, error) {
	name, rate, ttl := in.Name, in.Rate, in.TTL
	if !nameRe.MatchString(name) {
		return "", fmt.Errorf("invalid agent name %q", name)
	}
	if rate != "" {
		if _, _, err := parseRate(rate); err != nil {
			return "", err
		}
	}
	sources, err := normalizeSources(in.Sources)
	if err != nil {
		return "", err
	}
	// A pattern that can never match would leave the agent with nothing,
	// while a session asking for a narrower, valid one under it would get
	// through: refuse it here.
	for _, p := range in.Allow {
		if !validPattern(p) {
			return "", fmt.Errorf("invalid secret pattern %q", p)
		}
	}
	token, err := newToken()
	if err != nil {
		return "", err
	}
	a := &Agent{Name: name, TokenHash: hashToken(token), Allow: in.Allow, Rate: rate, Sources: sources, Mint: in.Mint, Created: time.Now().UTC()}
	if ttl > 0 {
		t := time.Now().UTC().Add(ttl)
		a.Expires = &t
	}
	unlock, err := s.begin()
	if err != nil {
		return "", err
	}
	defer unlock()
	if _, ok := s.p.Agents[name]; ok {
		return "", fmt.Errorf("agent %q already exists", name)
	}
	s.p.Agents[name] = a
	return token, s.save()
}

func (s *Store) DeleteAgent(name string) error {
	unlock, err := s.begin()
	if err != nil {
		return err
	}
	defer unlock()
	if _, ok := s.p.Agents[name]; !ok {
		return fmt.Errorf("no agent named %q", name)
	}
	delete(s.p.Agents, name)
	return s.save()
}

func (s *Store) ListAgents() []*Agent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Agent, 0, len(s.p.Agents))
	for _, v := range s.p.Agents {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// HasAgentHash reports whether an agent with this token hash still exists.
func (s *Store) HasAgentHash(hash string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.p.Agents {
		if a.TokenHash == hash && (a.Expires == nil || time.Now().Before(*a.Expires)) {
			return true
		}
	}
	return false
}

// Authenticate returns the agent that owns token, or nil.
func (s *Store) Authenticate(token string) *Agent {
	if !strings.HasPrefix(token, tokenPrefix) {
		return nil
	}
	sum := sha256.Sum256([]byte(token))
	got := []byte(hex.EncodeToString(sum[:]))
	s.mu.RLock()
	defer s.mu.RUnlock()
	var found *Agent
	for _, a := range s.p.Agents {
		if subtle.ConstantTimeCompare(got, []byte(a.TokenHash)) == 1 {
			found = a
		}
	}
	if found == nil || (found.Expires != nil && time.Now().After(*found.Expires)) {
		return nil
	}
	return found
}

// Resolve returns the secrets that agent may use against hostport.
func (s *Store) Resolve(a *Agent, hostport string) []*Secret {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Secret
	for _, sec := range s.p.Secrets {
		if !allowed(a, sec.Name) {
			continue
		}
		for _, h := range sec.Hosts {
			if hostMatch(h, hostport) {
				out = append(out, sec)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func allowed(a *Agent, secret string) bool { return matchAny(a.Allow, secret) }

// validPattern reports whether p has the shape of a grant: "*", a secret
// name, or the beginning of one followed by "*" ("infra/*", "infra*").
func validPattern(p string) bool {
	if p == "*" || secretNameRe.MatchString(p) {
		return true
	}
	base, ok := strings.CutSuffix(p, "*")
	return ok && secretNameRe.MatchString(strings.TrimSuffix(base, "/"))
}

// matchAny reports whether name falls under one of the patterns. A pattern
// is a secret name, or a prefix ending in * such as "team/mm/*".
func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if p == "*" || p == name || (strings.HasSuffix(p, "*") && strings.HasPrefix(name, p[:len(p)-1])) {
			return true
		}
	}
	return false
}

// covers reports whether everything pattern can match is also matched by
// one of the granted patterns: the test for delegating a grant.
func covers(granted []string, pattern string) bool {
	if !strings.HasSuffix(pattern, "*") {
		return matchAny(granted, pattern)
	}
	for _, g := range granted {
		// (A granted pattern that is not a valid one grants nothing.)
		if g == "*" || (validPattern(g) && strings.HasSuffix(g, "*") && strings.HasPrefix(pattern, g[:len(g)-1])) {
			return true
		}
	}
	return false
}

// hostMatch reports whether hostport falls under pattern. A pattern is
// "host", "host:port" or "*.domain"; without a port it means 443 only.
func hostMatch(pattern, hostport string) bool {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		h, p = hostport, "443"
	}
	ph, pp := pattern, "443"
	if a, b, err := net.SplitHostPort(pattern); err == nil {
		ph, pp = a, b
	}
	if p != pp {
		return false
	}
	h, ph = strings.ToLower(h), strings.ToLower(ph)
	if !validHost(h) {
		return false
	}
	if strings.HasPrefix(ph, "*.") {
		return strings.HasSuffix(h, ph[1:]) && len(h) > len(ph)-1
	}
	return h == ph
}
