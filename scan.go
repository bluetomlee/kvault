package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Two checks on what passes through, both by shape rather than by value.
//
// Outbound (`kvault settings scan block|report`): an agent that routes
// through kvault holds no credentials, so a request of its that carries
// something shaped like one is a credential leaving by the wrong door: a
// key pasted into a chat, read from a file, or one kvault itself keeps and
// that surfaced somewhere. Such a request is refused, or reported.
//
// Inbound (`kvault secret set ... --capture`): some requests make the
// upstream issue a new credential and return it. The response is scanned
// the same way, the credential is taken out before the agent sees it, and
// kvault keeps it.
//
// Both find credentials as they are normally written. Neither finds one
// that has been encoded, split or encrypted first; they stop accidents and
// simple theft, not a program written to get past them.

type credPattern struct {
	kind    string
	anchors []string
	re      *regexp.Regexp // matched at an anchor; group 1, if any, is the value
	mixed   bool           // the value must look random, not like a word or a slug
	bound   bool           // the prefix is short enough to turn up inside ordinary words
}

var credPatterns = []credPattern{
	{"Anthropic API key", []string{"sk-ant-"}, regexp.MustCompile(`^sk-ant-[A-Za-z0-9_-]{40,}`), false, false},
	{"API key (sk-...)", []string{"sk-"}, regexp.MustCompile(`^sk-[A-Za-z0-9_-]{40,}`), true, true},
	{"GitHub token", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, regexp.MustCompile(`^gh[pousr]_[A-Za-z0-9]{36,}`), false, false},
	{"GitHub token", []string{"github_pat_"}, regexp.MustCompile(`^github_pat_[A-Za-z0-9_]{50,}`), false, false},
	{"GitLab token", []string{"glpat-"}, regexp.MustCompile(`^glpat-[A-Za-z0-9_-]{20,}`), true, false},
	{"Slack token", []string{"xoxb-", "xoxp-", "xoxa-", "xoxo-", "xoxs-", "xoxr-"}, regexp.MustCompile(`^xox[abposr]-[A-Za-z0-9-]{20,}`), false, false},
	{"Stripe live key", []string{"sk_live_", "rk_live_"}, regexp.MustCompile(`^[sr]k_live_[A-Za-z0-9]{20,}`), false, false},
	{"Google API key", []string{"AIza"}, regexp.MustCompile(`^AIza[A-Za-z0-9_-]{35}`), true, false},
	{"AWS secret access key", []string{"aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "SecretAccessKey", "secretAccessKey", "secret_access_key"},
		regexp.MustCompile(`^(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|SecretAccessKey|secretAccessKey|secret_access_key)["'\s:=>]{1,6}([A-Za-z0-9/+]{40,128})`), false, false},
	{"AWS session token", []string{"SessionToken", "sessionToken", "session_token", "AWS_SESSION_TOKEN"},
		regexp.MustCompile(`^(?:SessionToken|sessionToken|session_token|AWS_SESSION_TOKEN)["'\s:=>]{1,6}([A-Za-z0-9/+=]{100,})`), false, false},
	{"private key", []string{"-----BEGIN "}, regexp.MustCompile(`^-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----`), false, false},
	{"kvault token", []string{"kva_"}, regexp.MustCompile(`^kva_[A-Za-z0-9_-]{43}`), false, false},
	{"kvault login", []string{"kvh_"}, regexp.MustCompile(`^kvh_[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`), false, false},
	{"npm token", []string{"npm_"}, regexp.MustCompile(`^npm_[A-Za-z0-9]{36}`), true, true},
	{"Hugging Face token", []string{"hf_"}, regexp.MustCompile(`^hf_[A-Za-z0-9]{30,}`), true, true},
	{"SendGrid key", []string{"SG."}, regexp.MustCompile(`^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{30,}`), false, false},
	{"DigitalOcean token", []string{"dop_v1_"}, regexp.MustCompile(`^dop_v1_[a-f0-9]{64}`), false, false},
	{"Linear key", []string{"lin_api_"}, regexp.MustCompile(`^lin_api_[A-Za-z0-9]{40}`), false, false},
	{"Notion token", []string{"ntn_"}, regexp.MustCompile(`^ntn_[A-Za-z0-9]{40,}`), true, false},
}

// scanHold is how many bytes a streaming check keeps back, so that a
// credential arriving in two pieces is seen whole before any of it goes on.
const scanHold = 4096

type credHit struct {
	kind       string
	from       int // where the match begins: the value, or the name in front of it
	start, end int // of the value within the scanned bytes
}

func wordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_' || c == '-'
}

// looksRandom tells a generated value from a word, a path or a slug: it
// has digits and both cases, or at least a good many distinct characters.
func looksRandom(v []byte) bool {
	var digits, upper, lower int
	distinct := map[byte]bool{}
	for _, c := range v {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		}
		distinct[c] = true
	}
	return digits >= 2 && upper >= 1 && lower >= 1 && len(distinct) >= 12
}

// findCreds returns what in b is shaped like a credential, in order and
// without overlaps. With first set it stops at the first one.
func findCreds(b []byte, first bool) []credHit {
	var hits []credHit
	for _, p := range credPatterns {
		for _, anchor := range p.anchors {
			a := []byte(anchor)
			for from := 0; ; {
				i := bytes.Index(b[from:], a)
				if i < 0 {
					break
				}
				i += from
				from = i + 1
				// A prefix in the middle of a longer word is not a prefix.
				if p.bound && i > 0 && wordByte(b[i-1]) {
					continue
				}
				loc := p.re.FindSubmatchIndex(b[i:min(len(b), i+scanHold)])
				if loc == nil {
					continue
				}
				s, e := loc[0], loc[1]
				if len(loc) >= 4 && loc[2] >= 0 {
					s, e = loc[2], loc[3]
				}
				if p.mixed && !looksRandom(b[i+s:i+e]) {
					continue
				}
				hits = append(hits, credHit{p.kind, i + loc[0], i + s, i + e})
				if first {
					return hits
				}
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].from != hits[j].from {
			return hits[i].from < hits[j].from
		}
		return hits[i].end > hits[j].end
	})
	// Matches that run into each other are one stretch: two credentials
	// written end to end must both go, not the first and half the second.
	out := hits[:0]
	for _, h := range hits {
		if n := len(out); n > 0 && h.from < out[n-1].end {
			out[n-1].end = max(out[n-1].end, h.end)
			continue
		}
		out = append(out, h)
	}
	return out
}

// scanText names the first credential-shaped thing in s, or returns "".
func scanText(s string) string {
	if h := findCreds([]byte(s), true); len(h) > 0 {
		return h[0].kind
	}
	return ""
}

// kept is one value kvault itself stores, for recognising it on its way out.
type kept struct {
	name  string
	value []byte
}

const (
	keptMin = 16  // shorter values would be found in innocent text
	keptMax = 512 // how many stored values are compared
)

// secretValues returns a secret's scannable static values: those long
// enough not to be found in innocent text and short enough to fit the
// hold-back window. Kinds whose value kvault computes per request (oauth,
// dynamic, cookies) contribute nothing.
func (c *Core) secretValues(sec *Secret) []kept {
	plain, err := c.Store.Reveal(sec)
	if err != nil {
		return nil
	}
	var vals []string
	switch sec.Kind {
	case "":
		vals = []string{string(plain)}
	case "sigv4":
		if spec, err := parseSigV4(plain); err == nil {
			vals = []string{spec.SecretAccessKey}
		}
	case "sts":
		if spec, err := parseSTS(plain); err == nil {
			vals = []string{spec.SecretAccessKey}
		}
	case "hmac":
		if spec, err := parseHMAC(plain); err == nil {
			vals = []string{spec.Key}
		}
	case "sigquery":
		if spec, err := parseSigQuery(plain); err == nil {
			vals = []string{spec.Secret}
		}
	}
	var out []kept
	for _, v := range vals {
		if len(v) >= keptMin && len(v) < scanHold {
			out = append(out, kept{sec.Name, []byte(v)})
		}
	}
	return out
}

// keptValues returns the stored static values, decrypted once per change
// of the store. It fills the decoy cache in the same pass, so that
// decoyValues answers from the same generation without a second sweep.
func (c *Core) keptValues() []kept {
	gen := c.Store.generation()
	c.keptMu.Lock()
	defer c.keptMu.Unlock()
	if c.keptGen == gen && c.keptSet {
		return c.kept
	}
	var out, dec []kept
	for _, sec := range c.Store.ListSecrets() {
		if sec.From != "" {
			continue
		}
		vals := c.secretValues(sec)
		if sec.Decoy {
			if len(dec) < keptMax {
				dec = append(dec, vals...)
			}
			continue
		}
		if len(out) < keptMax {
			out = append(out, vals...)
		}
	}
	c.kept, c.decoys, c.keptGen, c.keptSet = out, dec, gen, true
	return out
}

// decoyValues returns the values of decoy secrets. A decoy value seen
// leaving is not an accident: whoever sent it read it from somewhere it was
// planted, so it freezes the caller rather than merely being reported.
func (c *Core) decoyValues() []kept {
	c.keptValues() // fills both caches under the one generation
	c.keptMu.Lock()
	defer c.keptMu.Unlock()
	return c.decoys
}

// decoyIn returns the name of a decoy secret whose value is in b, or "".
func decoyIn(b []byte, decoys []kept) string {
	for _, k := range decoys {
		if bytes.Contains(b, k.value) {
			return k.name
		}
	}
	return ""
}

// leakIn says what credential b carries, if any: one of a known shape, or
// one kvault keeps. The answer never contains the value.
func leakIn(b []byte, mine []kept) string {
	if h := findCreds(b, true); len(h) > 0 {
		return "what looks like a " + h[0].kind
	}
	for _, k := range mine {
		if bytes.Contains(b, k.value) {
			return "the value of the stored secret " + k.name
		}
	}
	return ""
}

var errLeak = errors.New("kvault: request body carries a credential")

// scanReader passes a request body on while looking for credentials in it.
// It holds the last scanHold bytes back until they have been looked at
// together with what follows, so nothing of a credential is passed on
// before the whole of it has been seen.
type scanReader struct {
	src    io.ReadCloser
	mine   []kept
	decoys []kept
	block  bool
	buf    []byte
	ready  int // bytes of buf that may be passed on
	eof    bool
	err    error
	hit    string
	decoy  string            // name of a decoy whose value was seen
	onHit  func(what string) // called once, when something is found
}

func (s *scanReader) Read(p []byte) (int, error) {
	for s.ready == 0 && !s.eof {
		if s.err != nil {
			return 0, s.err
		}
		chunk := make([]byte, 32<<10)
		n, err := s.src.Read(chunk)
		s.buf = append(s.buf, chunk[:n]...)
		if err == io.EOF {
			s.eof = true
		} else if err != nil {
			s.err = err
		}
		if n > 0 && s.decoy == "" {
			if name := decoyIn(s.buf, s.decoys); name != "" {
				s.decoy = name
			}
		}
		if n > 0 && s.hit == "" {
			if what := leakIn(s.buf, s.mine); what != "" {
				s.hit = what
				if s.onHit != nil {
					s.onHit(what)
				}
			}
		}
		// A decoy always stops the body, whatever the scan setting: it is a
		// tripwire, not a policy preference.
		if s.decoy != "" {
			s.err = errLeak
			return 0, errLeak
		}
		if s.hit != "" && s.block {
			s.err = errLeak
			return 0, errLeak
		}
		if s.eof || s.err != nil {
			s.ready = len(s.buf)
		} else if len(s.buf) > scanHold {
			s.ready = len(s.buf) - scanHold
		}
	}
	if s.ready == 0 {
		if s.err != nil {
			return 0, s.err
		}
		return 0, io.EOF
	}
	n := copy(p, s.buf[:s.ready])
	s.buf = s.buf[n:]
	s.ready -= n
	return n, nil
}

func (s *scanReader) Close() error { return s.src.Close() }

// blocked reports what stopped the body, if something did.
func (s *scanReader) blocked() string {
	if s.block {
		return s.hit
	}
	return ""
}

// stopReason says, for a body cut off mid-stream, what cut it off. A decoy
// cuts it off whatever the scan setting; an ordinary credential only when
// scanning is set to block.
func (s *scanReader) stopReason() string {
	if s.decoy != "" {
		return "a decoy credential"
	}
	return s.blocked()
}

// leakReason is the refusal an agent sees.
func leakReason(what, where string) string {
	return "blocked: the request carries " + what + " " + where + ". An agent behind kvault holds no credentials; store this one with `kvault secret set` and have the old one changed"
}

// reportLeak records a credential seen on its way out and tells the webhooks.
func (c *Core) reportLeak(e *AuditEntry, what, where string, stopped bool) {
	verb := "let through (scan is set to report)"
	if stopped {
		verb = "stopped"
	}
	if !stopped {
		n := *e
		n.Mode, n.Decision, n.Reason = "scan", "report", "the request carries "+what+" "+where
		c.Audit.Log(&n)
	}
	c.notify("leak", nil, fmt.Sprintf("%s sent %s %s to %s; %s.", plainText(e.Agent), what, where, plainText(e.Host), verb))
}

// scanHead looks at the parts of a request that are in hand before the
// body: the path, the query and the headers as the agent sent them.
func (c *Core) scanHead(r *http.Request, sent http.Header, mine []kept) (what, where string) {
	if w := leakIn([]byte(r.URL.EscapedPath()+"?"+r.URL.RawQuery), mine); w != "" {
		return w, "in the URL"
	}
	names := make([]string, 0, len(sent))
	for name := range sent {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range sent[name] {
			if w := leakIn([]byte(v), mine); w != "" {
				return w, "in the " + name + " header"
			}
		}
	}
	return "", ""
}

// decoyHead looks for a decoy value in the request line and headers, and
// returns the name of the decoy if one is there.
func (c *Core) decoyHead(r *http.Request, sent http.Header, decoys []kept) string {
	if len(decoys) == 0 {
		return ""
	}
	if name := decoyIn([]byte(r.URL.EscapedPath()+"?"+r.URL.RawQuery), decoys); name != "" {
		return name
	}
	for _, vals := range sent {
		for _, v := range vals {
			if dn := decoyIn([]byte(v), decoys); dn != "" {
				return dn
			}
		}
	}
	return ""
}

// ---- credentials an upstream issues ----

const (
	captureHold    = 16 << 10
	captureStep    = 2 << 10
	capturesPerHr  = 30
	capturePrefix  = "captured/"
	withheldLabel  = "[kvault:withheld]"
	captureComment = "kept as "
)

var awsKeyID = regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)

// masker takes credentials out of a response as it streams. Each one is
// replaced by a label; found collects what was taken.
type masker struct {
	w       io.Writer
	buf     []byte
	swallow bool // the tail of a credential longer than the window is being dropped
	label   func(kind string, value []byte) string
	keyID   string
	sawID   func(string)
	scanned int // length of buf when it was last looked at
}

func tokenByte(c byte) bool {
	return wordByte(c) || c == '/' || c == '+' || c == '=' || c == '.'
}

func (m *masker) Write(p []byte) (int, error) {
	m.buf = append(m.buf, p...)
	return len(p), m.flush(false)
}

func (m *masker) Close() error {
	err := m.flush(true)
	if c, ok := m.w.(io.Closer); ok {
		if cerr := c.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

func (m *masker) flush(final bool) error {
	if m.swallow {
		i := 0
		for i < len(m.buf) && tokenByte(m.buf[i]) {
			i++
		}
		m.buf = m.buf[i:]
		if len(m.buf) == 0 && !final {
			return nil
		}
		m.swallow = false
	}
	if m.keyID == "" {
		if id := awsKeyID.Find(m.buf); id != nil {
			m.keyID = string(id)
			if m.sawID != nil {
				m.sawID(m.keyID)
			}
		}
	}
	limit := len(m.buf)
	if !final {
		// Looked at again only once a fair amount has arrived: an upstream
		// that sends a byte at a time must not cost a scan per byte.
		if len(m.buf) < m.scanned+captureStep {
			return nil
		}
		m.scanned = len(m.buf)
		limit = max(0, len(m.buf)-captureHold)
	}
	var out []byte
	pos := 0
	for _, h := range findCreds(m.buf, false) {
		// Judged by where the match begins, not the value: what is passed
		// on must never end between a name and the value that follows it.
		if h.from >= limit {
			break
		}
		if h.end == len(m.buf) && !final {
			// It may go on in what has not arrived yet.
			if h.from > 0 || len(m.buf) < 4*captureHold {
				limit = h.from
				break
			}
			m.swallow = true // longer than anything we will hold: drop the rest as it comes
		}
		out = append(out, m.buf[pos:h.start]...)
		out = append(out, m.label(h.kind, m.buf[h.start:h.end])...)
		pos = h.end
		if limit < pos {
			limit = pos
		}
	}
	if pos < limit {
		out = append(out, m.buf[pos:limit]...)
	}
	m.buf = append(m.buf[:0], m.buf[limit:]...)
	m.scanned = len(m.buf)
	if len(out) == 0 {
		return nil
	}
	_, err := m.w.Write(out)
	return err
}

type captured struct {
	kind  string
	name  string
	value []byte
}

// capture is what one response's masker reports back to the core.
type capture struct {
	mu    sync.Mutex
	items []captured
	full  bool
	keyID string // an AWS access key id seen in the same response
}

func slug(kind string) string {
	s := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return '-'
	}, kind)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}

// newMasker builds the masker for a response to agent ag. Values are named
// after their own hash, so the same credential seen twice is kept once.
func (c *Core) newMasker(w io.Writer, ag *Agent, cap *capture) *masker {
	sawID := func(id string) {
		cap.mu.Lock()
		if cap.keyID == "" {
			cap.keyID = id
		}
		cap.mu.Unlock()
	}
	return &masker{w: w, sawID: sawID, label: func(kind string, value []byte) string {
		sum := sha256.Sum256(value)
		name := capturePrefix + slug(kind) + "-" + hex.EncodeToString(sum[:5])
		cap.mu.Lock()
		defer cap.mu.Unlock()
		for _, it := range cap.items {
			if it.name == name {
				return "[kvault:" + name + "]"
			}
		}
		if !c.captures.allow(ag.limitKey(), capturesPerHr, time.Hour) {
			cap.full = true
			return withheldLabel
		}
		cap.items = append(cap.items, captured{kind, name, append([]byte(nil), value...)})
		return "[kvault:" + name + "]"
	}}
}

// keep stores what a response's masker took out, bound to the hosts of the
// secret the request was made with. Nothing is granted by this: an agent
// can use a captured credential only if its grants already cover the name.
func (c *Core) keep(e *AuditEntry, parent *Secret, cap *capture) {
	cap.mu.Lock()
	items, full, keyID := cap.items, cap.full, cap.keyID
	cap.mu.Unlock()
	if len(items) == 0 && !full {
		return
	}
	var secretKey, sessionToken []byte
	for _, it := range items {
		switch it.kind {
		case "AWS secret access key":
			secretKey = it.value
		case "AWS session token":
			sessionToken = it.value
		}
	}
	var names []string
	for _, it := range items {
		value := it.value
		if it.kind == "AWS session token" && secretKey != nil {
			continue // kept with its key, below
		}
		if it.kind == "AWS secret access key" && keyID != "" {
			// Everything needed to sign with it later, in the form a sigv4
			// secret takes: `kvault secret adopt` turns it into one.
			region, service := "", ""
			if plain, err := c.Store.Reveal(parent); err == nil {
				switch parent.Kind {
				case "sigv4":
					if s, err := parseSigV4(plain); err == nil {
						region, service = s.Region, s.Service
					}
				case "sts":
					if s, err := parseSTS(plain); err == nil {
						region, service = s.Region, s.Service
					}
				}
			}
			value, _ = json.Marshal(sigv4Spec{AccessKeyID: keyID, SecretAccessKey: string(secretKey), SessionToken: string(sessionToken), Region: region, Service: service})
		}
		if c.Store.HasSecret(it.name) {
			names = append(names, it.name)
			continue
		}
		if err := c.Store.SetSecret(SecretSpec{Name: it.name, Value: value, Hosts: parent.Hosts}); err != nil {
			fmt.Fprintf(os.Stderr, "kvault: a credential issued by %s was withheld from the agent but could not be stored: %v\n", e.Host, err)
			continue
		}
		names = append(names, it.name)
	}
	n := *e
	n.Mode, n.Decision, n.Status, n.Secrets = "capture", "allow", 0, names
	n.Reason = fmt.Sprintf("the response carried %d newly issued credential(s); withheld from the agent", len(items))
	if full {
		n.Reason += "; more were withheld and not kept (limit reached)"
	}
	c.Audit.Log(&n)
	c.notify("capture", nil, fmt.Sprintf("%s made %s issue a credential. It was withheld from the agent and %s%s.", plainText(e.Agent), plainText(e.Host), captureComment, strings.Join(names, ", ")))
}
