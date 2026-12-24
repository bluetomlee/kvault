package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var placeholderRe = regexp.MustCompile(`\{\{kvault:([A-Za-z0-9_./-]+)\}\}`)

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// stripHop removes hop-by-hop headers, including any the client named in
// Connection. It runs BEFORE injection, so "Connection: Authorization"
// cannot make the transport drop a header kvault just set.
func stripHop(h http.Header) {
	for _, vals := range h.Values("Connection") {
		for _, name := range strings.Split(vals, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

func wantsWebSocket(h http.Header) bool {
	if !strings.EqualFold(h.Get("Upgrade"), "websocket") {
		return false
	}
	for _, vals := range h.Values("Connection") {
		for _, tok := range strings.Split(vals, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

type usedSecret struct {
	name  string
	value []byte
}

// Verdict is the answer to "may this agent open a connection to this host".
// Action is "auth" (bad token), "deny", "tunnel" (pass through untouched)
// or "intercept" (a secret is bound to the host).
type Verdict struct {
	Agent  string `json:"agent,omitempty"`
	Action string `json:"action"`
}

// Caller is who is asking: the token presented and the peer address it
// came from.
type Caller struct{ Token, Remote string }

// Backend is everything the agent-facing front needs. It is implemented by
// Core in-process and by keeperClient across a unix socket, in which case
// the front holds neither the master key nor any plaintext secret.
type Backend interface {
	Check(who Caller, hostport, mode string) Verdict
	Forward(w http.ResponseWriter, r *http.Request, who Caller, hostport, mode string)
	// Note records something the front did or could not do on its own:
	// a tunnel that would not open, a plain-HTTP request it relayed.
	Note(who Caller, mode, method, hostport, path, decision, reason string)
	API(w http.ResponseWriter, r *http.Request, remote string)
}

// Core is the trusted part: it authenticates agents, applies policy,
// decrypts, injects or signs, talks to the upstream, redacts and audits.
type Core struct {
	flight      keyed    // one fetch or AssumeRole at a time per key
	hardFrozen  sync.Map // freezes made here, kept in memory in case the store cannot record them
	Store       *Store
	Audit       *Audit
	Approvals   *Approvals
	Minter      *Minter
	Transport   http.RoundTripper
	Passthrough bool
	limits      limiter
	quotas      limiter
	signSem     chan struct{}
	midSem      chan struct{}
	stsRate     limiter

	sessMu   sync.Mutex
	sessions map[string]*session // by token hash

	// People-facing state: logins in flight and security-key challenges.
	apiMu        sync.Mutex
	api          apiState
	oidc         *oidcClient
	IdPClient    *http.Client // talks to the identity provider
	NotifyClient *http.Client // posts to notification webhooks
	OnPending    func(*Pending)

	srcMu    sync.Mutex
	srcCache map[string]*sourced
	stsMu    sync.Mutex
	stsCache map[string]*stsLease
	watcher  watcher
	jarMu    sync.Mutex
	keptMu   sync.Mutex
	kept     []kept
	decoys   []kept
	keptGen  uint64
	keptSet  bool
	captures limiter
	winMu    sync.Mutex
	windows  map[string]*approvalWindow
}

// auth resolves a caller to an agent: a stored agent, or a live session
// minted by one. It returns nil when the token is unknown, expired, revoked
// or presented from an address the agent is not allowed to use.
func (c *Core) auth(who Caller) *Agent {
	ag := c.Store.Authenticate(who.Token)
	if ag == nil {
		ag = c.sessionAgent(who.Token)
	}
	if ag == nil || !ag.from(who.Remote) || c.isFrozen(ag.Name, ag.limitKey()) {
		return nil
	}
	return ag
}

// announce tells the operator's terminal and the webhooks about an item.
func (c *Core) announce(p *Pending) {
	if c.OnPending != nil {
		c.OnPending(p)
	}
	c.notify("pending", p, describe(p))
}

// trip handles the use of a decoy secret: freeze the caller and raise the
// alarm. Nobody has a legitimate reason to touch a decoy.
func (c *Core) trip(ag *Agent, secret string) {
	name := freezeKey(ag.Name)
	c.freeze(name)
	c.Audit.Log(&AuditEntry{Mode: "decoy", Agent: ag.Name, Decision: "freeze", Secrets: []string{secret}, Reason: "used a decoy secret; froze " + name})
	c.notify("decoy", nil, fmt.Sprintf("ALERT: %s used the decoy secret %s and has been frozen. Treat its machine as compromised.", plainText(ag.Name), plainText(secret)))
}

const egressAlertWindow = 10 * time.Minute

// egressAlert tells the webhooks that an agent was refused a host with no
// bound secret. Under a sandboxed run kvault is the only way out, so a
// refused host is what a call home looks like. It is throttled to one
// message per agent and host per window, so a beacon that retries hard does
// not become a flood of its own.
func (c *Core) egressAlert(agent, hostport string) {
	if agent == "" || !c.Store.Settings().EgressAlert {
		return
	}
	if !c.limits.allow("egress\x00"+agent+"\x00"+hostport, 1, egressAlertWindow) {
		return
	}
	host := displayHost(hostport)
	c.notify("egress", nil, fmt.Sprintf("BEACON? %s tried to reach %s, which is bound to no secret. A sandboxed agent has no other way out, so treat a host it keeps reaching as a call home.", plainText(agent), plainText(host)))
}

// freeze stops an identity. It is recorded in the store so that it lasts,
// and in memory first so that it holds even when the store cannot be
// written (a full disk, a store that no longer verifies): an alarm that
// only works while everything else does is not an alarm.
func (c *Core) freeze(name string) {
	record := func() error {
		return c.Store.UpdateSettings(func(st *Settings) error {
			if !st.frozen(name) {
				st.Frozen = append(st.Frozen, name)
			}
			return nil
		})
	}
	err := record()
	if err != nil {
		// Held in memory only when it could not be written: once it is in
		// the store, the store alone says who is frozen, and `kvault
		// unfreeze` lifts it.
		c.hardFrozen.Store(name, true)
		go func() { // keep trying to write it down
			for i := 0; i < 120; i++ {
				time.Sleep(5 * time.Second)
				if _, held := c.hardFrozen.Load(name); !held || record() == nil {
					return
				}
			}
		}()
		fmt.Fprintf(os.Stderr, "kvault: WARNING: could not record the freeze of %s (%v). It holds until this process stops; run `kvault freeze %s` once the store is writable.\n", name, err, name)
		c.Audit.Log(&AuditEntry{Mode: "anomaly", Agent: name, Decision: "freeze", Reason: "freeze held in memory only: the store could not be written"})
	}
}

// isFrozen reports whether any of the names is frozen. A freeze this
// process made and could not write down counts until the store says the
// name is frozen (after which `kvault unfreeze` is what lifts it).
func (c *Core) isFrozen(names ...string) bool {
	st := c.Store.Settings()
	if st.frozen(names...) {
		for _, n := range names {
			c.hardFrozen.Delete(n)
		}
		return true
	}
	for _, n := range names {
		if _, ok := c.hardFrozen.Load(n); ok {
			return true
		}
	}
	return false
}

func NewCore(store *Store, audit *Audit, approvals *Approvals, passthrough bool) *Core {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // never chain through an environment proxy
	tr.ResponseHeaderTimeout = 2 * time.Minute
	c := &Core{Store: store, Audit: audit, Approvals: approvals, Transport: tr, Passthrough: passthrough,
		signSem: make(chan struct{}, signSlots), midSem: make(chan struct{}, midSlots), sessions: map[string]*session{}}
	c.Minter = NewMinter(store, func() http.RoundTripper { return c.Transport })
	c.Minter.known = c.knownHash
	c.srcCache, c.stsCache, c.windows = map[string]*sourced{}, map[string]*stsLease{}, map[string]*approvalWindow{}
	c.api = apiState{confirm: map[string]*cliConfirm{}, revoked: map[string]time.Time{}, logins: map[string]*loginState{}, codes: map[string]*cliCode{}, chal: map[string][]byte{}, chalAt: map[string]time.Time{}}
	c.IdPClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// A webhook that answers with a redirect is not followed: the message
	// would go, approval code and all, wherever the other end said.
	c.NotifyClient = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c.oidc = newOIDCClient(c.IdPClient)
	if approvals != nil {
		approvals.Notify = c.announce
	}
	return c
}

func (c *Core) Close() { c.Minter.Close() }

func withPort(host string) string {
	if _, _, err := net.SplitHostPort(host); err != nil {
		return net.JoinHostPort(host, "443")
	}
	return host
}

func displayHost(hostport string) string {
	return strings.TrimSuffix(hostport, ":443")
}

func (c *Core) limited(ag *Agent) bool {
	if ag.Rate == "" {
		return false
	}
	n, per, err := parseRate(ag.Rate)
	return err == nil && !c.limits.allow(ag.limitKey(), n, per)
}

func (c *Core) Check(who Caller, hostport, mode string) Verdict {
	c.Store.Refresh()
	e := &AuditEntry{Mode: mode, Host: hostport}
	refuse := func(action string, code int, reason string) Verdict {
		e.Decision, e.Status, e.Reason = "deny", code, reason
		c.Audit.Log(e)
		if e.Agent != "" && countsAsRefusal(code) {
			c.watch(e.Agent, true, nil)
		}
		return Verdict{Agent: e.Agent, Action: action}
	}
	ag := c.auth(who)
	if ag == nil {
		return refuse("auth", http.StatusProxyAuthRequired, "missing or invalid agent token, or not allowed from this address")
	}
	e.Agent = ag.Name
	if !validHostPort(hostport) {
		return refuse("deny", http.StatusBadRequest, "not a host name kvault accepts")
	}
	if len(c.Store.Resolve(ag, hostport)) > 0 {
		// Opening a connection to a host with a secret is worth a line even
		// if no request follows: it is how something feels out what exists.
		e.Decision = "allow"
		if c.Audit.Log(e) != nil {
			return Verdict{Agent: ag.Name, Action: "deny"}
		}
		return Verdict{Agent: ag.Name, Action: "intercept"}
	}
	if !c.Passthrough {
		c.egressAlert(ag.Name, hostport)
		return refuse("deny", http.StatusForbidden, "host is not bound to any secret this agent may use")
	}
	if c.limited(ag) {
		return refuse("deny", http.StatusTooManyRequests, "rate limit of "+ag.Rate+" exceeded")
	}
	e.Mode, e.Decision = "tunnel", "allow"
	if c.Audit.Log(e) != nil {
		return Verdict{Agent: ag.Name, Action: "deny"} // no record, no access
	}
	return Verdict{Agent: ag.Name, Action: "tunnel"}
}

// Note writes an entry for the front. The agent name comes from the token,
// never from the front's say-so.
func (c *Core) Note(who Caller, mode, method, hostport, path, decision, reason string) {
	if mode != "tunnel" && mode != "http" {
		return
	}
	if decision != "allow" {
		decision = "deny"
	}
	// Only for a caller who really is an agent: a note without one would
	// let anything that can reach the keeper write lines of its choosing.
	ag := c.auth(who)
	if ag == nil {
		return
	}
	e := &AuditEntry{Mode: mode, Method: method, Host: hostport, Path: path, Decision: decision, Reason: reason, Agent: ag.Name}
	c.Audit.Log(e)
}

// printable reports whether s is plain printable ASCII.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// routine are headers every client sends and that do not change what a
// request does; they are not put in front of an approver.
var routine = map[string]bool{
	"Accept": true, "Accept-Encoding": true, "Accept-Language": true, "User-Agent": true,
	"Content-Length": true, "Content-Type": true, "X-Amz-Target": true, "Cache-Control": true, "Pragma": true,
}

// approvalHeaders lists the request's other headers as the agent sent
// them, for an approver to read and sign. ok is false when there are too
// many, or they are too long, to show in full.
func approvalHeaders(h http.Header) (out []string, ok bool) {
	total := 0
	for name, vals := range h {
		if routine[name] {
			continue
		}
		for _, v := range vals {
			line := name + ": " + v
			if total += len(line); len(out) >= 24 || total > 2048 {
				return nil, false
			}
			out = append(out, line)
		}
	}
	sort.Strings(out)
	return out, true
}

// countsAsRefusal says which refusals feed the anomaly counter: everything
// kvault turned down because of what was asked, but not being rate-limited
// (a busy agent is not a suspicious one) and not upstream trouble.
func countsAsRefusal(code int) bool {
	return code >= 400 && code < 500 && code != http.StatusTooManyRequests
}

func (c *Core) deny(w http.ResponseWriter, e *AuditEntry, code int, reason string) {
	e.Decision, e.Status, e.Reason = "deny", code, reason
	c.Audit.Log(e)
	if countsAsRefusal(code) {
		c.watch(e.Agent, true, nil)
	}
	http.Error(w, "kvault: "+reason, code)
}

// plan is what one request is going to do, worked out from the store as it
// is right now.
type plan struct {
	secrets []*Secret // every secret this agent can reach on this host
	use     []*Secret // the ones this request injects or signs with
	inUse   map[string]bool
	action  string // allow | approve | deny
	why     string // what raised the action above allow
}

func (p *plan) names() []string {
	out := make([]string, 0, len(p.use))
	for _, sec := range p.use {
		out = append(out, sec.Name)
	}
	return out
}

// plan resolves secrets and evaluates rules. A non-zero status means the
// request is refused with that reason.
func (c *Core) plan(ag *Agent, r *http.Request, hostport, mode string, websocket bool, params map[string][]string) (*plan, int, string) {
	p := &plan{secrets: c.Store.Resolve(ag, hostport), inUse: map[string]bool{}, action: "allow"}
	if ag.human != nil {
		// What the person is granted today, not what they were granted
		// when the session was minted.
		grants := c.Store.Settings().grantsFor(ag.human)
		kept := p.secrets[:0:0]
		for _, sec := range p.secrets {
			if matchAny(grants, sec.Name) {
				kept = append(kept, sec)
			}
		}
		p.secrets = kept
	}
	if len(p.secrets) == 0 {
		if mode == "gateway" {
			c.egressAlert(ag.Name, hostport)
		}
		return nil, http.StatusForbidden, "no secret is bound to this host for this agent"
	}
	byName := make(map[string]*Secret, len(p.secrets))
	for _, sec := range p.secrets {
		byName[sec.Name] = sec
	}
	add := func(sec *Secret) {
		if !p.inUse[sec.Name] {
			p.inUse[sec.Name] = true
			p.use = append(p.use, sec)
		}
	}
	for _, vals := range r.Header {
		for _, v := range vals {
			for _, m := range placeholderRe.FindAllStringSubmatch(v, -1) {
				sec, ok := byName[m[1]]
				if !ok || sec.Kind == "sigv4" || sec.Kind == "sts" || sec.Kind == "sigquery" {
					return nil, http.StatusForbidden, fmt.Sprintf("secret %q is not available to this agent for %s", m[1], displayHost(hostport))
				}
				add(sec)
			}
		}
	}
	signers := 0
	for _, sec := range p.secrets {
		if sec.auto() {
			add(sec)
			if sec.Kind == "sigv4" || sec.Kind == "sts" {
				signers++
			}
		}
	}
	// Headers come out of a map in no fixed order; what a request uses, and
	// so what an approver is asked about, must not depend on that.
	sort.Slice(p.use, func(i, j int) bool { return p.use[i].Name < p.use[j].Name })
	// A decoy trips whatever else would have refused the request.
	for _, sec := range p.use {
		if sec.Decoy {
			return nil, http.StatusForbidden, decoyPrefix + sec.Name
		}
	}
	if len(p.use) == 0 && mode == "gateway" {
		return nil, http.StatusForbidden, "no secret is injected for this host"
	}
	if signers > 1 {
		return nil, http.StatusForbidden, "more than one sigv4 secret applies to this host for this agent"
	}
	// One login session per host per agent: two jars would have to share
	// one Cookie header and one stream of Set-Cookie, and each would end up
	// holding the other's.
	jarCount := 0
	for _, sec := range p.use {
		if sec.Kind == "cookies" {
			jarCount++
		}
	}
	if jarCount > 1 {
		return nil, http.StatusForbidden, "more than one cookies secret applies to this host for this agent"
	}
	if websocket {
		// Nothing is scrubbed once a connection is upgraded, so every secret
		// that could be echoed over it has to opt in.
		for _, sec := range p.secrets {
			if !sec.Upgrade {
				return nil, http.StatusForbidden, fmt.Sprintf("secret %q is not enabled for WebSocket upgrades", sec.Name)
			}
		}
	}
	for _, sec := range p.use {
		if sec.Decoy {
			return nil, http.StatusForbidden, decoyPrefix + sec.Name
		}
		// The touch was for the secrets that had a tier at that moment. One
		// given a tier since then was not part of it.
		if sec.Tier != "" && ag.human != nil && (!ag.touched || !ag.touchedFor[sec.Name]) {
			return nil, http.StatusForbidden, fmt.Sprintf("%q needs your security key: start a new session and touch your key", sec.Name)
		}
		// A tier sets the floor; rules can only make it stricter. "medium"
		// asks for a person's touch when the secret is handed to an agent.
		// A service or a job has no person behind it, so for those every
		// request waits for an approval (or an approval window) instead.
		before := p.action
		switch sec.Tier {
		case "medium":
			if ag.human == nil {
				p.action = strictest(p.action, "approve")
			}
		case "high":
			p.action = strictest(p.action, "approve")
		case "critical":
			p.action = strictest(p.action, "approve2")
		}
		if p.action != before {
			p.why = fmt.Sprintf("%s is a %s-tier secret", sec.Name, sec.Tier)
		}
		// Whenever a decision depends on the method and path (rules, or a
		// tier that puts them in front of an approver), nothing may let the
		// upstream read a different method or path than the one judged.
		if len(sec.Rules) > 0 || sec.Tier != "" {
			if suspiciousPath(r.URL.EscapedPath()) {
				return nil, http.StatusForbidden, "path contains dot segments, encoded separators or parameters"
			}
			for _, h := range overrideHeaders {
				r.Header.Del(h)
			}
		}
		if len(sec.Rules) == 0 {
			continue
		}
		if usesParams(sec.Rules) && params == nil {
			return nil, http.StatusForbidden, "request parameters could not be read unambiguously"
		}
		if got := evalRules(sec.Rules, r.Method, r.URL.Path, params); strictest(p.action, got) != p.action {
			p.action, p.why = got, "a rule on "+sec.Name+" asks for it"
		}
	}
	if p.action == "deny" {
		return nil, http.StatusForbidden, "blocked by the rules on this secret"
	}
	return p, 0, ""
}

const decoyPrefix = "decoy secret used: "

const scrubWide = 32 // secrets on one host beyond which unused ones are not scrubbed

const (
	largeBody    = 1 << 20          // bodies above this take one of the few large slots
	smallBodyMax = 64 << 10         // bodies up to this are buffered without a slot
	midSlots     = 32               // concurrent bodies between the two held for signing
	signSlots    = 2                // concurrent large bodies held for signing
	signWait     = 20 * time.Second // how long a request waits for a slot
	bodyTimeout  = 30 * time.Second // how long a body may take to arrive
)

type releaseBody struct {
	io.Reader
	release func()
}

func (b releaseBody) Close() error { b.release(); return nil }

// bufferBody reads the whole request body so it can be hashed. Memory is
// bounded: large bodies queue for one of a few slots, and a body that stops
// arriving is abandoned. A non-zero status means the request is refused.
func (c *Core) bufferBody(w http.ResponseWriter, r *http.Request) ([]byte, func(), int, string) {
	release := func() {}
	if r.ContentLength > maxSignedBody {
		return nil, release, http.StatusRequestEntityTooLarge, "request body too large to sign"
	}
	// Memory held for signing is bounded whatever the body size: a few
	// slots for large bodies, more for medium ones, none for small ones. A
	// slot is taken for the size a body turns out to have, not the size it
	// might have: a chunked body of a few bytes needs none.
	take := func(sem chan struct{}) bool {
		t := time.NewTimer(signWait)
		defer t.Stop()
		select {
		case sem <- struct{}{}:
			release()
			release = sync.OnceFunc(func() { <-sem })
			return true
		case <-t.C:
		case <-r.Context().Done():
		}
		return false
	}
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(bodyTimeout))
	defer rc.SetReadDeadline(time.Time{})
	limit := int64(maxSignedBody)
	if r.ContentLength >= 0 {
		limit = r.ContentLength
	}
	var body []byte
	for _, stage := range []struct {
		upto int64
		sem  chan struct{}
	}{{smallBodyMax, nil}, {largeBody, c.midSem}, {maxSignedBody, c.signSem}} {
		// A declared length says which slot is needed before a byte is read.
		if r.ContentLength >= 0 && limit > stage.upto {
			continue // declared larger than this stage: go straight to the right one
		}
		if stage.sem != nil && !take(stage.sem) {
			release()
			return nil, func() {}, http.StatusServiceUnavailable, "too many large requests are being signed"
		}
		want := min(stage.upto, limit) + 1 - int64(len(body))
		more, err := io.ReadAll(io.LimitReader(r.Body, want))
		body = append(body, more...)
		if err != nil {
			release()
			return nil, func() {}, http.StatusBadRequest, "request body did not arrive in full"
		}
		if int64(len(body)) <= min(stage.upto, limit) {
			break // the whole body, within this stage's size
		}
		if int64(len(body)) > limit {
			release()
			return nil, func() {}, http.StatusRequestEntityTooLarge, "request body too large to sign"
		}
	}
	if r.ContentLength >= 0 && int64(len(body)) != r.ContentLength {
		release()
		return nil, func() {}, http.StatusBadRequest, "request body did not arrive in full"
	}
	return body, release, 0, ""
}

// inspectBody reads a body that rules or an approver need to see: 1 MB at
// most, within bodyTimeout, and holding one of the medium slots once it
// turns out to be more than a few kilobytes, so that many callers sending
// such bodies at once cannot run kvault out of memory.
func (c *Core) inspectBody(w http.ResponseWriter, r *http.Request, what string) ([]byte, func(), int, string) {
	release := func() {}
	tooBig := "request body too large to " + what
	if r.ContentLength > largeBody {
		return nil, release, http.StatusRequestEntityTooLarge, tooBig
	}
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(bodyTimeout))
	defer rc.SetReadDeadline(time.Time{})
	take := func() bool {
		t := time.NewTimer(signWait)
		defer t.Stop()
		select {
		case c.midSem <- struct{}{}:
			release = sync.OnceFunc(func() { <-c.midSem })
			return true
		case <-t.C:
		case <-r.Context().Done():
		}
		return false
	}
	busy := "too many large requests are being handled"
	if r.ContentLength > smallBodyMax && !take() {
		return nil, release, http.StatusServiceUnavailable, busy
	}
	first := int64(largeBody + 1)
	if r.ContentLength < 0 {
		first = smallBodyMax + 1 // length unknown: a slot only if it proves to be needed
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, first))
	if err == nil && r.ContentLength < 0 && len(b) > smallBodyMax {
		if !take() {
			return nil, release, http.StatusServiceUnavailable, busy
		}
		var more []byte
		more, err = io.ReadAll(io.LimitReader(r.Body, int64(largeBody+1-len(b))))
		b = append(b, more...)
	}
	if err != nil {
		release()
		return nil, func() {}, http.StatusBadRequest, "request body did not arrive in full"
	}
	if len(b) > largeBody {
		release()
		return nil, func() {}, http.StatusRequestEntityTooLarge, tooBig
	}
	return b, release, 0, ""
}

// Forward applies policy to one request, injects or signs, and relays it to
// the HTTPS upstream named by hostport.
func (c *Core) Forward(w http.ResponseWriter, r *http.Request, who Caller, hostport, mode string) {
	c.Store.Refresh()
	e := &AuditEntry{Mode: mode, Method: r.Method, Host: hostport, Path: r.URL.Path, Query: r.URL.RawQuery, Target: r.Header.Get("X-Amz-Target")}
	ag := c.auth(who)
	if ag == nil {
		e.Path, e.Target, e.Query = clip(e.Path, 128), "", "" // unauthenticated callers get little log space
		code := http.StatusForbidden
		if mode == "gateway" {
			code = http.StatusUnauthorized
		}
		c.deny(w, e, code, "missing, revoked or expired agent token, or not allowed from this address")
		return
	}
	e.Agent = ag.Name
	// A credential in the URL is refused or reported further down; here it
	// is kept out of every audit line this request writes.
	if c.Store.Settings().Scan != "" {
		mine := c.keptValues()
		if leakIn([]byte(e.Path), mine) != "" {
			e.Path = "[withheld: carries a credential]"
		}
		if leakIn([]byte(e.Query), mine) != "" {
			e.Query = "[withheld: carries a credential]"
		}
	}
	if !validHostPort(hostport) {
		c.deny(w, e, http.StatusBadRequest, "not a host name kvault accepts")
		return
	}
	if reason := malformed(r); reason != "" {
		c.deny(w, e, http.StatusBadRequest, reason)
		return
	}
	if c.limited(ag) {
		c.deny(w, e, http.StatusTooManyRequests, "rate limit of "+ag.Rate+" exceeded")
		return
	}
	if len(r.Header.Values("X-Amz-Target")) > 1 {
		c.deny(w, e, http.StatusBadRequest, "X-Amz-Target is repeated")
		return
	}
	websocket := wantsWebSocket(r.Header)
	stripHop(r.Header)
	agentHeaders := r.Header.Clone() // as the agent sent them, before anything is injected

	// Rules that look at parameters need the body, and so does a signature
	// over it. Either way it is read once, bounded, and what was inspected
	// is exactly what gets sent.
	// "GET https://host HTTP/1.1" has no path and is sent as "/": judge it
	// as what is sent.
	if r.URL.Path == "" {
		r.URL.Path = "/"
	}
	var params map[string][]string
	needBody, needParams := false, false
	var signedNames []string
	for _, sec := range c.Store.Resolve(ag, hostport) {
		if sec.Kind == "sigquery" && usesParams(sec.Rules) {
			if plain, err := c.Store.Reveal(sec); err == nil {
				if spec, err := parseSigQuery(plain); err == nil {
					signedNames = append(signedNames, spec.SigParam)
					if spec.TsParam != "-" {
						signedNames = append(signedNames, spec.TsParam)
					}
				}
			}
		}
		needParams = needParams || usesParams(sec.Rules)
		needBody = needBody || usesParams(sec.Rules) || sec.Kind == "sigquery" || sec.Query != "" || sec.Kind == "cookies"
	}
	var smallBody []byte
	inspected := false // smallBody holds the request body
	twoTypes := false  // refused below, once a decoy has had its chance to trip
	if needBody {
		// Rules read the first Content-Type; an upstream may read the last.
		twoTypes = len(r.Header.Values("Content-Type")) > 1
		if r.ContentLength != 0 {
			b, rel, code, reason := c.inspectBody(w, r, "inspect")
			defer rel()
			if code != 0 {
				c.deny(w, e, code, reason)
				return
			}
			smallBody, inspected = b, true
			r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
		}
		if needParams && !twoTypes {
			if ps, ok := requestParams(r.URL.RawQuery, r.Header.Get("Content-Type"), smallBody); ok {
				params = ps
				// kvault replaces these itself when it signs; whatever the
				// caller put there is discarded and need not be named in rules.
				// (Under the names this secret signs with, not the
				// default ones: a parameter kvault does not replace is
				// the caller's, and the rules must see it.)
				for _, name := range signedNames {
					delete(params, name)
				}
			}
		}
	}

	// 1 and 2. Which secrets, and what the rules say.
	p, code, reason := c.plan(ag, r, hostport, mode, websocket, params)
	if code != 0 {
		if name, ok := strings.CutPrefix(reason, decoyPrefix); ok {
			c.trip(ag, name)
		}
		c.deny(w, e, code, reason)
		return
	}
	if twoTypes {
		c.deny(w, e, http.StatusBadRequest, "more than one Content-Type header")
		return
	}
	e.Secrets = p.names()
	// A credential in what the agent itself sent is one leaving by the
	// wrong door: refused, or reported, before anything else happens.
	var sr *scanReader
	if scan := c.Store.Settings().Scan; scan != "" {
		mine := c.keptValues()
		decoys := c.decoyValues()
		// A decoy value in the head, or in a body already in hand, trips at
		// once: whoever sent it read it from somewhere it was planted. A
		// decoy in a streaming body trips through the scanReader below.
		if name := c.decoyHead(r, agentHeaders, decoys); name != "" {
			c.trip(ag, name)
			c.deny(w, e, http.StatusForbidden, decoyPrefix+name)
			return
		}
		if inspected {
			if name := decoyIn(smallBody, decoys); name != "" {
				c.trip(ag, name)
				c.deny(w, e, http.StatusForbidden, decoyPrefix+name)
				return
			}
		}
		what, where := c.scanHead(r, agentHeaders, mine)
		if what == "" && inspected {
			if what = leakIn(smallBody, mine); what != "" {
				where = "in the body"
			}
		}
		if what != "" {
			c.reportLeak(e, what, where, scan == "block")
			if scan == "block" {
				c.deny(w, e, http.StatusForbidden, leakReason(what, where))
				return
			}
		} else if !inspected && r.ContentLength != 0 {
			sr = &scanReader{src: r.Body, mine: mine, decoys: decoys, block: scan == "block"}
			if !sr.block {
				// Recorded the moment it is seen, from a copy: the entry
				// itself is still being filled in by this goroutine.
				snap := *e
				sr.onHit = func(what string) { c.reportLeak(&snap, what, "in the body", false) }
			}
			r.Body = sr
		}
	}
	// leaked reports, and answers for, a body that was stopped part-way.
	leaked := func() bool {
		if sr == nil {
			return false
		}
		if sr.decoy != "" {
			c.trip(ag, sr.decoy)
			c.deny(w, e, http.StatusForbidden, decoyPrefix+sr.decoy)
			return true
		}
		if sr.blocked() == "" {
			return false
		}
		c.reportLeak(e, sr.hit, "in the body", true)
		c.deny(w, e, http.StatusForbidden, leakReason(sr.hit, "in the body"))
		return true
	}
	// A secret that captures issued credentials does so by reading the
	// response; an upgraded connection is not read.
	var capSec *Secret
	for _, sec := range p.use {
		if sec.Capture {
			capSec = sec
			break
		}
	}
	if capSec != nil && websocket {
		c.deny(w, e, http.StatusForbidden, fmt.Sprintf("secret %q captures issued credentials and cannot be used on WebSocket upgrades", capSec.Name))
		return
	}
	if p.action == "approve" {
		// An approver may have approved this in advance for a job that
		// runs unattended.
		if by := c.useWindow(ag, e.Secrets); by != "" {
			e.Approval, p.action = by, "allow"
		}
	}
	if p.action == "approve" || p.action == "approve2" {
		// The approver signs the body's hash, so what was approved is what
		// is sent. That needs the body in hand, and bounded.
		// What the approver signs is what they are shown, in full. A request
		// too long to show in full cannot be approved.
		if len(r.URL.EscapedPath()) > 512 || len(r.URL.RawQuery) > 512 || len(e.Target) > 200 {
			c.deny(w, e, http.StatusRequestURITooLong, "path or query too long to put up for approval")
			return
		}
		// A person can only judge what reads the same to every eye. Text
		// with control characters, direction overrides, zero-width or
		// look-alike letters can be made to read as something else, so a
		// request that needs a person's approval must be plain ASCII where
		// it is shown.
		shown, ok := approvalHeaders(agentHeaders)
		for _, s := range append([]string{r.URL.EscapedPath(), r.URL.RawQuery, e.Target, r.Header.Get("Content-Type")}, shown...) {
			ok = ok && printable(s)
		}
		if !ok {
			c.deny(w, e, http.StatusBadRequest, "this request needs a person's approval and cannot be shown to one unambiguously: use printable ASCII in the path, query and headers, and fewer or shorter headers")
			return
		}
		item := &Pending{
			Kind: "request", Agent: ag.Name, Owner: ag.owner, Method: r.Method, Host: displayHost(hostport),
			// The path as it travels, escapes and all: "/pay%3Fto=x" must not
			// be shown as "/pay?to=x", which is a different request.
			Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Target: e.Target, Secrets: e.Secrets, Need: 1,
			ContentType: r.Header.Get("Content-Type"), Headers: shown, Reason: p.why,
		}
		if p.action == "approve2" {
			item.Need = 2
		}
		if r.ContentLength != 0 {
			body := smallBody
			if !inspected {
				b, rel, code, reason := c.inspectBody(w, r, "put up for approval")
				defer rel()
				if code != 0 {
					if leaked() {
						return
					}
					c.deny(w, e, code, reason)
					return
				}
				body = b
			}
			sum := sha256.Sum256(body)
			item.Body, item.BodyHash = int64(len(body)), hex.EncodeToString(sum[:])
			r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
		}
		e.Approval = c.Approvals.Wait(r.Context(), item)
		if e.Approval != "approved" {
			c.deny(w, e, http.StatusForbidden, "operator approval "+e.Approval)
			return
		}
		// An approver who was frozen while the request waited does not count.
		// Nor does one who lost the standing to approve: with two people
		// needed, the first may be long gone by the time the second agrees.
		names, people := c.Approvals.decided(item)
		st := c.Store.Settings()
		for _, who := range names {
			if who != "local-operator" && c.isFrozen("user:"+who) {
				c.deny(w, e, http.StatusForbidden, "an approver was frozen before the request could be sent")
				return
			}
		}
		for _, h := range people {
			if !mayDecide(st, h, item) {
				c.deny(w, e, http.StatusForbidden, "an approver lost the right to approve before the request could be sent")
				return
			}
		}
		approved := p.action
		e.Approval = "approved by " + strings.Join(names, ",")
		// The wait can be long. Start over from the store as it is now: the
		// agent, the secret or its rules may have been changed meanwhile.
		c.Store.Refresh()
		if ag = c.auth(who); ag == nil {
			c.deny(w, e, http.StatusForbidden, "agent token revoked while waiting for approval")
			return
		}
		if p, code, reason = c.plan(ag, r, hostport, mode, websocket, params); code != 0 {
			c.deny(w, e, code, reason+" (changed while waiting for approval)")
			return
		}
		// What was approved was these secrets at this level. If the store
		// now says more secrets, or a stricter level, the approval does not
		// cover it: the agent has to ask again.
		if strings.Join(p.names(), "\x00") != strings.Join(item.Secrets, "\x00") || strictest(approved, p.action) != approved {
			c.deny(w, e, http.StatusConflict, "the secrets or their protection changed while waiting for approval; send the request again")
			return
		}
		e.Secrets = p.names()
	}

	// Per-secret quotas, counted per agent (sessions share their parent's),
	// for every request that got past the rules.
	for _, sec := range p.use {
		if sec.Quota == "" {
			continue
		}
		if n, per, err := parseRate(sec.Quota); err == nil && !c.quotas.allow(ag.limitKey()+"|"+sec.Name, n, per) {
			c.deny(w, e, http.StatusTooManyRequests, fmt.Sprintf("quota of %s on %q is used up", sec.Quota, sec.Name))
			return
		}
	}

	c.watch(ag.Name, false, e.Secrets)
	// Record the decision BEFORE anything happens on the agent's behalf:
	// before a credential is fetched or minted, and before anything is sent.
	// If it cannot be recorded, nothing happens.
	e.Decision = "allow"
	if c.Audit.Log(e) != nil {
		http.Error(w, "kvault: audit log unavailable", http.StatusInternalServerError)
		return
	}
	// 3. Decrypt. Every secret this agent can reach on this host is scrubbed
	// from the response, not only the ones this request uses, so a value
	// stored upstream by one request cannot be read back by the next.
	values := make(map[string]string, len(p.use))
	var scrub []usedSecret
	var signer *sigv4Spec
	var qsigner *sigQuerySpec
	var hmacs []*hmacSpec
	var jars []*Secret
	// (With a great many secrets on one host, decrypting every one for every
	// request would let a single cheap request cost a lot; past scrubWide
	// only the ones in use are handled.)
	for _, sec := range p.secrets {
		if len(p.secrets) > scrubWide && !p.inUse[sec.Name] {
			continue
		}
		plain, err := c.Store.Reveal(sec)
		if err != nil {
			c.deny(w, e, http.StatusForbidden, fmt.Sprintf("secret %q failed its integrity check", sec.Name))
			return
		}
		if sec.From != "" {
			if !p.inUse[sec.Name] {
				// Not worth a fetch just to scrub something this request does
				// not send; but if an earlier request fetched it, scrub that.
				if v := c.sourcedCached(sec); v != nil {
					scrub = append(scrub, usedSecret{sec.Name, v})
				}
				continue
			}
			if plain, err = c.materialize(sec, plain); err != nil {
				c.deny(w, e, http.StatusBadGateway, fmt.Sprintf("secret %q: %v", sec.Name, err))
				return
			}
		}
		switch sec.Kind {
		case "":
			values[sec.Name] = string(plain)
		case "oauth", "dynamic":
			if !p.inUse[sec.Name] {
				if tok := c.Minter.Cached(sec, ag.TokenHash); tok != "" {
					scrub = append(scrub, usedSecret{sec.Name, []byte(tok)})
				}
				continue
			}
			tok, err := c.Minter.Token(sec, plain, ag.TokenHash)
			if err != nil {
				c.deny(w, e, http.StatusBadGateway, err.Error())
				return
			}
			values[sec.Name] = tok
		case "hmac":
			spec, err := parseHMAC(plain)
			if err != nil {
				c.deny(w, e, http.StatusForbidden, fmt.Sprintf("secret %q is not usable", sec.Name))
				return
			}
			values[sec.Name] = spec.Key
			if p.inUse[sec.Name] {
				hmacs = append(hmacs, spec)
			}
		case "cookies":
			jar, err := parseCookieLine(string(plain))
			if err != nil {
				c.deny(w, e, http.StatusForbidden, fmt.Sprintf("secret %q is not usable", sec.Name))
				return
			}
			for _, v := range jar {
				if len(v) >= minCookieScrub {
					scrub = append(scrub, usedSecret{sec.Name, []byte(v)})
				}
			}
			if p.inUse[sec.Name] {
				r.Header.Del("Cookie2")
				r.Header.Set("Cookie", cookieLine(jar))
				jars = append(jars, sec)
			}
			continue
		case "sts":
			spec, err := parseSTS(plain)
			if err != nil {
				c.deny(w, e, http.StatusForbidden, fmt.Sprintf("secret %q is not usable", sec.Name))
				return
			}
			values[sec.Name] = spec.SecretAccessKey
			if !p.inUse[sec.Name] {
				break
			}
			// Per identity, not per session: a service's hundred tasks share
			// one set of temporary credentials, named after the service.
			temp, err := c.assume(sec, spec, ag.limitKey())
			if err != nil {
				c.deny(w, e, http.StatusBadGateway, err.Error())
				return
			}
			signer = temp
			scrub = append(scrub, usedSecret{sec.Name, []byte(temp.SecretAccessKey)}, usedSecret{sec.Name, []byte(temp.SessionToken)})
		case "sigquery":
			spec, err := parseSigQuery(plain)
			if err != nil {
				c.deny(w, e, http.StatusForbidden, fmt.Sprintf("secret %q is not usable", sec.Name))
				return
			}
			values[sec.Name] = spec.APIKey
			if spec.Secret != "" {
				scrub = append(scrub, usedSecret{sec.Name, []byte(spec.Secret)})
			}
			if p.inUse[sec.Name] {
				qsigner = spec
			}
		case "sigv4":
			spec, err := parseSigV4(plain)
			if err != nil {
				c.deny(w, e, http.StatusForbidden, fmt.Sprintf("secret %q is not usable", sec.Name))
				return
			}
			values[sec.Name] = spec.SecretAccessKey
			if len(spec.SessionToken) >= 8 {
				scrub = append(scrub, usedSecret{sec.Name, []byte(spec.SessionToken)})
			}
			if p.inUse[sec.Name] {
				signer = spec
			}
		}
		scrub = append(scrub, usedSecret{sec.Name, []byte(values[sec.Name])})
	}

	// 4. Inject: explicit placeholders first, then declared headers.
	for _, vals := range r.Header {
		for i, v := range vals {
			vals[i] = placeholderRe.ReplaceAllStringFunc(v, func(m string) string {
				return values[placeholderRe.FindStringSubmatch(m)[1]]
			})
		}
	}
	for _, sec := range p.use {
		if sec.Header != "" {
			r.Header.Set(sec.Header, strings.Replace(sec.Format, "{}", values[sec.Name], 1))
			// A value that is base64 of "user:password" (HTTP Basic) is
			// often shown decoded by the other side.
			if raw, err := base64.StdEncoding.DecodeString(values[sec.Name]); err == nil {
				if user, pass, ok := strings.Cut(string(raw), ":"); ok && len(pass) >= 6 && strings.IndexFunc(string(raw), func(c rune) bool { return c < 0x20 || c > 0x7e }) < 0 {
					scrub = append(scrub, usedSecret{sec.Name, raw}, usedSecret{sec.Name, []byte(pass)})
					_ = user
				}
			}
		}
		if sec.Query != "" {
			// The key goes in the URL once, under exactly this name. A form
			// body carrying the same parameter (in any case) would give the
			// upstream a second value to prefer.
			if f, err := url.ParseQuery(string(smallBody)); err == nil && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "form") {
				for k := range f {
					if strings.EqualFold(k, sec.Query) {
						c.deny(w, e, http.StatusBadRequest, "the request body carries the parameter kvault supplies")
						return
					}
				}
			}
			q := dropParamFold(r.URL.RawQuery, sec.Query)
			if q != "" {
				q += "&"
			}
			r.URL.RawQuery = q + url.QueryEscape(sec.Query) + "=" + url.QueryEscape(values[sec.Name])
		}
	}
	// A partial response could hand a secret back in pieces too small to
	// recognise.
	r.Header.Del("Range")
	r.Header.Del("If-Range")
	r.URL.Scheme, r.URL.Host = "https", displayHost(hostport)

	// 5. Sign. The caller's own signature, made with whatever dummy key it
	// holds, is discarded. A signature is scrubbed from the response like a
	// secret: reflected back, it would be a credential for this one request.
	for _, spec := range hmacs {
		sig, err := spec.sign(r)
		if err != nil {
			c.deny(w, e, http.StatusBadRequest, err.Error())
			return
		}
		scrub = append(scrub, usedSecret{"signature", []byte(sig)})
	}
	if qsigner != nil {
		sig, err := qsigner.sign(r, smallBody, time.Now())
		if err != nil {
			c.deny(w, e, http.StatusBadRequest, err.Error())
			return
		}
		scrub = append(scrub, usedSecret{"signature", []byte(sig)})
	}
	release := func() {}
	defer func() { release() }()
	if signer != nil {
		body, rel, code, reason := c.bufferBody(w, r)
		if code != 0 {
			if leaked() {
				return
			}
			c.deny(w, e, code, reason)
			return
		}
		release = rel
		r.Body, r.ContentLength, r.TransferEncoding = releaseBody{bytes.NewReader(body), rel}, int64(len(body)), nil
		sum := sha256.Sum256(body)
		signV4(r, hex.EncodeToString(sum[:]), *signer, time.Now())
		if auth := r.Header.Get("Authorization"); strings.Contains(auth, "Signature=") {
			scrub = append(scrub, usedSecret{"signature", []byte(auth[strings.LastIndex(auth, "=")+1:])})
		}
	}

	alive := func() bool {
		c.Store.Refresh()
		return c.auth(who) != nil
	}
	// Fetching, minting and signing can take a while. The token was checked
	// when the request came in; check it again now that the request is
	// about to leave, so a revocation, removal or freeze made meanwhile
	// stops it here.
	if !alive() {
		c.deny(w, e, http.StatusForbidden, "agent token revoked before the request could be sent")
		return
	}
	var filter func(*http.Response) []usedSecret
	if len(jars) > 0 {
		// Everything the agent sent, to tell a session the site chose from
		// a value the agent fed it.
		sent := r.URL.RequestURI() + "\n" + string(smallBody)
		for name, vals := range agentHeaders {
			sent += "\n" + name + ": " + strings.Join(vals, ",")
		}
		filter = func(resp *http.Response) []usedSecret {
			// A cookie the site sets in this very response is part of the
			// session from now on, and must not reach the agent in the body.
			var fresh []usedSecret
			for _, ck := range resp.Cookies() {
				if len(ck.Value) >= minCookieScrub {
					fresh = append(fresh, usedSecret{jars[0].Name, []byte(ck.Value)})
				}
			}
			for _, sec := range jars {
				c.absorb(sec, resp, sent)
			}
			return fresh
		}
	}
	var mask func(io.Writer) io.WriteCloser
	if capSec != nil {
		got := &capture{}
		holder := ag
		mask = func(w io.Writer) io.WriteCloser { return c.newMasker(w, holder, got) }
		// Deferred: what was taken out of a response is kept even when the
		// response itself broke off.
		defer func() { c.keep(e, capSec, got) }()
	}
	if sr != nil {
		defer func() {
			// A decoy in a streamed body: freeze, once the stream has been
			// read far enough for the scanReader to have seen it.
			if sr.decoy != "" {
				c.trip(ag, sr.decoy)
				return
			}
			if sr.block && sr.hit != "" {
				c.reportLeak(e, sr.hit, "in the body", true)
				c.watch(e.Agent, true, nil)
			}
		}()
	}
	relayWith(c.Transport, w, r, scrub, websocket, alive, filter, mask, func(status int, reason string) error {
		res := *e
		res.Decision, res.Status, res.Reason = "result", status, reason
		if reason != "" {
			res.Decision = "error"
		}
		return c.Audit.Log(&res)
	})
}

// relay sends r upstream and streams the response back, scrubbing the given
// secrets from it. done records the outcome; if it fails (the audit log
// could not be written) the response is withheld.
func relay(rt http.RoundTripper, w http.ResponseWriter, r *http.Request, scrub []usedSecret, websocket bool, alive func() bool, filter func(*http.Response) []usedSecret, done func(status int, reason string) error) {
	relayWith(rt, w, r, scrub, websocket, alive, filter, nil, done)
}

// relayWith is relay with one more stage: mask, when given, sees the
// upstream's bytes before the redactor does.
func relayWith(rt http.RoundTripper, w http.ResponseWriter, r *http.Request, scrub []usedSecret, websocket bool, alive func() bool, filter func(*http.Response) []usedSecret, mask func(io.Writer) io.WriteCloser, done func(status int, reason string) error) {
	inspecting := len(scrub) > 0 || mask != nil
	// An upstream that stops talking must not hold a connection and a
	// goroutine for ever: the request is cancelled when nothing has arrived
	// for upstreamIdle.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	idle := time.AfterFunc(upstreamIdle, cancel)
	defer idle.Stop()
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.Host = out.URL.Host
	if r.ContentLength == 0 {
		out.Body = http.NoBody
	}
	stripHop(out.Header)
	if websocket {
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Upgrade", "websocket")
	}
	if inspecting {
		// Let the transport negotiate gzip itself so the body reaches the
		// redactor decompressed.
		out.Header.Del("Accept-Encoding")
	}
	fail := func(reason string) {
		done(http.StatusBadGateway, reason)
		http.Error(w, "kvault: "+reason, http.StatusBadGateway)
	}
	resp, err := rt.RoundTrip(out)
	if err != nil {
		if s, ok := r.Body.(*scanReader); ok && s.stopReason() != "" {
			// The body was cut off by kvault, before the credential in it left.
			if s.decoy != "" {
				done(http.StatusForbidden, decoyPrefix+s.decoy)
				http.Error(w, "kvault: "+decoyPrefix+s.decoy, http.StatusForbidden)
				return
			}
			done(http.StatusForbidden, "the request body carried "+s.hit)
			http.Error(w, "kvault: "+leakReason(s.hit, "in the body"), http.StatusForbidden)
			return
		}
		fail("upstream request failed")
		return
	}
	defer resp.Body.Close()
	if filter != nil {
		scrub = append(scrub, filter(resp)...)
		inspecting = inspecting || len(scrub) > 0
	}
	if inspecting {
		// Anything kvault cannot read, it cannot scrub: fail closed.
		if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			fail("upstream used a content encoding kvault cannot inspect")
			return
		}
		if resp.StatusCode == http.StatusPartialContent {
			fail("upstream sent a partial response")
			return
		}
	}
	if resp.StatusCode == http.StatusSwitchingProtocols && !websocket {
		fail("upstream switched protocols unasked")
		return
	}
	if done(resp.StatusCode, "") != nil {
		http.Error(w, "kvault: audit log unavailable", http.StatusInternalServerError)
		return
	}
	// One automaton for the whole response: the headers and the body.
	m := newMatcher(scrub)
	hdr := w.Header()
	for k, vals := range resp.Header {
		for _, v := range vals {
			if mask != nil {
				// A credential issued in a header (a token, a cookie) is
				// taken out like one in the body.
				var buf bytes.Buffer
				mw := mask(&buf)
				mw.Write([]byte(v))
				mw.Close()
				v = buf.String()
			}
			hdr.Add(k, redactHeaderWith(v, m))
		}
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		idle.Stop() // an upgraded connection has its own idle watch
		splice(w, resp, alive)
		return
	}
	for _, h := range hopHeaders {
		hdr.Del(h)
	}
	if inspecting {
		hdr.Del("Content-Length")
	}
	w.WriteHeader(resp.StatusCode)
	var red io.WriteCloser = newRedactorFor(flushWriter{w}, m)
	if mask != nil {
		red = mask(red)
	}
	if _, err := io.Copy(red, idleReader{resp.Body, idle}); err != nil {
		// What the masker still holds is flushed (masked) or dropped with
		// the connection; either way nothing unexamined goes out.
		// The upstream broke off. The length was removed above, so ending
		// the response normally would hand the agent a truncated body that
		// looks complete. Cut the connection instead.
		panic(http.ErrAbortHandler)
	}
	red.Close()
}

const upgradeIdle = 10 * time.Minute

// upstreamIdle is how long an upstream may send nothing before the request
// is given up. Long enough for a slow API or a quiet event stream.
var upstreamIdle = 5 * time.Minute

// idleReader pushes the idle deadline back whenever the upstream sends.
type idleReader struct {
	r io.Reader
	t *time.Timer
}

func (i idleReader) Read(p []byte) (int, error) {
	n, err := i.r.Read(p)
	if n > 0 {
		i.t.Reset(upstreamIdle)
	}
	return n, err
}

// splice completes a WebSocket upgrade: it sends the 101 with the headers
// already placed on w, then copies bytes both ways. Frames are not
// inspected, so nothing is scrubbed after the handshake. The connection is
// cut when either side ends, when it has been silent for upgradeIdle, or
// within a second of alive reporting that the agent was revoked.
func splice(w http.ResponseWriter, resp *http.Response, alive func() bool) {
	up, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		http.Error(w, "kvault: upstream connection cannot be upgraded", http.StatusBadGateway)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "kvault: client connection cannot be upgraded", http.StatusInternalServerError)
		return
	}
	defer conn.Close()
	defer up.Close()
	var head bytes.Buffer
	head.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	w.Header().Write(&head)
	head.WriteString("\r\n")
	if _, err := conn.Write(head.Bytes()); err != nil {
		return
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{}, 2)
	cp := func(dst io.Writer, src io.Reader) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				last.Store(time.Now().UnixNano())
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go cp(up, brw)
	go cp(conn, up)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if time.Since(time.Unix(0, last.Load())) > upgradeIdle || (alive != nil && !alive()) {
				return
			}
		}
	}
}

type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}
