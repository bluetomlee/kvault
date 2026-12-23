package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Session tokens. A long-lived agent token that sits in a service's config
// is worth stealing. A service that was created with --can-mint can instead
// hand each task its own token: valid for minutes, limited to the secrets
// that task needs, optionally tied to the address it runs at, and revocable
// the moment the task ends.
//
//	POST   /v1/sessions        Authorization: Bearer <parent token>
//	       {"ttl_seconds":300,"allow":["github"],"sources":["10.42.3.7"],"label":"turn-812"}
//	    -> {"id":"...","token":"kva_...","expires_at":"..."}
//	DELETE /v1/sessions/<id>   Authorization: Bearer <parent token>
//
// Sessions live in memory: a restart ends them all. A session can never do
// more than its parent, counts against its parent's rate limit, cannot mint
// further sessions, and dies with its parent.

const (
	sessionDefaultTTL = 10 * time.Minute
	sessionMaxTTL     = 24 * time.Hour
	sessionsPerParent = 5000
)

type session struct {
	id         string
	minter     string // name of whoever minted it
	parentHash string // set when the minter is a stored agent
	login      string // set when the minter is a person: the login it was minted with
	workload   string // set when a workload's platform token vouched for it
	agent      *Agent
}

// sessionAgent returns the agent for a live session token, or nil.
func (c *Core) sessionAgent(token string) *Agent {
	if !strings.HasPrefix(token, tokenPrefix) {
		return nil
	}
	hash := hashToken(token)
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	s := c.sessions[hash]
	if s == nil {
		return nil
	}
	if time.Now().After(*s.agent.Expires) || (s.parentHash != "" && !c.Store.HasAgentHash(s.parentHash)) || (s.login != "" && c.loginEnded(s.login)) || !c.workloadStill(s) {
		delete(c.sessions, hash)
		return nil
	}
	return s.agent
}

// knownHash reports whether a token hash belongs to a live agent or session.
func (c *Core) knownHash(hash string) bool {
	if c.Store.HasAgentHash(hash) {
		return true
	}
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	s := c.sessions[hash]
	return s != nil && time.Now().Before(*s.agent.Expires) && (s.parentHash == "" || c.Store.HasAgentHash(s.parentHash))
}

type sessionRequest struct {
	TTLSeconds int      `json:"ttl_seconds"`
	Allow      []string `json:"allow"`
	Sources    []string `json:"sources"`
	Label      string   `json:"label"`
	// BindCaller ties the session to the address this request came from,
	// so a token lifted from a process listing is no use on another machine.
	BindCaller bool `json:"bind_caller"`
	// Reference is shown on the item a person is asked to touch for, so
	// they can match it with what their own terminal printed.
	Reference string `json:"reference"`
}

// minter is whoever is asking for a session: a service created with
// --can-mint, or a person who logged in.
type minter struct {
	name    string
	allow   []string
	hash    string
	rate    string
	owner   string // e-mail, for a person
	human   *Human
	login   string // hash of the login token, for a person
	sources []string
	expires *time.Time
	maxTTL  time.Duration
}

func (c *Core) minterFor(who Caller) (*minter, int, string) {
	if h := c.Store.verifyHuman(who.Token); h != nil {
		// Every condition that ends a login ends its power to mint, too.
		if !h.here(who.Remote) || c.signedOut(who.Token) {
			return nil, http.StatusUnauthorized, "this login cannot be used from here, or it was signed out"
		}
		st := c.Store.Settings()
		if st.OIDC == nil {
			return nil, http.StatusUnauthorized, "no identity provider is configured any more; this login has ended"
		}
		if c.isFrozen("user:" + h.Email) {
			return nil, http.StatusForbidden, "this account is frozen"
		}
		grants := st.grantsFor(h)
		if len(grants) == 0 {
			return nil, http.StatusForbidden, "you have not been granted any secrets to hand to an agent"
		}
		exp := time.Unix(h.Exp, 0).UTC()
		return &minter{name: "user:" + h.Email, allow: grants, owner: h.Email, human: h, login: hashToken(who.Token), expires: &exp, maxTTL: sessionMaxTTL}, 0, ""
	}
	// Only a stored agent may mint: a session cannot create sessions.
	parent := c.Store.Authenticate(who.Token)
	if parent == nil || !parent.from(who.Remote) || c.isFrozen(parent.Name) {
		return nil, http.StatusUnauthorized, "missing or invalid token, or not allowed from this address"
	}
	if !parent.Mint {
		return nil, http.StatusForbidden, "this agent may not mint session tokens"
	}
	return &minter{name: parent.Name, allow: parent.Allow, hash: parent.TokenHash, rate: parent.Rate, sources: parent.Sources, expires: parent.Expires, maxTTL: sessionMaxTTL}, 0, ""
}

// touchTTL caps a session that carries secrets a person had to touch their
// key for.
const touchTTL = time.Hour

// needsTouch reports whether any existing secret the patterns reach is of
// a tier that asks for a person's presence.
func (c *Core) needsTouch(allow []string) bool {
	for _, sec := range c.Store.ListSecrets() {
		if sec.Tier != "" && matchAny(allow, sec.Name) {
			return true
		}
	}
	return false
}

// tiered returns the secrets under allow that have a tier right now.
func (c *Core) tiered(allow []string) map[string]bool {
	out := map[string]bool{}
	for _, sec := range c.Store.ListSecrets() {
		if sec.Tier != "" && matchAny(allow, sec.Name) {
			out[sec.Name] = true
		}
	}
	return out
}

// workloadStill reports whether a workload's session is still within what
// the workload is allowed now: removing the workload, or narrowing what it
// may use, ends the sessions already handed out.
func (c *Core) workloadStill(s *session) bool {
	if s.workload == "" {
		return true
	}
	wl := c.Store.Settings().Workloads[s.workload]
	if wl == nil {
		return false
	}
	for _, p := range s.agent.Allow {
		if !covers(wl.Allow, p) {
			return false
		}
	}
	return true
}

var referenceRe = regexp.MustCompile(`^[A-Za-z0-9]{4,12}$`)

// reach counts the secrets that exist now and fall under the patterns.
func (c *Core) reach(allow []string) int {
	n := 0
	for _, sec := range c.Store.ListSecrets() {
		if matchAny(allow, sec.Name) {
			n++
		}
	}
	return n
}

// Sessions serves the session endpoints.
func (c *Core) Sessions(w http.ResponseWriter, r *http.Request, who Caller) {
	c.Store.Refresh()
	e := &AuditEntry{Mode: "session", Method: r.Method, Path: r.URL.Path}
	fail := func(code int, reason string) {
		e.Decision, e.Status, e.Reason = "deny", code, reason
		c.Audit.Log(e)
		http.Error(w, "kvault: "+reason, code)
	}
	m, code, reason := c.minterFor(who)
	if code != 0 {
		e.Path = clip(e.Path, 128)
		fail(code, reason)
		return
	}
	e.Agent = m.name
	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/sessions/"); ok && r.Method == http.MethodDelete {
		c.sessMu.Lock()
		found := false
		for hash, s := range c.sessions {
			if s.id == id && s.minter == m.name {
				delete(c.sessions, hash)
				found = true
			}
		}
		c.sessMu.Unlock()
		if !found {
			fail(http.StatusNotFound, "no such session")
			return
		}
		e.Decision, e.Reason = "allow", "session revoked"
		c.Audit.Log(e)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path != "/v1/sessions" || r.Method != http.MethodPost {
		fail(http.StatusMethodNotAllowed, "use POST /v1/sessions or DELETE /v1/sessions/<id>")
		return
	}
	var req sessionRequest
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			fail(http.StatusBadRequest, "request body must be a JSON object")
			return
		}
	}
	if req.Reference != "" && !referenceRe.MatchString(req.Reference) {
		fail(http.StatusBadRequest, "reference must be 4 to 12 letters or digits")
		return
	}
	if req.Label != "" && !nameRe.MatchString(req.Label) {
		fail(http.StatusBadRequest, "label may contain letters, digits, dot, dash and underscore")
		return
	}
	allow := req.Allow
	if len(allow) == 0 {
		allow = m.allow
	}
	for _, name := range allow {
		// These names are shown to a person who may have to touch a key for
		// them: only the shape of a secret name, or a prefix of one.
		if !validPattern(name) {
			fail(http.StatusBadRequest, "allow entries must be secret names or prefixes ending in *")
			return
		}
		if !covers(m.allow, name) {
			fail(http.StatusForbidden, fmt.Sprintf("you cannot delegate %q: it is not among your own grants", name))
			return
		}
	}
	if req.BindCaller && len(req.Sources) == 0 {
		host := who.Remote
		if h, _, err := net.SplitHostPort(who.Remote); err == nil {
			host = h
		}
		if net.ParseIP(host) != nil {
			req.Sources = []string{host}
		}
	}
	sources, err := normalizeSources(req.Sources)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	// A session is never usable from somewhere its minter is not.
	if len(sources) == 0 {
		sources = m.sources
	} else if !within(sources, m.sources) {
		fail(http.StatusBadRequest, "sources must lie inside the addresses this token itself is limited to")
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = sessionDefaultTTL
	}
	if ttl > m.maxTTL {
		fail(http.StatusBadRequest, "ttl_seconds may not exceed 86400")
		return
	}
	touched := m.owner != "" && c.needsTouch(allow)
	if touched && ttl > touchTTL {
		ttl = touchTTL
	}
	expires := time.Now().UTC().Add(ttl)
	if m.expires != nil && expires.After(*m.expires) {
		expires = *m.expires // never outlive the minter
	}
	token, err := newToken()
	idRaw := make([]byte, 8)
	if _, rerr := rand.Read(idRaw); err != nil || rerr != nil {
		fail(http.StatusInternalServerError, "could not generate a token")
		return
	}
	id := hex.EncodeToString(idRaw)
	name := m.name + "/" + id
	if req.Label != "" {
		name = m.name + "/" + req.Label
	}
	e.Secrets = allow
	if touched {
		// The person touches their key for this scope and nothing wider:
		// these secrets, this long, from these addresses.
		if c.Store.Passkey(m.owner) == nil {
			fail(http.StatusForbidden, "these secrets need your security key: register one at "+c.Store.Settings().Origin+"/app")
			return
		}
		from := "any address"
		if len(sources) > 0 {
			from = strings.Join(sources, ",")
		}
		e.Approval = c.Approvals.Wait(r.Context(), &Pending{
			Kind: "authorize", Subject: m.owner, Owner: m.owner, Agent: name, Secrets: allow, Reference: req.Reference,
			// The list itself is shown in full beside this; the count is
			// here so a clipped notification cannot hide a long one.
			Detail: fmt.Sprintf("%d grant(s) reaching %d secret(s) now, for %s, usable from %s", len(allow), c.reach(allow), ttl.Round(time.Second), from),
		})
		if e.Approval != "approved" {
			fail(http.StatusForbidden, "security key authorisation "+e.Approval)
			return
		}
		expires = time.Now().UTC().Add(ttl) // the clock starts at the touch
		if m.expires != nil && expires.After(*m.expires) {
			expires = *m.expires
		}
	}
	s := &session{id: id, minter: m.name, parentHash: m.hash, login: m.login, agent: &Agent{
		Name: name, TokenHash: hashToken(token), Allow: allow, Rate: m.rate,
		Sources: sources, Expires: &expires, Created: time.Now().UTC(), parent: m.name, owner: m.owner,
		human: m.human, touched: touched, touchedFor: c.tiered(allow),
	}}
	c.sessMu.Lock()
	live := 0
	for hash, old := range c.sessions {
		if time.Now().After(*old.agent.Expires) {
			delete(c.sessions, hash)
		} else if old.minter == m.name {
			live++
		}
	}
	if live >= sessionsPerParent {
		c.sessMu.Unlock()
		fail(http.StatusTooManyRequests, "too many live sessions")
		return
	}
	c.sessions[s.agent.TokenHash] = s
	c.sessMu.Unlock()

	e.Decision = "allow"
	e.Reason = fmt.Sprintf("session %s as %s until %s", id, name, expires.Format(time.RFC3339))
	if c.Audit.Log(e) != nil {
		c.sessMu.Lock()
		delete(c.sessions, s.agent.TokenHash)
		c.sessMu.Unlock()
		http.Error(w, "kvault: audit log unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{"id": id, "token": token, "expires_at": expires.Format(time.RFC3339)})
}
