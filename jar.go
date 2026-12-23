package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------- login state held for an agent ----------
//
// A "cookies" secret is a logged-in session: the cookies a site set when a
// person signed in. kvault sends them for the agent and keeps them current.
// When the site sets or rotates a cookie, kvault takes it into the jar and
// removes the Set-Cookie header from what the agent sees. The agent can act
// as the logged-in user on that site, under the usual rules, but never
// holds the session and cannot carry it elsewhere.

func parseCookieLine(s string) (map[string]string, error) {
	jar := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || k == "" {
			continue
		}
		jar[k] = v
	}
	if len(jar) == 0 {
		return nil, errors.New("a cookies secret is a Cookie header value: name=value; name2=value2")
	}
	return jar, nil
}

func cookieLine(jar map[string]string) string {
	names := make([]string, 0, len(jar))
	for k := range jar {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		parts = append(parts, k+"="+jar[k])
	}
	return strings.Join(parts, "; ")
}

// minCookieScrub is the shortest cookie value treated as secret and
// scrubbed from responses. Shorter ones ("en", "1") are preferences, and
// scrubbing them would shred ordinary page text.
const minCookieScrub = 4

// absorb keeps the stored session current and strips every cookie-setting
// header from the response. It only ever ROTATES: a cookie is taken into
// the jar when the jar already has one of that name. It never adds a new
// name (an agent could have the site set one, and the jar would grow with
// whatever the agent asked for), never deletes (an agent visiting /logout
// would end the session for everyone), and never takes a value that the
// agent's own request contained (the agent would then know the session).
func (c *Core) absorb(sec *Secret, resp *http.Response, sent string) {
	set := resp.Cookies()
	resp.Header.Del("Set-Cookie")
	resp.Header.Del("Set-Cookie2")
	if len(set) == 0 {
		return
	}
	c.jarMu.Lock()
	defer c.jarMu.Unlock()
	// Start from what is stored now, not from what this request sent: a
	// concurrent response may already have rotated something.
	var cur *Secret
	for _, s := range c.Store.ListSecrets() {
		if s.Name == sec.Name {
			cur = s
		}
	}
	if cur == nil || cur.Kind != "cookies" || cur.From != "" {
		return
	}
	plain, err := c.Store.Reveal(cur)
	if err != nil {
		return
	}
	jar, err := parseCookieLine(string(plain))
	if err != nil {
		return
	}
	changed := false
	for _, ck := range set {
		old, had := jar[ck.Name]
		gone := ck.MaxAge < 0 || (!ck.Expires.IsZero() && ck.Expires.Before(time.Now()))
		if !had || gone || ck.Value == "" || ck.Value == old || strings.ContainsAny(ck.Value, ";\r\n") {
			continue
		}
		if len(ck.Value) >= minCookieScrub && (strings.Contains(sent, ck.Value) || strings.Contains(sent, url.QueryEscape(ck.Value))) {
			continue // the agent supplied this value; it is not a session the site chose
		}
		jar[ck.Name] = ck.Value
		changed = true
	}
	if changed {
		c.Store.Rotate(cur.Name, cur.Created, []byte(cookieLine(jar)))
	}
}

// ---------- approval ahead of time, for unattended jobs ----------
//
// A job that runs at night cannot wait for someone to touch a key. An
// approver can instead approve a window in advance: this agent, these
// secrets, until this time, at most this many requests. It is a cache of
// one person's consent, so it is written down narrowly and it never covers
// anything that needs two people.

type approvalWindow struct {
	id      string
	agent   string // exact name, or a prefix ending in *
	secrets []string
	until   time.Time
	uses    int
	by      string
	human   *Human
	opened  time.Time
	login   string // hash of the login the approver opened it with
}

var windowAgentRe = regexp.MustCompile(`^[A-Za-z0-9_.:@/-]+$`)

const (
	windowMaxMinutes = 240
	windowMaxUses    = 1000
)

// useWindow consumes one use of a window that covers this agent and every
// secret the request uses. It returns who approved it.
func (c *Core) useWindow(ag *Agent, secrets []string) string {
	agent := ag.Name
	// A window is for the agent that existed when it was opened, not for
	// whatever is later given the same name. For a session that is the
	// stored agent it came from.
	born := ag.Created
	if ag.parent != "" {
		born = time.Time{}
		for _, parent := range c.Store.ListAgents() {
			if parent.Name == rootOf(agent) {
				born = parent.Created
			}
		}
	}
	c.winMu.Lock()
	defer c.winMu.Unlock()
	var pick *approvalWindow
	for id, wd := range c.windows {
		if time.Now().After(wd.until) || wd.uses <= 0 {
			delete(c.windows, id)
			continue
		}
		if (wd.agent != agent && wd.agent != rootOf(agent)) || born.After(wd.opened) {
			continue
		}
		// The window is one person's standing consent. If that person has
		// since been frozen or is no longer an approver, it is void.
		// So it is when they signed out, or when logins were turned off
		// altogether: a window does not outlast the login behind it.
		if st := c.Store.Settings(); c.isFrozen("user:"+wd.by) || !st.hasRole(wd.human, "approver") || st.OIDC == nil || (wd.login != "" && c.loginEnded(wd.login)) {
			delete(c.windows, id)
			continue
		}
		covered := len(secrets) > 0
		for _, s := range secrets {
			covered = covered && matchAny(wd.secrets, s)
		}
		if !covered {
			continue
		}
		// Of several that fit, always the same one: the narrowest, then the
		// one that ends soonest.
		if pick == nil || len(wd.secrets) < len(pick.secrets) ||
			(len(wd.secrets) == len(pick.secrets) && (wd.until.Before(pick.until) || (wd.until.Equal(pick.until) && wd.id < pick.id))) {
			pick = wd
		}
	}
	if pick == nil {
		return ""
	}
	pick.uses--
	return fmt.Sprintf("pre-approved by %s (window %s, %d left)", pick.by, pick.id, pick.uses)
}

func (c *Core) apiWindow(w http.ResponseWriter, r *http.Request) {
	h := c.human(r)
	st := c.Store.Settings()
	if h == nil || !st.hasRole(h, "approver") {
		apiError(w, http.StatusForbidden, "only an approver can open an approval window")
		return
	}
	var in struct {
		Agent   string   `json:"agent"`
		Secrets []string `json:"secrets"`
		Minutes int      `json:"minutes"`
		Uses    int      `json:"uses"`
	}
	if !readJSON(r, &in) || in.Agent == "" || in.Agent == "*" || len(in.Secrets) == 0 ||
		in.Minutes < 1 || in.Minutes > windowMaxMinutes || in.Uses < 1 || in.Uses > windowMaxUses {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("want agent, secrets, minutes (1-%d) and uses (1-%d)", windowMaxMinutes, windowMaxUses))
		return
	}
	// Exact names only. A pattern would cover secrets and agents nobody was
	// looking at when they touched their key.
	if strings.Contains(in.Agent, "*") {
		apiError(w, http.StatusBadRequest, "a window names one agent exactly (its sessions are covered)")
		return
	}
	for _, s := range in.Secrets {
		if strings.Contains(s, "*") {
			apiError(w, http.StatusBadRequest, "a window names its secrets exactly")
			return
		}
	}
	// Two-person secrets cannot be pre-approved by one person.
	for _, sec := range c.Store.ListSecrets() {
		if sec.Tier == "critical" && matchAny(in.Secrets, sec.Name) {
			apiError(w, http.StatusForbidden, fmt.Sprintf("%q needs two people for every request and cannot be pre-approved", sec.Name))
			return
		}
	}
	seen := map[string]bool{}
	for _, s := range in.Secrets {
		if !secretNameRe.MatchString(s) || seen[s] {
			apiError(w, http.StatusBadRequest, "secrets must be distinct secret names")
			return
		}
		seen[s] = true
	}
	if len(in.Agent) > 200 || !windowAgentRe.MatchString(in.Agent) {
		apiError(w, http.StatusBadRequest, "agent must be the name of an agent, service or workload")
		return
	}
	wd := &approvalWindow{agent: in.Agent, secrets: in.Secrets, uses: in.Uses, by: h.Email, human: h, login: hashToken(c.requestToken(r))}
	minutes := in.Minutes
	item := &Pending{Kind: "window", Subject: h.Email, Agent: in.Agent, Secrets: in.Secrets,
		Detail: fmt.Sprintf("up to %d requests in the next %d minutes, without asking again", in.Uses, in.Minutes)}
	ok := c.Approvals.Park(item, 5*time.Minute, func() error {
		wd.opened = time.Now()
		wd.id, wd.until = item.ID, wd.opened.Add(time.Duration(minutes)*time.Minute) // the clock starts at the touch
		if exp := time.Unix(h.Exp, 0); h.Exp > 0 && exp.Before(wd.until) {
			wd.until = exp // never past the login it was opened with
		}
		c.winMu.Lock()
		c.windows[wd.id] = wd
		c.winMu.Unlock()
		return nil
	})
	if !ok {
		apiError(w, http.StatusTooManyRequests, "too many items are waiting")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"id": item.ID, "code": item.Code, "status": "touch your security key to open this window"})
}
