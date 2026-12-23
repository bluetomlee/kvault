package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ---------- unattended jobs ----------
//
// A pipeline or cluster job has no person to touch a key. It proves what it
// is with the identity token its platform already gives it (a Kubernetes
// service-account token, a CI job token): a signed JWT. kvault checks the
// signature against the platform's published keys and the claims against a
// configured workload, and hands back a session for that workload's
// secrets. The job never holds a long-lived key.
//
//	POST /v1/workload/session   Authorization: Bearer <platform JWT>
//	     {"workload":"deploy-pipeline","label":"run-812"}

const workloadDefaultTTL = 15 * time.Minute

// claimMatches compares a claim with the configured value, exactly. For a
// claim that is a list (groups, for instance) one element must equal it.
// There are no wildcards: "deployer*" would also admit "deployer-evil".
func claimMatches(want string, got any) bool {
	for _, v := range stringsOf(got) {
		if v == want {
			return true
		}
	}
	return false
}

func (c *Core) apiWorkload(w http.ResponseWriter, r *http.Request, remote string) {
	e := &AuditEntry{Mode: "workload", Method: r.Method, Path: r.URL.Path}
	fail := func(code int, reason string) {
		e.Decision, e.Status, e.Reason = "deny", code, reason
		c.Audit.Log(e)
		apiError(w, code, reason)
	}
	var in struct{ Workload, Label string }
	if !readJSON(r, &in) || !nameRe.MatchString(in.Workload) || (in.Label != "" && !nameRe.MatchString(in.Label)) {
		fail(http.StatusBadRequest, "want {\"workload\":\"name\"}")
		return
	}
	st := c.Store.Settings()
	wl := st.Workloads[in.Workload]
	// The caller is nobody until its token has verified: refusals before
	// that are logged as anonymous, and so are rate-limited in the log.
	who := "workload:" + in.Workload
	// One answer for "no such workload" and "token does not fit it".
	const refused = "this identity token is not accepted for that workload"
	if wl == nil || c.isFrozen(who) {
		fail(http.StatusForbidden, refused)
		return
	}
	meta := &oidcMeta{Issuer: wl.Issuer, JWKSURL: wl.JWKSURL}
	if meta.JWKSURL == "" {
		m, err := c.oidc.discover(wl.Issuer)
		if err != nil {
			fail(http.StatusBadGateway, "the workload's token issuer is unreachable")
			return
		}
		meta = m
	}
	claims, err := c.oidc.verifyJWT(wl.Issuer, wl.Audience, meta, bearer(r))
	if err != nil {
		fail(http.StatusForbidden, refused)
		return
	}
	for claim, want := range wl.Match {
		if !claimMatches(want, claims[claim]) {
			fail(http.StatusForbidden, refused)
			return
		}
	}
	e.Agent = who
	probe := &Agent{Sources: wl.Sources}
	if !probe.from(remote) {
		fail(http.StatusForbidden, refused)
		return
	}
	ttl := time.Duration(wl.TTL) * time.Second
	if ttl <= 0 || ttl > time.Hour {
		ttl = workloadDefaultTTL
	}
	expires := time.Now().UTC().Add(ttl)
	// Never outlive the platform token that vouched for the job.
	if exp, _ := claims["exp"].(float64); exp > 0 && time.Unix(int64(exp), 0).Before(expires) {
		expires = time.Unix(int64(exp), 0).UTC()
	}
	token, err := newToken()
	idRaw := make([]byte, 8)
	if _, rerr := rand.Read(idRaw); err != nil || rerr != nil {
		fail(http.StatusInternalServerError, "could not generate a token")
		return
	}
	id := hex.EncodeToString(idRaw)
	name := e.Agent + "/" + id
	if in.Label != "" {
		name = e.Agent + "/" + in.Label
	}
	s := &session{id: id, minter: e.Agent, workload: in.Workload, agent: &Agent{
		Name: name, TokenHash: hashToken(token), Allow: wl.Allow, Sources: wl.Sources,
		Expires: &expires, Created: time.Now().UTC(), parent: e.Agent,
	}}
	c.sessMu.Lock()
	live := 0
	for hash, old := range c.sessions {
		if time.Now().After(*old.agent.Expires) {
			delete(c.sessions, hash)
		} else if old.minter == e.Agent {
			live++
		}
	}
	if live >= sessionsPerParent {
		c.sessMu.Unlock()
		fail(http.StatusTooManyRequests, "too many live sessions for this workload")
		return
	}
	c.sessions[s.agent.TokenHash] = s
	c.sessMu.Unlock()
	sub, _ := claims["sub"].(string)
	e.Decision, e.Secrets = "allow", wl.Allow
	e.Reason = fmt.Sprintf("session %s as %s for %s until %s", id, name, clip(sub, 200), expires.Format(time.RFC3339))
	if c.Audit.Log(e) != nil {
		c.sessMu.Lock()
		delete(c.sessions, s.agent.TokenHash)
		c.sessMu.Unlock()
		apiError(w, http.StatusInternalServerError, "audit log unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "token": token, "expires_at": expires.Format(time.RFC3339)})
}

// keyed gives one lock per key, for work that should happen once at a time
// per key and not once at a time overall.
type keyed struct {
	mu sync.Mutex
	m  map[string]*keyLock
}

type keyLock struct {
	mu sync.Mutex
	n  int
}

func (k *keyed) lock(key string) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyLock{}
	}
	l := k.m[key]
	if l == nil {
		l = &keyLock{}
		k.m[key] = l
	}
	l.n++
	k.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		k.mu.Lock()
		if l.n--; l.n == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}

// ---------- secrets that live somewhere else ----------

type sourced struct {
	value []byte
	at    time.Time
}

const sourceTTL = time.Minute

// materialize turns what is stored into the secret itself. For an ordinary
// secret they are the same. For one sourced from a command, the stored
// value is the command: it is run (as kvault's own service identity) and
// its output is the secret, cached briefly in memory and never written.
func (c *Core) materialize(sec *Secret, stored []byte) ([]byte, error) {
	if sec.From == "" {
		return stored, nil
	}
	key := sec.Name + "|" + sec.Created.Format(time.RFC3339Nano)
	c.srcMu.Lock()
	if s := c.srcCache[key]; s != nil && time.Since(s.at) < sourceTTL {
		c.srcMu.Unlock()
		return s.value, nil
	}
	c.srcMu.Unlock()
	// One fetch at a time for one secret: the others wait for its answer
	// and do not each start a shell.
	defer c.flight.lock("src|" + key)()
	c.srcMu.Lock()
	if s := c.srcCache[key]; s != nil && time.Since(s.at) < sourceTTL {
		c.srcMu.Unlock()
		return s.value, nil
	}
	c.srcMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sh, err := sysBin("sh")
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, sh, "-c", string(stored))
	cmd.Env = childEnv() // the fetch command has no business with the master key
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("could not fetch the secret from its source")
	}
	v := bytes.TrimRight(out, "\r\n")
	if len(v) < 8 {
		return nil, errors.New("the secret's source returned too little to be a secret")
	}
	c.srcMu.Lock()
	c.srcCache[key] = &sourced{value: v, at: time.Now()}
	c.srcMu.Unlock()
	return v, nil
}

// sourcedCached returns a fetched secret if it is still in the cache.
func (c *Core) sourcedCached(sec *Secret) []byte {
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	if s := c.srcCache[sec.Name+"|"+sec.Created.Format(time.RFC3339Nano)]; s != nil && time.Since(s.at) < sourceTTL {
		return s.value
	}
	return nil
}

// ---------- AWS temporary credentials ----------

// stsSpec is the encrypted value of an "sts" secret. kvault holds a base
// identity whose only permission is to assume a role. For each agent it
// assumes that role under the agent's own name, and signs with the
// temporary credentials. AWS's own logs then show who did what, and
// nothing long-lived ever signs a request.
type stsSpec struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	Region          string `json:"region"`
	Service         string `json:"service"`
	RoleARN         string `json:"role_arn"`
	ExternalID      string `json:"external_id,omitempty"`
	Duration        int    `json:"duration_seconds,omitempty"`
	Endpoint        string `json:"sts_endpoint,omitempty"`
}

func parseSTS(b []byte) (*stsSpec, error) {
	var c stsSpec
	if err := strictJSON(b, &c); err != nil {
		return nil, fmt.Errorf("sts secret must be a JSON object: %w", err)
	}
	if c.AccessKeyID == "" || len(c.SecretAccessKey) < 8 || c.Region == "" || c.Service == "" || !strings.HasPrefix(c.RoleARN, "arn:") {
		return nil, errors.New("sts secret needs access_key_id, secret_access_key, region, service and role_arn")
	}
	if c.Duration == 0 {
		c.Duration = 900
	}
	if c.Duration < 900 || c.Duration > 43200 {
		return nil, errors.New("duration_seconds must be between 900 and 43200")
	}
	if c.Endpoint == "" {
		c.Endpoint = "https://sts." + c.Region + ".amazonaws.com/"
	}
	return &c, httpsOnly(c.Endpoint)
}

type stsLease struct {
	creds sigv4Spec
	exp   time.Time
}

var sessionNameRe = regexp.MustCompile(`[^A-Za-z0-9.@_-]`)

// roleSessionName turns an agent name into what AWS accepts as a role
// session name, without ever mapping two agents to the same one: every
// character AWS would not take is written as =XX, and a name too long to
// fit keeps its head and gains a hash of the whole.
func roleSessionName(agent string) string {
	name := sessionNameRe.ReplaceAllStringFunc(agent, func(c string) string { return fmt.Sprintf("=%02X", c[0]) })
	if len(name) > 64 {
		sum := sha256Sum([]byte(agent))
		name = name[:47] + "." + hex.EncodeToString(sum[:8])
	}
	if len(name) < 2 {
		name = "kvault." + name
	}
	return name
}

// assume returns temporary credentials for sec on behalf of the named agent.
func (c *Core) assume(sec *Secret, spec *stsSpec, agent string) (*sigv4Spec, error) {
	key := sec.Name + "|" + sec.Created.Format(time.RFC3339Nano) + "|" + agent
	// The lock on the cache is never held across the call to AWS, or one
	// slow answer would stall every other secret; one call at a time per
	// identity is enough.
	cached := func() *sigv4Spec {
		c.stsMu.Lock()
		defer c.stsMu.Unlock()
		if l := c.stsCache[key]; l != nil && time.Until(l.exp) > time.Minute {
			cp := l.creds
			return &cp
		}
		return nil
	}
	if cp := cached(); cp != nil {
		return cp, nil
	}
	defer c.flight.lock("sts|" + key)()
	if cp := cached(); cp != nil {
		return cp, nil
	}
	// Every new session name costs one AssumeRole. Cap how fast one secret
	// can be made to call STS, whoever is asking.
	if !c.stsRate.allow(sec.Name, 60, time.Minute) {
		return nil, errors.New("too many new AWS sessions for this secret; try again in a minute")
	}
	name := roleSessionName(agent)
	form := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {spec.RoleARN},
		"RoleSessionName": {name}, "DurationSeconds": {fmt.Sprint(spec.Duration)}}
	if spec.ExternalID != "" {
		form.Set("ExternalId", spec.ExternalID)
	}
	body := form.Encode()
	req, err := http.NewRequest(http.MethodPost, spec.Endpoint, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	signV4(req, hexSHA256([]byte(body)), sigv4Spec{AccessKeyID: spec.AccessKeyID, SecretAccessKey: spec.SecretAccessKey, Region: spec.Region, Service: "sts"}, time.Now())
	hc := &http.Client{Transport: c.Transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("AWS STS is unreachable")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Creds struct {
			AccessKeyId, SecretAccessKey, SessionToken, Expiration string
		} `xml:"AssumeRoleResult>Credentials"`
	}
	if resp.StatusCode != http.StatusOK || xml.Unmarshal(raw, &out) != nil || out.Creds.AccessKeyId == "" || len(out.Creds.SecretAccessKey) < 8 {
		return nil, fmt.Errorf("AWS STS refused to issue credentials (status %d)", resp.StatusCode)
	}
	exp, err := time.Parse(time.RFC3339, out.Creds.Expiration)
	if err != nil {
		exp = time.Now().Add(time.Duration(spec.Duration) * time.Second)
	}
	l := &stsLease{exp: exp, creds: sigv4Spec{AccessKeyID: out.Creds.AccessKeyId, SecretAccessKey: out.Creds.SecretAccessKey,
		SessionToken: out.Creds.SessionToken, Region: spec.Region, Service: spec.Service}}
	c.stsMu.Lock()
	defer c.stsMu.Unlock()
	for k, old := range c.stsCache {
		if time.Now().After(old.exp) {
			delete(c.stsCache, k)
		}
	}
	c.stsCache[key] = l
	cp := l.creds
	return &cp, nil
}

func hexSHA256(b []byte) string {
	sum := sha256Sum(b)
	return hex.EncodeToString(sum[:])
}

// ---------- anomaly detection ----------

type activity struct {
	denials []time.Time
	secrets map[string]time.Time
}

type watcher struct {
	mu    sync.Mutex
	m     map[string]*activity
	calls int
}

const (
	watchWindow = 10 * time.Minute
	fanOut      = 5 // a service's sessions together may do this many times what one may
)

// freezeKey is what gets frozen when an agent misbehaves. For a person's
// session it is the person: their machine is the thing that is suspect,
// and a new session from it would be no better. For a session a service
// or a job minted, it is that one session: the tasks beside it did nothing,
// and freezing the whole service would let one task stop all the others.
func freezeKey(agent string) string {
	if strings.HasPrefix(agent, "user:") {
		return rootOf(agent)
	}
	return agent
}

// rootOf maps a session name to the identity it belongs to:
// "user:a@x/turn-1" -> "user:a@x", "worker/abc" -> "worker".
func rootOf(agent string) string {
	// A session is "<minter>/<label>" and a label never contains a slash,
	// so the minter is everything before the last one.
	if i := strings.LastIndex(agent, "/"); i >= 0 {
		return agent[:i]
	}
	return agent
}

// observe records one outcome and reports whether the identity has crossed
// a threshold: too many refusals, or too many different secrets, in a
// short time. That is what a compromised machine sweeping for whatever it
// can reach looks like.
func (wt *watcher) observe(st Settings, agent string, denied bool, secrets []string) string {
	if agent == "" || (st.MaxDenials == 0 && st.MaxSecrets == 0) {
		return ""
	}
	wt.mu.Lock()
	defer wt.mu.Unlock()
	if wt.m == nil {
		wt.m = map[string]*activity{}
	}
	// Every so often, forget identities that have gone quiet, or the map
	// would keep one entry for every session label ever seen.
	if wt.calls++; wt.calls%1024 == 0 {
		for name, old := range wt.m {
			fresh := false
			for _, t := range old.denials {
				fresh = fresh || time.Since(t) < watchWindow
			}
			for _, t := range old.secrets {
				fresh = fresh || time.Since(t) < watchWindow
			}
			if !fresh {
				delete(wt.m, name)
			}
		}
	}
	// And a hard ceiling: past it, identities that have done nothing but use
	// one secret (which is what a short-lived session looks like) are dropped.
	if len(wt.m) > 4096 {
		for name, old := range wt.m {
			if len(old.denials) == 0 && len(old.secrets) <= 1 {
				delete(wt.m, name)
			}
		}
	}
	a := wt.m[agent]
	if a == nil {
		a = &activity{secrets: map[string]time.Time{}}
		wt.m[agent] = a
	}
	now := time.Now()
	kept := a.denials[:0]
	for _, t := range a.denials {
		if now.Sub(t) < watchWindow {
			kept = append(kept, t)
		}
	}
	a.denials = kept
	for k, t := range a.secrets {
		if now.Sub(t) >= watchWindow {
			delete(a.secrets, k)
		}
	}
	if denied {
		a.denials = append(a.denials, now)
	} else {
		for _, s := range secrets {
			a.secrets[s] = now
		}
	}
	switch {
	case st.MaxDenials > 0 && len(a.denials) > st.MaxDenials:
		delete(wt.m, agent)
		return fmt.Sprintf("%d refused requests in %s", len(kept)+1, watchWindow)
	case st.MaxSecrets > 0 && len(a.secrets) > st.MaxSecrets:
		delete(wt.m, agent)
		return fmt.Sprintf("%d different secrets used in %s", st.MaxSecrets+1, watchWindow)
	}
	return ""
}

// watch feeds an outcome to the watcher and freezes the identity when it
// trips.
func (c *Core) watch(agent string, denied bool, secrets []string) {
	st := c.Store.Settings()
	root := freezeKey(agent)
	why := c.watcher.observe(st, root, denied, secrets)
	if why == "" && rootOf(agent) != root {
		// A session is judged on its own, so one bad task cannot stop a
		// whole service. But whoever holds the service's own token can mint
		// a fresh session for every few requests and stay under any
		// per-session threshold; so the service as a whole is watched too,
		// against a wider one.
		wide := st
		wide.MaxDenials, wide.MaxSecrets = st.MaxDenials*fanOut, st.MaxSecrets*fanOut
		if why = c.watcher.observe(wide, "\x00"+rootOf(agent), denied, secrets); why != "" {
			root = rootOf(agent)
			why += " across its sessions"
		}
	}
	if why == "" {
		return
	}
	c.freeze(root)
	c.Audit.Log(&AuditEntry{Mode: "anomaly", Agent: root, Decision: "freeze", Reason: why})
	c.notify("anomaly", nil, fmt.Sprintf("ALERT: %s was frozen automatically: %s. Unfreeze with `kvault unfreeze %s` once it is understood.", root, why, root))
}

// ---------- audit forwarding ----------

// forwarder ships each audit line to a collector as it is written, so a
// copy exists that whoever controls this machine cannot rewrite.
type forwarder struct {
	url string
	hc  *http.Client
	ch  chan []byte

	warned time.Time
}

func newForwarder(u string) *forwarder {
	f := &forwarder{url: u, hc: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, ch: make(chan []byte, 4096)}
	go func() {
		for line := range f.ch {
			sent := false
			for attempt := 0; attempt < 3 && !sent; attempt++ {
				resp, err := f.hc.Post(f.url, "application/x-ndjson", bytes.NewReader(line))
				if err == nil {
					resp.Body.Close()
					sent = resp.StatusCode < 300
				}
				if !sent {
					time.Sleep(time.Duration(attempt+1) * time.Second)
				}
			}
			if !sent && time.Since(f.warned) > time.Minute {
				f.warned = time.Now()
				fmt.Fprintf(os.Stderr, "kvault: could not forward audit entries to %s; the local log is still complete\n", f.url)
			}
		}
	}()
	return f
}

func (f *forwarder) Write(p []byte) (int, error) {
	select {
	case f.ch <- append([]byte(nil), p...):
	default:
		// The collector is down and the queue is full. The local log is
		// still complete; say so rather than block requests.
		fmt.Fprintln(os.Stderr, "kvault: audit forwarding queue is full, dropping a forwarded copy")
	}
	return len(p), nil
}
