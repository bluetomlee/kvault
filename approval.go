package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Pending is something waiting for a person to decide. Kind is:
//
//	request    an agent's request that a rule or tier sent for approval
//	authorize  a person handing medium-tier secrets to their own agent
//	enroll     a person's new security key waiting to be vouched for
type Pending struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Agent    string `json:"agent,omitempty"`
	Method   string `json:"method,omitempty"`
	Host     string `json:"host,omitempty"`
	Path     string `json:"path,omitempty"`
	Query    string `json:"query,omitempty"`
	Target   string `json:"target,omitempty"`
	Body     int64  `json:"body_bytes"`
	BodyHash string `json:"body_sha256,omitempty"`
	// ContentType and Headers are part of what the approver is shown and
	// signs: a header can change what a request does (which account, which
	// tenant) as surely as its path can.
	ContentType string   `json:"content_type,omitempty"`
	Headers     []string `json:"headers,omitempty"`
	Expires     string   `json:"expires"`
	Reason      string   `json:"reason"` // which tier or rule asked for a person
	// Reference is chosen by whoever asked (the command line prints it), so
	// a person can tell the item they just caused from one that merely
	// looks the same.
	Reference string    `json:"reference,omitempty"`
	humans    []*Human  // who approved, as they were when they did
	Secrets   []string  `json:"secrets,omitempty"`
	Subject   string    `json:"subject,omitempty"` // whose key, or who is authorising
	Detail    string    `json:"detail,omitempty"`
	Need      int       `json:"need"`
	Owner     string    `json:"owner,omitempty"` // the person the agent works for
	Code      string    `json:"code"`
	Approved  []string  `json:"approved_by,omitempty"`
	Created   time.Time `json:"created"`

	ch        chan bool
	onApprove func() error
	expires   time.Time
}

// digest covers everything a person is shown. The security-key challenge
// is derived from it, so a signature approves exactly this and nothing else.
func (p *Pending) digest() []byte {
	b, _ := json.Marshal([]any{p.ID, p.Kind, p.Agent, p.Method, p.Host, p.Path, p.Query, p.Target, p.Body, p.BodyHash, p.Secrets, p.Subject, p.Detail, p.Need, p.ContentType, p.Headers, p.Owner, p.Expires, p.Reason, p.Created.UnixNano(), p.Reference})
	sum := sha256.Sum256(b)
	return sum[:]
}

// Approvals holds pending items until they are decided or time out.
// Timeout means denied.
type Approvals struct {
	mu      sync.Mutex
	m       map[string]*Pending
	Timeout time.Duration
	Notify  func(*Pending)
}

func NewApprovals(timeout time.Duration) *Approvals {
	return &Approvals{m: map[string]*Pending{}, Timeout: timeout}
}

// Limits on parked items, so an agent cannot exhaust the service by
// queueing approvals nobody will answer.
const (
	maxPending         = 256 // requests, authorisations and windows together
	maxPendingPerAgent = 4   // per service, job or person, across all its sessions
	maxEnrolments      = 512 // key enrolments wait up to a day, in a queue of their own
)

func (a *Approvals) add(p *Pending, ttl time.Duration) bool {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return false
	}
	if p.Kind == "" {
		p.Kind = "request"
	}
	if p.Need < 1 {
		p.Need = 1
	}
	p.ID, p.Created, p.ch, p.expires = hex.EncodeToString(b), time.Now().UTC(), make(chan bool, 1), time.Now().Add(ttl)
	p.Expires = p.expires.UTC().Format(time.RFC3339)
	// A short code a person can compare between the approval screen and
	// the chat notification: both are derived from the same content.
	d := p.digest()
	p.Code = fmt.Sprintf("%06d", (uint32(d[0])<<16|uint32(d[1])<<8|uint32(d[2]))%1000000)
	a.mu.Lock()
	defer a.mu.Unlock()
	// Count against whoever is behind the item, not the session name it
	// arrived under: a service could otherwise fill the queue by using a
	// fresh session for every request.
	root := func(q *Pending) string {
		if q.Kind == "request" {
			return rootOf(q.Agent)
		}
		return "user:" + strings.ToLower(q.Subject)
	}
	mineRoot, enrols, others := 0, 0, 0
	for id, q := range a.m {
		switch {
		case time.Now().After(q.expires):
			delete(a.m, id)
			continue
		case q.Kind == "enroll":
			enrols++
		default:
			others++
		}
		if q.Kind == p.Kind && root(q) == root(p) {
			mineRoot++
		}
	}
	if p.Kind == "enroll" {
		// One enrolment per person, and never in the way of approvals.
		if mineRoot >= 1 || enrols >= maxEnrolments {
			return false
		}
	} else if others >= maxPending || mineRoot >= maxPendingPerAgent {
		return false
	}
	a.m[p.ID] = p
	return true
}

// Wait parks p and blocks until it is decided. It returns "approved",
// "denied", "timeout", or "refused" when too many items are waiting.
func (a *Approvals) Wait(ctx context.Context, p *Pending) string {
	if !a.add(p, a.Timeout) {
		return "refused"
	}
	defer func() {
		a.mu.Lock()
		delete(a.m, p.ID)
		a.mu.Unlock()
	}()
	if a.Notify != nil {
		a.Notify(p)
	}
	t := time.NewTimer(a.Timeout)
	defer t.Stop()
	select {
	case ok := <-p.ch:
		if ok {
			return "approved"
		}
		return "denied"
	case <-t.C:
		return "timeout"
	case <-ctx.Done():
		return "timeout"
	}
}

// Park stores an item nobody is blocked on (a key enrolment). onApprove
// runs when enough people have approved.
func (a *Approvals) Park(p *Pending, ttl time.Duration, onApprove func() error) bool {
	p.onApprove = onApprove
	if !a.add(p, ttl) {
		return false
	}
	if a.Notify != nil {
		a.Notify(p)
	}
	return true
}

func (a *Approvals) Get(id string) *Pending {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.m[id]
	if p == nil || time.Now().After(p.expires) {
		return nil
	}
	cp := *p
	return &cp
}

func (a *Approvals) List() []*Pending {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*Pending, 0, len(a.m))
	for _, p := range a.m {
		if time.Now().Before(p.expires) {
			cp := *p
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Decide is the local operator's decision (the admin socket).
func (a *Approvals) Decide(id string, ok bool) error {
	_, err := a.DecideAs(id, "local-operator", ok)
	return err
}

// DecideHuman is DecideAs for a logged-in person, who is remembered so
// that their standing can be checked again when the request is sent.
func (a *Approvals) DecideHuman(id string, h *Human, ok bool) (bool, error) {
	if ok {
		a.mu.Lock()
		if p := a.m[id]; p != nil {
			p.humans = append(p.humans, h)
		}
		a.mu.Unlock()
	}
	return a.DecideAs(id, h.Email, ok)
}

// decided returns who approved an item, read under the lock.
func (a *Approvals) decided(p *Pending) ([]string, []*Human) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), p.Approved...), append([]*Human(nil), p.humans...)
}

// DecideAs records one person's decision. A denial is final. An approval
// counts once per person; the item completes when Need people approved.
func (a *Approvals) DecideAs(id, user string, ok bool) (done bool, err error) {
	a.mu.Lock()
	p := a.m[id]
	if p == nil || time.Now().After(p.expires) {
		a.mu.Unlock()
		return false, fmt.Errorf("no pending item %q (already decided or timed out)", id)
	}
	if ok {
		for _, u := range p.Approved {
			if strings.EqualFold(u, user) {
				a.mu.Unlock()
				return false, errors.New("you have already approved this; it needs another person")
			}
		}
		p.Approved = append(p.Approved, user)
		if len(p.Approved) < p.Need {
			a.mu.Unlock()
			return false, nil
		}
	}
	fn := p.onApprove
	if fn != nil || !ok {
		delete(a.m, id) // parked items have no waiter to remove them
	}
	a.mu.Unlock()
	if ok && fn != nil {
		if err := fn(); err != nil {
			return true, err
		}
	}
	select {
	case p.ch <- ok:
	default:
	}
	return true, nil
}

// adminHandler is served on a unix socket readable only by the operator.
// File permissions are the authentication. Once people log in through an
// identity provider, requests are approved with their security keys and
// the socket only vouches for key enrolment (how the first keys get in).
func adminHandler(a *Approvals, st *Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /approvals", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(a.List())
	})
	mux.HandleFunc("POST /decide", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		// The operator may type the first few characters of an ID, as long
		// as they single out one item.
		if a.Get(id) == nil && len(id) >= 6 {
			match := ""
			for _, q := range a.List() {
				if strings.HasPrefix(q.ID, id) {
					if match != "" {
						http.Error(w, "that prefix matches more than one item; type more of the ID", http.StatusConflict)
						return
					}
					match = q.ID
				}
			}
			if match != "" {
				id = match
			}
		}
		p := a.Get(id)
		if p == nil {
			http.Error(w, "no such pending item", http.StatusNotFound)
			return
		}
		st.Refresh()
		if st.Settings().OIDC != nil && p.Kind != "enroll" {
			http.Error(w, "an identity provider is configured: approve this with your security key at "+st.Settings().Origin+"/app", http.StatusForbidden)
			return
		}
		if err := a.Decide(id, r.URL.Query().Get("action") == "approve"); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
		}
	})
	return mux
}

// listenUnix creates a socket with the given permission bits. The umask is
// tightened around the bind so the socket is never briefly wider than mode.
func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, fmt.Errorf("%s is in use by another kvault process", path)
	}
	os.Remove(path)
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, mode)
}

func unixClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}}
}
