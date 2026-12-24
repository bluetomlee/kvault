package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// On one machine, with no identity provider, the person who can reach the
// admin socket is the operator. `kvault run` uses that to get a session
// for the command it starts: no agent token has to be created, copied or
// kept anywhere, and the session ends with the command.

const localMinter = "local"

type localSessionRequest struct {
	Allow      []string `json:"allow"`
	TTLSeconds int      `json:"ttl_seconds"`
	Label      string   `json:"label"`
}

type localSessionReply struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Expires string `json:"expires_at"`
	Listen  string `json:"listen,omitempty"`
	TLSName string `json:"tls_name,omitempty"`
}

// LocalSession mints a session on the operator's say-so. It is usable from
// this machine only. A non-zero status means it was refused.
func (c *Core) LocalSession(req localSessionRequest) (*localSessionReply, int, string) {
	c.Store.Refresh()
	e := &AuditEntry{Mode: "session", Method: http.MethodPost, Path: "admin:/session", Agent: localMinter}
	fail := func(code int, reason string) (*localSessionReply, int, string) {
		e.Decision, e.Status, e.Reason = "deny", code, reason
		c.Audit.Log(e)
		return nil, code, reason
	}
	if st := c.Store.Settings(); st.OIDC != nil {
		return fail(http.StatusForbidden, "an identity provider is configured: sign in with `kvault login` and run the command as yourself")
	}
	if c.isFrozen(localMinter) {
		return fail(http.StatusForbidden, "local sessions are frozen: `kvault unfreeze local` lifts it")
	}
	if req.Label != "" && !nameRe.MatchString(req.Label) {
		return fail(http.StatusBadRequest, "label may contain letters, digits, dot, dash and underscore")
	}
	allow := req.Allow
	if len(allow) == 0 {
		allow = []string{"*"}
	}
	for _, name := range allow {
		if !validPattern(name) {
			return fail(http.StatusBadRequest, "allow entries must be secret names or prefixes ending in *")
		}
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	if ttl > sessionMaxTTL {
		return fail(http.StatusBadRequest, "ttl may not exceed 24h")
	}
	token, err := newToken()
	idRaw := make([]byte, 8)
	if _, rerr := rand.Read(idRaw); err != nil || rerr != nil {
		return fail(http.StatusInternalServerError, "could not generate a token")
	}
	id := hex.EncodeToString(idRaw)
	name := localMinter + "/" + id
	if req.Label != "" {
		name = localMinter + "/" + req.Label
	}
	expires := time.Now().UTC().Add(ttl)
	sources, _ := normalizeSources([]string{"127.0.0.0/8", "::1"})
	s := &session{id: id, minter: localMinter, agent: &Agent{
		Name: name, TokenHash: hashToken(token), Allow: allow, Sources: sources,
		Expires: &expires, Created: time.Now().UTC(), parent: localMinter,
	}}
	c.sessMu.Lock()
	live := 0
	for hash, old := range c.sessions {
		if time.Now().After(*old.agent.Expires) {
			delete(c.sessions, hash)
		} else if old.minter == localMinter {
			live++
		}
	}
	if live >= sessionsPerParent {
		c.sessMu.Unlock()
		return fail(http.StatusTooManyRequests, "too many live sessions")
	}
	c.sessions[s.agent.TokenHash] = s
	c.sessMu.Unlock()
	e.Secrets, e.Decision = allow, "allow"
	e.Reason = fmt.Sprintf("session %s as %s until %s", id, name, expires.Format(time.RFC3339))
	if c.Audit.Log(e) != nil {
		c.sessMu.Lock()
		delete(c.sessions, s.agent.TokenHash)
		c.sessMu.Unlock()
		return nil, http.StatusInternalServerError, "audit log unavailable"
	}
	return &localSessionReply{ID: id, Token: token, Expires: expires.Format(time.RFC3339)}, 0, ""
}

// EndLocalSession revokes a session LocalSession made.
func (c *Core) EndLocalSession(id string) bool {
	c.sessMu.Lock()
	found := false
	for hash, s := range c.sessions {
		if s.id == id && s.minter == localMinter {
			delete(c.sessions, hash)
			found = true
		}
	}
	c.sessMu.Unlock()
	if found {
		c.Audit.Log(&AuditEntry{Mode: "session", Method: http.MethodDelete, Path: "admin:/session/" + id, Agent: localMinter, Decision: "allow", Reason: "session revoked"})
	}
	return found
}

// adminAPI is what the admin socket serves: approvals, and sessions for
// `kvault run`. listen and tlsName tell the caller where the proxy is.
func adminAPI(c *Core, listen, tlsName string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", adminHandler(c.Approvals, c.Store))
	mux.HandleFunc("POST /session", func(w http.ResponseWriter, r *http.Request) {
		var req localSessionRequest
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		if len(body) > 0 && json.Unmarshal(body, &req) != nil {
			http.Error(w, "request body must be a JSON object", http.StatusBadRequest)
			return
		}
		reply, code, reason := c.LocalSession(req)
		if code != 0 {
			http.Error(w, reason, code)
			return
		}
		reply.Listen, reply.TLSName = listen, tlsName
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(reply)
	})
	// `kvault run` keeps this request open for as long as it lives. When the
	// connection goes, however the process ended, so does the session.
	mux.HandleFunc("GET /session/{id}/hold", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
		c.EndLocalSession(id)
	})
	mux.HandleFunc("DELETE /session/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !c.EndLocalSession(r.PathValue("id")) {
			http.Error(w, "no such session", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

type intList []int

func (l *intList) String() string { return fmt.Sprint([]int(*l)) }
func (l *intList) Set(s string) error {
	for _, part := range splitList(s) {
		n, err := strconv.Atoi(part)
		if err != nil || n <= 0 || n > 65535 {
			return fmt.Errorf("invalid port %q", part)
		}
		*l = append(*l, n)
	}
	return nil
}

// childExit carries a command's own exit status out through main.
type childExit struct{ code int }

func (e childExit) Error() string { return fmt.Sprintf("the command exited with status %d", e.code) }

// rootsWith is the system's trusted roots plus the given certificates.
func rootsWith(pems ...[]byte) *x509.CertPool {
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	for _, p := range pems {
		pool.AppendCertsFromPEM(p)
	}
	return pool
}

// runChild runs a command with a session token that lasts only as long as
// the command does. Nothing long-lived is written to disk or left in the
// environment afterwards. With --sandbox the command is also confined:
// see sandbox.go.
func runChild(dir string, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	allow := fs.String("allow", "", "secrets to hand to the command (default: everything you are granted)")
	ttl := fs.Duration("ttl", 30*time.Minute, "how long the token lasts at most")
	label := fs.String("label", "", "name shown in the audit log")
	anywhere := fs.Bool("any-address", false, "do not tie the token to this machine's address")
	local := fs.Bool("local", false, "use the kvault serving on this machine even when signed in to another")
	sandbox := fs.Bool("sandbox", false, "confine the command: network to kvault only, no reading of credential files, writing only below the current directory")
	var write, hide, show, keepEnv listFlag
	fs.Var(&write, "write", "with --sandbox: a further directory the command may write to; repeatable")
	fs.Var(&hide, "hide", "with --sandbox: a further path the command may not read; repeatable")
	fs.Var(&show, "show", "with --sandbox: take a path off the list of hidden ones; repeatable")
	fs.Var(&keepEnv, "keep-env", "with --sandbox: keep this environment variable although it is named like a credential; repeatable")
	var ports intList
	fs.Var(&ports, "port", "with --sandbox: a further port on this machine the command may connect to; repeatable")
	listen := fs.Bool("allow-listen", false, "with --sandbox: let the command accept connections on this machine")
	keychain := fs.Bool("allow-keychain", false, "with --sandbox: leave the login keychain reachable")
	readOnly := fs.Bool("read-only", false, "with --sandbox: the current directory may be read but not written")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: kvault run [--sandbox] [--allow a,b] [--ttl 30m] -- COMMAND...")
	}
	if !*sandbox && (len(write)+len(hide)+len(show)+len(keepEnv)+len(ports) > 0 || *listen || *keychain || *readOnly) {
		return errors.New("--write, --hide, --show, --keep-env, --port, --allow-listen, --allow-keychain and --read-only go with --sandbox")
	}

	var (
		token, scheme, hostport, serverName string
		caPEM                               []byte
		extraRoots                          [][]byte
		revoke                              func()
		team                                bool
	)
	raw, err := os.ReadFile(clientFile(dir))
	if err == nil && !*local {
		team = true
		var cs clientState
		if json.Unmarshal(raw, &cs) != nil || cs.Token == "" {
			return errors.New("client state is damaged: run `kvault login` again")
		}
		hc, err := clientHTTP(cs.CA)
		if err != nil {
			return err
		}
		call := func(method, path string, body any) (*http.Response, error) {
			var rd io.Reader
			if body != nil {
				b, _ := json.Marshal(body)
				rd = bytes.NewReader(b)
			}
			req, _ := http.NewRequest(method, cs.Server+path, rd)
			req.Header.Set("Authorization", "Bearer "+cs.Token)
			return hc.Do(req)
		}
		// A reference only this terminal knows: if the page asks for a touch,
		// the item to touch is the one that shows it. Anything else running
		// with this login can ask too, and its item would look the same.
		ref := strings.Map(func(r rune) rune {
			if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				return r
			}
			return 'X'
		}, strings.ToUpper(randToken(6)))[:6]
		fmt.Fprintf(os.Stderr, "kvault: requesting a session token. If these secrets need your security key, open %s/app\n        and touch ONLY for the item marked  %s\n", cs.Server, ref)
		resp, err := call(http.MethodPost, "/v1/sessions", sessionRequest{TTLSeconds: int(ttl.Seconds()), Allow: splitList(*allow), Label: *label, BindCaller: !*anywhere, Reference: ref})
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		var sess struct{ ID, Token string }
		if resp.StatusCode != http.StatusCreated || json.Unmarshal(b, &sess) != nil {
			return fmt.Errorf("could not get a session token: %s", strings.TrimSpace(string(b)))
		}
		revoke = func() {
			if r, err := call(http.MethodDelete, "/v1/sessions/"+sess.ID, nil); err == nil {
				r.Body.Close()
			}
		}
		// The CA that signs intercepted connections.
		caResp, err := hc.Get(cs.Server + "/ca.pem")
		if err != nil {
			revoke()
			return err
		}
		caPEM, _ = io.ReadAll(io.LimitReader(caResp.Body, 1<<20))
		caResp.Body.Close()
		su, err := url.Parse(cs.Server)
		if err != nil {
			revoke()
			return err
		}
		token, scheme, hostport, serverName = sess.Token, su.Scheme, su.Host, su.Hostname()
		if su.Port() == "" {
			hostport = net.JoinHostPort(su.Hostname(), map[string]string{"https": "443", "http": "80"}[su.Scheme])
		}
		if cs.CA != "" {
			if pem, err := os.ReadFile(cs.CA); err == nil {
				extraRoots = append(extraRoots, pem)
			}
		}
	} else {
		hc := unixClient(filepath.Join(dir, "admin.sock"))
		body, _ := json.Marshal(localSessionRequest{Allow: splitList(*allow), TTLSeconds: int(ttl.Seconds()), Label: *label})
		resp, err := hc.Post("http://admin/session", "application/json", bytes.NewReader(body))
		if err != nil {
			return errors.New("no kvault is serving on this machine and you are not signed in to one: start `kvault serve`, or run `kvault login --server URL`")
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		var sess localSessionReply
		if resp.StatusCode != http.StatusCreated || json.Unmarshal(b, &sess) != nil || sess.Token == "" {
			return fmt.Errorf("could not get a session token: %s", strings.TrimSpace(string(b)))
		}
		if sess.Listen == "" {
			return errors.New("the kvault on this machine runs as a keeper with a separate front; give the command its address with `kvault env`")
		}
		revoke = func() {
			req, _ := http.NewRequest(http.MethodDelete, "http://admin/session/"+sess.ID, nil)
			if r, err := hc.Do(req); err == nil {
				r.Body.Close()
			}
		}
		go func() {
			if r, err := hc.Get("http://admin/session/" + sess.ID + "/hold"); err == nil {
				io.Copy(io.Discard, r.Body)
				r.Body.Close()
			}
		}()
		if caPEM, err = os.ReadFile(filepath.Join(dir, caCertFile)); err != nil {
			revoke()
			return fmt.Errorf("CA not found: %w", err)
		}
		token, scheme, hostport = sess.Token, "http", sess.Listen
		if sess.TLSName != "" {
			scheme, serverName = "https", sess.TLSName
		}
		extraRoots = append(extraRoots, caPEM)
	}
	defer revoke()

	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		hostport = net.JoinHostPort("127.0.0.1", hostport[strings.LastIndex(hostport, ":")+1:])
		host = "127.0.0.1"
	}
	// The command reaches kvault directly when kvault is a plain port on
	// this machine. Otherwise it reaches a relay on this machine that
	// carries the bytes on, over TLS when kvault asks for it: a sandbox can
	// then be told "this one local port and nothing else", and the command
	// needs no way to check kvault's own certificate.
	direct := scheme == "http" && isLoopbackHost(host)
	if !direct && (*sandbox || !team) {
		var tc *tls.Config
		if scheme == "https" {
			tc = &tls.Config{RootCAs: rootsWith(extraRoots...), ServerName: serverName, MinVersion: tls.VersionTLS12}
		}
		rl, err := startRelay(hostport, tc)
		if err != nil {
			return err
		}
		defer rl.Close()
		scheme, hostport = "http", net.JoinHostPort("127.0.0.1", strconv.Itoa(rl.Port))
	}
	proxy := fmt.Sprintf("%s://kvault:%s@%s", scheme, token, hostport)
	gateway := scheme + "://" + hostport + "/gw"

	// The CA and the bundle the command is pointed at. A signed-in run
	// without a sandbox keeps them where it always has; otherwise they go
	// in a directory of their own that is removed afterwards, because the
	// sandbox hides kvault's.
	caDir := dir
	caPath, bundle := filepath.Join(dir, "server-ca.pem"), filepath.Join(dir, "server-ca-bundle.pem")
	if *sandbox || !team {
		if caDir, err = os.MkdirTemp("", "kvault-run-"); err != nil {
			return err
		}
		defer os.RemoveAll(caDir)
		caPath, bundle = filepath.Join(caDir, "ca.pem"), filepath.Join(caDir, "ca-bundle.pem")
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sys, _ := os.ReadFile("/etc/ssl/cert.pem")
	if len(sys) == 0 {
		sys, _ = os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	}
	os.Remove(caPath)
	os.Remove(bundle)
	if err := writeNew(caPath, caPEM, 0o644); err != nil {
		return err
	}
	if err := writeNew(bundle, append(append(sys, '\n'), caPEM...), 0o644); err != nil {
		return err
	}

	env := childEnv()
	argv := fs.Args()
	if *sandbox {
		keep := map[string]bool{}
		for _, k := range keepEnv {
			keep[k] = true
		}
		var removed []string
		env, removed = scrubEnv(env, keep)
		if len(removed) > 0 {
			fmt.Fprintf(os.Stderr, "kvault: not passed to the command (named or shaped like credentials): %s\n", strings.Join(removed, " "))
		}
		if !team {
			// Stand-ins for the services kvault holds a key for, so that
			// tools which insist on finding a key find one.
			if st, err := OpenStore(dir); err == nil {
				for _, sec := range st.ListSecrets() {
					for i := range presets {
						p := &presets[i]
						if sec.Header == p.Header && len(sec.Hosts) > 0 && matchesAnyHost(sec.Hosts, p.Hosts) {
							for _, k := range p.Env {
								env = append(env, k+"="+p.Fake)
							}
						}
					}
				}
			}
		}
		// Everything goes through kvault except the command's own traffic
		// with ports on this machine it was allowed.
		env = append(env, "ALL_PROXY="+proxy, "NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1")
		home, _ := os.UserHomeDir()
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		port, err := portOf(hostport)
		if err != nil {
			return err
		}
		// The working directory is what the command may write to. Started
		// from the home directory, or from above it, that would be nearly
		// everything the sandbox is there to keep it from.
		if rh, rc := realPath(home), realPath(cwd); !*readOnly && (rc == rh || strings.HasPrefix(rh+"/", strings.TrimSuffix(rc, "/")+"/")) {
			return fmt.Errorf("--sandbox lets the command write below the current directory, and that is %s: start it from a project directory, or add --read-only", rc)
		}
		argv, err = sandboxArgv(sandboxOpts{
			Home: realPath(home), Cwd: realPath(cwd), KvaultDir: dir, ProxyPort: port, Ports: ports, Listen: *listen,
			Write: write, Hide: hide, Show: show, Keychain: *keychain, TempDir: caDir, ReadOnlyWD: *readOnly,
		}, argv)
		if err != nil {
			return err
		}
	}
	env = append(env,
		"HTTPS_PROXY="+proxy, "HTTP_PROXY="+proxy, "https_proxy="+proxy, "http_proxy="+proxy,
		"SSL_CERT_FILE="+bundle, "REQUESTS_CA_BUNDLE="+bundle, "CURL_CA_BUNDLE="+bundle, "NODE_EXTRA_CA_CERTS="+caPath,
		"GIT_SSL_CAINFO="+bundle, "AWS_CA_BUNDLE="+bundle,
		"KVAULT_TOKEN="+token, "KVAULT_GATEWAY="+gateway,
	)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = env
	// An interrupt from the keyboard reaches the command by itself; kvault
	// waits for it to finish so that the session is revoked on the way out.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		for s := range sigs {
			if s != syscall.SIGINT {
				cmd.Process.Signal(s)
			}
		}
	}()
	err = cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() > 0 {
		return childExit{ee.ExitCode()}
	}
	return err
}

func matchesAnyHost(have, want []string) bool {
	for _, h := range have {
		for _, w := range want {
			if h == w {
				return true
			}
		}
	}
	return false
}
