package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func runSettings(dir string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kvault settings origin|oidc|role|grant|workload|anomaly|notify|show")
	}
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	switch args[0] {
	case "show":
		s := st.Settings()
		fmt.Println("origin:", s.Origin)
		if s.OIDC != nil {
			fmt.Printf("oidc:   issuer=%s client_id=%s groups_claim=%s extra=%v secret=%v\n", s.OIDC.Issuer, s.OIDC.ClientID, s.OIDC.GroupsClaim, s.OIDC.ExtraClaims, len(s.OIDC.SecretCipher) > 0)
		}
		for _, m := range []struct {
			title string
			v     map[string][]string
		}{{"role", s.Roles}, {"grant", s.Grants}} {
			keys := make([]string, 0, len(m.v))
			for k := range m.v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("%s:  %s -> %s\n", m.title, k, strings.Join(m.v[k], ","))
			}
		}
		for name, wl := range s.Workloads {
			fmt.Printf("workload: %s issuer=%s audience=%s match=%v allow=%s sources=%s ttl=%ds\n", name, wl.Issuer, wl.Audience, wl.Match, strings.Join(wl.Allow, ","), strings.Join(wl.Sources, ","), wl.TTL)
		}
		fmt.Printf("anomaly: freeze after %d refusals or %d different secrets in 10 minutes (0 = off)\n", s.MaxDenials, s.MaxSecrets)
		fmt.Println("notify:", strings.Join(s.Notify, ","))
		fmt.Println("frozen:", strings.Join(s.Frozen, ","))
		return nil
	case "origin":
		if len(args) != 2 {
			return errors.New("usage: kvault settings origin https://kvault.example.com")
		}
		u, err := url.Parse(args[1])
		if err != nil || u.Host == "" || u.Path != "" || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
			return errors.New("origin must be https://host[:port] with no path (http is accepted for localhost only)")
		}
		return st.UpdateSettings(func(s *Settings) error { s.Origin = args[1]; return nil })
	case "oidc":
		fs := flag.NewFlagSet("settings oidc", flag.ContinueOnError)
		issuer := fs.String("issuer", "", "issuer URL")
		client := fs.String("client-id", "", "client id registered with the provider")
		groups := fs.String("groups-claim", "groups", "ID-token claim that lists groups")
		secret := fs.Bool("client-secret-stdin", false, "read a client secret from standard input (omit for a public client using PKCE)")
		off := fs.Bool("off", false, "remove the identity provider")
		trust := fs.Bool("trust-email", false, "accept the e-mail claim from a provider that never sends email_verified")
		roam := fs.Bool("roaming", false, "let a login be used from other addresses than the one it was made from")
		var extra listFlag
		fs.Var(&extra, "claim", "another claim to turn into groups, e.g. department; repeatable")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *off {
			return st.UpdateSettings(func(s *Settings) error { s.OIDC = nil; return nil })
		}
		if *issuer == "" || *client == "" {
			return errors.New("--issuer and --client-id are required")
		}
		if err := httpsOnly(*issuer); err != nil {
			return err
		}
		cfg := &OIDCConfig{Issuer: *issuer, ClientID: *client, GroupsClaim: *groups, ExtraClaims: extra, TrustEmail: *trust, Roaming: *roam}
		if *secret {
			v, err := readSecret(false)
			if err != nil {
				return err
			}
			if cfg.SecretNonce, cfg.SecretCipher, err = st.sealBlob("oidc-client-secret", v); err != nil {
				return err
			}
		}
		return st.UpdateSettings(func(s *Settings) error { s.OIDC = cfg; return nil })
	case "role", "grant":
		fs := flag.NewFlagSet("settings "+args[0], flag.ContinueOnError)
		members := fs.String("members", "", "groups or e-mails (role)")
		allow := fs.String("allow", "", "secret names or prefixes ending in * (grant)")
		name, err := nameAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		return st.UpdateSettings(func(s *Settings) error {
			if args[0] == "role" {
				if name != "admin" && name != "approver" && name != "auditor" {
					return errors.New("role must be admin, approver or auditor")
				}
				if s.Roles == nil {
					s.Roles = map[string][]string{}
				}
				s.Roles[name] = splitList(*members)
				if len(s.Roles[name]) == 0 {
					delete(s.Roles, name)
				}
				return nil
			}
			for _, p := range splitList(*allow) {
				if !validPattern(p) {
					return fmt.Errorf("--allow %q is not a secret name or a prefix ending in *", p)
				}
				if p == "*" {
					fmt.Fprintf(os.Stderr, "warning: every member of %s can now hand ANY secret to an agent\n", name)
				}
			}
			if s.Grants == nil {
				s.Grants = map[string][]string{}
			}
			s.Grants[name] = splitList(*allow)
			if len(s.Grants[name]) == 0 {
				delete(s.Grants, name)
			}
			return nil
		})
	case "workload":
		fs := flag.NewFlagSet("settings workload", flag.ContinueOnError)
		issuer := fs.String("issuer", "", "who signs the job's identity token")
		jwks := fs.String("jwks", "", "URL of the issuer's keys, if it does not publish discovery metadata")
		aud := fs.String("audience", "", "audience the token must carry")
		allow := fs.String("allow", "", "secrets the job may use")
		src := fs.String("source", "", "addresses or CIDR blocks the job runs at")
		ttl := fs.Duration("ttl", 15*time.Minute, "session lifetime (at most 1h)")
		rm := fs.Bool("rm", false, "remove the workload")
		var match listFlag
		fs.Var(&match, "match", "claim=value the token must carry, e.g. sub=system:serviceaccount:ci:deployer; repeatable")
		name, err := nameAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if !nameRe.MatchString(name) {
			return errors.New("invalid workload name")
		}
		wl := &Workload{Issuer: *issuer, JWKSURL: *jwks, Audience: *aud, Allow: splitList(*allow), TTL: int(ttl.Seconds()), Match: map[string]string{}}
		for _, m := range match {
			k, v, ok := strings.Cut(m, "=")
			if !ok || k == "" || v == "" || strings.Contains(v, "*") {
				return fmt.Errorf("--match %q: want claim=value, compared exactly (no wildcards)", m)
			}
			wl.Match[k] = v
		}
		if !*rm {
			if err := httpsOnly(*issuer); err != nil {
				return err
			}
			if *jwks != "" {
				if err := httpsOnly(*jwks); err != nil {
					return err
				}
			}
			if *ttl <= 0 || *ttl > time.Hour {
				return errors.New("--ttl must be between 1s and 1h")
			}
			specific := false
			for claim := range wl.Match {
				specific = specific || (claim != "iss" && claim != "aud")
			}
			if !specific {
				return errors.New("--match must name something about the job itself (sub, a namespace, a repository): iss and aud are the same for every token from that issuer")
			}
			if *aud == "" || len(wl.Allow) == 0 || len(wl.Match) == 0 {
				return errors.New("--audience, --allow and at least one --match are required: without a match any token from that issuer would do")
			}
			if wl.Sources, err = normalizeSources(splitList(*src)); err != nil {
				return err
			}
		}
		return st.UpdateSettings(func(s *Settings) error {
			if s.Workloads == nil {
				s.Workloads = map[string]*Workload{}
			}
			if *rm {
				delete(s.Workloads, name)
			} else {
				s.Workloads[name] = wl
			}
			return nil
		})
	case "anomaly":
		fs := flag.NewFlagSet("settings anomaly", flag.ContinueOnError)
		den := fs.Int("denials", 0, "freeze an identity after this many refused requests in 10 minutes (0 = off)")
		sec := fs.Int("secrets", 0, "freeze an identity after it uses this many different secrets in 10 minutes (0 = off)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *den < 0 || *sec < 0 {
			return errors.New("thresholds cannot be negative; 0 switches a check off")
		}
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
		return st.UpdateSettings(func(s *Settings) error {
			if given["denials"] {
				s.MaxDenials = *den
			}
			if given["secrets"] {
				s.MaxSecrets = *sec
			}
			return nil
		})
	case "notify":
		urls := []string{}
		if len(args) > 1 {
			urls = splitList(args[1])
		}
		for _, u := range urls {
			if err := httpsOnly(u); err != nil {
				return err
			}
		}
		return st.UpdateSettings(func(s *Settings) error { s.Notify = urls; return nil })
	}
	return fmt.Errorf("unknown settings command %q", args[0])
}

func runFreeze(dir string, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: kvault freeze|unfreeze NAME   (an agent name, or user:EMAIL)")
	}
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	name := args[1]
	if args[0] == "freeze" && !strings.HasPrefix(name, "user:") && !strings.HasPrefix(name, "workload:") {
		known := false
		for _, a := range st.ListAgents() {
			known = known || a.Name == name
		}
		if !known {
			return fmt.Errorf("no agent named %q; to freeze a person write user:EMAIL, for a job workload:NAME", name)
		}
	}
	err = st.UpdateSettings(func(s *Settings) error {
		kept := s.Frozen[:0:0]
		for _, f := range s.Frozen {
			if !strings.EqualFold(f, name) {
				kept = append(kept, f)
			}
		}
		if args[0] == "freeze" {
			kept = append(kept, name)
		}
		s.Frozen = kept
		return nil
	})
	if err == nil {
		fmt.Println(map[string]string{"freeze": "frozen", "unfreeze": "unfrozen"}[args[0]], name, "(takes effect on the next request)")
	}
	return err
}

func runPasskey(dir string, args []string) error {
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "ls" {
		for email, pk := range st.Passkeys() {
			fmt.Printf("%s\t%s\tregistered %s\n", email, pk.Name, pk.Created.Local().Format(time.DateOnly))
		}
		return nil
	}
	if len(args) == 2 && args[0] == "rm" {
		return st.SetPasskey(args[1], nil)
	}
	return errors.New("usage: kvault passkey ls | rm EMAIL   (pending keys: kvault approvals, kvault approve ID)")
}

// ---------- client side: kvault login, kvault run ----------

type clientState struct {
	Server string `json:"server"`
	CA     string `json:"ca,omitempty"`
	Token  string `json:"token"`
	Email  string `json:"email"`
	Exp    string `json:"expires_at"`
}

func clientFile(dir string) string { return filepath.Join(dir, "client.json") }

func clientHTTP(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificate found in " + caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Minute}, nil
}

// runLogin signs a person in through the browser. The token never passes
// through the browser: the browser carries a one-time code to this
// process, and only this process holds the verifier that redeems it.
func runLogin(dir string, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	server := fs.String("server", "", "kvault URL, e.g. https://kvault.example.com")
	caFile := fs.String("ca", "", "CA certificate to trust for the server, if it is not publicly trusted")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" {
		return errors.New("--server is required")
	}
	hc, err := clientHTTP(*caFile)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	verifier := randToken(32)
	codes := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cb" || r.URL.Query().Get("code") == "" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "Signed in. You can close this tab and return to the terminal.\n")
		select {
		case codes <- r.URL.Query().Get("code"):
		default:
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	u := fmt.Sprintf("%s/auth/login?port=%d&challenge=%s", strings.TrimRight(*server, "/"), ln.Addr().(*net.TCPAddr).Port, s256(verifier))
	fmt.Fprintln(os.Stderr, "Opening your browser to sign in. If it does not open, visit:\n  "+u)
	for _, opener := range []string{"open", "xdg-open"} {
		if _, err := sysBin(opener); err == nil {
			sysCommand(opener, u).Start()
			break
		}
	}
	var code string
	select {
	case code = <-codes:
	case <-time.After(5 * time.Minute):
		return errors.New("timed out waiting for the sign-in to finish")
	}
	body, _ := json.Marshal(map[string]string{"code": code, "verifier": verifier})
	resp, err := hc.Post(strings.TrimRight(*server, "/")+"/auth/token", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct{ Token, Email, Error string }
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var exp struct {
		Exp string `json:"expires_at"`
	}
	json.Unmarshal(raw, &out)
	json.Unmarshal(raw, &exp)
	if resp.StatusCode != http.StatusOK || out.Token == "" {
		return fmt.Errorf("sign-in failed: %s", out.Error)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(clientState{Server: strings.TrimRight(*server, "/"), CA: *caFile, Token: out.Token, Email: out.Email, Exp: exp.Exp}, "", "  ")
	os.Remove(clientFile(dir))
	if err := writeNew(clientFile(dir), b, 0o600); err != nil {
		return err
	}
	fmt.Printf("signed in as %s until %s\n", out.Email, exp.Exp)
	return nil
}

// runChild runs a command with a session token that lasts only as long as
// the command does. Nothing long-lived is written to disk or left in the
// environment afterwards.
func runChild(dir string, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	allow := fs.String("allow", "", "secrets to hand to the command (default: everything you are granted)")
	ttl := fs.Duration("ttl", 30*time.Minute, "how long the token lasts at most")
	label := fs.String("label", "", "name shown in the audit log")
	anywhere := fs.Bool("any-address", false, "do not tie the token to this machine's address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: kvault run [--allow a,b] [--ttl 30m] -- COMMAND...")
	}
	raw, err := os.ReadFile(clientFile(dir))
	if err != nil {
		return errors.New("not signed in: run `kvault login --server URL` first")
	}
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
	defer func() {
		if r, err := call(http.MethodDelete, "/v1/sessions/"+sess.ID, nil); err == nil {
			r.Body.Close()
		}
	}()
	// The CA that signs intercepted connections, plus the system roots.
	caResp, err := hc.Get(cs.Server + "/ca.pem")
	if err != nil {
		return err
	}
	caPEM, _ := io.ReadAll(io.LimitReader(caResp.Body, 1<<20))
	caResp.Body.Close()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caPath, bundle := filepath.Join(dir, "server-ca.pem"), filepath.Join(dir, "server-ca-bundle.pem")
	os.Remove(caPath)
	writeNew(caPath, caPEM, 0o644)
	sys, _ := os.ReadFile("/etc/ssl/cert.pem")
	if len(sys) == 0 {
		sys, _ = os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	}
	os.Remove(bundle)
	writeNew(bundle, append(append(sys, '\n'), caPEM...), 0o644)
	su, _ := url.Parse(cs.Server)
	proxy := fmt.Sprintf("%s://kvault:%s@%s", su.Scheme, sess.Token, su.Host)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	cmd := exec.CommandContext(ctx, fs.Arg(0), fs.Args()[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(childEnv(),
		"HTTPS_PROXY="+proxy, "HTTP_PROXY="+proxy, "https_proxy="+proxy, "http_proxy="+proxy,
		"SSL_CERT_FILE="+bundle, "REQUESTS_CA_BUNDLE="+bundle, "CURL_CA_BUNDLE="+bundle, "NODE_EXTRA_CA_CERTS="+caPath,
		"KVAULT_TOKEN="+sess.Token, "KVAULT_GATEWAY="+cs.Server+"/gw",
	)
	return cmd.Run()
}
