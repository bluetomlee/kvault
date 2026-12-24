package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

const usage = `kvault - a secret service for AI agents. Agents can use secrets, never read them.

Setup
  kvault init [--key file|keychain|command|env]     command reads $KVAULT_KEY_COMMAND
  kvault secret set NAME --host HOST[,HOST]
        how the credential is supplied (pick one):
          --header NAME [--format 'Bearer {}']      a request header
          --query-param NAME                        a query parameter
          --kind oauth|dynamic|sts                  short-lived, obtained by kvault
          --kind sigv4|hmac|sigquery                kvault signs the request
          --kind cookies                            a logged-in web session
        where the value comes from:
          standard input (one line; a JSON object for most kinds)
          --from-command                            stdin is a command that fetches it; no copy is kept
        limits:
          --rule 'METHODS PATH allow|approve|approve2|deny [where p in a,b and q <= 1]'   repeatable
          --quota 500/d      --tier medium|high|critical      --allow-websocket      --decoy
          --capture                                 keep credentials the service issues, out of the agent's sight
  kvault secret set NAME --preset github [--profile readonly]    a well-known service; 'kvault presets' lists them
  kvault import .env [--prefix NAME/] [--profile github=readonly] [--dry-run]
                                             move the keys in a .env file into kvault, leave stand-ins behind
  kvault secret adopt captured/NAME --as NAME [--header H --format F | --kind sigv4]
  kvault decoy seed [--dir DIR] [--file .env] [--kinds aws,github,...] [--dry-run]
                                             plant fake credentials as bait; using one freezes the caller
  kvault secret rules NAME                   show the rules
  kvault secret rules NAME --rule '...'...   replace them        --clear   remove them all
  kvault secret ls | rm NAME
  kvault agent add NAME --allow SECRET[,SECRET] [--ttl 24h | --no-expiry] [--rate 60/m]
                        [--source CIDR[,CIDR]] [--can-mint]
  kvault agent ls | rm NAME

Run
  kvault serve  [--listen 127.0.0.1:7979] [--passthrough] [--allow-private]
                [--approval-timeout 2m] [--tls-name NAME] [--audit-forward https://collector/]
  kvault keeper [--socket PATH] [--socket-mode 600] [--passthrough] [--approval-timeout 2m]
                                         trusted half: holds the master key
  kvault front  [--listen ADDR] [--keeper PATH] [--ca-dir DIR] [--allow-private] [--tls-name NAME]
                                         agent-facing half: holds no key

  --passthrough     also tunnel hosts that have no bound secret (off by default)
  --allow-private   let passthrough reach loopback and private addresses
  --tls-name        serve TLS under this name; use it whenever not on loopback
  kvault env --token TOKEN [--listen 127.0.0.1:7979] [--tls]

Team setup (all optional; without it kvault is a single-user tool)
  kvault settings origin https://kvault.example.com
  kvault settings oidc --issuer URL --client-id ID [--groups-claim groups] [--claim department]...
                       [--client-secret-stdin]      |  kvault settings oidc --off
  kvault settings role admin|approver|auditor --members GROUP_OR_EMAIL[,...]
  kvault settings grant GROUP_OR_EMAIL --allow 'team/mm/*,llm'
  kvault settings notify URL[,URL]        webhooks told about approvals
  kvault settings workload NAME --issuer URL --audience AUD --match claim=value --allow SECRETS
                                [--source CIDR] [--ttl 15m] [--jwks URL]   |   --rm
                                          let an unattended job trade its platform token for a session
  kvault settings anomaly --denials 50 --secrets 20    freeze an identity that behaves like a sweep
  kvault settings show
  kvault passkey ls | rm EMAIL
  kvault freeze NAME | unfreeze NAME      an agent name, or user:EMAIL

Run a command through kvault
  kvault run [--sandbox] [--allow SECRET[,..]] [--ttl 30m] [--label NAME] -- COMMAND...
        The command gets a session token that ends when it does. With a kvault
        serving on this machine nothing else is needed; with 'kvault login'
        the session is yours on the team's kvault.
        --sandbox (macOS)   the command can reach the network only through kvault, cannot read
                            where credentials are kept, and can write only below the current directory
          --write DIR  --hide PATH  --show PATH  --port N  --allow-listen  --allow-keychain
          --read-only  --keep-env NAME
  kvault login --server https://kvault.example.com [--ca ca.pem]
  kvault settings scan block|report|off      refuse (or record) requests in which an agent sends a credential
  kvault settings egress on|off              tell the webhooks when an agent is refused a host with no secret

Operate
  kvault approvals            list requests waiting for approval
  kvault approve ID | deny ID
  kvault audit verify         check the audit log's hash chain

A static secret is one line on standard input. The other kinds take a JSON
object on standard input. There is no command that prints a stored
secret.

Rules are checked in order, first match wins, no match means deny.
approve waits for one person, approve2 for two:
  --rule 'GET,HEAD /repos/* allow' --rule 'DELETE * approve' --rule '* * deny'

Data lives in $KVAULT_HOME (default ~/.kvault).
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		var ce childExit
		if errors.As(err, &ce) {
			os.Exit(ce.code) // the command's own status, without comment
		}
		fmt.Fprintln(os.Stderr, "kvault:", err)
		os.Exit(1)
	}
}

func home() string {
	if d := os.Getenv("KVAULT_HOME"); d != "" {
		return d
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".kvault")
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Print(usage)
		return nil
	}
	dir := home()
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		src := fs.String("key", "file", "where the master key lives: file, keychain, command or env")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := InitStore(dir, Config{KeySource: *src})
		if err != nil {
			return err
		}
		// A new store starts with outbound scanning on. An existing one is
		// left as it is: `kvault settings scan` changes it.
		if err := st.UpdateSettings(func(s *Settings) error { s.Scan = "block"; return nil }); err != nil {
			return err
		}
		if _, err := LoadOrCreateCA(dir); err != nil {
			return err
		}
		fmt.Printf("initialised %s (master key: %s)\n", dir, *src)
		return nil
	case "secret":
		return runSecret(dir, args[1:])
	case "presets":
		return runPresets(os.Stdout)
	case "import":
		return runImport(dir, args[1:])
	case "decoy":
		return runDecoy(dir, args[1:])
	case "agent":
		return runAgent(dir, args[1:])
	case "serve", "keeper":
		return runCore(dir, args[0], args[1:])
	case "front":
		return runFront(dir, args[1:])
	case "env":
		return runEnv(dir, args[1:])
	case "settings":
		return runSettings(dir, args[1:])
	case "freeze", "unfreeze":
		return runFreeze(dir, args)
	case "passkey":
		return runPasskey(dir, args[1:])
	case "login":
		return runLogin(dir, args[1:])
	case "run":
		return runChild(dir, args[1:])
	case "approvals", "approve", "deny":
		return runApprovals(dir, args)
	case "audit":
		if len(args) < 2 || args[1] != "verify" {
			return errors.New("usage: kvault audit verify")
		}
		st, err := OpenStore(dir)
		if err != nil {
			return err
		}
		f, err := os.Open(filepath.Join(dir, "audit.log"))
		if err != nil {
			return err
		}
		defer f.Close()
		n, head, err := VerifyAudit(f, st.auditKey)
		if err != nil {
			return fmt.Errorf("audit log is NOT intact after %d good entries: %w", n, err)
		}
		fmt.Printf("ok: %d entries, head %s\n", n, head)
		return nil
	}
	return fmt.Errorf("unknown command %q, see `kvault help`", args[0])
}

// nameAndFlags parses "NAME --flag ..." so the name can come first.
func nameAndFlags(fs *flag.FlagSet, args []string) (string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", errors.New("a name is required")
	}
	return args[0], fs.Parse(args[1:])
}

type ruleFlag []Rule

func (r *ruleFlag) String() string { return "" }
func (r *ruleFlag) Set(s string) error {
	rule, err := parseRule(s)
	if err == nil {
		*r = append(*r, rule)
	}
	return err
}

func readSecret(wholeInput bool) ([]byte, error) {
	fi, _ := os.Stdin.Stat()
	tty := fi != nil && fi.Mode()&os.ModeCharDevice != 0
	if wholeInput {
		if tty {
			fmt.Fprintln(os.Stderr, "paste the JSON, then press Ctrl-D:")
		}
		b, err := io.ReadAll(os.Stdin)
		return []byte(strings.TrimSpace(string(b))), err
	}
	if tty {
		fmt.Fprint(os.Stderr, "secret value: ")
		stty("-echo")
		defer func() { stty("echo"); fmt.Fprintln(os.Stderr) }()
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, errors.New("no secret value on standard input")
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

func stty(arg string) {
	c := sysCommand("stty", arg)
	c.Stdin = os.Stdin
	c.Run()
}

func runSecret(dir string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kvault secret set|rules|ls|rm|adopt")
	}
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	switch args[0] {
	case "set":
		fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
		hosts := fs.String("host", "", "comma-separated hosts this secret may be sent to")
		header := fs.String("header", "", "request header to inject automatically")
		format := fs.String("format", "{}", "header value template, {} is the secret")
		kind := fs.String("kind", "", "oauth, dynamic, sigv4, sts, hmac, sigquery or cookies; empty for a static value")
		fromCmd := fs.Bool("from-command", false, "the value on standard input is a shell command that fetches the secret from where it really lives; kvault keeps no copy")
		tier := fs.String("tier", "", "low, medium (touch to hand to an agent), high (approve each request) or critical (two people)")
		queryParam := fs.String("query-param", "", "inject the value as this query parameter instead of a header")
		quota := fs.String("quota", "", "how often one agent may use it, e.g. 500/d")
		decoy := fs.Bool("decoy", false, "a trap: anyone using this secret is frozen and reported")
		upgrade := fs.Bool("allow-websocket", false, "let this secret be used on WebSocket upgrades (nothing is scrubbed after the handshake)")
		presetName := fs.String("preset", "", "a well-known service: sets the host and header (see `kvault presets`)")
		profile := fs.String("profile", "", "with --preset: one of its ready-made sets of rules")
		capture := fs.Bool("capture", false, "take credentials the upstream issues out of its responses, and keep them")
		var rules ruleFlag
		fs.Var(&rules, "rule", "usage rule, repeatable")
		name, err := nameAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if *presetName != "" {
			p := findPreset(*presetName)
			if p == nil {
				return fmt.Errorf("no preset named %q; see `kvault presets`", *presetName)
			}
			if *kind != "" || *queryParam != "" {
				return errors.New("--preset sets how the key is sent; it does not go with --kind or --query-param")
			}
			if *hosts == "" {
				*hosts = strings.Join(p.Hosts, ",")
			}
			if *header == "" {
				*header, *format = p.Header, p.Format
			}
			pr, err := p.rules(*profile)
			if err != nil {
				return err
			}
			if len(pr) > 0 && len(rules) > 0 {
				return errors.New("give either --profile or --rule, not both")
			}
			if len(pr) > 0 {
				rules = pr
			}
		} else if *profile != "" {
			return errors.New("--profile goes with --preset")
		}
		from := ""
		if *fromCmd {
			from = "command"
		}
		for _, h := range splitList(*hosts) {
			if rest, ok := strings.CutPrefix(h, "*."); ok && !strings.Contains(rest, ".") {
				return fmt.Errorf("--host %s would match every host under .%s; name the domain", h, rest)
			}
		}
		val, err := readSecret(*kind != "" && *kind != "cookies" && !*fromCmd)
		if err != nil {
			return err
		}
		if err := st.SetSecret(SecretSpec{Name: name, Kind: *kind, Value: val, Hosts: splitList(*hosts), Header: *header, Format: *format, Rules: rules, Upgrade: *upgrade, Tier: *tier, Decoy: *decoy, Query: *queryParam, Quota: *quota, From: from, Capture: *capture}); err != nil {
			return err
		}
		fmt.Println("stored", name)
	case "rules":
		fs := flag.NewFlagSet("secret rules", flag.ContinueOnError)
		var rules ruleFlag
		fs.Var(&rules, "rule", "usage rule, repeatable; replaces the existing rules")
		clear := fs.Bool("clear", false, "remove every rule, so the secret allows any request to its hosts")
		name, err := nameAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if len(rules) == 0 && !*clear {
			// Showing is the safe reading of a bare command; clearing has
			// to be asked for.
			for _, s := range st.ListSecrets() {
				if s.Name == name {
					if len(s.Rules) == 0 {
						fmt.Println("(no rules: any request to its hosts is allowed)")
					}
					for _, r := range s.Rules {
						fmt.Println(r.String())
					}
					return nil
				}
			}
			return fmt.Errorf("no secret named %q", name)
		}
		if len(rules) > 0 && *clear {
			return errors.New("give either --rule or --clear, not both")
		}
		if err := st.SetRules(name, rules); err != nil {
			return err
		}
		fmt.Printf("%s now has %d rule(s)\n", name, len(rules))
	case "ls":
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tKIND\tHOSTS\tINJECT\tRULES")
		for _, s := range st.ListSecrets() {
			inj := "placeholder only"
			if s.Header != "" {
				inj = s.Header + ": " + strings.Replace(s.Format, "{}", "***", 1)
			}
			kind := s.Kind
			switch kind {
			case "":
				kind = "static"
			case "sigv4":
				inj = "signs the request (SigV4)"
			case "sigquery":
				inj = "key header + signed query"
			case "sts":
				inj = "signs with temporary AWS credentials"
			case "cookies":
				inj = "Cookie header, kept current"
			case "hmac":
				if s.Header == "" {
					inj = "signs the request (HMAC)"
				} else {
					inj += " + HMAC signature"
				}
			}
			if s.Query != "" {
				inj = "?" + s.Query + "=***"
			}
			if s.From != "" {
				inj += " [fetched at use]"
			}
			if s.Quota != "" {
				inj += " [" + s.Quota + "]"
			}
			if s.Upgrade {
				inj += " [websocket]"
			}
			if s.Capture {
				inj += " [capture]"
			}
			if s.Tier != "" {
				kind += "/" + s.Tier
			}
			if s.Decoy {
				kind += "/decoy"
			}
			var rs []string
			for _, r := range s.Rules {
				rs = append(rs, r.String())
			}
			if len(rs) == 0 {
				rs = []string{"any request"}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", s.Name, kind, strings.Join(s.Hosts, ","), inj, strings.Join(rs, "; "))
		}
		tw.Flush()
	case "adopt":
		// A credential an upstream issued and kvault took out of the
		// response becomes a secret like any other, without anyone seeing it.
		fs := flag.NewFlagSet("secret adopt", flag.ContinueOnError)
		as := fs.String("as", "", "the new secret's name")
		hosts := fs.String("host", "", "comma-separated hosts (default: where it was captured)")
		header := fs.String("header", "", "request header to inject automatically")
		format := fs.String("format", "{}", "header value template, {} is the secret")
		kind := fs.String("kind", "", "sigv4 for a captured AWS key; empty for a value sent in a header")
		region := fs.String("region", "", "with --kind sigv4: the region to sign for")
		service := fs.String("service", "", "with --kind sigv4: the service to sign for")
		name, err := nameAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if !strings.HasPrefix(name, capturePrefix) {
			return errors.New("only captured/... secrets can be adopted")
		}
		if *as == "" || strings.HasPrefix(*as, capturePrefix) {
			return errors.New("--as NAME is required, and may not start with captured/")
		}
		if *kind != "" && *kind != "sigv4" {
			return errors.New("--kind may only be sigv4")
		}
		var old *Secret
		for _, s := range st.ListSecrets() {
			if s.Name == name {
				old = s
			}
		}
		if old == nil {
			return fmt.Errorf("no secret named %q", name)
		}
		if st.HasSecret(*as) {
			return fmt.Errorf("a secret named %q already exists", *as)
		}
		value, err := st.Reveal(old)
		if err != nil {
			return err
		}
		if *kind == "sigv4" {
			var spec sigv4Spec
			if json.Unmarshal(value, &spec) != nil || spec.AccessKeyID == "" {
				return errors.New("this captured value is not an AWS key pair")
			}
			if *region != "" {
				spec.Region = *region
			}
			if *service != "" {
				spec.Service = *service
			}
			value, _ = json.Marshal(spec)
		}
		h := old.Hosts
		if *hosts != "" {
			h = splitList(*hosts)
		}
		if err := st.SetSecret(SecretSpec{Name: *as, Kind: *kind, Value: value, Hosts: h, Header: *header, Format: *format}); err != nil {
			return err
		}
		if err := st.DeleteSecret(name); err != nil {
			return err
		}
		fmt.Printf("%s is now %s\n", name, *as)
	case "rm":
		if len(args) < 2 {
			return errors.New("a name is required")
		}
		if err := st.DeleteSecret(args[1]); err != nil {
			return err
		}
		fmt.Println("removed", args[1])
	default:
		return fmt.Errorf("unknown secret command %q", args[0])
	}
	return nil
}

func runAgent(dir string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kvault agent add|ls|rm")
	}
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("agent add", flag.ContinueOnError)
		allow := fs.String("allow", "", "comma-separated secret names, or *")
		ttl := fs.Duration("ttl", 24*time.Hour, "token lifetime")
		forever := fs.Bool("no-expiry", false, "issue a token that never expires (must be asked for explicitly)")
		rate := fs.String("rate", "", "request limit, e.g. 60/m")
		sources := fs.String("source", "", "comma-separated addresses or CIDR blocks the token may be used from")
		mint := fs.Bool("can-mint", false, "let this agent issue short-lived session tokens for a subset of its grants")
		name, err := nameAndFlags(fs, args[1:])
		if err != nil {
			return err
		}
		if *allow == "" {
			return errors.New("--allow is required")
		}
		ttlGiven := false
		fs.Visit(func(f *flag.Flag) { ttlGiven = ttlGiven || f.Name == "ttl" })
		if *forever && ttlGiven {
			return errors.New("give either --ttl or --no-expiry, not both")
		}
		for _, pat := range splitList(*allow) {
			found := pat == "*"
			for _, s := range st.ListSecrets() {
				found = found || matchAny([]string{pat}, s.Name)
			}
			if !found {
				fmt.Fprintf(os.Stderr, "warning: no secret matches %q yet; the agent can use it once one exists\n", pat)
			}
		}
		if *forever {
			*ttl = 0
		} else if *ttl <= 0 {
			return errors.New("--ttl must be positive; use --no-expiry for a token that never expires")
		}
		for _, src := range splitList(*sources) {
			if strings.HasSuffix(src, "/0") {
				return fmt.Errorf("--source %s is every address; leave --source out if that is what you mean", src)
			}
		}
		if *mint && *forever && strings.Contains(","+*allow+",", ",*,") {
			fmt.Fprintln(os.Stderr, "warning: this token never expires, can mint sessions and reaches every secret; whoever holds it holds everything")
		}
		tok, err := st.AddAgentWith(AgentSpec{Name: name, Allow: splitList(*allow), TTL: *ttl, Rate: *rate, Sources: splitList(*sources), Mint: *mint})
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "agent token (shown once):")
		fmt.Println(tok)
	case "ls":
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tALLOW\tRATE\tFROM\tCAN MINT\tEXPIRES")
		for _, a := range st.ListAgents() {
			exp := "never"
			if a.Expires != nil {
				exp = a.Expires.Local().Format(time.DateTime)
				if time.Now().After(*a.Expires) {
					exp += " (expired)"
				}
			}
			rate := a.Rate
			if rate == "" {
				rate = "unlimited"
			}
			from := strings.Join(a.Sources, ",")
			if from == "" {
				from = "anywhere"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\n", a.Name, strings.Join(a.Allow, ","), rate, from, a.Mint, exp)
		}
		tw.Flush()
	case "rm":
		if len(args) < 2 {
			return errors.New("a name is required")
		}
		if err := st.DeleteAgent(args[1]); err != nil {
			return err
		}
		fmt.Println("removed", args[1])
	default:
		return fmt.Errorf("unknown agent command %q", args[0])
	}
	return nil
}

// listenFront opens the agent-facing listener. With a TLS name the agent
// token is protected in transit, which matters as soon as the listener is
// reachable from another machine or pod.
func listenFront(listen, tlsName string, ca *CA) (net.Listener, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	ln = newLimitListener(ln)
	if tlsName == "" {
		warnIfExposed(listen)
		return ln, nil
	}
	return tls.NewListener(ln, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return ca.Leaf(tlsName)
		},
	}), nil
}

// frontServer bounds what an unauthenticated client can hold open.
func frontServer(f *Front) *http.Server {
	return &http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: maxHeaderBytes}
}

func warnIfExposed(listen string) {
	if h, _, err := net.SplitHostPort(listen); err == nil {
		if ip := net.ParseIP(h); h != "localhost" && (ip == nil || !ip.IsLoopback()) {
			fmt.Fprintln(os.Stderr, "warning: listening on a non-loopback address without --tls-name; agent tokens travel unencrypted to this port")
		}
	}
}

// serveUntilSignal runs the servers until SIGINT or SIGTERM.
func serveUntilSignal(servers map[*http.Server]net.Listener) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, len(servers))
	for srv, ln := range servers {
		go func() { errc <- srv.Serve(ln) }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	for srv := range servers {
		srv.Close()
	}
	return err
}

// runCore runs `serve` (everything in one process) or `keeper` (the trusted
// half only, reachable over a unix socket).
func runCore(dir, mode string, args []string) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:7979", "address to listen on (serve only)")
	pass := fs.Bool("passthrough", false, "also tunnel hosts that have no bound secret")
	private := fs.Bool("allow-private", false, "let passthrough reach loopback and private addresses (serve only)")
	sockPath := fs.String("socket", filepath.Join(dir, "keeper.sock"), "keeper socket path (keeper only)")
	sockMode := fs.String("socket-mode", "600", "keeper socket permissions, e.g. 660 to admit a front running as another user in the same group")
	timeout := fs.Duration("approval-timeout", 2*time.Minute, "how long a request waits for approval")
	tlsName := fs.String("tls-name", "", "serve TLS under this host name, signed by the kvault CA (serve only)")
	fs.IntVar(&maxConnsPerIP, "max-conns-per-ip", maxConnsPerIP, "connections one address may hold at once (serve only)")
	forward := fs.String("audit-forward", "", "https URL that receives a copy of every audit line as it is written")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	// Before anything in the directory is repaired or appended to: make
	// sure no other kvault is serving from it.
	unlockDir, err := lockInstance(dir)
	if err != nil {
		return err
	}
	defer unlockDir()
	audit, logf, err := OpenAudit(filepath.Join(dir, "audit.log"), st.auditKey)
	if err != nil {
		return err
	}
	defer logf.Close()
	if *forward != "" {
		if err := httpsOnly(*forward); err != nil {
			return err
		}
		audit.Forward = newForwarder(*forward)
	}
	approvals := NewApprovals(*timeout)
	notifyPending := func(p *Pending) {
		if p.Kind != "request" {
			fmt.Fprintf(os.Stderr, "pending [%s] %s\n", p.ID, describe(p))
			return
		}
		// %q: the path and query come from the agent and must not be able
		// to rewrite the operator's terminal.
		fmt.Fprintf(os.Stderr, "approval needed [%s]: agent %s wants %s %s path=%q query=%q target=%q body=%d bytes, using %s\n  kvault approve %s   |   kvault deny %s\n",
			p.ID, p.Agent, p.Method, p.Host, p.Path, p.Query, p.Target, p.Body, strings.Join(p.Secrets, ","), p.ID, p.ID)
	}
	core := NewCore(st, audit, approvals, *pass)
	core.OnPending = notifyPending
	defer core.Close() // revokes outstanding dynamic credentials

	adminLn, err := listenUnix(filepath.Join(dir, "admin.sock"), 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(filepath.Join(dir, "admin.sock"))
	adminListen, adminTLS := *listen, *tlsName
	if mode == "keeper" {
		adminListen, adminTLS = "", ""
	}
	servers := map[*http.Server]net.Listener{{Handler: adminAPI(core, adminListen, adminTLS)}: adminLn}

	if mode == "keeper" {
		sock := *sockPath
		mode, err := strconv.ParseUint(*sockMode, 8, 32)
		if err != nil || mode&^0o770 != 0 || mode&0o600 != 0o600 {
			return errors.New("--socket-mode must be octal, give the owner access and admit no other users: 600 or 660")
		}
		ln, err := listenUnix(sock, os.FileMode(mode))
		if err != nil {
			return err
		}
		defer os.Remove(sock)
		servers[&http.Server{Handler: keeperHandler(core), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}] = ln
		fmt.Fprintf(os.Stderr, "kvault keeper on %s\n", sock)
		return serveUntilSignal(servers)
	}
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		return err
	}
	front := NewFront(core, ca)
	front.AllowPrivate = *private
	defer front.Close()
	ln, err := listenFront(*listen, *tlsName, ca)
	if err != nil {
		return err
	}
	servers[frontServer(front)] = ln
	fmt.Fprintf(os.Stderr, "kvault listening on %s (audit log: %s)\n", *listen, logf.Name())
	return serveUntilSignal(servers)
}

func runFront(dir string, args []string) error {
	fs := flag.NewFlagSet("front", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:7979", "address to listen on")
	sock := fs.String("keeper", filepath.Join(dir, "keeper.sock"), "keeper socket")
	tlsName := fs.String("tls-name", "", "serve TLS under this host name, signed by the kvault CA")
	caDir := fs.String("ca-dir", dir, "directory holding ca.crt and ca.key; keep it apart from the keeper's data when the two run as different users")
	private := fs.Bool("allow-private", false, "let passthrough reach loopback and private addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ca, err := LoadOrCreateCA(*caDir)
	if err != nil {
		return err
	}
	front := NewFront(newKeeperClient(*sock), ca)
	front.AllowPrivate = *private
	defer front.Close()
	ln, err := listenFront(*listen, *tlsName, ca)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "kvault front on %s, keeper at %s\n", *listen, *sock)
	return serveUntilSignal(map[*http.Server]net.Listener{frontServer(front): ln})
}

func runApprovals(dir string, args []string) error {
	hc := unixClient(filepath.Join(dir, "admin.sock"))
	if args[0] == "approvals" {
		resp, err := hc.Get("http://admin/approvals")
		if err != nil {
			return errors.New("kvault is not running (no admin socket)")
		}
		defer resp.Body.Close()
		var list []Pending
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tAGENT\tMETHOD\tHOST\tPATH\tQUERY\tBODY\tSECRETS\tWAITING")
		for _, p := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%q\t%q\t%d\t%s\t%s\n", p.ID, p.Agent, p.Method, p.Host, p.Path, p.Query, p.Body,
				strings.Join(p.Secrets, ","), time.Since(p.Created).Round(time.Second))
		}
		return tw.Flush()
	}
	if len(args) < 2 {
		return errors.New("a request ID is required")
	}
	resp, err := hc.Post("http://admin/decide?action="+args[0]+"&id="+args[1], "", nil)
	if err != nil {
		return errors.New("kvault is not running (no admin socket)")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(b)))
	}
	fmt.Println(map[string]string{"approve": "approved", "deny": "denied"}[args[0]], args[1])
	return nil
}

// runEnv prints the shell exports that route an agent through kvault.
func runEnv(dir string, args []string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:7979", "address kvault serves on")
	useTLS := fs.Bool("tls", false, "kvault was started with --tls-name: reach the proxy over https")
	token := fs.String("token", os.Getenv("KVAULT_TOKEN"), "agent token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return errors.New("--token or $KVAULT_TOKEN is required")
	}
	caPath := filepath.Join(dir, caCertFile)
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("CA not found, run `kvault init` first: %w", err)
	}
	// Tools that take a single CA file need the system roots too, or every
	// host kvault merely tunnels would fail verification.
	bundle := caPath
	for _, sys := range []string{"/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		if b, err := os.ReadFile(sys); err == nil {
			bundle = filepath.Join(dir, "ca-bundle.pem")
			os.Remove(bundle) // replace, never write through whatever is there
			if err := writeNew(bundle, append(append(b, '\n'), caPEM...), 0o644); err != nil {
				return err
			}
			break
		}
	}
	scheme := "http"
	if *useTLS {
		scheme = "https"
	}
	proxy := fmt.Sprintf("%s://kvault:%s@%s", scheme, *token, *listen)
	fmt.Printf("export HTTPS_PROXY=%s\n", proxy)
	fmt.Printf("export HTTP_PROXY=%s\n", proxy)
	fmt.Printf("export SSL_CERT_FILE=%s\n", bundle)
	fmt.Printf("export REQUESTS_CA_BUNDLE=%s\n", bundle)
	fmt.Printf("export CURL_CA_BUNDLE=%s\n", bundle)
	fmt.Printf("export NODE_EXTRA_CA_CERTS=%s\n", caPath)
	return nil
}

// lockInstance takes the lock that says "a kvault is serving from this
// directory". It is held for the life of the process; a second one that
// starts by mistake stops here, before it has touched the audit log.
func lockInstance(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "serve.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another kvault is already serving from %s", dir)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// runImport moves the keys in a .env file into kvault and leaves stand-ins
// in their place. The secrets are stored first and the file rewritten
// second, so a failure half-way loses nothing.
func runImport(dir string, args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	prefix := fs.String("prefix", "", "put the new secrets under this name, e.g. myapp/")
	dry := fs.Bool("dry-run", false, "say what would be done and change nothing")
	var profiles listFlag
	fs.Var(&profiles, "profile", "rules for one of the imported services, as preset=profile; repeatable")
	path, err := nameAndFlags(fs, args)
	if err != nil {
		return errors.New("usage: kvault import FILE [--prefix NAME/] [--profile github=readonly] [--dry-run]")
	}
	prof := map[string]string{}
	for _, p := range profiles {
		name, val, ok := strings.Cut(p, "=")
		if pr := findPreset(name); !ok || pr == nil {
			return fmt.Errorf("--profile %s: want preset=profile, with a preset from `kvault presets`", p)
		} else if _, err := pr.rules(val); err != nil {
			return err
		}
		prof[name] = val
	}
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	plan, err := planImport(data, *prefix, st.HasSecret)
	if err != nil {
		return err
	}
	for _, m := range plan.moves {
		rules, _ := m.preset.rules(prof[m.preset.Name])
		what := "any request"
		if len(rules) > 0 {
			what = "profile " + prof[m.preset.Name]
		}
		fmt.Printf("%s -> secret %s (%s, %s)\n", m.key, m.name, strings.Join(m.preset.Hosts, ","), what)
		if *dry {
			continue
		}
		value := plan.lines[m.line].value
		if err := st.SetSecret(SecretSpec{Name: m.name, Value: []byte(value), Hosts: m.preset.Hosts, Header: m.preset.Header, Format: m.preset.Format, Rules: rules}); err != nil {
			return fmt.Errorf("%s: %w (nothing in %s was changed)", m.key, err, path)
		}
	}
	for _, s := range plan.skipped {
		fmt.Fprintln(os.Stderr, "left as it is: "+s)
	}
	if len(plan.moves) == 0 {
		fmt.Println("nothing to move")
		return nil
	}
	if *dry {
		return nil
	}
	if err := replaceFile(path, plan.rewritten(len(data) > 0 && data[len(data)-1] == '\n')); err != nil {
		return fmt.Errorf("the secrets are stored, but %s could not be rewritten and still holds the real values: %w", path, err)
	}
	fmt.Printf("%s now holds stand-ins for %d key(s). The real values are in kvault only.\n", path, len(plan.moves))
	fmt.Fprintln(os.Stderr, "If this file was ever committed, copied or backed up, the old values are still out there: have them changed.")
	return nil
}
