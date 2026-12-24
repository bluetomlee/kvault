package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The sandbox closes the two ways round a credential proxy: going to the
// network without it, and reading the credentials that are already on the
// machine. A command started with `kvault run --sandbox`
//
//   - can open network connections to kvault and nowhere else,
//   - cannot read the places credentials are kept (kvault's own directory,
//     ~/.aws, ~/.ssh, the keychains, browser profiles, shell history ...),
//   - can write only below the directory it was started in and in the
//     temporary directories, and not to the places that would let it run
//     something later outside the sandbox (.git/hooks, .git/config),
//   - starts with an environment from which anything named like a
//     credential has been removed.
//
// It is built on the operating system's own mechanism (sandbox-exec on
// macOS). It is a deny-list on top of what the user may do, not a virtual
// machine: it raises what an attacker needs from "run a command" to "have
// a sandbox escape", and should be read as that and no more.

type sandboxOpts struct {
	Home, Cwd  string
	KvaultDir  string
	ProxyPort  int      // the only port on this machine the command may connect to
	Ports      []int    // further local ports the command may connect to
	Listen     bool     // let the command accept connections on this machine
	Write      []string // further directories it may write below
	Hide       []string // further paths it may not read
	Show       []string // paths taken off the hidden list
	Keychain   bool     // leave the keychain reachable
	TempDir    string   // kvault's own temporary directory for this run
	ReadOnlyWD bool     // the working directory may be read but not written
}

// hiddenByDefault are the places under a home directory where credentials
// live. Relative to the home directory.
var hiddenByDefault = []string{
	".aws", ".ssh", ".gnupg", ".kube", ".docker", ".azure", ".oci",
	".config/gcloud", ".config/gh", ".config/hub", ".config/op", ".config/doctl", ".config/stripe",
	".config/configstore", ".config/rclone", ".config/heroku", ".config/flyctl", ".fly",
	".netrc", ".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", ".git-credentials", ".gem/credentials",
	".cargo/credentials", ".cargo/credentials.toml", ".terraform.d", ".terraformrc", ".vault-token",
	".pgpass", ".my.cnf", ".boto", ".s3cfg", ".databrickscfg", ".snowsql",
	".bash_history", ".zsh_history", ".zsh_sessions", ".python_history", ".node_repl_history",
	".psql_history", ".mysql_history", ".rediscli_history", ".local/share/fish/fish_history",
	".password-store", ".1password", ".op",
	"Library/Keychains", "Library/Cookies", "Library/Safari", "Library/Mail", "Library/Messages",
	"Library/Application Support/Google/Chrome", "Library/Application Support/Chromium",
	"Library/Application Support/BraveSoftware", "Library/Application Support/Microsoft Edge",
	"Library/Application Support/Firefox", "Library/Application Support/Arc",
	"Library/Application Support/1Password", "Library/Group Containers",
	"Library/Application Support/com.apple.TCC",
	".mozilla", ".config/google-chrome", ".config/chromium", ".local/share/keyrings",
}

// sbQuote renders a path as a string literal of the profile language.
func sbQuote(s string) (string, error) {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", fmt.Errorf("path %q contains control characters", s)
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

// realPath resolves symbolic links as far as the path exists: the sandbox
// compares real paths, and /tmp, /var and /etc are links on macOS.
func realPath(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for cur := p; ; {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func absUnder(base, p string) string {
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, p[2:])
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	return realPath(p)
}

// hiddenPaths is the final list of paths the command may not read.
func (o sandboxOpts) hiddenPaths() []string {
	shown := map[string]bool{}
	for _, p := range o.Show {
		shown[absUnder(o.Cwd, p)] = true
	}
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p = realPath(p); !shown[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, rel := range hiddenByDefault {
		if rel == "Library/Keychains" && o.Keychain {
			continue
		}
		add(filepath.Join(o.Home, rel))
	}
	add(o.KvaultDir)
	for _, p := range o.Hide {
		add(absUnder(o.Cwd, p))
	}
	sort.Strings(out)
	return out
}

// sandboxProfile writes the sandbox-exec profile. Later rules win, so the
// order is: everything allowed, the network closed and one port reopened,
// writing closed and a few places reopened, and last the paths that stay
// closed whatever came before.
func sandboxProfile(o sandboxOpts) (string, error) {
	var b strings.Builder
	q := func(p string) (string, error) { return sbQuote(realPath(p)) }
	b.WriteString("(version 1)\n(allow default)\n")

	b.WriteString("(deny network*)\n")
	ports := append([]int{o.ProxyPort}, o.Ports...)
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			return "", fmt.Errorf("invalid port %d", p)
		}
		fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", p)
	}
	if o.Listen {
		b.WriteString("(allow network-bind (local ip \"localhost:*\"))\n(allow network-inbound (local ip \"localhost:*\"))\n")
	}

	// Ways to have something else, outside the sandbox, act for the command.
	b.WriteString("(deny appleevent-send)\n(deny lsopen)\n(deny job-creation)\n")
	// Other processes' command lines and environments.
	b.WriteString("(deny sysctl-read (sysctl-name \"kern.procargs2\") (sysctl-name \"kern.procargs\"))\n")
	services := []string{"com.apple.pasteboard.1"}
	if !o.Keychain {
		services = append(services, "com.apple.SecurityServer", "com.apple.securityd.xpc", "com.apple.security.agent", "com.apple.secd", "com.apple.security.keychain-circle-notification", "com.apple.ctkd.token-client")
	}
	b.WriteString("(deny mach-lookup")
	for _, s := range services {
		fmt.Fprintf(&b, " (global-name %q)", s)
	}
	b.WriteString(")\n")

	b.WriteString("(deny file-write* (subpath \"/\"))\n")
	writable := []string{"/private/tmp", "/private/var/tmp", "/private/var/folders", "/dev"}
	if !o.ReadOnlyWD {
		writable = append(writable, o.Cwd)
	}
	if o.TempDir != "" {
		writable = append(writable, o.TempDir)
	}
	for _, rel := range []string{"Library/Caches", ".cache", ".npm/_cacache", ".npm/_logs"} {
		writable = append(writable, filepath.Join(o.Home, rel))
	}
	for _, p := range o.Write {
		writable = append(writable, absUnder(o.Cwd, p))
	}
	b.WriteString("(allow file-write*")
	for _, p := range writable {
		s, err := q(p)
		if err != nil {
			return "", err
		}
		b.WriteString(" (subpath " + s + ")")
	}
	b.WriteString(")\n")
	// What git, and so the person, would later run outside the sandbox.
	b.WriteString("(deny file-write* (regex #\"/\\.git/hooks(/|$)\") (regex #\"/\\.git/config$\") (regex #\"/\\.gitmodules$\"))\n")

	hidden := o.hiddenPaths()
	if len(hidden) > 0 {
		b.WriteString("(deny file-read* file-write*")
		for _, p := range hidden {
			s, err := sbQuote(p)
			if err != nil {
				return "", err
			}
			b.WriteString(" (subpath " + s + ")")
		}
		b.WriteString(")\n")
	}
	return b.String(), nil
}

// sandboxArgv wraps a command so that it runs under the profile.
func sandboxArgv(o sandboxOpts, argv []string) ([]string, error) {
	if runtime.GOOS != "darwin" {
		return nil, fmt.Errorf("--sandbox is implemented for macOS only; on %s run the command in a container or VM whose only way out is kvault", runtime.GOOS)
	}
	bin, err := sysBin("sandbox-exec")
	if err != nil {
		return nil, err
	}
	prof, err := sandboxProfile(o)
	if err != nil {
		return nil, err
	}
	return append([]string{bin, "-p", prof}, argv...), nil
}

// credentialName matches the names of environment variables that hold
// credentials.
var credentialName = regexp.MustCompile(`(?i)(key|token|secret|passw(or)?d|credential|auth|cookie|session|private|dsn|database_url|connection_string|_url$|_uri$)`)

// harmlessEnv are variables the pattern above would catch and that carry
// nothing worth taking.
var harmlessEnv = map[string]bool{
	"XDG_SESSION_TYPE": true, "XDG_SESSION_CLASS": true, "XDG_SESSION_ID": true, "TERM_SESSION_ID": true,
	"DESKTOP_SESSION": true, "KEYTIMEOUT": true, "GPG_TTY": true, "ITERM_SESSION_ID": true,
	"TERM_PROGRAM": true, "COLORTERM": true, "__CFBundleIdentifier": true,
}

// scrubEnv removes what looks like a credential from an environment. It
// returns what is left and the names it took out. A value that carries
// user:password@ in a URL goes whatever the variable is called.
func scrubEnv(env []string, keep map[string]bool) (out, removed []string) {
	for _, kv := range env {
		name, val, _ := strings.Cut(kv, "=")
		switch {
		case keep[name] || harmlessEnv[name]:
		case name == "SSH_AUTH_SOCK", strings.HasPrefix(name, "KVAULT_"), strings.Contains(strings.ToLower(name), "proxy"),
			credentialName.MatchString(name) && val != "", urlWithPassword.MatchString(val), scanText(val) != "":
			removed = append(removed, name)
			continue
		}
		out = append(out, kv)
	}
	sort.Strings(removed)
	return out, removed
}

var urlWithPassword = regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)

// relay accepts plain connections on this machine and carries each one to
// target. With a TLS configuration it speaks TLS to the target: the
// command inside the sandbox then talks to a port on this machine only,
// and kvault itself can be anywhere.
type relay_ struct {
	ln   net.Listener
	Port int
}

func startRelay(target string, tc *tls.Config) (*relay_, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &relay_{ln: ln, Port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var up net.Conn
				var err error
				d := &net.Dialer{Timeout: 15 * time.Second}
				if tc != nil {
					up, err = tls.DialWithDialer(d, "tcp", target, tc)
				} else {
					up, err = d.Dial("tcp", target)
				}
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { io.Copy(up, c); done <- struct{}{} }()
				go func() { io.Copy(c, up); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return r, nil
}

func (r *relay_) Close() { r.ln.Close() }

func portOf(hostport string) (int, error) {
	_, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return 0, errors.New("invalid port in " + hostport)
	}
	return n, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
