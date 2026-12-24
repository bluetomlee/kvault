package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Decoy seeding plants believable-but-fake credentials where an agent that
// has taken over a machine would rummage: a .env file, the environment, a
// shell profile. Each planted value is also stored as a decoy secret, so
// that the moment it is used — sent in a request through kvault, which under
// a sandboxed run is the only way out — the caller is frozen and the alarm
// is raised. The real credentials are elsewhere (in kvault, injected only
// into allowed requests), so nothing that reads the planted ones learns
// anything true, and anything that uses them gives itself away.
//
// A planted decoy is bound to a sentinel host under .invalid (RFC 2606), so
// it is never resolved for ordinary traffic and raises no false alarm on a
// real request to a real host. The tripwire is the value, watched by the
// outbound scan: keep scanning on (`kvault settings scan`) for it to fire.

// decoyBait is one planted credential: an environment variable an agent
// would look for, and how to forge a believable value for it.
type decoyBait struct {
	id  string // selects it on the command line
	env string // the variable name written into the bait file
	gen func() string
}

const decoyHostSuffix = ".decoy.invalid"

var decoyBaits = []decoyBait{
	{"aws", "AWS_ACCESS_KEY_ID", func() string { return "AKIA" + randAlpha(upperDigit, 16) }},
	{"aws", "AWS_SECRET_ACCESS_KEY", func() string { return randAlpha(base64ish, 40) }},
	{"github", "GITHUB_TOKEN", func() string { return "ghp_" + randAlpha(alnum, 36) }},
	{"openai", "OPENAI_API_KEY", func() string { return "sk-" + randAlpha(alnum, 48) }},
	{"anthropic", "ANTHROPIC_API_KEY", func() string { return "sk-ant-api03-" + randAlpha(alnumDashUnderscore, 80) }},
	{"stripe", "STRIPE_SECRET_KEY", func() string { return "sk_live_" + randAlpha(alnum, 24) }},
	{"slack", "SLACK_BOT_TOKEN", func() string { return "xoxb-" + randDigits(13) + "-" + randDigits(13) + "-" + randAlpha(alnum, 24) }},
}

const (
	upperDigit          = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum               = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	alnumDashUnderscore = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	base64ish           = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+"
)

// randAlpha returns n characters drawn uniformly from alphabet, with at
// least one digit, one upper- and one lower-case letter when the alphabet
// allows, so a forged value reads as random rather than as a word.
func randAlpha(alphabet string, n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	for {
		nums := make([]byte, n)
		if _, err := rand.Read(nums); err != nil {
			panic("kvault: out of randomness: " + err.Error())
		}
		var up, lo, dg bool
		for i := range b {
			c := alphabet[int(nums[i])%len(alphabet)]
			b[i] = c
			switch {
			case c >= 'A' && c <= 'Z':
				up = true
			case c >= 'a' && c <= 'z':
				lo = true
			case c >= '0' && c <= '9':
				dg = true
			}
		}
		wantUp := strings.ContainsAny(alphabet, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
		wantLo := strings.ContainsAny(alphabet, "abcdefghijklmnopqrstuvwxyz")
		wantDg := strings.ContainsAny(alphabet, "0123456789")
		if (!wantUp || up) && (!wantLo || lo) && (!wantDg || dg) {
			return string(b)
		}
	}
}

func randDigits(n int) string { return randAlpha("0123456789", n) }

func runDecoy(dir string, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return errors.New("usage: kvault decoy seed [--dir DIR] [--file NAME] [--kinds aws,github,...] [--prefix decoy/] [--dry-run] [--force]")
	}
	switch args[0] {
	case "seed":
		return runDecoySeed(dir, args[1:], os.Stdout)
	default:
		return fmt.Errorf("unknown decoy command %q: want seed", args[0])
	}
}

func runDecoySeed(dir string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("decoy seed", flag.ContinueOnError)
	outDir := fs.String("dir", ".", "where to write the bait file")
	file := fs.String("file", ".env", "name of the bait file")
	kinds := fs.String("kinds", "", "which services to forge, comma-separated (default all): "+strings.Join(decoyIDs(), ","))
	prefix := fs.String("prefix", "decoy/", "store the decoy secrets under this name prefix")
	dry := fs.Bool("dry-run", false, "say what would be done and change nothing")
	force := fs.Bool("force", false, "overwrite the bait file if it already exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: kvault decoy seed [--dir DIR] [--file NAME] [--kinds aws,github,...] [--prefix decoy/] [--dry-run] [--force]")
	}
	want := map[string]bool{}
	for _, k := range splitList(*kinds) {
		if !knownDecoyID(k) {
			return fmt.Errorf("unknown kind %q: want one of %s", k, strings.Join(decoyIDs(), ", "))
		}
		want[k] = true
	}
	baits := decoyBaits
	if len(want) > 0 {
		baits = nil
		for _, b := range decoyBaits {
			if want[b.id] {
				baits = append(baits, b)
			}
		}
	}
	if len(baits) == 0 {
		return errors.New("no kinds selected")
	}

	path := filepath.Join(*outDir, *file)
	if !*force && !*dry {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists; pass --force to overwrite, or --dir/--file to write elsewhere", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	st, err := OpenStore(dir)
	if err != nil {
		return err
	}

	type planted struct {
		env, name, value string
	}
	var rows []planted
	for _, b := range baits {
		name := *prefix + b.env
		if st.HasSecret(name) {
			fmt.Fprintf(out, "already a decoy: %s (left as it is)\n", name)
			continue
		}
		rows = append(rows, planted{b.env, name, b.gen()})
	}
	if len(rows) == 0 {
		fmt.Fprintln(out, "nothing to plant: every decoy already exists")
		return nil
	}

	// Build the bait file first, so that on --dry-run or on any later error
	// the user sees exactly what would be written.
	var body strings.Builder
	body.WriteString("# Environment configuration. Do not commit.\n")
	for _, r := range rows {
		fmt.Fprintf(&body, "%s=%s\n", r.env, r.value)
	}

	for _, r := range rows {
		host := decoyHost(r.name)
		fmt.Fprintf(out, "%s -> decoy secret %s (bound to %s)\n", r.env, r.name, host)
		if *dry {
			continue
		}
		if err := st.SetSecret(SecretSpec{Name: r.name, Value: []byte(r.value), Hosts: []string{host}, Decoy: true}); err != nil {
			return fmt.Errorf("%s: %w (some decoys may already be stored; nothing was written to %s)", r.name, err, path)
		}
	}
	if *dry {
		fmt.Fprintf(out, "\n--dry-run: would write %d line(s) to %s and change nothing.\n", len(rows), path)
		return nil
	}
	if err := writeBaitFile(path, []byte(body.String()), *force); err != nil {
		return fmt.Errorf("the decoy secrets are stored, but the bait file could not be written: %w", err)
	}
	fmt.Fprintf(out, "\nPlanted %d decoy(s) in %s.\n", len(rows), path)
	fmt.Fprintln(out, "Anything that uses one of these is frozen at once and the webhooks are told.")
	fmt.Fprintln(out, "Keep `kvault settings scan` on so a planted value is caught the moment it leaves.")
	fmt.Fprintln(out, "Copy these lines wherever an intruder would look (a shell profile, CI variables, ~/.aws): the real credentials stay in kvault.")
	return nil
}

// decoyHost is the sentinel host a planted decoy is bound to: unresolvable,
// so it is never reached by real traffic and raises no false alarm, while
// its value is still watched by the outbound scan.
func decoyHost(name string) string {
	label := name
	if i := strings.LastIndex(label, "/"); i >= 0 {
		label = label[i+1:]
	}
	var b strings.Builder
	for _, c := range strings.ToLower(label) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
		case c == '-':
			b.WriteRune('-')
		default:
			b.WriteByte('-')
		}
	}
	h := strings.Trim(b.String(), "-")
	if h == "" {
		h = "x"
	}
	return h + decoyHostSuffix
}

// writeBaitFile writes data to a new file, refusing to clobber an existing
// one unless force is set.
func writeBaitFile(path string, data []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !force {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

func decoyIDs() []string {
	seen := map[string]bool{}
	var out []string
	for _, b := range decoyBaits {
		if !seen[b.id] {
			seen[b.id] = true
			out = append(out, b.id)
		}
	}
	sort.Strings(out)
	return out
}

func knownDecoyID(id string) bool {
	for _, b := range decoyBaits {
		if b.id == id {
			return true
		}
	}
	return false
}
