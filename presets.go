package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
)

// A preset is what kvault needs to know about a well-known service so that
// nobody has to look it up: where its key may be sent, in which header, and
// a few ready-made sets of rules.
type preset struct {
	Name     string
	About    string
	Hosts    []string
	Header   string
	Format   string
	Query    string
	Env      []string // environment variables that customarily hold the key
	Fake     string   // what to leave in their place: shaped like a key, worth nothing
	Profiles map[string][]string
	Capture  bool // the service issues credentials through its own API
}

var readOnly = []string{"GET,HEAD,OPTIONS * allow", "* * deny"}

var presets = []preset{
	{Name: "anthropic", About: "Anthropic API", Hosts: []string{"api.anthropic.com"}, Header: "x-api-key", Format: "{}",
		Env: []string{"ANTHROPIC_API_KEY"}, Fake: "sk-ant-kvault-placeholder",
		Profiles: map[string][]string{
			"inference": {"POST /v1/messages allow", "POST /v1/messages/* allow", "GET /v1/models allow", "GET /v1/models/* allow", "* * deny"},
		}},
	{Name: "openai", About: "OpenAI API", Hosts: []string{"api.openai.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"OPENAI_API_KEY"}, Fake: "sk-kvault-placeholder",
		Profiles: map[string][]string{
			"inference": {"POST /v1/chat/completions allow", "POST /v1/responses allow", "POST /v1/embeddings allow", "GET /v1/models allow", "GET /v1/models/* allow", "* * deny"},
		}},
	{Name: "openrouter", About: "OpenRouter", Hosts: []string{"openrouter.ai"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"OPENROUTER_API_KEY"}, Fake: "sk-or-kvault-placeholder"},
	{Name: "gemini", About: "Google Gemini API", Hosts: []string{"generativelanguage.googleapis.com"}, Header: "x-goog-api-key", Format: "{}",
		Env: []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}, Fake: "AIza-kvault-placeholder"},
	{Name: "groq", About: "Groq", Hosts: []string{"api.groq.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"GROQ_API_KEY"}, Fake: "gsk_kvault_placeholder"},
	{Name: "mistral", About: "Mistral", Hosts: []string{"api.mistral.ai"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"MISTRAL_API_KEY"}, Fake: "kvault-placeholder"},
	{Name: "deepseek", About: "DeepSeek", Hosts: []string{"api.deepseek.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"DEEPSEEK_API_KEY"}, Fake: "sk-kvault-placeholder"},
	{Name: "huggingface", About: "Hugging Face", Hosts: []string{"huggingface.co", "api-inference.huggingface.co"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"HF_TOKEN", "HUGGING_FACE_HUB_TOKEN", "HUGGINGFACEHUB_API_TOKEN"}, Fake: "hf_kvault_placeholder",
		Profiles: map[string][]string{"readonly": readOnly}},
	{Name: "github", About: "GitHub API (not git over HTTPS)", Hosts: []string{"api.github.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT"}, Fake: "ghp_kvault_placeholder", Capture: true,
		Profiles: map[string][]string{
			"readonly": readOnly,
			// Reading, and the everyday writing of issues, pull requests and
			// branches. Deleting anything, and everything under an
			// account's or a repository's settings, waits for a person.
			"safe-write": {
				"GET,HEAD,OPTIONS * allow",
				"DELETE * approve",
				"* /repos/*/*/hooks* approve", "* /repos/*/*/keys* approve", "* /repos/*/*/actions/secrets* approve",
				"* /repos/*/*/collaborators* approve", "* /repos/*/*/branches/*/protection* approve",
				"* /user/keys* approve", "* /user/gpg_keys* approve", "* /orgs/* approve", "* /admin/* deny",
				"POST,PATCH,PUT /repos/* allow", "POST /graphql approve", "* * deny",
			},
		}},
	{Name: "gitlab", About: "GitLab.com API", Hosts: []string{"gitlab.com"}, Header: "PRIVATE-TOKEN", Format: "{}",
		Env: []string{"GITLAB_TOKEN", "GITLAB_PRIVATE_TOKEN"}, Fake: "glpat-kvault-placeholder", Capture: true,
		Profiles: map[string][]string{"readonly": readOnly}},
	{Name: "stripe", About: "Stripe API", Hosts: []string{"api.stripe.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"STRIPE_SECRET_KEY", "STRIPE_API_KEY"}, Fake: "sk_test_kvault_placeholder",
		Profiles: map[string][]string{
			"readonly": readOnly,
			// Money leaves only with a person's say-so.
			"no-payouts": {"GET,HEAD * allow", "* /v1/payouts* approve", "* /v1/transfers* approve", "* /v1/refunds* approve", "DELETE * approve", "POST * allow", "* * deny"},
		}},
	{Name: "slack", About: "Slack Web API", Hosts: []string{"slack.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"SLACK_BOT_TOKEN", "SLACK_TOKEN"}, Fake: "xoxb-kvault-placeholder",
		Profiles: map[string][]string{
			"post-only": {"POST /api/chat.postMessage allow", "POST /api/auth.test allow", "GET,POST /api/conversations.list allow", "* * deny"},
		}},
	{Name: "notion", About: "Notion API", Hosts: []string{"api.notion.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"NOTION_TOKEN", "NOTION_API_KEY"}, Fake: "ntn_kvault_placeholder",
		Profiles: map[string][]string{"readonly": {"GET,HEAD * allow", "POST /v1/search allow", "POST /v1/databases/*/query allow", "* * deny"}}},
	{Name: "linear", About: "Linear API", Hosts: []string{"api.linear.app"}, Header: "Authorization", Format: "{}",
		Env: []string{"LINEAR_API_KEY"}, Fake: "lin_api_kvault_placeholder"},
	{Name: "sendgrid", About: "SendGrid", Hosts: []string{"api.sendgrid.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"SENDGRID_API_KEY"}, Fake: "SG.kvault-placeholder"},
	{Name: "cloudflare", About: "Cloudflare API", Hosts: []string{"api.cloudflare.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"}, Fake: "kvault-placeholder",
		Profiles: map[string][]string{"readonly": readOnly}},
	{Name: "datadog", About: "Datadog API key", Hosts: []string{"api.datadoghq.com"}, Header: "DD-API-KEY", Format: "{}",
		Env: []string{"DD_API_KEY", "DATADOG_API_KEY"}, Fake: "kvault-placeholder"},
	{Name: "npm", About: "npm registry", Hosts: []string{"registry.npmjs.org"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"NPM_TOKEN", "NODE_AUTH_TOKEN"}, Fake: "npm_kvault_placeholder",
		Profiles: map[string][]string{"readonly": readOnly}},
	{Name: "tavily", About: "Tavily search", Hosts: []string{"api.tavily.com"}, Header: "Authorization", Format: "Bearer {}",
		Env: []string{"TAVILY_API_KEY"}, Fake: "tvly-kvault-placeholder"},
	{Name: "brave", About: "Brave Search API", Hosts: []string{"api.search.brave.com"}, Header: "X-Subscription-Token", Format: "{}",
		Env: []string{"BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"}, Fake: "kvault-placeholder"},
}

func findPreset(name string) *preset {
	for i := range presets {
		if presets[i].Name == name {
			return &presets[i]
		}
	}
	return nil
}

func presetForEnv(key string) *preset {
	for i := range presets {
		for _, k := range presets[i].Env {
			if k == key {
				return &presets[i]
			}
		}
	}
	return nil
}

func (p *preset) profileNames() []string {
	var out []string
	for name := range p.Profiles {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// rules returns the rules of a profile, parsed.
func (p *preset) rules(profile string) ([]Rule, error) {
	if profile == "" {
		return nil, nil
	}
	lines, ok := p.Profiles[profile]
	if !ok {
		have := strings.Join(p.profileNames(), ", ")
		if have == "" {
			have = "none"
		}
		return nil, fmt.Errorf("preset %s has no profile %q (it has: %s)", p.Name, profile, have)
	}
	var out []Rule
	for _, l := range lines {
		r, err := parseRule(l)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func runPresets(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PRESET\tSERVICE\tHOSTS\tSENT AS\tPROFILES")
	for _, p := range presets {
		as := p.Header + ": " + strings.Replace(p.Format, "{}", "***", 1)
		prof := strings.Join(p.profileNames(), ", ")
		if prof == "" {
			prof = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.About, strings.Join(p.Hosts, ","), as, prof)
	}
	tw.Flush()
	fmt.Fprintln(w, "\nkvault secret set NAME --preset PRESET [--profile PROFILE]      (the key on standard input)")
	fmt.Fprintln(w, "AWS keys sign requests and are bound to one service: kvault secret set NAME --kind sigv4 --host HOST")
	return nil
}

// ---- moving the keys out of a .env file ----

type envLine struct {
	raw           string // the line as it stood
	key, value    string
	prefix, quote string // "export " and the quote character, if any
	tail          string // a trailing comment
	assign        bool
	odd           bool // quoted in a way kvault will not guess at
}

// parseEnvLine reads one line of a .env file: KEY=value, optionally
// exported, optionally quoted, optionally followed by a comment.
func parseEnvLine(raw string) envLine {
	l := envLine{raw: raw}
	s := strings.TrimLeft(raw, " \t")
	lead := raw[:len(raw)-len(s)]
	if strings.HasPrefix(s, "#") || s == "" {
		return l
	}
	if rest, ok := strings.CutPrefix(s, "export "); ok {
		l.prefix = lead + "export "
		s = strings.TrimLeft(rest, " \t")
	} else {
		l.prefix = lead
	}
	key, val, ok := strings.Cut(s, "=")
	key = strings.TrimSpace(key)
	if !ok || key == "" || strings.ContainsAny(key, " \t\"'") {
		return l
	}
	val = strings.TrimLeft(val, " \t")
	if len(val) > 0 && (val[0] == '"' || val[0] == '\'') {
		l.key = key
		end := strings.IndexByte(val[1:], val[0])
		if end < 0 {
			l.odd = true // an unterminated quote: leave the line alone
			return l
		}
		l.quote, l.value, l.tail = val[:1], val[1:1+end], val[2+end:]
		// An escaped quote, or anything but a comment after the closing
		// one, means the value is not what was just cut out.
		if rest := strings.TrimSpace(l.tail); strings.Contains(l.value, "\\") || (rest != "" && !strings.HasPrefix(rest, "#")) {
			l.odd = true
			return l
		}
		l.assign = true
		return l
	}
	if i := strings.Index(val, " #"); i >= 0 {
		l.value = strings.TrimRight(val[:i], " \t")
		l.tail = val[len(l.value):]
	} else {
		l.value = strings.TrimRight(val, " \t\r")
		l.tail = val[len(l.value):]
	}
	l.key, l.assign = key, true
	return l
}

func (l envLine) with(value string) string {
	return l.prefix + l.key + "=" + l.quote + value + l.quote + l.tail
}

type importPlan struct {
	lines   []envLine
	moves   []importMove
	skipped []string // "KEY: why"
}

type importMove struct {
	line   int
	key    string
	preset *preset
	name   string
}

// planImport decides what in a .env file can be moved into kvault: the
// variables that belong to a service kvault knows. Everything else is left
// as it is and, when it looks like a credential, named so that a person
// can deal with it.
func planImport(data []byte, namePrefix string, exists func(string) bool) (*importPlan, error) {
	plan := &importPlan{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	taken := map[string]bool{}
	for sc.Scan() {
		l := parseEnvLine(sc.Text())
		plan.lines = append(plan.lines, l)
		if l.odd && presetForEnv(l.key) != nil {
			plan.skipped = append(plan.skipped, l.key+": its quoting is not something kvault will guess at; store it with `kvault secret set`")
		}
		if !l.assign || l.value == "" {
			continue
		}
		i := len(plan.lines) - 1
		p := presetForEnv(l.key)
		switch {
		case strings.Contains(l.value, "kvault-placeholder") || strings.Contains(l.value, "kvault_placeholder"):
			// Already moved.
		case p == nil && (strings.HasPrefix(l.key, "AWS_SECRET") || l.key == "AWS_ACCESS_KEY_ID" || l.key == "AWS_SESSION_TOKEN"):
			plan.skipped = append(plan.skipped, l.key+": AWS keys sign requests for one service; store them with `kvault secret set NAME --kind sigv4 --host HOST`")
		case p == nil:
			if credentialName.MatchString(l.key) || scanText(l.value) != "" {
				plan.skipped = append(plan.skipped, l.key+": not a service kvault has a preset for; store it with `kvault secret set NAME --host HOST --header HEADER`")
			}
		case len(l.value) < 8:
			plan.skipped = append(plan.skipped, l.key+": too short to be a key")
		case strings.ContainsAny(l.value, "$`"):
			plan.skipped = append(plan.skipped, l.key+": its value refers to another variable")
		default:
			name := namePrefix + p.Name
			if taken[name] {
				plan.skipped = append(plan.skipped, l.key+": "+name+" is already being imported from another variable in this file")
				continue
			}
			if exists(name) {
				plan.skipped = append(plan.skipped, l.key+": a secret named "+name+" already exists (use --prefix to import under another name, or remove it first)")
				continue
			}
			if !secretNameRe.MatchString(name) {
				return nil, fmt.Errorf("invalid secret name %q", name)
			}
			taken[name] = true
			plan.moves = append(plan.moves, importMove{line: i, key: l.key, preset: p, name: name})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return plan, nil
}

// rewritten is the file with every moved value replaced by its stand-in.
func (p *importPlan) rewritten(trailingNewline bool) []byte {
	moved := map[int]*preset{}
	for _, m := range p.moves {
		moved[m.line] = m.preset
	}
	var b bytes.Buffer
	for i, l := range p.lines {
		if pr := moved[i]; pr != nil {
			b.WriteString(l.with(pr.Fake))
		} else {
			b.WriteString(l.raw)
		}
		if i < len(p.lines)-1 || trailingNewline {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// replaceFile swaps a file's contents in one step, keeping its mode.
func replaceFile(path string, data []byte) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New(path + " is not a regular file")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".kvault-import-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if err := f.Chmod(fi.Mode().Perm()); werr == nil {
		werr = err
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
	}
	return werr
}
