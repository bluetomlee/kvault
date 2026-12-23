package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Rule limits how a secret may be used. Rules are checked in order and the
// first match decides. A secret with rules denies anything that matches none.
type Rule struct {
	Methods []string `json:"methods"`
	Path    string   `json:"path"`
	Action  string   `json:"action"` // allow | approve | approve2 | deny
	// Where narrows the rule by request parameters (query string, form
	// body, or top-level JSON fields). All conditions must hold.
	Where []Cond `json:"where,omitempty"`
}

// Cond is one parameter condition: symbol in BTCUSDT,ETHUSDT / quantity <= 0.5.
type Cond struct {
	Param  string   `json:"param"`
	Op     string   `json:"op"` // in, =, !=, <, <=, >, >=, any
	Values []string `json:"values"`
}

var condRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s*(<=|>=|!=|=|<|>|\s+in\s+)\s*(.+)$`)

var anyRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s+any$`)

// paramNameRe is the only shape of parameter name rules will reason about.
// "quantity[]", "quantity " and the like are refused rather than guessed at.
var paramNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func parseCond(s string) (Cond, error) {
	if m := anyRe.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
		return Cond{Param: m[1], Op: "any"}, nil
	}
	m := condRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Cond{}, fmt.Errorf("condition %q: want 'param in a,b' or 'param <= 1.5'", s)
	}
	c := Cond{Param: m[1], Op: strings.TrimSpace(m[2])}
	if c.Op == "in" {
		for _, v := range strings.Split(m[3], ",") {
			if v = strings.TrimSpace(v); v != "" {
				c.Values = append(c.Values, v)
			}
		}
	} else {
		c.Values = []string{strings.TrimSpace(m[3])}
	}
	if len(c.Values) == 0 {
		return Cond{}, fmt.Errorf("condition %q has no value", s)
	}
	if c.Op != "in" && c.Op != "=" && c.Op != "!=" {
		if _, ok := new(big.Rat).SetString(c.Values[0]); !ok {
			return Cond{}, fmt.Errorf("condition %q compares with something that is not a number", s)
		}
	}
	return c, nil
}

func (c Cond) String() string {
	if c.Op == "any" {
		return c.Param + " any"
	}
	if c.Op == "in" {
		return c.Param + " in " + strings.Join(c.Values, ",")
	}
	return c.Param + " " + c.Op + " " + c.Values[0]
}

// holds evaluates the condition. A parameter that is absent, or present
// more than once, never satisfies it: the upstream might read a repeated
// parameter differently than kvault does.
func (c Cond) holds(params map[string][]string) bool {
	vals := params[c.Param]
	if c.Op == "any" { // may be present with any single value, or absent
		return len(vals) <= 1
	}
	if len(vals) != 1 {
		return false
	}
	v := vals[0]
	switch c.Op {
	case "in":
		for _, want := range c.Values {
			if v == want {
				return true
			}
		}
		return false
	case "=":
		return v == c.Values[0]
	case "!=":
		return v != c.Values[0]
	}
	// Exact decimal comparison; no exponents, signs or other spellings a
	// second parser might disagree about.
	if !plainNumber.MatchString(v) {
		return false
	}
	a, ok1 := new(big.Rat).SetString(v)
	b, ok2 := new(big.Rat).SetString(c.Values[0])
	if !ok1 || !ok2 {
		return false
	}
	cmp := a.Cmp(b)
	switch c.Op {
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	}
	return false
}

var plainNumber = regexp.MustCompile(`^[0-9]{1,30}(\.[0-9]{1,30})?$`)

// parseRule reads "GET,POST /v1/* allow", optionally followed by
// "where symbol in BTCUSDT,ETHUSDT and quantity <= 0.5".
func parseRule(s string) (Rule, error) {
	head, where, hasWhere := strings.Cut(s, " where ")
	f := strings.Fields(head)
	if len(f) != 3 {
		return Rule{}, fmt.Errorf("rule %q: want 'METHODS PATH ACTION [where ...]'", s)
	}
	r := Rule{Path: f[1], Action: strings.ToLower(f[2])}
	if hasWhere {
		for _, part := range strings.Split(where, " and ") {
			c, err := parseCond(part)
			if err != nil {
				return Rule{}, err
			}
			r.Where = append(r.Where, c)
		}
	}
	for _, m := range strings.Split(f[0], ",") {
		if m = strings.ToUpper(strings.TrimSpace(m)); m != "" {
			r.Methods = append(r.Methods, m)
		}
	}
	if len(r.Methods) == 0 {
		return Rule{}, fmt.Errorf("rule %q: no method", s)
	}
	if r.Path != "*" && !strings.HasPrefix(r.Path, "/") {
		return Rule{}, fmt.Errorf("rule %q: path must start with / or be *", s)
	}
	switch r.Action {
	case "allow", "approve", "approve2", "deny":
	default:
		return Rule{}, fmt.Errorf("rule %q: action must be allow, approve, approve2 (two people) or deny", s)
	}
	return r, nil
}

func (r Rule) String() string {
	s := strings.Join(r.Methods, ",") + " " + r.Path + " " + r.Action
	for i, c := range r.Where {
		if i == 0 {
			s += " where " + c.String()
		} else {
			s += " and " + c.String()
		}
	}
	return s
}

func (r Rule) matches(method, path string, params map[string][]string) bool {
	ok := false
	for _, m := range r.Methods {
		if m == "*" || m == method {
			ok = true
		}
	}
	if !ok || !wildcard(r.Path, path) {
		return false
	}
	if len(r.Where) == 0 {
		return true
	}
	// A rule with conditions describes the whole request, not just the
	// parameters it happens to mention. One it does not name is one nobody
	// thought about (a second way to say the size, say), so its presence
	// means this rule does not apply. `name any` admits a parameter whose
	// value does not matter.
	named := map[string]bool{}
	for _, c := range r.Where {
		named[c.Param] = true
		if !c.holds(params) {
			return false
		}
	}
	for name := range params {
		if !named[name] {
			return false
		}
	}
	return true
}

// evalRules returns the action for one request. No rules means allow; a
// request that matches none of a secret's rules is denied.
func evalRules(rules []Rule, method, path string, params map[string][]string) string {
	if len(rules) == 0 {
		return "allow"
	}
	for _, r := range rules {
		if r.matches(method, path, params) {
			return r.Action
		}
	}
	return "deny"
}

// usesParams reports whether any rule looks at request parameters.
func usesParams(rules []Rule) bool {
	for _, r := range rules {
		if len(r.Where) > 0 {
			return true
		}
	}
	return false
}

// requestParams collects the parameters rules can test: the query string,
// a form body, or the top-level scalar fields of a JSON body. ok is false
// when the body claims a type it does not parse as, or names a parameter
// both in the query and in the body.
func requestParams(rawQuery, contentType string, body []byte) (map[string][]string, bool) {
	out := map[string][]string{}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, false
	}
	for k, v := range q {
		if !paramNameRe.MatchString(k) {
			return nil, false
		}
		out[k] = v
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch {
	case len(body) == 0:
	case ct == "application/x-www-form-urlencoded":
		f, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, false
		}
		for k, v := range f {
			if !paramNameRe.MatchString(k) {
				return nil, false
			}
			out[k] = append(out[k], v...)
		}
	case ct == "application/json":
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var obj map[string]any
		if dec.Decode(&obj) != nil {
			return nil, false
		}
		// Nothing at all may follow the object: More() is false before a
		// stray "}" and would let `{"a":1}}{"a":999}` through.
		if _, err := dec.Token(); err != io.EOF {
			return nil, false
		}
		// A key spelled twice would be read by one parser as the first
		// value and by another as the last.
		if dupKeys(body) {
			return nil, false
		}
		for k, v := range obj {
			if !paramNameRe.MatchString(k) {
				return nil, false
			}
			switch t := v.(type) {
			case string:
				out[k] = append(out[k], t)
			case json.Number:
				out[k] = append(out[k], t.String())
			case bool:
				out[k] = append(out[k], strconv.FormatBool(t))
			default:
				// A nested object or a list can carry a whole second order
				// the rules would never see.
				return nil, false
			}
		}
	default:
		return nil, false // a body the rules cannot read
	}
	return out, true
}

// dupKeys reports whether the top-level JSON object repeats a key.
func dupKeys(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return true
		}
		key, _ := k.(string)
		if seen[key] {
			return true
		}
		seen[key] = true
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return true
		}
	}
	return false
}

// wildcard matches s against a pattern where * stands for any run of
// characters, including slashes.
func wildcard(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, last)
}

var methodRe = regexp.MustCompile(`^[A-Z]{1,16}$`)

// malformed reports why a request is refused before any policy is looked
// at: shapes that a rule, a log line or an approval prompt would read one
// way and an upstream another.
func malformed(r *http.Request) string {
	if !methodRe.MatchString(r.Method) {
		return "method must be upper-case letters"
	}
	if r.URL.Opaque != "" || (r.URL.Path != "" && !strings.HasPrefix(r.URL.Path, "/")) {
		return "request target must be a path"
	}
	for _, s := range []string{r.URL.Path, r.URL.RawQuery} {
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				return "control characters in the request target"
			}
		}
	}
	return ""
}

// overrideHeaders are headers some frameworks and proxies honour in place
// of the real method or path. They are dropped whenever rules apply.
var overrideHeaders = []string{
	"X-Http-Method-Override", "X-Http-Method", "X-Method-Override",
	"X-Original-Url", "X-Rewrite-Url", "X-Original-Uri", "X-Forwarded-Uri",
}

// suspiciousPath reports paths an upstream might normalise into something
// other than what the rules saw: dot segments, doubled or encoded slashes,
// path parameters.
func suspiciousPath(escaped string) bool {
	l := strings.ToLower(escaped)
	for _, bad := range []string{"%2f", "%2e", "%5c", "%3b", "%25", "%3f", "%23", "\\", "//", ";"} {
		if strings.Contains(l, bad) {
			return true
		}
	}
	for _, seg := range strings.Split(l, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// strictest merges two rule outcomes.
func strictest(a, b string) string {
	rank := map[string]int{"allow": 0, "approve": 1, "approve2": 2, "deny": 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// parseRate reads "60/m", "1000/h" or "5000/d".
func parseRate(s string) (int, time.Duration, error) {
	n, unit, ok := strings.Cut(s, "/")
	count, err := strconv.Atoi(n)
	if !ok || err != nil || count <= 0 {
		return 0, 0, fmt.Errorf("rate %q: want N/s, N/m, N/h or N/d", s)
	}
	per := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[unit]
	if per == 0 {
		return 0, 0, fmt.Errorf("rate %q: want N/s, N/m, N/h or N/d", s)
	}
	return count, per, nil
}

// limiter counts requests per agent in fixed windows, in memory.
type limiter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	count int
}

func (l *limiter) allow(agent string, n int, per time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*window{}
	}
	now := time.Now()
	w := l.m[agent]
	if w == nil || now.Sub(w.start) >= per {
		w = &window{start: now}
		l.m[agent] = w
	}
	if w.count >= n {
		return false
	}
	w.count++
	return true
}
