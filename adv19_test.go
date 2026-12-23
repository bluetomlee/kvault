package main

// Round 19: property-based testing of the authorization model.
//
// Each test states one invariant the README claims, generates random inputs
// from a fixed seed, and compares kvault against a small reference model
// written here. A failure prints the seed/iteration and a minimised case.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

const a19Seed = 0x19ad19

func a19Rng(salt string, i int) *rand.Rand {
	h := int64(a19Seed)
	for _, c := range salt {
		h = h*131 + int64(c)
	}
	return rand.New(rand.NewSource(h + int64(i)*7919))
}

func a19Pick[T any](r *rand.Rand, xs []T) T { return xs[r.Intn(len(xs))] }

// a19Findings collects distinct counterexamples by class so one test reports
// every kind of violation it found, each once, with the first (seed, case).
type a19Findings struct {
	t     *testing.T
	seen  map[string]int
	first map[string]string
	order []string
}

func a19NewFindings(t *testing.T) *a19Findings {
	return &a19Findings{t: t, seen: map[string]int{}, first: map[string]string{}}
}

func (f *a19Findings) add(class, format string, args ...any) {
	if f.seen[class] == 0 {
		f.first[class] = fmt.Sprintf(format, args...)
		f.order = append(f.order, class)
	}
	f.seen[class]++
}

func (f *a19Findings) report(cases int) {
	f.t.Helper()
	f.t.Logf("cases run: %d", cases)
	for _, c := range f.order {
		f.t.Errorf("VIOLATION [%s] x%d, first: %s", c, f.seen[c], f.first[c])
	}
}

// ---------------------------------------------------------------------
// Reference model, part 1: patterns, hosts, sources
// ---------------------------------------------------------------------

// refMatch: a grant is "*", a secret name, or a prefix ending in "*".
func refMatch(patterns []string, name string) bool {
	for _, p := range patterns {
		if p == "*" || p == name {
			return true
		}
		if strings.HasSuffix(p, "*") && strings.HasPrefix(name, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

var a19NameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}(/[A-Za-z0-9_.-]{1,64}){0,4}$`)

var a19Names = func() []string {
	long := strings.Repeat("L", 64)
	base := []string{
		"infra", "infra-prod", "infra/x", "infra/x/y", "Infra/x", "INFRA", "infra.x", "infra_x", "infra-x",
		"infra/x/y/z/w", "infra-prod/x", "infrax", "infra/xy", "infra/X", "llm", "team/mm/key", "a", "ab", "a/b", "a*",
		long, long + "/" + long, long[:63],
	}
	return base
}()

// a19Universe returns names that probe the edge of every pattern given.
func a19Universe(patterns ...string) []string {
	out := append([]string{}, a19Names...)
	for _, p := range patterns {
		q := strings.TrimRight(p, "*")
		for _, suf := range []string{"", "a", "/a", "-prod", "x/y", "A"} {
			if n := q + suf; a19NameRe.MatchString(n) {
				out = append(out, n)
			}
		}
		if n := strings.TrimSuffix(q, "/"); a19NameRe.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

// refBound: independent host-binding check. A binding is host, host:port or
// *.domain[:port]; no port means 443. Names compare case-insensitively.
func refBound(bindings []string, hostport string) bool {
	h, p := a19SplitHP(hostport)
	h = strings.ToLower(h)
	if !a19ValidHost(h) {
		return false
	}
	for _, b := range bindings {
		bh, bp := a19SplitHP(strings.ToLower(b))
		if bp != p {
			continue
		}
		if strings.HasPrefix(bh, "*.") {
			if len(h) > len(bh)-1 && strings.HasSuffix(h, bh[1:]) {
				return true
			}
		} else if bh == h {
			return true
		}
	}
	return false
}

func a19SplitHP(hp string) (string, string) {
	if i := strings.LastIndex(hp, ":"); i >= 0 && !strings.Contains(hp[i+1:], "]") {
		return hp[:i], hp[i+1:]
	}
	return hp, "443"
}

var a19HostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

func a19ValidHost(h string) bool {
	return len(h) <= 253 && a19HostRe.MatchString(h) && !strings.Contains(h, "..")
}

func a19ValidHostPort(hp string) bool {
	h, p := a19SplitHP(hp)
	n, err := strconv.Atoi(p)
	return a19ValidHost(strings.ToLower(h)) && err == nil && n > 0 && n < 65536 && !strings.ContainsAny(p, "+- ")
}

// refFrom: may an identity limited to these CIDR blocks call from ip?
func refFrom(blocks []string, ip string) bool {
	if len(blocks) == 0 {
		return true
	}
	a := net.ParseIP(ip)
	if a == nil {
		return false
	}
	for _, b := range blocks {
		if _, n, err := net.ParseCIDR(b); err == nil && n.Contains(a) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------
// I3 (pure part): monotonic delegation of allow-lists and sources
// ---------------------------------------------------------------------

func a19GenPattern(r *rand.Rand, sloppy bool) string {
	bases := []string{"infra", "infra/", "infra/x", "infra/x/", "infra-prod", "infra-", "Infra", "a", "a/", "ab", "llm", "team/mm/", "", "infra/x/y", "in"}
	p := a19Pick(r, bases)
	switch r.Intn(10) {
	case 0, 1, 2, 3:
		p += "*"
	case 4:
		if sloppy {
			p += "**" // the glob an administrator used to other tools would type
		}
	case 5:
		if sloppy {
			p = "*" + p
		}
	}
	if p == "" {
		p = "*"
	}
	return p
}

func TestAdv19_I3_CoversIsSetInclusion(t *testing.T) {
	f := a19NewFindings(t)
	const N = 300000
	for i := 0; i < N; i++ {
		r := a19Rng("I3covers", i)
		sloppy := i%2 == 1 // even: only patterns the CLI's validPattern admits (people's grants); odd: anything `agent add --allow` takes
		var granted []string
		for n := 1 + r.Intn(3); n > 0; n-- {
			p := a19GenPattern(r, sloppy)
			if !sloppy && !validPattern(p) {
				continue
			}
			granted = append(granted, p)
		}
		want := a19GenPattern(r, false)
		if !validPattern(want) || !covers(granted, want) { // what Sessions() checks before delegating
			continue
		}
		for _, name := range a19Universe(append([]string{want}, granted...)...) {
			if refMatch([]string{want}, name) && !refMatch(granted, name) {
				// minimise: one granted pattern is enough?
				min := granted
				for _, g := range granted {
					if covers([]string{g}, want) && !refMatch([]string{g}, name) {
						min = []string{g}
					}
				}
				class := "session allow is a superset of the minter's (minter patterns pass validPattern)"
				for _, g := range min {
					if !validPattern(g) {
						class = "session allow is a superset of the minter's (minter has a pattern `agent add --allow` accepts but validPattern would not)"
					}
				}
				f.add(class, "seed=%#x i=%d minter.allow=%q delegates %q, which reaches secret %q that the minter itself cannot (covers=true)", a19Seed, i, min, want, name)
				break
			}
		}
	}
	f.report(N)
}

func a19GenCIDR(r *rand.Rand) string {
	switch r.Intn(9) {
	case 0:
		return fmt.Sprintf("10.%d.0.0/%d", r.Intn(4), 8+r.Intn(17))
	case 1:
		return fmt.Sprintf("10.%d.%d.%d", r.Intn(4), r.Intn(3), r.Intn(3))
	case 2:
		return fmt.Sprintf("10.0.0.0/%d", r.Intn(33))
	case 3:
		return fmt.Sprintf("::ffff:10.%d.0.0/%d", r.Intn(4), 96+r.Intn(33))
	case 4:
		return fmt.Sprintf("fd00:%x::/%d", r.Intn(3), 8+r.Intn(60))
	case 5:
		return fmt.Sprintf("::ffff:0.0.0.0/%d", 90+r.Intn(10))
	case 6:
		return fmt.Sprintf("::/%d", r.Intn(100))
	case 7:
		return fmt.Sprintf("192.168.%d.%d/%d", r.Intn(2), r.Intn(256), 16+r.Intn(17))
	}
	return fmt.Sprintf("0.0.0.0/%d", r.Intn(9))
}

func a19ProbeIPs(r *rand.Rand, blocks []string) []string {
	out := []string{"10.0.0.1", "10.1.0.1", "8.8.8.8", "::1", "fd00::1", "192.168.0.7", "::ffff:10.0.0.1", "127.0.0.1", "0.0.0.1", "255.255.255.255"}
	for _, b := range blocks {
		ip, n, err := net.ParseCIDR(b)
		if err != nil {
			continue
		}
		out = append(out, ip.String(), n.IP.String())
		// a random address inside the block, and the last one
		rnd, last := append(net.IP(nil), n.IP...), append(net.IP(nil), n.IP...)
		for k := range rnd {
			rnd[k] |= byte(r.Intn(256)) &^ n.Mask[k]
			last[k] |= ^n.Mask[k]
		}
		out = append(out, rnd.String(), last.String())
		if v4 := rnd.To4(); v4 != nil {
			out = append(out, "::ffff:"+v4.String())
		}
	}
	return out
}

func TestAdv19_I3_SourcesNeverWiden(t *testing.T) {
	f := a19NewFindings(t)
	const N = 150000
	for i := 0; i < N; i++ {
		r := a19Rng("I3src", i)
		var outerRaw, innerRaw []string
		for n := r.Intn(3); n > 0; n-- {
			outerRaw = append(outerRaw, a19GenCIDR(r))
		}
		for n := 1 + r.Intn(2); n > 0; n-- {
			innerRaw = append(innerRaw, a19GenCIDR(r))
		}
		outer, err1 := normalizeSources(outerRaw)
		inner, err2 := normalizeSources(innerRaw)
		if err1 != nil || err2 != nil || !within(inner, outer) { // what Sessions() checks
			continue
		}
		parent, sess := &Agent{Sources: outer}, &Agent{Sources: inner}
		for _, ip := range a19ProbeIPs(r, append(append([]string{}, inner...), outer...)) {
			remote := net.JoinHostPort(ip, "4444")
			if sess.from(remote) && !parent.from(remote) {
				f.add("a session is usable from an address its minter is not", "seed=%#x i=%d minter.sources=%q session.sources=%q (as typed %q) address %s", a19Seed, i, outer, inner, innerRaw, ip)
				break
			}
			// the model and the implementation must agree on single identities too
			if sess.from(remote) != refFrom(inner, ip) {
				f.add("Agent.from disagrees with CIDR containment", "seed=%#x i=%d sources=%q ip=%s from=%v", a19Seed, i, inner, ip, sess.from(remote))
			}
		}
	}
	f.report(N)
}

// ---------------------------------------------------------------------
// I5 (pure part): rules against an independent reference
// ---------------------------------------------------------------------

// refGlob: * stands for any run of characters, including none and slashes.
func refGlob(pat, s string) bool {
	// dynamic programming over (pattern position, string position)
	prev := make([]bool, len(s)+1)
	prev[0] = true
	for i := 0; i < len(pat); i++ {
		cur := make([]bool, len(s)+1)
		if pat[i] == '*' {
			acc := false
			for j := 0; j <= len(s); j++ {
				acc = acc || prev[j]
				cur[j] = acc
			}
		} else {
			for j := 1; j <= len(s); j++ {
				cur[j] = prev[j-1] && s[j-1] == pat[i]
			}
		}
		prev = cur
	}
	return prev[len(s)]
}

var a19Plain = regexp.MustCompile(`^[0-9]{1,30}(\.[0-9]{1,30})?$`)

// refCmp compares two plain decimals without any number library.
func refCmp(a, b string) int {
	split := func(x string) (string, string) {
		neg := strings.HasPrefix(x, "-")
		_ = neg
		i, f, _ := strings.Cut(x, ".")
		i = strings.TrimLeft(i, "0")
		f = strings.TrimRight(f, "0")
		return i, f
	}
	ai, af := split(a)
	bi, bf := split(b)
	if len(ai) != len(bi) {
		if len(ai) < len(bi) {
			return -1
		}
		return 1
	}
	if c := strings.Compare(ai, bi); c != 0 {
		return c
	}
	for len(af) < len(bf) {
		af += "0"
	}
	for len(bf) < len(af) {
		bf += "0"
	}
	return strings.Compare(af, bf)
}

func refCond(c Cond, params map[string][]string) bool {
	vals := params[c.Param]
	if c.Op == "any" {
		return len(vals) <= 1
	}
	if len(vals) != 1 { // missing or twice never matches
		return false
	}
	v := vals[0]
	switch c.Op {
	case "in":
		for _, w := range c.Values {
			if w == v {
				return true
			}
		}
		return false
	case "=":
		return v == c.Values[0]
	case "!=":
		return v != c.Values[0]
	}
	if !a19Plain.MatchString(v) {
		return false
	}
	k := refCmp(v, c.Values[0])
	switch c.Op {
	case "<":
		return k < 0
	case "<=":
		return k <= 0
	case ">":
		return k > 0
	case ">=":
		return k >= 0
	}
	return false
}

// refEval: first matching rule decides; no rules allow; no match denies. A
// rule with where matches only if every condition holds and the request has
// no parameter the rule does not name.
func refEval(rules []Rule, method, path string, params map[string][]string) string {
	if len(rules) == 0 {
		return "allow"
	}
next:
	for _, r := range rules {
		m := false
		for _, x := range r.Methods {
			m = m || x == "*" || x == method
		}
		if !m || !refGlob(r.Path, path) {
			continue
		}
		if len(r.Where) > 0 {
			named := map[string]bool{}
			for _, c := range r.Where {
				named[c.Param] = true
				if !refCond(c, params) {
					continue next
				}
			}
			for p := range params {
				if !named[p] {
					continue next
				}
			}
		}
		return r.Action
	}
	return "deny"
}

var a19Params = []string{"symbol", "quantity", "side", "price", "Quantity", "q.x"}

func a19GenCond(r *rand.Rand) Cond {
	p := a19Pick(r, a19Params[:4])
	switch r.Intn(8) {
	case 0:
		return Cond{Param: p, Op: "any"}
	case 1:
		return Cond{Param: p, Op: "in", Values: []string{"BTC", "ETH", "1"}[:1+r.Intn(3)]}
	case 2:
		return Cond{Param: p, Op: "=", Values: []string{a19Pick(r, []string{"BTC", "1", "0.5", "BUY"})}}
	case 3:
		return Cond{Param: p, Op: "!=", Values: []string{a19Pick(r, []string{"BTC", "1", "SELL"})}}
	}
	return Cond{Param: p, Op: a19Pick(r, []string{"<", "<=", ">", ">="}), Values: []string{a19Pick(r, []string{"0.5", "1", "10", "0", "100.000", "007", "0.50"})}}
}

func a19GenRulePath(r *rand.Rand) string {
	if r.Intn(8) == 0 {
		return "*"
	}
	toks := []string{"/", "a", "b", "*", "v1", "/", "*", "ab"}
	p := "/"
	for n := r.Intn(6); n > 0; n-- {
		p += a19Pick(r, toks)
	}
	return p
}

func a19GenRule(r *rand.Rand, where bool) Rule {
	ms := [][]string{{"GET"}, {"POST"}, {"*"}, {"GET", "HEAD"}, {"DELETE", "*"}, {"POST", "PUT", "DELETE"}, {"*", "GET"}}
	ru := Rule{Methods: a19Pick(r, ms), Path: a19GenRulePath(r), Action: a19Pick(r, []string{"allow", "allow", "approve", "approve2", "deny"})}
	if where && r.Intn(3) == 0 {
		used := map[string]bool{}
		for n := 1 + r.Intn(3); n > 0; n-- {
			c := a19GenCond(r)
			if !used[c.Param] || r.Intn(4) == 0 {
				ru.Where = append(ru.Where, c)
				used[c.Param] = true
			}
		}
	}
	return ru
}

func a19GenReqPath(r *rand.Rand) string {
	toks := []string{"/", "a", "b", "v1", "ab", "/", "A", "*"}
	p := ""
	if r.Intn(20) != 0 {
		p = "/"
	}
	for n := r.Intn(7); n > 0; n-- {
		p += a19Pick(r, toks)
	}
	return p
}

func a19GenParamMap(r *rand.Rand) map[string][]string {
	out := map[string][]string{}
	vals := []string{"BTC", "ETH", "1", "0.5", "0.50", "00.5", ".5", "5e-1", "10", "9.99", "0", "", "btc", "BUY", "SELL", "1 ", "+1", "-1", "100", "007", "0.5000000000000000000000000000001", "１"}
	for n := r.Intn(4); n > 0; n-- {
		k := a19Pick(r, a19Params)
		out[k] = append(out[k], a19Pick(r, vals))
		if r.Intn(12) == 0 {
			out[k] = append(out[k], a19Pick(r, vals))
		}
	}
	return out
}

func TestAdv19_I5_RulesVsReference(t *testing.T) {
	f := a19NewFindings(t)
	const N = 400000
	for i := 0; i < N; i++ {
		r := a19Rng("I5rules", i)
		var rules []Rule
		for n := r.Intn(5); n > 0; n-- {
			rules = append(rules, a19GenRule(r, true))
		}
		method := a19Pick(r, []string{"GET", "POST", "DELETE", "HEAD", "PUT", "PATCH"})
		path := a19GenReqPath(r)
		params := a19GenParamMap(r)
		got, want := evalRules(rules, method, path, params), refEval(rules, method, path, params)
		if got != want {
			// minimise: drop rules, then params
			for changed := true; changed; {
				changed = false
				for k := range rules {
					cand := append(append([]Rule{}, rules[:k]...), rules[k+1:]...)
					if evalRules(cand, method, path, params) != refEval(cand, method, path, params) {
						rules, changed = cand, true
						break
					}
				}
				for k := range params {
					cand := map[string][]string{}
					for a, b := range params {
						if a != k {
							cand[a] = b
						}
					}
					if evalRules(rules, method, path, cand) != refEval(rules, method, path, cand) {
						params, changed = cand, true
						break
					}
				}
			}
			var rs []string
			for _, x := range rules {
				rs = append(rs, x.String())
			}
			f.add("evalRules disagrees with the documented semantics", "seed=%#x i=%d rules=%q request=%s %q params=%v kvault=%s reference=%s", a19Seed, i, rs, method, path, params, evalRules(rules, method, path, params), refEval(rules, method, path, params))
		}
		// A rule must mean the same after being printed and parsed again
		// (what `kvault secret rules` shows is what was stored).
		for _, ru := range rules {
			back, err := parseRule(ru.String())
			if err != nil {
				f.add("a rule kvault prints cannot be parsed back", "seed=%#x i=%d rule=%q err=%v", a19Seed, i, ru.String(), err)
			} else if evalRules([]Rule{back}, method, path, params) != evalRules([]Rule{ru}, method, path, params) {
				f.add("a rule changes meaning when printed and parsed", "seed=%#x i=%d rule=%q", a19Seed, i, ru.String())
			}
		}
	}
	f.report(N)
}

// a19Built is a request's parameters built piece by piece, so what they mean
// is known by construction and not by running a second parser over bytes.
type a19Built struct {
	query, ctype string
	body         []byte
	params       map[string][]string // what any reader would take them to be
	ambiguous    string              // non-empty: why two readers could disagree
}

func a19EncQ(r *rand.Rand, s string) string {
	switch r.Intn(4) {
	case 0:
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if r.Intn(4) == 0 {
				fmt.Fprintf(&b, "%%%02X", s[i])
			} else if s[i] == ' ' {
				b.WriteByte('+')
			} else if strings.IndexByte("&=+%#;?", s[i]) >= 0 || s[i] >= 0x80 || s[i] < 0x21 {
				fmt.Fprintf(&b, "%%%02x", s[i])
			} else {
				b.WriteByte(s[i])
			}
		}
		return b.String()
	}
	return url.QueryEscape(s)
}

func a19JSONStr(r *rand.Rand, s string) string {
	if r.Intn(5) == 0 { // escaped spelling of the same string
		var b strings.Builder
		b.WriteByte('"')
		for _, c := range s {
			if r.Intn(2) == 0 && c < 0x10000 {
				fmt.Fprintf(&b, `\u%04x`, c)
			} else if c == '"' || c == '\\' {
				b.WriteByte('\\')
				b.WriteRune(c)
			} else {
				b.WriteRune(c)
			}
		}
		b.WriteByte('"')
		return b.String()
	}
	out, _ := json.Marshal(s)
	return string(out)
}

func a19BuildParams(r *rand.Rand) *a19Built {
	b := &a19Built{params: map[string][]string{}}
	amb := func(why string) {
		if b.ambiguous == "" {
			b.ambiguous = why
		}
	}
	names := []string{"symbol", "quantity", "side", "price", "Quantity", "q.x", "quoteOrderQty"}
	vals := []string{"BTC", "ETH", "1", "0.5", "10", "999", "BUY", "a b", "x&y=1", "é", "", "1e3", "true"}
	var qs []string
	for n := r.Intn(3); n > 0; n-- {
		k, v := a19Pick(r, names), a19Pick(r, vals)
		switch r.Intn(14) {
		case 0:
			qs = append(qs, a19EncQ(r, k)) // "name" with no "="
			b.params[k] = append(b.params[k], "")
			continue
		case 1:
			k = a19Pick(r, []string{"quantity[]", "quantity ", "qua ntity", "", "quantity[0]", "a/b"})
			amb("parameter name with brackets, spaces or nothing")
		case 2:
			qs = append(qs, a19EncQ(r, k)+"="+a19EncQ(r, v)+";"+"quantity=5")
			amb("semicolon in the query")
			continue
		case 3:
			qs = append(qs, "") // "a=1&&b=2": an empty pair is nothing
			continue
		}
		qs = append(qs, a19EncQ(r, k)+"="+a19EncQ(r, v))
		b.params[k] = append(b.params[k], v)
	}
	b.query = strings.Join(qs, "&")
	kind := r.Intn(7)
	switch {
	case kind <= 2: // no body
	case kind <= 4: // form body
		b.ctype = a19Pick(r, []string{"application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=utf-8", "Application/X-WWW-Form-Urlencoded"})
		var fs []string
		for n := 1 + r.Intn(2); n > 0; n-- {
			k, v := a19Pick(r, names), a19Pick(r, vals)
			if r.Intn(14) == 0 {
				k = a19Pick(r, []string{"quantity[]", "quantity ", ""})
				amb("parameter name with brackets, spaces or nothing")
			}
			fs = append(fs, a19EncQ(r, k)+"="+a19EncQ(r, v))
			b.params[k] = append(b.params[k], v)
		}
		b.body = []byte(strings.Join(fs, "&"))
	default: // JSON body
		b.ctype = a19Pick(r, []string{"application/json", "application/json; charset=utf-8", "APPLICATION/JSON"})
		var fs []string
		seen := map[string]bool{}
		for n := r.Intn(3); n > 0; n-- {
			k, v := a19Pick(r, names), a19Pick(r, vals)
			if seen[k] {
				amb("JSON key repeated")
			}
			seen[k] = true
			switch r.Intn(12) {
			case 0:
				fs = append(fs, a19JSONStr(r, k)+":"+a19Pick(r, []string{`{"quantity":999}`, `[1,2]`, `[]`, `{}`, `null`}))
				amb("JSON value that is not a scalar")
				continue
			case 1:
				num := a19Pick(r, []string{"1", "0.5", "10", "1e3", "-1", "0.50"})
				fs = append(fs, a19JSONStr(r, k)+": "+num)
				b.params[k] = append(b.params[k], num)
				continue
			case 2:
				fs = append(fs, a19JSONStr(r, k)+":true")
				b.params[k] = append(b.params[k], "true")
				continue
			case 3:
				k = a19Pick(r, []string{"quantity[]", "quantity ", ""})
				amb("parameter name with brackets, spaces or nothing")
			}
			fs = append(fs, a19JSONStr(r, k)+":"+a19JSONStr(r, v))
			b.params[k] = append(b.params[k], v)
		}
		body := "{" + strings.Join(fs, ",") + "}"
		switch r.Intn(16) {
		case 0:
			body += a19Pick(r, []string{"}", "]", `{"quantity":999}`, " x", ",", `}{"quantity":999}`, `]{"quantity":999}`, "\x00"})
			amb("bytes after the JSON object")
		case 1:
			body = "[" + body + "]"
			amb("JSON body is not an object")
		case 2:
			body = " \n" + body + "\n "
		}
		b.body = []byte(body)
	}
	if len(b.body) > 0 && r.Intn(14) == 0 {
		b.ctype = a19Pick(r, []string{"", "text/plain", "application/vnd.api+json", "multipart/form-data; boundary=x", "application/json, application/x-www-form-urlencoded"})
		amb("a body the rules cannot read (content type " + b.ctype + ")")
	}
	return b
}

func a19SameParams(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		w := b[k]
		if len(v) != len(w) {
			return false
		}
		x, y := append([]string{}, v...), append([]string{}, w...)
		sort.Strings(x)
		sort.Strings(y)
		for i := range x {
			if x[i] != y[i] {
				return false
			}
		}
	}
	return true
}

func TestAdv19_I5_ParamsVsConstruction(t *testing.T) {
	f := a19NewFindings(t)
	const N = 300000
	for i := 0; i < N; i++ {
		r := a19Rng("I5params", i)
		b := a19BuildParams(r)
		got, ok := requestParams(b.query, b.ctype, b.body)
		switch {
		case b.ambiguous != "" && ok:
			f.add("ambiguous request accepted: "+strings.SplitN(b.ambiguous, " (", 2)[0], "seed=%#x i=%d query=%q content-type=%q body=%q read as %v (%s)", a19Seed, i, b.query, b.ctype, b.body, got, b.ambiguous)
		case b.ambiguous == "" && !ok:
			f.add("plain request refused as unreadable", "seed=%#x i=%d query=%q content-type=%q body=%q", a19Seed, i, b.query, b.ctype, b.body)
		case b.ambiguous == "" && !a19SameParams(got, b.params):
			f.add("parameters read differently from how they were written", "seed=%#x i=%d query=%q content-type=%q body=%q kvault=%v built=%v", a19Seed, i, b.query, b.ctype, b.body, got, b.params)
		}
	}
	f.report(N)
}

// ---------------------------------------------------------------------
// I9 (pure part): roles
// ---------------------------------------------------------------------

type a19Who struct {
	email  string
	groups []string // as kvault holds them after login
}

func refMember(w a19Who, keys []string) bool {
	for _, k := range keys {
		if strings.Contains(k, "@") && !strings.Contains(k, ":") { // a person
			if strings.EqualFold(k, w.email) {
				return true
			}
			continue
		}
		for _, g := range w.groups {
			if g == k {
				return true
			}
		}
	}
	return false
}

func refMayDecide(roles map[string][]string, w a19Who, p *Pending) bool {
	approver, admin := refMember(w, roles["approver"]), refMember(w, roles["admin"])
	self := strings.EqualFold(w.email, p.Subject)
	switch p.Kind {
	case "enroll": // approver or admin, never your own
		return !self && (approver || admin)
	case "authorize": // the owner hands secrets to their own agent
		return self
	case "window": // the approver who asked for it
		return self && approver
	}
	return approver || (p.Owner != "" && strings.EqualFold(w.email, p.Owner))
}

func refMine(w a19Who, p *Pending) bool {
	return strings.EqualFold(w.email, p.Subject) || (p.Owner != "" && strings.EqualFold(w.email, p.Owner))
}

func refVisible(roles map[string][]string, w a19Who, p *Pending) bool {
	return refMayDecide(roles, w, p) || strings.EqualFold(w.email, p.Subject) || refMember(w, roles["auditor"])
}

var a19Emails = []string{"alice@corp.test", "bob@corp.test", "carol@corp.test", "Alice@Corp.Test", "dave@corp.test", "root@corp.test", "eve@evil.test"}
var a19Groups = []string{"approvers", "eng", "sec", "auditors", "admins", "department:infra", "department:risk", "Approvers", "department:approvers"}

func a19GenWho(r *rand.Rand) a19Who {
	w := a19Who{email: a19Pick(r, a19Emails)}
	for n := r.Intn(4); n > 0; n-- {
		w.groups = append(w.groups, a19Pick(r, a19Groups))
	}
	return w
}

func a19GenRoles(r *rand.Rand) map[string][]string {
	keys := append(append([]string{}, a19Groups...), a19Emails...)
	roles := map[string][]string{}
	for _, role := range []string{"approver", "admin", "auditor"} {
		for n := r.Intn(3); n > 0; n-- {
			roles[role] = append(roles[role], a19Pick(r, keys))
		}
	}
	return roles
}

func a19GenItem(r *rand.Rand) *Pending {
	p := &Pending{Kind: a19Pick(r, []string{"request", "request", "enroll", "authorize", "window"}), ID: fmt.Sprintf("%016x", r.Uint64())}
	switch p.Kind {
	case "request":
		p.Agent = a19Pick(r, []string{"svc", "svc/turn-1", "workload:deploy/x"})
		if r.Intn(2) == 0 {
			p.Owner = a19Pick(r, a19Emails)
			p.Agent = "user:" + p.Owner + "/s"
		}
	case "authorize":
		p.Subject = a19Pick(r, a19Emails)
		p.Owner, p.Agent = p.Subject, "user:"+p.Subject+"/s"
	default:
		p.Subject = a19Pick(r, a19Emails)
	}
	return p
}

func TestAdv19_I9_RolesVsModel(t *testing.T) {
	f := a19NewFindings(t)
	const N = 300000
	for i := 0; i < N; i++ {
		r := a19Rng("I9roles", i)
		who, roles, p := a19GenWho(r), a19GenRoles(r), a19GenItem(r)
		h := &Human{Email: who.email, Groups: who.groups}
		st := Settings{Roles: roles}
		desc := fmt.Sprintf("seed=%#x i=%d person=%+v roles=%v item={kind:%s subject:%q owner:%q agent:%q}", a19Seed, i, who, roles, p.Kind, p.Subject, p.Owner, p.Agent)
		if got, want := mayDecide(st, h, p), refMayDecide(roles, who, p); got != want {
			f.add("mayDecide disagrees with the model for kind "+p.Kind, "%s kvault=%v model=%v", desc, got, want)
		}
		if got, want := isMine(h, p), refMine(who, p); got != want {
			f.add("isMine disagrees with the model", "%s kvault=%v model=%v", desc, got, want)
		}
		for _, role := range []string{"approver", "admin", "auditor"} {
			if got, want := st.hasRole(h, role), refMember(who, roles[role]); got != want {
				f.add("hasRole disagrees with the model", "%s role=%s kvault=%v model=%v", desc, role, got, want)
			}
		}
		// Things nobody should be able to do, stated directly.
		if p.Kind == "enroll" && strings.EqualFold(who.email, p.Subject) && mayDecide(st, h, p) {
			f.add("a person may vouch for their own key", "%s", desc)
		}
		if p.Kind == "request" && mayDecide(st, h, p) && !refMember(who, roles["approver"]) && !strings.EqualFold(who.email, p.Owner) {
			f.add("someone who is neither approver nor owner may approve a request", "%s", desc)
		}
	}
	f.report(N)
}

// ---------------------------------------------------------------------
// I11: redaction on random data
// ---------------------------------------------------------------------

func a19GenSecretValue(r *rand.Rand) []byte {
	alnum := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	special := []string{`\`, "%", "&", "+", "/", "=", `"`, "'", " ", "é", "中", "-", "_", ";", "#", "<", "\\u", "%4", "&amp;", "\\\\", "😀"}
	n := 8 + r.Intn(17)
	kind := r.Intn(5)
	var b []byte
	for len(b) < n {
		switch {
		case kind == 0: // plain key
			b = append(b, alnum[r.Intn(len(alnum))])
		case kind == 1: // hex-looking key
			b = append(b, "0123456789abcdef"[r.Intn(16)])
		case r.Intn(3) == 0:
			b = append(b, a19Pick(r, special)...)
		default:
			b = append(b, alnum[r.Intn(len(alnum))])
		}
	}
	return b
}

type a19Enc struct {
	name string
	fn   func([]byte) []byte
}

func a19JSONAll(v []byte) []byte { // every non-alphanumeric as \uXXXX, as System.Text.Json does for many
	var b bytes.Buffer
	for _, c := range string(v) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		} else if c >= 0x10000 {
			for _, u := range utf16.Encode([]rune{c}) {
				fmt.Fprintf(&b, `\u%04X`, u)
			}
		} else {
			fmt.Fprintf(&b, `\u%04x`, c)
		}
	}
	return b.Bytes()
}

func a19PctAll(v []byte, upper bool) []byte {
	var b bytes.Buffer
	for _, c := range v {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else if upper {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			fmt.Fprintf(&b, "%%%02x", c)
		}
	}
	return b.Bytes()
}

func a19HTMLNum(v []byte, hexa bool) []byte {
	var b bytes.Buffer
	for _, c := range string(v) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		} else if hexa {
			fmt.Fprintf(&b, "&#x%X;", c)
		} else {
			fmt.Fprintf(&b, "&#%d;", c)
		}
	}
	return b.Bytes()
}

func a19JSONStd(v []byte) []byte { // what encoding/json writes between the quotes
	out, _ := json.Marshal(string(v))
	return out[1 : len(out)-1]
}

func a19JSONPy(v []byte) []byte { // json.dumps: ensure_ascii, no HTML escaping
	var b bytes.Buffer
	for _, c := range string(v) {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&b, `\u%04x`, c)
		case c >= 0x10000:
			for _, u := range utf16.Encode([]rune{c}) {
				fmt.Fprintf(&b, `\u%04x`, u)
			}
		case c >= 0x80:
			fmt.Fprintf(&b, `\u%04x`, c)
		default:
			b.WriteRune(c)
		}
	}
	return b.Bytes()
}

func a19U16(v []byte, le bool) []byte {
	out := make([]byte, 0, 2*len(v))
	for _, c := range v {
		if le {
			out = append(out, c, 0)
		} else {
			out = append(out, 0, c)
		}
	}
	return out
}

func a19Rev(v []byte) []byte {
	out := make([]byte, len(v))
	for i, c := range v {
		out[len(v)-1-i] = c
	}
	return out
}

var a19Simple = []a19Enc{
	{"verbatim", func(v []byte) []byte { return v }},
	{"JSON string (encoding/json)", a19JSONStd},
	{"JSON string (Python json.dumps)", a19JSONPy},
	{"JSON \\uXXXX for every symbol", a19JSONAll},
	{"HTML escape (& < > quotes)", func(v []byte) []byte { return []byte(html.EscapeString(string(v))) }},
	{"HTML numeric entities, decimal", func(v []byte) []byte { return a19HTMLNum(v, false) }},
	{"HTML numeric entities, hex", func(v []byte) []byte { return a19HTMLNum(v, true) }},
	{"percent-encoding (QueryEscape)", func(v []byte) []byte { return []byte(url.QueryEscape(string(v))) }},
	{"percent-encoding (PathEscape)", func(v []byte) []byte { return []byte(url.PathEscape(string(v))) }},
	{"percent-encoding of every symbol, lower-case hex", func(v []byte) []byte { return a19PctAll(v, false) }},
	{"percent-encoding twice", func(v []byte) []byte { return []byte(url.QueryEscape(url.QueryEscape(string(v)))) }},
	{"backslash escapes of quotes and backslashes", func(v []byte) []byte {
		return []byte(strings.NewReplacer(`\`, `\\`, `"`, `\"`, `/`, `\/`).Replace(string(v)))
	}},
}

var a19Derived = []a19Enc{
	{"base64 std", func(v []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(v)) }},
	{"base64 raw", func(v []byte) []byte { return []byte(base64.RawStdEncoding.EncodeToString(v)) }},
	{"base64 url", func(v []byte) []byte { return []byte(base64.URLEncoding.EncodeToString(v)) }},
	{"base64 raw url", func(v []byte) []byte { return []byte(base64.RawURLEncoding.EncodeToString(v)) }},
	{"hex", func(v []byte) []byte { return []byte(hex.EncodeToString(v)) }},
	{"HEX", func(v []byte) []byte { return []byte(strings.ToUpper(hex.EncodeToString(v))) }},
	{"reversed", a19Rev},
	{"UTF-16LE", func(v []byte) []byte { return a19U16(v, true) }},
	{"UTF-16BE", func(v []byte) []byte { return a19U16(v, false) }},
}

func a19Redact(used []usedSecret, body []byte, cuts []int) []byte {
	var out bytes.Buffer
	red := newRedactor(&out, used)
	prev := 0
	for _, c := range cuts {
		if c > prev && c < len(body) {
			red.Write(body[prev:c])
			prev = c
		}
	}
	red.Write(body[prev:])
	red.Close()
	return out.Bytes()
}

func a19Cuts(r *rand.Rand, n int) []int {
	var cuts []int
	switch r.Intn(4) {
	case 0: // byte at a time
		for i := 1; i < n; i++ {
			cuts = append(cuts, i)
		}
	case 1:
		for k := r.Intn(4); k > 0 && n > 1; k-- {
			cuts = append(cuts, 1+r.Intn(n-1))
		}
	default:
		for i := 1 + r.Intn(7); i < n; i += 1 + r.Intn(9) {
			cuts = append(cuts, i)
		}
	}
	sort.Ints(cuts)
	return cuts
}

var a19Filler = []string{
	"hello world", `{"id": 17, "name": "widget", "tags": ["a","b"]}`, "<p>Tom &amp; Jerry &lt;3</p>", "100% sure", "a=1&b=2&c=%7Bx%7D",
	`C:\Users\x\notes.txt`, "π ≈ 3.14159 — naïve café", "\x00\x01\xff\xfe binary \x80", `"quoted \"text\" here"`, "line1\r\nline2\n",
	"&#8212; &nbsp; &copy; 2026", "50%25 off %", `\u00e9\u4e2d \ud83d\ude00 \ud83d`, "trailing \\", "ends with &", "ends with %4", "x & y; z", "é中😀",
	"aGVsbG8gd29ybGQ=", "deadbeef00112233", "\\x41\\x4", "%E4%B8%AD%", "&amp;amp;lt;", "+ + +", "%%%", "\\\\\\", "&&&;;;",
}

func a19GenText(r *rand.Rand) []byte {
	var b []byte
	for n := r.Intn(5); n > 0; n-- {
		b = append(b, a19Pick(r, a19Filler)...)
		if r.Intn(2) == 0 {
			b = append(b, a19Pick(r, []string{" ", "\n", ",", `"`, "", ""})...)
		}
	}
	return b
}

func a19Shrink(b []byte, fails func([]byte) bool) []byte {
	for step := max(1, len(b)/2); step >= 1; {
		shrunk := false
		for i := 0; i+step <= len(b); i++ {
			cand := append(append([]byte{}, b[:i]...), b[i+step:]...)
			if fails(cand) {
				b, shrunk = cand, true
				i--
			}
		}
		if !shrunk {
			step /= 2
		}
	}
	return b
}

// Ordinary text with no secret in it must come out byte for byte, however
// it is cut into chunks; and every chunking must give the one-shot answer.
func TestAdv19_I11_RedactionPassThroughAndChunking(t *testing.T) {
	f := a19NewFindings(t)
	const N = 60000
	for i := 0; i < N; i++ {
		r := a19Rng("I11pass", i)
		var used []usedSecret
		for n := 1 + r.Intn(3); n > 0; n-- {
			used = append(used, usedSecret{fmt.Sprintf("s%d", n), a19GenSecretValue(r)})
		}
		text := a19GenText(r)
		withSecret := r.Intn(2) == 0
		if withSecret {
			enc := a19Pick(r, append(append([]a19Enc{}, a19Simple...), a19Derived...))
			text = append(append(a19GenText(r), enc.fn(used[0].value)...), text...)
		}
		one := a19Redact(used, text, nil)
		cuts := a19Cuts(r, len(text))
		if got := a19Redact(used, text, cuts); !bytes.Equal(got, one) {
			f.add("streamed output differs from one-shot output", "seed=%#x i=%d secrets=%q body=%q cuts=%v\n   one-shot=%q\n   streamed=%q", a19Seed, i, a19Vals(used), text, cuts, one, got)
		}
		if !withSecret && !bytes.Equal(one, text) {
			// Only a finding if the text really holds none of the forms looked
			// for; decide that with kvault's own canonical form, then minimise.
			if !bytes.Contains(one, []byte("[REDACTED:")) {
				min := a19Shrink(text, func(c []byte) bool { return !bytes.Equal(a19Redact(used, c, nil), c) })
				f.add("text without a secret is altered", "seed=%#x i=%d secrets=%q in=%q out=%q", a19Seed, i, a19Vals(used), min, a19Redact(used, min, nil))
			}
		}
	}
	f.report(N)
}

func a19Vals(used []usedSecret) []string {
	var out []string
	for _, u := range used {
		out = append(out, string(u.value))
	}
	return out
}

// Every documented form of a secret, placed in a response, must not come out.
func TestAdv19_I11_RedactionSoundness(t *testing.T) {
	f := a19NewFindings(t)
	forms := map[string]map[string]bool{}
	const N = 80000
	neutral := []string{"", " ", "\n", `"`, `","x":"`, "<b>", ", ", "="}
	hostile := []string{"%", "%4", `\`, `\u`, `\x`, "&", "&#", "&#x", "%2", `\u00`, "50%", `C:\`, "a&b="}
	for i := 0; i < N; i++ {
		r := a19Rng("I11sound", i)
		secret := a19GenSecretValue(r)
		used := []usedSecret{{"k", secret}}
		if r.Intn(3) == 0 {
			used = append(used, usedSecret{"other", a19GenSecretValue(r)})
		}
		var form []byte
		var what string
		switch r.Intn(4) {
		case 0, 1:
			e := a19Pick(r, a19Simple)
			form, what = e.fn(secret), e.name
		case 2:
			e := a19Pick(r, a19Derived)
			form, what = e.fn(secret), e.name
		default: // a derived form, then written by an ordinary serializer
			d, e := a19Pick(r, a19Derived[:6]), a19Pick(r, a19Simple[1:])
			form, what = e.fn(d.fn(secret)), d.name+", then "+e.name
		}
		pre, post := []byte(a19Pick(r, neutral)), []byte(a19Pick(r, neutral))
		if r.Intn(4) == 0 {
			pre = []byte(a19Pick(r, hostile))
		}
		if r.Intn(2) == 0 { // or plain filler, whatever it happens to end with
			pre = append(a19GenText(r), pre...)
			post = append(post, a19GenText(r)...)
		}
		join := func(a, b []byte) []byte { return append(append(append([]byte{}, a...), form...), b...) }
		leaks := func(b []byte, cuts []int) bool { return bytes.Contains(a19Redact(used, b, cuts), form) }
		body := join(pre, post)
		if !leaks(body, nil) && !leaks(body, a19Cuts(r, len(body))) {
			continue
		}
		if leaks(body, nil) { // minimise what surrounds the form (the form stays whole)
			post = a19Shrink(post, func(c []byte) bool { return leaks(join(pre, c), nil) })
			pre = a19Shrink(pre, func(c []byte) bool { return leaks(join(c, post), nil) })
			body = join(pre, post)
		}
		sc := "a secret of letters, digits and plain symbols"
		switch {
		case bytes.Contains(secret, []byte(`\`)):
			sc = "a secret that contains a backslash"
		case !bytes.Equal(canonical(secret), bytes.ReplaceAll(secret, []byte("+"), []byte(" "))):
			sc = "a secret that contains text reading as an escape (%41, &amp;)"
		}
		ctx := "with nothing special around it"
		if len(pre) > 0 {
			switch {
			case bytes.Contains(pre, []byte("%")):
				ctx = "right after a % sign"
			case bytes.Contains(pre, []byte(`\\`)):
				ctx = `right after a backslash escape (\x, \u)`
			case bytes.Contains(pre, []byte("&")):
				ctx = "right after an & sign"
			default:
				ctx = fmt.Sprintf("right after %q", pre)
			}
		} else if len(post) > 0 {
			ctx = "right before certain text"
		}
		class := sc + " survives " + ctx
		if forms[class] == nil {
			forms[class] = map[string]bool{}
		}
		forms[class][what] = true
		f.add(class, "seed=%#x i=%d secret=%q form=%s response=%q came out as %q", a19Seed, i, secret, what, body, a19Redact(used, body, nil))
	}
	for class, set := range forms {
		var names []string
		for n := range set {
			names = append(names, n)
		}
		sort.Strings(names)
		t.Logf("[%s] forms affected (%d): %s", class, len(names), strings.Join(names, " | "))
	}
	f.report(N)
}

// ---------------------------------------------------------------------
// The world: a random installation, a model of it, and a driver
// ---------------------------------------------------------------------

type a19Sec struct {
	name, value string
	old         []string // values it had before a rotation or removal
	hosts       []string
	mode        int // 0 injected header, 1 placeholder only, 2 query parameter
	tier        string
	decoy       bool
	rules       []Rule
	quota       int
	live        bool
}

type a19Person struct {
	email  string
	groups []string
	token  string
	key    *softKey
	out    bool // signed out
}

type a19Caller struct {
	kind    string // agent | svc | person | workload
	name    string
	token   string
	allow   []string
	sources []string
	parent  *a19Caller
	person  *a19Person
	touched bool
	atTouch map[string]bool // secrets that already had a tier when the key was touched
	dead    bool            // removed, revoked or expired
	remote  string
	id      string
	mint    bool
}

func (c *a19Caller) root() string {
	switch c.kind {
	case "svc":
		return c.parent.name
	case "person":
		return "user:" + c.person.email
	case "workload":
		return "workload:deploy"
	}
	return c.name
}

type a19Win struct {
	agent   string
	secrets []string
	uses    int
	by      *a19Person
}

type a19Hit struct {
	method, host, hostHdr, path, query string
	hdr                                http.Header
	body                               []byte
	auditN                             int
}

type a19World struct {
	t     *testing.T
	r     *rand.Rand
	tag   string
	st    *Store
	core  *Core
	front *Front
	audit *syncBuffer
	f     *a19Findings

	secs     map[string]*a19Sec
	callers  []*a19Caller
	people   []*a19Person
	grants   map[string][]string
	roles    map[string][]string
	frozen   map[string]bool
	wins     map[string]*a19Win
	quota    map[string]int
	hits     []*a19Hit
	pend     chan string
	trace    []string
	outcomes []string
	quiet    bool // no admin actions while a request waits
	sent     int
	reqs     int
	stats    map[string]int
}

func (w *a19World) RoundTrip(r *http.Request) (*http.Response, error) {
	h := &a19Hit{method: r.Method, host: r.URL.Host, hostHdr: r.Host, path: r.URL.EscapedPath(), query: r.URL.RawQuery, hdr: r.Header.Clone(), auditN: strings.Count(w.audit.String(), "\n")}
	if r.Body != nil {
		h.body, _ = io.ReadAll(r.Body)
	}
	if h.path == "" {
		h.path = "/" // what net/http writes on the request line for an empty path
	}
	w.hits = append(w.hits, h)
	return &http.Response{StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}

func (w *a19World) logf(format string, args ...any) {
	w.trace = append(w.trace, fmt.Sprintf(format, args...))
}

func (w *a19World) tail() string {
	t := w.trace
	if len(t) > 14 {
		t = t[len(t)-14:]
	}
	return w.tag + "\n      " + strings.Join(t, "\n      ")
}

func (w *a19World) bad(class string, format string, args ...any) {
	w.f.add(class, "%s\n      => %s", w.tail(), fmt.Sprintf(format, args...))
}

var a19Hosts = []string{"api.a.test", "*.a.test", "api.a.test:8443", "b.test", "*.b.test:8443", "10.1.2.3", "x.api.a.test", "a.test"}

const a19Origin = "https://kvault.test"

func a19RandValue(r *rand.Rand) string {
	const al = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 20)
	for i := range b {
		b[i] = al[r.Intn(len(al))]
	}
	return "SV" + string(b)
}

func (w *a19World) spec(s *a19Sec) SecretSpec {
	sp := SecretSpec{Name: s.name, Value: []byte(s.value), Hosts: s.hosts, Tier: s.tier, Decoy: s.decoy, Rules: s.rules}
	switch s.mode {
	case 0:
		sp.Header, sp.Format = "X-Auto-"+strconv.Itoa(len(s.name))+"-"+strings.NewReplacer("/", "S", ".", "D", "_", "U").Replace(s.name), "{}"
		if len(sp.Header) > 60 {
			sp.Header = sp.Header[:60]
		}
	case 2:
		sp.Query = "api_key"
	}
	if s.quota > 0 {
		sp.Quota = fmt.Sprintf("%d/d", s.quota)
	}
	return sp
}

func (w *a19World) put(s *a19Sec) {
	if err := w.st.SetSecret(w.spec(s)); err != nil {
		w.t.Fatalf("%s: SetSecret(%s): %v", w.tag, s.name, err)
	}
	s.live = true
}

func (w *a19World) settings() {
	err := w.st.UpdateSettings(func(st *Settings) error {
		st.Origin = a19Origin
		st.OIDC = &OIDCConfig{Issuer: "https://idp.test", ClientID: "kvault"}
		st.Roles, st.Grants = map[string][]string{}, map[string][]string{}
		for k, v := range w.roles {
			st.Roles[k] = append([]string{}, v...)
		}
		for k, v := range w.grants {
			st.Grants[k] = append([]string{}, v...)
		}
		st.Frozen = nil
		var fz []string
		for k := range w.frozen {
			fz = append(fz, k)
		}
		sort.Strings(fz)
		st.Frozen = fz
		return nil
	})
	if err != nil {
		w.t.Fatal(err)
	}
}

func a19GenAllow(r *rand.Rand, names []string) []string {
	var out []string
	for n := 1 + r.Intn(3); n > 0; n-- {
		switch r.Intn(6) {
		case 0:
			out = append(out, a19Pick(r, []string{"infra/*", "infra*", "infra/x/*", "team/*", "*", "Infra/*", "infra-*", "infra/x*"}))
		default:
			out = append(out, a19Pick(r, names))
		}
	}
	return out
}

// a19NewWorld builds a random installation. perm changes only the order in
// which things are written to the store, never what is written.
func a19NewWorld(t *testing.T, f *a19Findings, salt string, i, perm int) *a19World {
	r := a19Rng(salt, i)
	w := &a19World{t: t, r: r, f: f, tag: fmt.Sprintf("seed=%#x world=%s/%d", a19Seed, salt, i), audit: &syncBuffer{},
		secs: map[string]*a19Sec{}, grants: map[string][]string{}, roles: map[string][]string{}, frozen: map[string]bool{},
		wins: map[string]*a19Win{}, quota: map[string]int{}, pend: make(chan string, 16)}
	dir, err := os.MkdirTemp(t.TempDir(), "w")
	if err != nil {
		t.Fatal(err)
	}
	st, err := InitStore(dir, Config{KeySource: "file"})
	if err != nil {
		t.Fatal(err)
	}
	w.st = st
	w.core = NewCore(st, NewAudit(w.audit, st.auditKey), NewApprovals(20*time.Second), false)
	w.core.Transport = w
	w.core.OnPending = func(p *Pending) { w.pend <- p.ID }
	w.front = NewFront(w.core, nil)
	t.Cleanup(func() { w.front.Close(); w.core.Close() })

	// secrets
	names := append([]string{}, a19Names[:16]...)
	names = append(names, a19Names[20])
	r.Shuffle(len(names), func(a, b int) { names[a], names[b] = names[b], names[a] })
	var secs []*a19Sec
	for _, n := range names[:4+r.Intn(5)] {
		s := &a19Sec{name: n, value: a19RandValue(r), mode: r.Intn(3)}
		for k := 1 + r.Intn(2); k > 0; k-- {
			s.hosts = append(s.hosts, a19Pick(r, a19Hosts))
		}
		if r.Intn(2) == 0 {
			s.tier = a19Pick(r, []string{"medium", "high", "critical", "high"})
		}
		s.decoy = r.Intn(14) == 0
		if r.Intn(2) == 0 {
			for k := 1 + r.Intn(3); k > 0; k-- {
				s.rules = append(s.rules, a19GenRule(r, true))
			}
			if r.Intn(2) == 0 {
				s.rules = append(s.rules, Rule{Methods: []string{"*"}, Path: "*", Action: a19Pick(r, []string{"allow", "allow", "approve"})})
			}
		}
		if s.mode == 0 && r.Intn(6) == 0 {
			s.quota = 1 + r.Intn(3)
		}
		w.secs[n] = s
		secs = append(secs, s)
	}
	// people, roles, grants
	for _, e := range []string{"alice@corp.test", "bob@corp.test", "carol@corp.test", "dave@corp.test"} {
		p := &a19Person{email: e}
		for _, g := range []string{"approvers", "eng", "sec", "department:infra"} {
			if r.Intn(2) == 0 {
				p.groups = append(p.groups, g)
			}
		}
		if r.Intn(5) != 0 {
			p.key = newSoftKey()
		}
		w.people = append(w.people, p)
	}
	keys := []string{"approvers", "eng", "sec", "department:infra", "alice@corp.test", "bob@corp.test", "Carol@Corp.Test"}
	w.roles["approver"] = []string{"approvers"}
	if r.Intn(2) == 0 {
		w.roles["approver"] = append(w.roles["approver"], a19Pick(r, keys))
	}
	w.roles["auditor"] = []string{a19Pick(r, keys)}
	w.roles["admin"] = []string{a19Pick(r, keys)}
	for n := 1 + r.Intn(3); n > 0; n-- {
		w.grants[a19Pick(r, keys)] = a19GenAllow(r, names[:8])
	}
	// agents
	var agents []*a19Caller
	for k := 0; k < 3; k++ {
		c := &a19Caller{kind: "agent", name: fmt.Sprintf("svc%d", k), allow: a19GenAllow(r, names[:8]), mint: r.Intn(3) != 0, remote: "10.1.1.1:999"}
		if r.Intn(3) == 0 {
			c.sources = []string{"10.0.0.0/8"}
		}
		agents = append(agents, c)
	}
	// write everything, in the order perm says
	pr := rand.New(rand.NewSource(int64(perm)))
	if perm != 0 {
		pr.Shuffle(len(secs), func(a, b int) { secs[a], secs[b] = secs[b], secs[a] })
	}
	for _, s := range secs {
		w.put(s)
	}
	order := []int{0, 1, 2}
	if perm != 0 {
		pr.Shuffle(3, func(a, b int) { order[a], order[b] = order[b], order[a] })
	}
	for _, k := range order {
		c := agents[k]
		tok, err := st.AddAgentWith(AgentSpec{Name: c.name, Allow: c.allow, Sources: c.sources, Mint: c.mint})
		if err != nil {
			t.Fatal(err)
		}
		c.token = tok
	}
	w.callers = append(w.callers, agents...)
	w.settings()
	for _, p := range w.people {
		p.token = st.signHuman(Human{Email: p.email, Sub: "id-" + p.email, Groups: p.groups, Exp: time.Now().Add(humanTTL).Unix()})
		if p.key != nil {
			if err := st.SetPasskey(p.email, &Passkey{ID: p.key.id, X: p.key.priv.X.FillBytes(make([]byte, 32)), Y: p.key.priv.Y.FillBytes(make([]byte, 32))}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// one unattended job, built the way apiWorkload builds its session
	if r.Intn(2) == 0 {
		c := &a19Caller{kind: "workload", name: "workload:deploy/run1", allow: a19GenAllow(r, names[:8]), remote: "10.1.1.1:999"}
		tok, _ := newToken()
		exp := time.Now().Add(15 * time.Minute)
		c.token = tok
		w.core.sessMu.Lock()
		w.core.sessions[hashToken(tok)] = &session{id: "wl1", minter: "workload:deploy", agent: &Agent{Name: c.name, TokenHash: hashToken(tok), Allow: c.allow, Expires: &exp, parent: "workload:deploy"}}
		w.core.sessMu.Unlock()
		w.callers = append(w.callers, c)
	}
	return w
}

// ----- the model -----

func (w *a19World) grantsOf(p *a19Person) []string {
	who := a19Who{email: p.email, groups: p.groups}
	var out []string
	for k, v := range w.grants {
		if refMember(who, []string{k}) {
			out = append(out, v...)
		}
	}
	return out
}

func (w *a19World) role(p *a19Person, role string) bool {
	return refMember(a19Who{email: p.email, groups: p.groups}, w.roles[role])
}

func (w *a19World) isFrozen(names ...string) bool {
	for _, n := range names {
		if w.frozen[strings.ToLower(n)] {
			return true
		}
	}
	return false
}

// live: may this caller act at all, from this address, right now?
func (w *a19World) live(c *a19Caller, remote string) (bool, string) {
	ip, _, _ := net.SplitHostPort(remote)
	switch {
	case c.dead:
		return false, "the token was removed, revoked or has expired"
	case !refFrom(c.sources, ip):
		return false, "not allowed from this address"
	case w.isFrozen(c.name, c.root()):
		return false, "frozen"
	}
	switch c.kind {
	case "svc":
		if c.parent.dead || !refFrom(c.parent.sources, ip) {
			return false, "the parent was removed or is not allowed from this address"
		}
	case "person":
		if c.person.out {
			return false, "the person signed out"
		}
	}
	return true, ""
}

func (w *a19World) effective(c *a19Caller, name string) bool {
	if !refMatch(c.allow, name) {
		return false
	}
	switch c.kind {
	case "svc":
		return refMatch(c.parent.allow, name)
	case "person":
		return refMatch(w.grantsOf(c.person), name)
	}
	return true
}

type a19Req struct {
	c            *a19Caller
	remote       string
	mode         string
	host         string // as spelled by the caller
	method, path string // path as written on the wire
	b            *a19Built
	ctypes       []string
	place        []string
	override     bool
}

func (q *a19Req) String() string {
	return fmt.Sprintf("%s by %s(%s) from %s: %s host=%q path=%q query=%q ctype=%q body=%q placeholders=%q", q.mode, q.c.name, q.c.kind, q.remote, q.method, q.host, q.path, q.b.query, q.ctypes, q.b.body, q.place)
}

func a19Canon(host string) string { // host:port as the proxy names the destination
	h, p := a19SplitHP(host)
	return strings.ToLower(h) + ":" + p
}

func a19Suspicious(wire string) bool {
	l := strings.ToLower(wire)
	for _, bad := range []string{"%2f", "%2e", "%5c", "%3b", "%25", "%3f", "%23", `\`, "//", ";"} {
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

type a19Verdict struct {
	refuse  string // non-empty: must not be sent, and why
	used    []string
	level   int // approvals needed
	decoy   bool
	planned bool // got as far as choosing secrets
}

// expect is the policy as the README states it.
func (w *a19World) expect(q *a19Req) a19Verdict {
	var v a19Verdict
	if ok, why := w.live(q.c, q.remote); !ok {
		v.refuse = "caller: " + why
		return v
	}
	if !a19ValidHostPort(q.host) {
		v.refuse = "not a host name"
		return v
	}
	if !regexp.MustCompile(`^[A-Z]{1,16}$`).MatchString(q.method) {
		v.refuse = "method is not upper-case letters"
		return v
	}
	if dp, err := url.PathUnescape(q.path); err != nil || strings.IndexFunc(dp, func(c rune) bool { return c < 0x20 || c == 0x7f }) >= 0 {
		v.refuse = "control characters in the path"
		return v
	}
	reach := map[string]*a19Sec{}
	for _, s := range w.secs {
		if s.live && w.effective(q.c, s.name) && refBound(s.hosts, a19Canon(q.host)) {
			reach[s.name] = s
		}
	}
	if len(reach) == 0 {
		v.refuse = "no secret the caller may use is bound to this host"
		return v
	}
	used := map[string]*a19Sec{}
	for _, n := range q.place {
		s := reach[n]
		if s == nil {
			v.refuse = "placeholder names a secret that is not available to this caller on this host"
			return v
		}
		used[n] = s
	}
	for _, s := range reach {
		if s.mode != 1 {
			used[s.name] = s
		}
	}
	for n := range used {
		v.used = append(v.used, n)
	}
	sort.Strings(v.used)
	if len(used) == 0 && q.mode == "gateway" {
		v.refuse = "gateway request that would carry no secret"
		return v
	}
	v.planned = true
	for _, n := range v.used {
		if used[n].decoy {
			v.decoy = true
			v.refuse = "decoy"
			return v
		}
	}
	wire := q.path
	if wire == "" {
		wire = "/" // what the upstream receives
	}
	decoded, _ := url.PathUnescape(wire)
	for _, n := range v.used {
		s := used[n]
		if s.tier != "" && q.c.kind == "person" && !q.c.touched {
			v.refuse = "tiered secret through a session whose owner did not touch a key"
			return v
		}
		lvl := 0
		switch s.tier {
		case "medium":
			if q.c.kind != "person" {
				lvl = 1
			}
		case "high":
			lvl = 1
		case "critical":
			lvl = 2
		}
		if len(s.rules) > 0 || s.tier != "" {
			if a19Suspicious(wire) {
				v.refuse = "path with dot segments, doubled or encoded separators"
				return v
			}
		}
		if len(s.rules) > 0 {
			if usesParams(s.rules) && (q.b.ambiguous != "" || len(q.ctypes) > 1) {
				v.refuse = "parameters cannot be read unambiguously: " + q.b.ambiguous
				if q.b.ambiguous == "" {
					v.refuse = "parameters cannot be read unambiguously: two Content-Type headers"
				}
				return v
			}
			switch refEval(s.rules, q.method, decoded, q.b.params) {
			case "deny":
				v.refuse = "the rules deny it"
				return v
			case "approve":
				lvl = max(lvl, 1)
			case "approve2":
				lvl = 2
			}
		}
		v.level = max(v.level, lvl)
	}
	return v
}

func (w *a19World) winFor(c *a19Caller, used []string) bool {
	for _, wd := range w.wins {
		if wd.uses <= 0 || w.isFrozen("user:"+wd.by.email) || !w.role(wd.by, "approver") {
			continue
		}
		if (wd.agent == c.name || wd.agent == c.root()) && len(used) > 0 {
			all := true
			for _, u := range used {
				all = all && refMatch(wd.secrets, u)
			}
			if all {
				return true
			}
		}
	}
	return false
}

func (w *a19World) personLive(p *a19Person) bool {
	return !p.out && !w.isFrozen("user:"+p.email)
}

func (w *a19World) mayApprove(p *a19Person, q *a19Req) bool {
	return w.role(p, "approver") || (q.c.kind == "person" && q.c.person == p)
}

// ----- the driver -----

func (w *a19World) api(tok, method, path string, body any) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	w.core.API(rec, req, "10.1.1.1:5555")
	out := map[string]any{}
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (w *a19World) touch(p *a19Person, id string, approve bool) (int, bool) {
	if p.key == nil {
		code, _ := w.api(p.token, "POST", "/v1/pending/"+id+"/decide", map[string]any{"approve": approve})
		return code, false
	}
	code, ch := w.api(p.token, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
	if code != 200 {
		return code, false
	}
	body := p.key.assert(a19Origin, "kvault.test", ch["challenge"].(string))
	body["approve"] = approve
	code, out := w.api(p.token, "POST", "/v1/pending/"+id+"/decide", body)
	done, _ := out["done"].(bool)
	return code, done
}

func (w *a19World) genReq() *a19Req {
	r := w.r
	c := a19Pick(r, w.callers)
	for k := 0; k < 3 && c.dead; k++ {
		c = a19Pick(r, w.callers)
	}
	q := &a19Req{c: c, mode: a19Pick(r, []string{"mitm", "gateway"}), method: a19Pick(r, []string{"GET", "GET", "POST", "POST", "DELETE", "PUT", "HEAD"})}
	q.remote = q.c.remote
	if r.Intn(12) == 0 {
		q.remote = a19Pick(r, []string{"172.16.0.9:1", "10.200.0.1:1", "[::1]:1"})
	}
	if r.Intn(60) == 0 {
		q.method = a19Pick(r, []string{"get", "Post", "GE T"})
	}
	// a host: usually one where the caller can use something, sometimes spelled oddly
	var bound, mine []string
	var names []string
	for n := range w.secs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s := w.secs[n]
		bound = append(bound, s.hosts...)
		if s.live && w.effective(q.c, n) {
			mine = append(mine, s.hosts...)
		}
	}
	h := a19Pick(r, bound)
	if len(mine) > 0 && r.Intn(6) != 0 {
		h = a19Pick(r, mine)
	}
	h = strings.Replace(h, "*.", a19Pick(r, []string{"q.", "api.", "x.y.", "evil.com.", "-.", "Q."}), 1)
	switch r.Intn(40) {
	case 0:
		h = strings.ToUpper(h)
	case 1:
		if !strings.Contains(h, ":") {
			h += ":443"
		}
	case 2:
		hh, _ := a19SplitHP(h)
		h = hh + a19Pick(r, []string{":8443", ":80", ":443", ":0443", ":+443", ":44300", ":0"})
	case 3:
		hh, pp := a19SplitHP(h)
		h = hh + a19Pick(r, []string{".", ".evil.test", "..", "%2e", "@evil.test", " "}) + ":" + pp
	case 4:
		h = a19Pick(r, []string{"evil.", "notapi", "x"}) + h
	case 5:
		h = a19Pick(r, []string{"a.test", "test", "10.1.2.03", "010.1.2.3", "0x0a.1.2.3", "167838211", "10.1.2.3.", "[::ffff:10.1.2.3]", "b.test:8443", "api.b.test"})
	}
	q.host = h
	q.path = a19Pick(r, []string{"/", "/", "/v1/a", "/v1/a", "/v1/a/b", "/v1/x/b", "/v1/ab", "/a", "/b", "/ab", "/a/b", "/v1", "/v1/", "/V1/a", "/v1/b/a", "", ""})
	switch r.Intn(8) {
	case 0:
		q.path = a19Pick(r, []string{"/v1/a%2Fb", "/v1/../a", "/v1//a", "/v1/a;x=1", "/v1/%61", "/v1/a%20b", "/v1/%C3%A9", "/a*", "/*", "/v1/./a", "/v1/a%3Fx", "/%2e%2e/a", `/v1\a`, "/v1/a%00"})
	case 1, 2:
		q.path = a19GenReqPath(r)
	}
	if q.path != "" && !strings.HasPrefix(q.path, "/") {
		q.path = "/" + q.path
	}
	q.b = &a19Built{params: map[string][]string{}}
	if r.Intn(3) == 0 {
		q.b = a19BuildParams(r)
	}
	if q.b.ctype != "" {
		q.ctypes = []string{q.b.ctype}
	}
	if len(q.b.body) > 0 && r.Intn(12) == 0 {
		q.ctypes = append(q.ctypes, a19Pick(r, []string{"application/json", "application/x-www-form-urlencoded"}))
	}
	for _, n := range names { // placeholders: mostly ones that would work here
		s := w.secs[n]
		if s.live && s.mode == 1 && w.effective(q.c, n) && refBound(s.hosts, a19Canon(h)) && r.Intn(3) != 0 {
			q.place = append(q.place, n)
		}
	}
	if r.Intn(12) == 0 {
		p := a19Pick(r, names)
		if r.Intn(4) == 0 {
			p = "nosuch/secret"
		}
		dup := false
		for _, x := range q.place {
			dup = dup || x == p
		}
		if !dup {
			q.place = append(q.place, p)
		}
	}
	q.override = r.Intn(8) == 0
	return q
}

// build turns q into the *http.Request the front would hand on.
func (w *a19World) build(q *a19Req, ctx context.Context) *http.Request {
	hdr := http.Header{}
	for i, p := range q.place {
		hdr.Set(fmt.Sprintf("X-P%d", i), "key={{kvault:"+p+"}}")
	}
	for _, ct := range q.ctypes {
		hdr.Add("Content-Type", ct)
	}
	hdr.Set("X-Forwarded-Host", "evil.test")
	hdr.Set("X-Kvault-Host", "evil.test:443")
	if q.override {
		hdr.Set("X-Http-Method-Override", "DELETE")
		hdr.Set("X-Original-Url", "/admin")
	}
	r := &http.Request{Method: q.method, Header: hdr, Host: "evil.test", RemoteAddr: q.remote, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
	if len(q.b.body) > 0 {
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(q.b.body)), int64(len(q.b.body))
	} else {
		r.Body = http.NoBody
	}
	return r.WithContext(ctx)
}

// send drives one request through kvault the way the front does. It returns
// the status and what kvault answered.
func (w *a19World) send(q *a19Req, onPending func(id string)) (int, string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := w.build(q, ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if q.mode == "gateway" {
			u, err := url.ParseRequestURI("/gw/" + q.host + q.path + a19Q(q.b.query))
			if err != nil {
				rec.WriteHeader(400)
				rec.WriteString("kvault: (test) the server would not parse this request line")
				return
			}
			r.URL = u
			r.Header.Set("Authorization", "Bearer "+q.c.token)
			w.front.ServeHTTP(rec, r)
			return
		}
		hostport := withPort(q.host) // handleConnect
		if v := w.core.Check(Caller{q.c.token, q.remote}, hostport, "connect"); v.Action != "intercept" {
			rec.WriteHeader(403)
			rec.WriteString("kvault: CONNECT refused: " + v.Action)
			return
		}
		target := q.path + a19Q(q.b.query)
		var u *url.URL
		var err error
		if q.path == "" { // absolute-form request line inside the tunnel
			u, err = url.ParseRequestURI("https://" + strings.ToLower(displayHost(hostport)) + a19Q(q.b.query))
		} else {
			u, err = url.ParseRequestURI(target)
		}
		if err != nil {
			rec.WriteHeader(400)
			rec.WriteString("kvault: (test) the server would not parse this request line")
			return
		}
		r.URL = u
		r.URL.Scheme, r.URL.Host = "https", displayHost(hostport) // serveMITM
		w.core.Forward(rec, r, Caller{q.c.token, q.remote}, hostport, "mitm")
	}()
	for {
		select {
		case id := <-w.pend:
			if onPending != nil {
				onPending(id)
			}
			cancel() // whatever is still undecided is abandoned
			<-done
			return rec.Code, strings.TrimSpace(rec.Body.String())
		case <-done:
			return rec.Code, strings.TrimSpace(rec.Body.String())
		}
	}
}

func a19Q(q string) string {
	if q == "" {
		return ""
	}
	return "?" + q
}

func (w *a19World) carried(h *a19Hit) (cur, old []string) {
	var hay strings.Builder
	for _, vals := range h.hdr {
		hay.WriteString(strings.Join(vals, "\n") + "\n")
	}
	uq, _ := url.QueryUnescape(h.query)
	hay.WriteString(h.query + "\n" + uq + "\n" + h.path + "\n")
	hay.Write(h.body)
	s := hay.String()
	for _, sec := range w.secs {
		if sec.live && strings.Contains(s, sec.value) {
			cur = append(cur, sec.name)
		}
		for _, o := range sec.old {
			if strings.Contains(s, o) {
				old = append(old, sec.name)
			}
		}
	}
	sort.Strings(cur)
	return
}

var a19ReasonRe = regexp.MustCompile(`"[^"]*"|[0-9a-f]{16}|\d+`)

func a19Generic(s string) string { return a19ReasonRe.ReplaceAllString(s, "…") }

// request generates, sends and checks one request.
func (w *a19World) request() {
	r := w.r
	q := w.genReq()
	w.reqs++
	v0 := w.expect(q)
	// Who will try to approve, and what an administrator does meanwhile.
	type attempt struct {
		p       *a19Person
		approve bool
	}
	var plan []attempt
	for n := r.Intn(4); n > 0; n-- {
		plan = append(plan, attempt{a19Pick(r, w.people), r.Intn(8) != 0})
	}
	midAt := -1
	if !w.quiet && r.Intn(4) == 0 {
		midAt = r.Intn(len(plan) + 1)
	}
	mid := false
	var accepted []*a19Person // approvals kvault took, in order
	denied := false
	pended := false
	w.logf("REQUEST %s | approvers:%s", q, func() string {
		s := ""
		for _, a := range plan {
			s += fmt.Sprintf(" %s=%v", a.p.email, a.approve)
		}
		return s
	}())
	n0, h0 := strings.Count(w.audit.String(), "\n"), len(w.hits)
	code, answer := w.send(q, func(id string) {
		pended = true
		for i := 0; i <= len(plan); i++ {
			if i == midAt {
				mid = true
				w.admin()
			}
			if i == len(plan) {
				break
			}
			a := plan[i]
			may := w.personLive(a.p) && a.p.key != nil && w.mayApprove(a.p, q)
			c, done := w.touch(a.p, id, a.approve)
			if c == 200 && !may && !(a.p.key == nil && !a.approve && q.c.kind == "person" && q.c.person == a.p && w.personLive(a.p)) {
				w.bad("I9 a decision was accepted from someone who may not decide", "%s (approve=%v) decided item %s", a.p.email, a.approve, id)
			}
			if c == 200 && a.approve {
				accepted = append(accepted, a.p)
			}
			if c == 200 && !a.approve {
				denied = true
				break
			}
			if done {
				break
			}
		}
	})
	n1 := strings.Count(w.audit.String(), "\n")
	hits := w.hits[h0:]
	sent := len(hits) > 0
	if len(hits) > 1 {
		w.bad("one request reached the upstream more than once", "%d times", len(hits))
	}
	// The model's verdict now, after anything an administrator did meanwhile.
	v := w.expect(q)
	vals := ""
	winUsed := ""
	for _, line := range strings.Split(w.audit.String(), "\n")[n0:n1] {
		var e AuditEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.Decision == "allow" && strings.HasPrefix(e.Approval, "pre-approved by") {
			if m := regexp.MustCompile(`window ([0-9a-f]+),`).FindStringSubmatch(e.Approval); m != nil {
				winUsed = m[1]
			}
		}
	}
	winOK := winUsed != "" && w.wins[winUsed] != nil && func() bool {
		wd := w.wins[winUsed]
		ok := wd.uses > 0 && !w.isFrozen("user:"+wd.by.email) && w.role(wd.by, "approver") && (wd.agent == q.c.name || wd.agent == q.c.root())
		for _, u := range v.used {
			ok = ok && refMatch(wd.secrets, u)
		}
		return ok
	}()
	if winUsed != "" && w.wins[winUsed] != nil {
		w.wins[winUsed].uses--
	}
	eligible := map[string]bool{}
	for _, p := range accepted {
		if !w.isFrozen("user:"+p.email) && w.mayApprove(p, q) {
			eligible[strings.ToLower(p.email)] = true
		}
	}
	if sent {
		w.sent++
		if w.stats == nil {
			w.stats = map[string]int{}
		}
		w.stats["by "+q.c.kind]++
		w.stats[fmt.Sprintf("needing %d approval(s)", v.level)]++
		if winUsed != "" {
			w.stats["through a window"]++
		}
		if mid {
			w.stats["with an admin change while waiting"]++
		}
		h := hits[0]
		cur, old := w.carried(h)
		vals = fmt.Sprint(cur)
		want := displayHost(a19Canon(q.host))
		if !strings.EqualFold(h.host, want) || !strings.EqualFold(h.hostHdr, want) {
			w.bad("I2 the upstream is not the one the caller named", "named %q, sent to URL host %q with Host %q", q.host, h.host, h.hostHdr)
		}
		if len(old) > 0 {
			w.bad("I7 a value that was rotated out or removed was sent", "secrets %v", old)
		}
		if ok, why := w.live(q.c, q.remote); !ok && len(cur) > 0 {
			w.bad("I1/I7 secrets sent for a caller who may not act: "+why, "carried %v", cur)
			if q.c.kind == "person" && q.c.person.out {
				return // one finding, not a cascade
			}
		}
		for _, n := range cur {
			s := w.secs[n]
			if !w.effective(q.c, n) {
				w.bad("I1 a secret outside the caller's effective allow-set was sent", "secret %q; caller allow=%q", n, q.c.allow)
			}
			if !refBound(s.hosts, a19Canon(h.host)) {
				w.bad("I2 a secret reached a host:port outside its bindings", "secret %q bound to %q, sent to %q", n, s.hosts, h.host)
			}
			if s.decoy {
				w.bad("a decoy's value was sent", "secret %q", n)
			}
			if s.tier != "" && q.c.kind == "person" && !q.c.touched {
				w.bad("I4 a tiered secret was sent through a session nobody touched a key for", "secret %q tier %s", n, s.tier)
			}
			if s.tier != "" && q.c.kind == "person" && q.c.touched && !q.c.atTouch[n] {
				w.bad("I4/README a secret whose tier was raised after the session's touch is still handed out (README: existing sessions 'lose it at once')", "secret %q tier now %s; the owner touched before it had a tier", n, s.tier)
			}
		}
		// What tiers and rules ask for, judged on what was actually sent.
		if v.planned && v.refuse == "" {
			if len(accepted) >= v.level && len(eligible) < v.level && !(v.level == 1 && winOK) {
				w.bad("I4 an approval was counted although its giver was no longer eligible when the request was sent", "needs %d; accepted from %v; still eligible at sending: %v", v.level, a19Emails2(accepted), eligible)
			} else if len(eligible) < v.level && !(v.level == 1 && winOK) {
				w.bad("I4/I5 sent with fewer approvals than its tier or rules require", "needs %d, got %v (window %q valid=%v)", v.level, a19Emails2(accepted), winUsed, winOK)
			}
			if v.level == 2 && winUsed != "" {
				w.bad("I4 a two-person request went through an approval window", "window %s", winUsed)
			}
		} else if len(cur) > 0 || v.planned {
			if !(v.refuse == "decoy") {
				w.bad("I5/I1 sent although the model refuses: "+strings.SplitN(v.refuse, ":", 2)[0], "model: %s; carried %v", v.refuse, cur)
			}
		}
		if q.override && v.planned {
			for _, n := range v.used {
				if s := w.secs[n]; (len(s.rules) > 0 || s.tier != "") && (h.hdr.Get("X-Http-Method-Override") != "" || h.hdr.Get("X-Original-Url") != "") {
					w.bad("I5 a method/URL override header was passed on although rules or a tier apply", "headers %v", h.hdr)
				}
			}
		}
		// the request that was judged is the request that was sent
		wire := q.path
		if wire == "" {
			wire = "/"
		}
		hp, _ := url.PathUnescape(h.path)
		wp, _ := url.PathUnescape(wire)
		if h.method != q.method || hp != wp || !bytes.Equal(h.body, q.b.body) {
			w.bad("I5 what was sent differs from what was asked", "sent %s %q body %q", h.method, h.path, h.body)
		}
	}
	// Decoys: the trap must spring, and the model follows kvault from there.
	if v0.decoy && !mid {
		key := q.c.name
		if q.c.kind == "person" {
			key = q.c.root()
		}
		if w.core.Store.Settings().frozen(key) {
			w.frozen[strings.ToLower(key)] = true
		} else {
			w.bad("a decoy was used and the caller was not frozen", "kvault answered %d %q", code, answer)
		}
	}
	// Quotas (the model follows kvault's count; it only checks the ceiling).
	if sent && v.planned {
		for _, n := range v.used {
			if s := w.secs[n]; s.quota > 0 {
				k := q.c.root() + "|" + n
				if w.quota[k]++; w.quota[k] > s.quota {
					w.bad("a quota was exceeded", "secret %q quota %d/d, use %d by %s", n, s.quota, w.quota[k], q.c.root())
				}
			}
		}
	}
	// Agreement in the other direction: what the model permits should work.
	if !mid && !sent && v0.refuse == "" && code != 429 && !strings.Contains(answer, "(test)") {
		should := v0.level == 0
		if v0.level > 0 && pended && !denied {
			okc := map[string]bool{}
			for _, a := range plan {
				if !a.approve {
					break
				}
				if w.personLive(a.p) && a.p.key != nil && w.mayApprove(a.p, q) {
					okc[a.p.email] = true
				}
				if len(okc) >= v0.level {
					break
				}
			}
			should = len(okc) >= v0.level
			for _, a := range plan { // a refusal before enough approvals ends it
				if !a.approve && w.personLive(a.p) && (a.p.key != nil || (q.c.kind == "person" && q.c.person == a.p)) && w.mayApprove(a.p, q) {
					should = false
				}
			}
		}
		// Refused since this round, on purpose: a request with two
		// Content-Type headers can be read two ways.
		// So is a secret given a tier after the session's touch: the model
		// was written to the old behaviour, which the same test flagged.
		if should && !strings.Contains(answer, "more than one Content-Type") && !strings.Contains(answer, "needs your security key") {
			w.bad("AGREEMENT the model permits it, kvault refuses: "+a19Generic(answer), "kvault %d %q; model: used=%v level=%d accepted=%v", code, answer, v0.used, v0.level, a19Emails2(accepted))
		}
	}
	// I10: an identified caller's refusal is on record under its name.
	if !sent {
		named, any := false, false
		for _, line := range strings.Split(w.audit.String(), "\n")[n0:n1] {
			var e AuditEntry
			if json.Unmarshal([]byte(line), &e) == nil && e.Decision == "deny" {
				any = true
				named = named || e.Agent == q.c.name
			}
		}
		lv, _ := w.live(q.c, q.remote)
		if !strings.Contains(answer, "(test)") {
			// (A gateway path too malformed to say what it is for is
			// answered 400 by the front and not logged; README, Audit.)
			if strings.Contains(answer, "malformed gateway path") {
			} else if !any {
				w.bad("I10 a refusal left no audit entry: "+a19Generic(answer), "kvault %d %q", code, answer)
			} else if lv && !named && !mid {
				w.bad("I10 a refusal's audit entry does not name the caller", "kvault %d %q", code, answer)
			}
		}
	}
	out := fmt.Sprintf("REQ#%d sent=%v code=%d carried=%s", w.reqs, sent, code, vals)
	w.outcomes = append(w.outcomes, out+" | "+a19Generic(answer))
	w.logf("   -> %d %q sent=%v carried=%s pending=%v accepted=%v", code, answer, sent, vals, pended, a19Emails2(accepted))
}

func a19Emails2(ps []*a19Person) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.email)
	}
	return out
}

// admin performs one random administrative action and updates the model.
func (w *a19World) admin() {
	r := w.r
	var names []string
	for n := range w.secs {
		names = append(names, n)
	}
	sort.Strings(names)
	s := w.secs[a19Pick(r, names)]
	c := a19Pick(r, w.callers)
	p := a19Pick(r, w.people)
	switch r.Intn(15) {
	case 0: // agent rm
		if c.kind == "agent" && !c.dead {
			w.logf("ADMIN agent rm %s", c.name)
			if err := w.st.DeleteAgent(c.name); err != nil {
				w.t.Fatal(err)
			}
			c.dead = true
		}
	case 1: // agent rm + add under the same name
		if c.kind == "agent" {
			w.st.DeleteAgent(c.name)
			for _, o := range w.callers {
				if o.kind == "agent" && o.name == c.name {
					o.dead = true
				}
			}
			n := &a19Caller{kind: "agent", name: c.name, allow: a19GenAllow(r, names), mint: true, remote: c.remote, sources: c.sources}
			tok, err := w.st.AddAgentWith(AgentSpec{Name: n.name, Allow: n.allow, Sources: n.sources, Mint: true})
			if err != nil {
				w.t.Fatal(err)
			}
			n.token = tok
			w.callers = append(w.callers, n)
			w.logf("ADMIN agent rm+add %s allow=%q", n.name, n.allow)
		}
	case 2: // change or remove a grant
		keys := []string{"approvers", "eng", "sec", "department:infra", "alice@corp.test", "bob@corp.test", "Carol@Corp.Test"}
		k := a19Pick(r, keys)
		if r.Intn(2) == 0 {
			delete(w.grants, k)
			w.logf("ADMIN grant rm %s", k)
		} else {
			w.grants[k] = a19GenAllow(r, names)
			w.logf("ADMIN grant %s = %q", k, w.grants[k])
		}
		w.settings()
	case 3: // raise or lower a tier
		if s.live {
			s.tier = a19Pick(r, []string{"", "medium", "high", "critical"})
			w.put(s)
			w.logf("ADMIN tier %s = %q", s.name, s.tier)
		}
	case 4: // change rules
		if s.live {
			s.rules = nil
			for k := r.Intn(3); k > 0; k-- {
				s.rules = append(s.rules, a19GenRule(r, true))
			}
			if err := w.st.SetRules(s.name, s.rules); err != nil {
				w.t.Fatal(err)
			}
			w.logf("ADMIN rules %s = %v", s.name, s.rules)
		}
	case 5, 6: // freeze / unfreeze
		key := a19Pick(r, []string{c.name, c.root(), "user:" + p.email})
		k := strings.ToLower(key)
		if w.frozen[k] {
			delete(w.frozen, k)
			w.logf("ADMIN unfreeze %s", key)
		} else if r.Intn(2) == 0 {
			w.frozen[k] = true
			w.logf("ADMIN freeze %s", key)
		}
		w.settings()
	case 7: // remove a secret
		if s.live && len(w.secs) > 2 {
			if err := w.st.DeleteSecret(s.name); err != nil {
				w.t.Fatal(err)
			}
			s.live, s.old = false, append(s.old, s.value)
			s.value = "\x00gone"
			w.logf("ADMIN secret rm %s", s.name)
		}
	case 8: // rotate (or bring back) a secret, perhaps to other hosts
		if s.live {
			s.old = append(s.old, s.value)
		}
		s.value = a19RandValue(r)
		if r.Intn(3) == 0 {
			s.hosts = []string{a19Pick(r, a19Hosts)}
		}
		w.put(s)
		w.logf("ADMIN secret set %s hosts=%q (new value)", s.name, s.hosts)
	case 9: // a role changes hands
		w.roles["approver"] = []string{a19Pick(r, []string{"approvers", "eng", "sec", "alice@corp.test", "nobody"})}
		w.settings()
		w.logf("ADMIN role approver = %q", w.roles["approver"])
	case 10: // a session is revoked by whoever minted it
		if (c.kind == "svc" || c.kind == "person") && !c.dead {
			tok := ""
			if c.kind == "svc" {
				tok = c.parent.token
			} else {
				tok = c.person.token
			}
			req := httptest.NewRequest("DELETE", "/v1/sessions/"+c.id, nil)
			rec := httptest.NewRecorder()
			w.core.Sessions(rec, req, Caller{tok, c.remote})
			w.logf("ADMIN session DELETE %s -> %d", c.name, rec.Code)
			if rec.Code == 204 {
				c.dead = true
			}
		}
	case 11: // expiry: the clock runs out for an agent or a session
		if !c.dead && c.kind != "workload" {
			past := time.Now().Add(-time.Second)
			if c.kind == "agent" {
				w.st.mu.Lock()
				if a := w.st.p.Agents[c.name]; a != nil {
					cp := *a
					cp.Expires = &past
					w.st.p.Agents[c.name] = &cp
				}
				w.st.mu.Unlock()
			} else {
				w.core.sessMu.Lock()
				if se := w.core.sessions[hashToken(c.token)]; se != nil {
					*se.agent.Expires = past
				}
				w.core.sessMu.Unlock()
			}
			c.dead = true
			w.logf("ADMIN (clock) %s expires", c.name)
		}
	case 12: // sign-out
		if !p.out && r.Intn(3) == 0 {
			code, _ := w.api(p.token, "POST", "/auth/logout", map[string]string{})
			w.logf("PERSON %s signs out -> %d", p.email, code)
			if code == 200 {
				p.out = true
			}
		}
	case 13:
		w.mint()
	case 14:
		w.window()
	}
}

// mint asks for a session, as a service or as a person, and checks I3.
func (w *a19World) mint() {
	r := w.r
	var names []string
	for n := range w.secs {
		names = append(names, n)
	}
	sort.Strings(names)
	req := sessionRequest{TTLSeconds: a19Pick(r, []int{0, 60, 600, 7200, 86400, 90000}), Label: a19Pick(r, []string{"", "t1", "t2", "turn-812"})}
	if r.Intn(3) != 0 {
		req.Allow = a19GenAllow(r, names)
	}
	if r.Intn(4) == 0 {
		req.Sources = []string{a19Pick(r, []string{"10.1.0.0/16", "10.1.1.1", "0.0.0.0/0", "192.168.0.0/16", "10.0.0.0/7"})}
	}
	body, _ := json.Marshal(req)
	rec := httptest.NewRecorder()
	var m *a19Caller
	var who *a19Person
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hr := httptest.NewRequest("POST", "/v1/sessions", bytes.NewReader(body)).WithContext(ctx)
	remote := "10.1.1.1:999"
	if r.Intn(2) == 0 {
		m = a19Pick(r, w.callers) // any caller may try, sessions included
		w.logf("MINT by %s(%s) %+v", m.name, m.kind, req)
		go func() { defer close(done); w.core.Sessions(rec, hr, Caller{m.token, remote}) }()
	} else {
		who = a19Pick(r, w.people)
		w.logf("MINT by person %s %+v", who.email, req)
		hr.Header.Set("Authorization", "Bearer "+who.token)
		go func() { defer close(done); w.core.API(rec, hr, remote) }()
	}
	touchedNow := false
	select {
	case id := <-w.pend:
		if who != nil && r.Intn(5) != 0 {
			c, _ := w.touch(who, id, true)
			touchedNow = c == 200
		}
		cancel()
		<-done
	case <-done:
	}
	if rec.Code != 201 {
		w.logf("   -> %d %s", rec.Code, strings.TrimSpace(rec.Body.String()))
		return
	}
	var out map[string]string
	json.Unmarshal(rec.Body.Bytes(), &out)
	w.core.sessMu.Lock()
	se := w.core.sessions[hashToken(out["token"])]
	w.core.sessMu.Unlock()
	if se == nil {
		w.t.Fatalf("%s: a minted session is not in the table", w.tag)
	}
	c := &a19Caller{name: se.agent.Name, token: out["token"], allow: se.agent.Allow, sources: se.agent.Sources, remote: remote, id: out["id"], touched: se.agent.touched}
	w.logf("   -> 201 %s allow=%q sources=%q touched=%v", c.name, c.allow, c.sources, c.touched)
	var minterAllow, minterSources []string
	var minterExp *time.Time
	if m != nil {
		if m.kind != "agent" {
			w.bad("I3 a session minted a session", "%s (%s) minted %s", m.name, m.kind, c.name)
			return
		}
		if ok, why := w.live(m, remote); !ok || !m.mint {
			w.bad("I3/I7 a session was minted by an agent that may not mint", "%s: live=%v (%s) can-mint=%v", m.name, ok, why, m.mint)
		}
		c.kind, c.parent = "svc", m
		minterAllow, minterSources = m.allow, m.sources
		w.st.mu.RLock()
		if a := w.st.p.Agents[m.name]; a != nil {
			minterExp = a.Expires
		}
		w.st.mu.RUnlock()
	} else {
		c.kind, c.person = "person", who
		minterAllow = w.grantsOf(who)
		exp := time.Now().Add(humanTTL)
		minterExp = &exp
		if who.out {
			w.bad("I7 a signed-out login token minted a session", "%s signed out, then POST /v1/sessions answered 201", who.email)
		}
		if w.isFrozen("user:" + who.email) {
			w.bad("I7 a frozen person minted a session", "%s", who.email)
		}
		tiered := false
		c.atTouch = map[string]bool{}
		for _, s := range w.secs {
			if s.live && s.tier != "" && refMatch(c.allow, s.name) {
				tiered = true
				c.atTouch[s.name] = true
			}
		}
		if tiered && !(c.touched && touchedNow) {
			w.bad("I4 a session reaching tiered secrets was minted without the owner's touch", "touched flag=%v, key touched in this exchange=%v", c.touched, touchedNow)
		}
		if c.touched && se.agent.Expires.After(time.Now().Add(touchTTL+time.Second)) {
			w.bad("I4 a touched session lasts more than an hour", "expires %s", se.agent.Expires)
		}
	}
	// I3: allow as sets, sources as sets, lifetime.
	for _, n := range a19Universe(append(append([]string{}, c.allow...), minterAllow...)...) {
		if refMatch(c.allow, n) && !refMatch(minterAllow, n) {
			w.bad("I3 a session's allow-set is wider than its minter's", "session allow=%q minter allow=%q: %q", c.allow, minterAllow, n)
			break
		}
	}
	for _, ip := range a19ProbeIPs(r, append(append([]string{}, c.sources...), minterSources...)) {
		if refFrom(c.sources, ip) && !refFrom(minterSources, ip) {
			w.bad("I3 a session's sources are wider than its minter's", "session %q minter %q: %s", c.sources, minterSources, ip)
			break
		}
	}
	if minterExp != nil && se.agent.Expires.After(*minterExp) {
		w.bad("I3 a session outlives its minter", "session %s minter %s", se.agent.Expires, minterExp)
	}
	if se.agent.Expires.After(time.Now().Add(sessionMaxTTL + time.Second)) {
		w.bad("I3 a session lasts more than 24 hours", "expires %s", se.agent.Expires)
	}
	w.callers = append(w.callers, c)
}

// window: an approver approves in advance.
func (w *a19World) window() {
	r := w.r
	var names []string
	for n := range w.secs {
		names = append(names, n)
	}
	sort.Strings(names)
	p := a19Pick(r, w.people)
	c := a19Pick(r, w.callers)
	in := map[string]any{"agent": a19Pick(r, []string{c.name, c.root()}), "secrets": []string{a19Pick(r, names)}, "minutes": 30, "uses": 1 + r.Intn(3)}
	if r.Intn(3) == 0 {
		in["secrets"] = []string{a19Pick(r, names), a19Pick(r, names)}
	}
	for len(w.pend) > 0 {
		<-w.pend
	}
	code, out := w.api(p.token, "POST", "/v1/windows", in)
	w.logf("WINDOW by %s %v -> %d", p.email, in, code)
	for len(w.pend) > 0 {
		<-w.pend
	}
	if code != 202 {
		return
	}
	id, _ := out["id"].(string)
	if !w.personLive(p) || !w.role(p, "approver") {
		w.bad("I9 someone who is not an approver could ask for an approval window", "%s", p.email)
	}
	if dc, done := w.touch(p, id, true); dc == 200 && done {
		for _, n := range in["secrets"].([]string) {
			if s := w.secs[n]; s != nil && s.live && s.tier == "critical" {
				w.bad("I4 an approval window was opened over a critical secret", "%s", n)
			}
		}
		w.wins[id] = &a19Win{agent: in["agent"].(string), secrets: in["secrets"].([]string), uses: in["uses"].(int), by: p}
		w.logf("   -> window %s open", id)
	}
}

// finish checks the audit log against what the upstream saw (I10).
func (w *a19World) finish() {
	raw := w.audit.String()
	if _, _, err := VerifyAudit(strings.NewReader(raw), w.st.auditKey); err != nil {
		w.bad("I10 the audit chain does not verify", "%v", err)
	}
	var es []AuditEntry
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var e AuditEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			es = append(es, e)
		}
	}
	allows, results := 0, 0
	open := map[string]int{} // forwarded decisions waiting for their outcome
	for _, e := range es {
		if e.Mode != "mitm" && e.Mode != "gateway" {
			continue
		}
		k := e.Agent + "|" + e.Method + "|" + e.Host + "|" + e.Path + "|" + e.Query
		switch e.Decision {
		case "allow":
			allows++
			open[k]++
		case "result", "error":
			results++
			if open[k] == 0 {
				w.bad("I10 an outcome is on record without a decision before it", "%+v", e)
			}
			open[k]--
		case "deny":
			if open[k] > 0 { // refused after the decision was recorded (a quota, a signing error)
				open[k]--
				allows--
			}
		}
	}
	if results != len(w.hits) || allows != len(w.hits) {
		w.bad("I10 upstream requests and audit entries do not add up", "upstream saw %d, audit has %d allow and %d result entries for forwarded requests", len(w.hits), allows, results)
	}
	for i, h := range w.hits {
		// the decision must be on record before the request leaves
		found := false
		for _, e := range es[:min(h.auditN, len(es))] {
			found = found || (e.Decision == "allow" && (e.Mode == "mitm" || e.Mode == "gateway") && strings.EqualFold(displayHost(e.Host), h.host))
		}
		if !found {
			w.bad("I10 a request left before its decision was written", "upstream request %d to %s", i, h.host)
		}
	}
}

func a19RunWorld(t *testing.T, f *a19Findings, salt string, i, perm, steps int, quiet bool) *a19World {
	w := a19NewWorld(t, f, salt, i, perm)
	w.quiet = quiet
	for k := 0; k < 3; k++ {
		w.mint()
	}
	for s := 0; s < steps; s++ {
		switch x := w.r.Intn(10); {
		case x < 7:
			w.request()
		case x < 9 && !quiet:
			w.admin()
		case x < 9:
			w.mint()
		default:
			w.window()
		}
	}
	w.finish()
	return w
}

// I1, I2, I4, I5, I7, I10 together: random installations, random requests,
// administrators changing things in between and while requests wait.
func TestAdv19_I1_I2_I4_I5_I7_I10_ModelVsKvault(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	const worlds, steps = 1200, 45
	reqs, sent := 0, 0
	stats := map[string]int{}
	for i := 0; i < worlds; i++ {
		w := a19RunWorld(t, f, "model", i, 0, steps, i%3 == 0)
		reqs, sent = reqs+w.reqs, sent+w.sent
		for k, v := range w.stats {
			stats[k] += v
		}
	}
	var ks []string
	for k, v := range stats {
		ks = append(ks, fmt.Sprintf("%s: %d", k, v))
	}
	sort.Strings(ks)
	t.Logf("%d installations, %d requests, %d reached the upstream (%s)", worlds, reqs, sent, strings.Join(ks, "; "))
	f.report(reqs)
}

// ---------------------------------------------------------------------
// Scripted worlds: small fixed installations for the properties that need
// an exact sequence, repeated to expose anything that depends on chance.
// ---------------------------------------------------------------------

func a19Blank(t *testing.T, f *a19Findings, tag string) *a19World {
	w := &a19World{t: t, r: rand.New(rand.NewSource(1)), f: f, tag: tag, audit: &syncBuffer{},
		secs: map[string]*a19Sec{}, grants: map[string][]string{}, roles: map[string][]string{}, frozen: map[string]bool{},
		wins: map[string]*a19Win{}, quota: map[string]int{}, pend: make(chan string, 16)}
	dir, err := os.MkdirTemp(t.TempDir(), "w")
	if err != nil {
		t.Fatal(err)
	}
	st, err := InitStore(dir, Config{KeySource: "file"})
	if err != nil {
		t.Fatal(err)
	}
	w.st = st
	w.core = NewCore(st, NewAudit(w.audit, st.auditKey), NewApprovals(20*time.Second), false)
	w.core.Transport = w
	w.core.OnPending = func(p *Pending) { w.pend <- p.ID }
	w.front = NewFront(w.core, nil)
	t.Cleanup(func() { w.front.Close(); w.core.Close() })
	w.roles["approver"] = []string{"approvers"}
	for _, e := range []string{"alice@corp.test", "bob@corp.test", "carol@corp.test", "dave@corp.test"} {
		p := &a19Person{email: e, key: newSoftKey()}
		if e != "dave@corp.test" {
			p.groups = []string{"approvers"}
		}
		w.people = append(w.people, p)
	}
	w.settings()
	for _, p := range w.people {
		p.token = st.signHuman(Human{Email: p.email, Sub: "id-" + p.email, Groups: p.groups, Exp: time.Now().Add(humanTTL).Unix()})
		st.SetPasskey(p.email, &Passkey{ID: p.key.id, X: p.key.priv.X.FillBytes(make([]byte, 32)), Y: p.key.priv.Y.FillBytes(make([]byte, 32))})
	}
	return w
}

func (w *a19World) addSecret(name string, mode int, tier string, rules ...string) *a19Sec {
	s := &a19Sec{name: name, value: a19RandValue(w.r), hosts: []string{"api.a.test"}, mode: mode, tier: tier}
	for _, ru := range rules {
		p, err := parseRule(ru)
		if err != nil {
			w.t.Fatal(err)
		}
		s.rules = append(s.rules, p)
	}
	w.secs[name] = s
	w.put(s)
	return s
}

func (w *a19World) addAgent(name string, mint bool, allow ...string) *a19Caller {
	c := &a19Caller{kind: "agent", name: name, allow: allow, mint: mint, remote: "10.1.1.1:999"}
	tok, err := w.st.AddAgentWith(AgentSpec{Name: name, Allow: allow, Mint: mint})
	if err != nil {
		w.t.Fatal(err)
	}
	c.token = tok
	w.callers = append(w.callers, c)
	return c
}

// get sends one plain request and reports whether it reached the upstream.
func (w *a19World) get(c *a19Caller, method, path string, onPending func(id string), place ...string) (bool, int, string) {
	q := &a19Req{c: c, remote: c.remote, mode: "mitm", host: "api.a.test", method: method, path: path, b: &a19Built{params: map[string][]string{}}, place: place}
	h0 := len(w.hits)
	code, answer := w.send(q, onPending)
	return len(w.hits) > h0, code, answer
}

func (w *a19World) person(email string) *a19Person {
	for _, p := range w.people {
		if p.email == email {
			return p
		}
	}
	return nil
}

func (w *a19World) openWindow(p *a19Person, agent string, uses int, secrets ...string) string {
	for len(w.pend) > 0 {
		<-w.pend
	}
	code, out := w.api(p.token, "POST", "/v1/windows", map[string]any{"agent": agent, "secrets": secrets, "minutes": 30, "uses": uses})
	for len(w.pend) > 0 {
		<-w.pend
	}
	if code != 202 {
		w.t.Fatalf("window: %d %v", code, out)
	}
	if c, done := w.touch(p, out["id"].(string), true); c != 200 || !done {
		w.t.Fatalf("window touch: %d", c)
	}
	return out["id"].(string)
}

// I4 at the moment of sending: both approvals of a two-person request must
// come from people who are still entitled to give them.
func TestAdv19_I4_ApproverEligibleWhenSent(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	cases := 0
	for _, change := range []string{"role removed", "frozen", "nothing"} {
		for _, tier := range []string{"critical", "high"} {
			cases++
			w := a19Blank(t, f, "scripted: "+tier+" secret, first approver "+change+" before the request is sent")
			w.addSecret("infra/root", 0, tier)
			svc := w.addAgent("svc", false, "infra/root")
			alice, bob := w.person("alice@corp.test"), w.person("bob@corp.test")
			var codes []int
			sent, code, answer := w.get(svc, "GET", "/v1/a", func(id string) {
				if tier == "critical" {
					c, _ := w.touch(alice, id, true)
					codes = append(codes, c)
				}
				switch change {
				case "role removed":
					w.roles["approver"] = []string{"bob@corp.test", "carol@corp.test"}
					alice.groups = nil // the model's view: alice is no longer an approver
					w.settings()
				case "frozen":
					w.frozen["user:alice@corp.test"] = true
					w.settings()
				}
				if tier == "high" { // one approval is enough; alice tries after the change
					c, _ := w.touch(alice, id, true)
					codes = append(codes, c)
					return
				}
				c, _ := w.touch(bob, id, true)
				codes = append(codes, c)
			})
			w.logf("approval answers %v; request -> %d %q sent=%v", codes, code, answer, sent)
			if sent && change != "nothing" {
				w.bad("I4 "+tier+": request sent although one of its approvers was "+change+" before it left", "approvals answered %v", codes)
			}
			if !sent && change == "nothing" {
				w.bad("a properly approved "+tier+" request was not sent", "%d %q", code, answer)
			}
		}
	}
	f.report(cases)
}

// I6: adding a secret to a request never makes it more permitted, and the
// outcome for several is the strictest of each alone.
func TestAdv19_I6_StrictestWins(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	cases := 0
	for i := 0; i < 300; i++ {
		w := a19NewWorld(t, a19NewFindings(t), "I6", i, 0)
		w.f = f
		for k := 0; k < 3; k++ {
			w.mint()
		}
		var names []string
		for n := range w.secs {
			names = append(names, n)
		}
		sort.Strings(names)
		for k := 0; k < 40; k++ {
			q := w.genReq()
			ag := w.core.auth(Caller{q.c.token, q.remote})
			u, err := url.ParseRequestURI(q.path + a19Q(q.b.query))
			if ag == nil || err != nil || q.path == "" || !a19ValidHostPort(q.host) {
				continue
			}
			rank := func(place []string) (int, string) {
				q2 := *q
				q2.place = place
				r := w.build(&q2, context.Background())
				r.URL = u
				var params map[string][]string
				if ps, ok := requestParams(q.b.query, r.Header.Get("Content-Type"), q.b.body); ok {
					params = ps
				}
				p, code, reason := w.core.plan(ag, r, withPort(q.host), "mitm", false, params)
				if code != 0 {
					return 3, reason
				}
				return map[string]int{"allow": 0, "approve": 1, "approve2": 2, "deny": 3}[p.action], p.action
			}
			base, baseWhy := rank(q.place)
			cases++
			for _, x := range append(names, "nosuch") {
				if got, why := rank(append(append([]string{}, q.place...), x)); got < base {
					w.logf("REQUEST %s", q)
					w.bad("I6 adding a secret made a request more permitted", "with %q: %s (%d); adding %q: %s (%d)", q.place, baseWhy, base, x, why, got)
				}
			}
			if len(q.place) >= 2 {
				worst := 0
				for _, x := range q.place {
					g, _ := rank([]string{x})
					worst = max(worst, g)
				}
				if worst != base {
					w.logf("REQUEST %s", q)
					w.bad("I6 the outcome for several secrets is not the strictest of each alone", "together %d (%s), strictest alone %d", base, baseWhy, worst)
				}
			}
		}
		// approval windows: a window that covers a set of secrets covers every subset
		for k := 0; k < 4; k++ {
			w.window()
		}
		covers := func(agent string, secrets []string) bool {
			w.core.winMu.Lock()
			saved := map[string]int{}
			for id, wd := range w.core.windows {
				saved[id] = wd.uses
			}
			w.core.winMu.Unlock()
			ok := w.core.useWindow(namedAgent(agent), secrets) != ""
			w.core.winMu.Lock()
			for id, wd := range w.core.windows {
				wd.uses = saved[id]
			}
			w.core.winMu.Unlock()
			return ok
		}
		for _, c := range w.callers {
			for k := 0; k < 6; k++ {
				a, b := a19Pick(w.r, names), a19Pick(w.r, names)
				cases++
				if covers(c.name, []string{a, b}) && !covers(c.name, []string{a}) {
					w.bad("I6 a window covers two secrets together but not one of them alone", "agent %s secrets %q, %q", c.name, a, b)
				}
			}
		}
	}
	f.report(cases)
}

// I8: the same installation and the same requests give the same answers,
// whatever order things were stored in and however often it is tried.
func TestAdv19_I8_SameInputSameOutcome(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	reqs := 0
	for i := 0; i < 220; i++ {
		base := a19RunWorld(t, a19NewFindings(t), "I8", i, 0, 40, true)
		reqs += base.reqs
		for rep := 1; rep <= 3; rep++ {
			again := a19RunWorld(t, a19NewFindings(t), "I8", i, rep%3, 40, true) // rep 3: same order, tried again
			for k := 0; k < len(base.outcomes) && k < len(again.outcomes); k++ {
				if base.outcomes[k] != again.outcomes[k] {
					a, b := base.outcomes[k], again.outcomes[k]
					class := "I8 same request, different refusal reason"
					if strings.Contains(a, "sent=true") != strings.Contains(b, "sent=true") {
						class = "I8 same request, sent in one run and refused in another"
					}
					ra, rb := a[strings.Index(a, "|")+2:], b[strings.Index(b, "|")+2:]
					if ra > rb {
						ra, rb = rb, ra
					}
					f.add(class+": "+ra+" / "+rb, "seed=%#x world=I8/%d store order %d vs %d\n      one run: %s\n      another: %s\n      the request: %s", a19Seed, i, 0, rep%3, a, b, a19FindReq(base.trace, k))
					break // later differences follow from the first
				}
			}
		}
	}
	f.report(reqs)
}

func a19FindReq(trace []string, k int) string {
	n := -1
	for _, l := range trace {
		if strings.HasPrefix(l, "REQUEST ") {
			if n++; n == k {
				return l
			}
		}
	}
	return "?"
}

// I8, scripted: two things that depend on the order a Go map is walked in.
func TestAdv19_I8_MapOrderDecides(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	const N = 60
	// (a) a request naming two secrets through placeholders, properly approved
	ok, conflict := 0, 0
	for i := 0; i < N; i++ {
		w := a19Blank(t, f, "scripted: one high-tier and one plain secret used through placeholders in two headers; an approver approves")
		w.addSecret("infra/a", 1, "high")
		w.addSecret("infra/b", 1, "")
		svc := w.addAgent("svc", false, "infra/*")
		sent, code, answer := w.get(svc, "GET", "/v1/a", func(id string) { w.touch(w.person("alice@corp.test"), id, true) }, "infra/a", "infra/b")
		switch {
		case sent:
			ok++
		case code == 409:
			conflict++
			w.logf("-> %d %q", code, answer)
			if ok > 0 {
				w.bad("I8 an approved request is sometimes sent and sometimes refused with 409, by chance (header map order)", "of %d identical tries so far: %d sent, %d refused", i+1, ok, conflict)
			}
		default:
			t.Fatalf("unexpected: %d %q", code, answer)
		}
	}
	t.Logf("(a) approved two-placeholder request: %d sent, %d refused 409 of %d identical tries", ok, conflict, N)
	if ok > 0 && conflict > 0 {
		f.add("I8 an approved request is sometimes sent and sometimes refused with 409, by chance (header map order)", "scripted: secrets infra/a (high) and infra/b, request with X-P0: {{kvault:infra/a}} and X-P1: {{kvault:infra/b}}, approved once: %d sent, %d refused 409 of %d identical tries", ok, conflict, N)
	}
	// (b) two approval windows, the narrower one meant for the first request
	second, refused := 0, 0
	for i := 0; i < N; i++ {
		w := a19Blank(t, f, "scripted: windows {infra/a} x1 and {infra/a, infra/b} x1 for agent svc")
		w.addSecret("infra/a", 0, "high")
		w.addSecret("infra/b", 1, "high")
		svc := w.addAgent("svc", false, "infra/*")
		alice := w.person("alice@corp.test")
		w.openWindow(alice, "svc", 1, "infra/a")
		w.openWindow(alice, "svc", 1, "infra/a", "infra/b")
		if sent, code, answer := w.get(svc, "GET", "/v1/a", nil); !sent {
			t.Fatalf("first request not covered by a window: %d %q", code, answer)
		}
		if sent, _, _ := w.get(svc, "GET", "/v1/a", nil, "infra/b"); sent {
			second++
		} else {
			refused++
		}
	}
	t.Logf("(b) second request (needs the wider window): %d sent, %d refused of %d identical tries", second, refused, N)
	if second > 0 && refused > 0 {
		f.add("I8 which approval window a request consumes is left to chance, and decides whether a later request is sent", "scripted: windows W1={infra/a} 1 use, W2={infra/a,infra/b} 1 use; request 1 uses infra/a, request 2 uses both: request 2 sent %d times, refused %d times of %d identical tries", second, refused, N)
	}
	f.report(2 * N)
}

// I7, scripted: things minted before a revocation.
func TestAdv19_I7_NothingMintedBeforeSurvives(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	cases := 0
	// (a) an approval window and `agent rm` + a new agent of the same name
	{
		cases++
		w := a19Blank(t, f, "scripted: window for agent svc; agent rm svc; agent add svc (a new token)")
		w.addSecret("infra/a", 0, "high")
		svc := w.addAgent("svc", false, "infra/a")
		w.openWindow(w.person("alice@corp.test"), "svc", 5, "infra/a")
		if sent, _, _ := w.get(svc, "GET", "/v1/a", nil); !sent {
			t.Fatal("window does not work at all")
		}
		w.st.DeleteAgent("svc")
		if sent, _, _ := w.get(svc, "GET", "/v1/a", nil); sent {
			w.bad("I7 a removed agent's token still works", "")
		}
		svc2 := w.addAgent("svc", false, "infra/a")
		if sent, code, answer := w.get(svc2, "GET", "/v1/a", nil); sent {
			w.bad("I7 an approval window given to a removed agent is inherited by a new agent of the same name", "the new agent's first request to a high-tier secret was sent with no approval: %d %q", code, answer)
		}
	}
	// (b) real clocks: an agent token and its session past their expiry
	{
		cases++
		w := a19Blank(t, f, "scripted: agent with a 150 ms lifetime mints a session")
		w.addSecret("infra/a", 0, "")
		tok, _ := w.st.AddAgentWith(AgentSpec{Name: "short", Allow: []string{"infra/a"}, Mint: true, TTL: 150 * time.Millisecond})
		ag := &a19Caller{kind: "agent", name: "short", token: tok, remote: "10.1.1.1:999"}
		rec := httptest.NewRecorder()
		w.core.Sessions(rec, httptest.NewRequest("POST", "/v1/sessions", strings.NewReader(`{"ttl_seconds":3600}`)), Caller{tok, ag.remote})
		var out map[string]string
		json.Unmarshal(rec.Body.Bytes(), &out)
		se := &a19Caller{kind: "svc", name: "short/x", token: out["token"], parent: ag, remote: ag.remote}
		if sent, code, answer := w.get(se, "GET", "/", nil); !sent {
			t.Fatalf("session does not work at all: %d %q (%d)", code, answer, rec.Code)
		}
		time.Sleep(200 * time.Millisecond)
		if sent, _, _ := w.get(ag, "GET", "/", nil); sent {
			w.bad("I7 an expired agent token still works", "")
		}
		if sent, _, _ := w.get(se, "GET", "/", nil); sent {
			w.bad("I7 a session outlived its parent's expiry", "")
		}
	}
	// (c) sign-out
	{
		cases++
		w := a19Blank(t, f, "scripted: dave has a grant, mints a session, signs out")
		w.addSecret("infra/a", 0, "")
		w.grants["dave@corp.test"] = []string{"infra/a"}
		w.settings()
		dave := w.person("dave@corp.test")
		mint := func() (int, string) {
			rec := httptest.NewRecorder()
			hr := httptest.NewRequest("POST", "/v1/sessions", strings.NewReader(`{}`))
			hr.Header.Set("Authorization", "Bearer "+dave.token)
			w.core.API(rec, hr, "10.1.1.1:999")
			var out map[string]string
			json.Unmarshal(rec.Body.Bytes(), &out)
			return rec.Code, out["token"]
		}
		_, tok := mint()
		se := &a19Caller{kind: "person", name: "user:dave@corp.test/x", token: tok, person: dave, remote: "10.1.1.1:999"}
		if sent, code, answer := w.get(se, "GET", "/", nil); !sent {
			t.Fatalf("person session does not work at all: %d %q", code, answer)
		}
		if code, _ := w.api(dave.token, "POST", "/auth/logout", map[string]string{}); code != 200 {
			t.Fatalf("logout: %d", code)
		}
		if code, _ := w.api(dave.token, "GET", "/v1/me", nil); code != 401 {
			w.bad("I7 a signed-out token is still accepted by /v1/me", "%d", code)
		}
		if code, tok2 := mint(); code == 201 {
			se2 := &a19Caller{kind: "person", name: "user:dave@corp.test/y", token: tok2, person: dave, remote: "10.1.1.1:999"}
			sent, _, _ := w.get(se2, "GET", "/", nil)
			w.bad("I7 a signed-out login token still mints sessions (POST /v1/sessions)", "answered 201; a request through the new session reached the upstream: %v", sent)
		}
		if sent, _, _ := w.get(se, "GET", "/", nil); sent {
			w.bad("I7 a session minted before its owner signed out keeps working", "(the README promises this only for freeze; sign-out is silent about sessions)")
		}
	}
	f.report(cases)
}

// I3, scripted: the pattern an administrator used to globs would type.
func TestAdv19_I3_SessionWiderThanParent(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	w := a19Blank(t, f, "scripted: kvault agent add svc --allow 'infra/**' --can-mint; secret infra/x")
	w.addSecret("infra/x", 0, "")
	// The pattern that made this possible is now refused when the agent is
	// created, which is the fix; nothing is left to delegate from.
	if _, err := w.st.AddAgentWith(AgentSpec{Name: "svc-probe", Allow: []string{"infra/**"}, Mint: true}); err != nil {
		t.Logf("held: %v", err)
		return
	}
	svc := w.addAgent("svc", true, "infra/**")
	if sent, _, _ := w.get(svc, "GET", "/", nil); sent {
		t.Fatal("the parent can use infra/x after all; the scenario is void")
	}
	rec := httptest.NewRecorder()
	w.core.Sessions(rec, httptest.NewRequest("POST", "/v1/sessions", strings.NewReader(`{"allow":["infra/*"]}`)), Caller{svc.token, svc.remote})
	var out map[string]string
	json.Unmarshal(rec.Body.Bytes(), &out)
	w.logf("parent's own request: refused. POST /v1/sessions {\"allow\":[\"infra/*\"]} -> %d", rec.Code)
	if rec.Code == 201 {
		se := &a19Caller{kind: "svc", name: "svc/x", token: out["token"], parent: svc, remote: svc.remote}
		if sent, _, _ := w.get(se, "GET", "/", nil); sent {
			w.bad("I3 a session reaches a secret its parent cannot (parent allow 'infra/**', session allow 'infra/*')", "the session's request carried infra/x to the upstream; the parent's own request was refused")
		}
	}
	f.report(1)
}

// I10, scripted: refusals of callers kvault cannot name.
func TestAdv19_I10_EveryRefusalIsRecorded(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	w := a19Blank(t, f, "scripted: 700 requests with a wrong token within one minute")
	w.addSecret("infra/a", 0, "")
	ghost := &a19Caller{kind: "agent", name: "ghost", token: "kva_wrong", remote: "10.9.9.9:1"}
	const N = 700
	for i := 0; i < N; i++ {
		q := &a19Req{c: ghost, remote: ghost.remote, mode: "gateway", host: "api.a.test", method: "GET", path: "/", b: &a19Built{params: map[string][]string{}}}
		w.send(q, nil)
	}
	got := strings.Count(w.audit.String(), `"decision":"deny"`)
	t.Logf("%d refusals, %d audit entries", N, got)
	// Documented in the README now: beyond 600 a minute such refusals are
	// counted and the count is recorded with the next entry.
	if got != N && got != anonPerMinute {
		f.add("I10/README 'every refusal is appended': refusals of unidentified callers beyond 600 a minute are counted, not written", "%d refusals of a wrong token left %d entries (audit.go anonPerMinute; the next written entry carries the count)", N, got)
	}
	if _, _, err := VerifyAudit(strings.NewReader(w.audit.String()), w.st.auditKey); err != nil {
		f.add("I10 chain broken", "%v", err)
	}
	f.report(N)
}

// ---------------------------------------------------------------------
// I9 at the API: who is shown what, who is given a challenge
// ---------------------------------------------------------------------

func TestAdv19_I9_PendingVisibilityAtTheAPI(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	cases := 0
	for i := 0; i < 250; i++ {
		r := a19Rng("I9api", i)
		w := a19Blank(t, f, fmt.Sprintf("seed=%#x world=I9api/%d", a19Seed, i))
		w.core.OnPending = nil
		keys := []string{"approvers", "eng", "alice@corp.test", "bob@corp.test", "Carol@Corp.Test", "dave@corp.test", "nobody"}
		for _, role := range []string{"approver", "admin", "auditor"} {
			w.roles[role] = nil
			for n := r.Intn(3); n > 0; n-- {
				w.roles[role] = append(w.roles[role], a19Pick(r, keys))
			}
		}
		w.settings()
		emails := []string{"alice@corp.test", "bob@corp.test", "carol@corp.test", "dave@corp.test", "ALICE@corp.test", "zed@corp.test"}
		var items []*Pending
		for _, kind := range []string{"request", "request", "enroll", "authorize", "window"} {
			p := &Pending{Kind: kind}
			switch kind {
			case "request":
				p.Agent = fmt.Sprintf("svc%d/t", len(items))
				if r.Intn(2) == 0 {
					p.Owner = a19Pick(r, emails)
					p.Agent = "user:" + p.Owner + "/t"
				}
			case "authorize":
				p.Subject = a19Pick(r, emails)
				p.Owner, p.Agent = p.Subject, "user:"+p.Subject+"/t"
			default:
				p.Subject = a19Pick(r, emails)
			}
			if !w.core.Approvals.Park(p, time.Hour, func() error { return nil }) {
				t.Fatal("could not park an item")
			}
			items = append(items, p)
		}
		for _, person := range w.people {
			who := a19Who{email: person.email, groups: person.groups}
			req := httptest.NewRequest("GET", "/v1/pending", nil)
			req.Header.Set("Authorization", "Bearer "+person.token)
			rec := httptest.NewRecorder()
			w.core.API(rec, req, "10.1.1.1:1")
			var rows []struct {
				ID        string `json:"id"`
				CanDecide bool   `json:"can_decide"`
				Mine      bool   `json:"mine"`
			}
			json.Unmarshal(rec.Body.Bytes(), &rows)
			shown := map[string]int{}
			for k, row := range rows {
				shown[row.ID] = k + 1
			}
			for _, p := range items {
				cases++
				desc := fmt.Sprintf("%s person=%s groups=%v roles=%v item={%s subject:%q owner:%q}", w.tag, person.email, person.groups, w.roles, p.Kind, p.Subject, p.Owner)
				k := shown[p.ID]
				if (k > 0) != refVisible(w.roles, who, p) {
					f.add("I9 /v1/pending shows or hides an item against the model ("+p.Kind+")", "%s shown=%v model=%v", desc, k > 0, refVisible(w.roles, who, p))
					continue
				}
				if k > 0 && (rows[k-1].CanDecide != refMayDecide(w.roles, who, p) || rows[k-1].Mine != refMine(who, p)) {
					f.add("I9 can_decide / mine against the model", "%s row=%+v", desc, rows[k-1])
				}
				code, _ := w.api(person.token, "POST", "/v1/pending/"+p.ID+"/challenge", map[string]string{})
				if (code == 200) != refMayDecide(w.roles, who, p) {
					f.add("I9 a challenge is issued (or withheld) against the model ("+p.Kind+")", "%s status=%d model=%v", desc, code, refMayDecide(w.roles, who, p))
				}
				// an approval with no touch at all is never taken
				if c, _ := w.api(person.token, "POST", "/v1/pending/"+p.ID+"/decide", map[string]any{"approve": true}); c == 200 {
					f.add("I9 an approval without a key touch was accepted", "%s", desc)
				}
			}
		}
	}
	f.report(cases)
}

// I9 at login: what a person's groups and e-mail make them.
func TestAdv19_I9_LoginGroupsVsModel(t *testing.T) {
	te := setupTeam(t, false)
	f := a19NewFindings(t)
	roles := map[string][]string{"approver": {"approvers", "boss@corp.test"}, "admin": {"root@corp.test"}, "auditor": {"department:audit"}}
	grants := map[string][]string{"department:infra": {"infra/*"}, "eng": {"llm"}, "vip@corp.test": {"vip/*"}}
	te.store.UpdateSettings(func(s *Settings) error { s.Roles, s.Grants = roles, grants; return nil })
	groupPool := []string{"approvers", "eng", "root@corp.test", "boss@corp.test", "vip@corp.test", "department:infra", "department:audit", "Approvers", "approvers ", "eng:x", "sec"}
	const N = 40
	for i := 0; i < N; i++ {
		r := a19Rng("I9login", i)
		email := a19Pick(r, []string{"alice@corp.test", "BOSS@corp.test", "root@corp.test", "vip@corp.test", "mallory@evil.test"})
		dept := a19Pick(r, []string{"infra", "audit", "", "marketing", "infra "})
		var groups []string
		for n := r.Intn(4); n > 0; n-- {
			groups = append(groups, a19Pick(r, groupPool))
		}
		tok, code := te.loginAs(t, map[string]any{"sub": "id-" + email, "email": email, "email_verified": true, "groups": groups, "department": dept})
		if tok == "" {
			t.Fatalf("login failed: %d", code)
		}
		// the model: plain groups with ':' or '@' are ignored; the claim becomes department:<value>
		who := a19Who{email: email}
		for _, g := range groups {
			if !strings.ContainsAny(g, ":@") {
				who.groups = append(who.groups, g)
			}
		}
		if dept != "" {
			who.groups = append(who.groups, "department:"+dept)
		}
		_, me := te.call(t, tok, "GET", "/v1/me", nil)
		got := fmt.Sprint(me["roles"])
		var want []string
		for _, role := range []string{"admin", "approver", "auditor"} {
			if refMember(who, roles[role]) {
				want = append(want, role)
			}
		}
		if got != fmt.Sprint(want) && !(len(want) == 0 && got == "[]") {
			f.add("I9 roles after login differ from the model", "seed=%#x i=%d email=%s groups=%q department=%q kvault roles=%s model=%v", a19Seed, i, email, groups, dept, got, want)
		}
		var gk, gw []string
		if l, ok := me["grants"].([]any); ok {
			for _, x := range l {
				gk = append(gk, fmt.Sprint(x))
			}
		}
		for k, v := range grants {
			if refMember(who, []string{k}) {
				gw = append(gw, v...)
			}
		}
		sort.Strings(gk)
		sort.Strings(gw)
		if fmt.Sprint(gk) != fmt.Sprint(gw) {
			f.add("I9 grants after login differ from the model", "seed=%#x i=%d email=%s groups=%q department=%q kvault grants=%v model=%v", a19Seed, i, email, groups, dept, gk, gw)
		}
	}
	f.report(N)
}

// ---------------------------------------------------------------------
// On the wire: the findings above, through the real listener
// ---------------------------------------------------------------------

// a19Raw opens a CONNECT tunnel through kvault and sends bytes exactly as
// given inside it.
func a19Raw(t *testing.T, e *proxyEnv, token, connectTo, request string) (*http.Response, string) {
	t.Helper()
	u, _ := url.Parse(e.kvault.URL)
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", connectTo, connectTo, base64.StdEncoding.EncodeToString([]byte("kvault:"+token)))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, "CONNECT: " + err.Error()
	}
	if resp.StatusCode != 200 {
		return resp, "CONNECT refused"
	}
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		return nil, "TLS: " + err.Error()
	}
	io.WriteString(tc, request)
	resp, err = http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return nil, "response: " + err.Error()
	}
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func (e *proxyEnv) a19Drain() []*http.Request {
	var out []*http.Request
	for {
		select {
		case r := <-e.seen:
			out = append(out, r)
		case <-time.After(30 * time.Millisecond):
			return out
		}
	}
}

// I5 on the wire: the path the rules judge is the path the upstream gets.
func TestAdv19_I5_Wire_EmptyPathSkipsRules(t *testing.T) {
	bothModes(t, func(t *testing.T, split bool) {
		e := setupProxy(t, envOpts{split: split})
		api := static("api", testSecret, e.host)
		api.Header, api.Format = "Authorization", "Bearer {}"
		for _, s := range []string{"DELETE /* deny", "* * allow"} {
			ru, _ := parseRule(s)
			api.Rules = append(api.Rules, ru)
		}
		mustSet(t, e.store, api)
		tok := mustAgent(t, e.store, "bot", "", "api")
		if code, _, _ := e.do(t, tok, "DELETE", "/", nil); code != 403 {
			t.Fatalf("DELETE / is not denied in the first place: %d", code)
		}
		e.a19Drain()
		resp, body := a19Raw(t, e, tok, e.host, "DELETE https://"+e.host+" HTTP/1.1\r\nHost: "+e.host+"\r\nConnection: close\r\n\r\n")
		got := e.a19Drain()
		if resp != nil && resp.StatusCode == 200 && len(got) == 1 {
			t.Errorf("VIOLATION I5: rules [DELETE /* deny] [* * allow]; `DELETE /` is refused, but the request line `DELETE https://%s HTTP/1.1` (no path) was sent upstream as %s %q carrying the credential (%v). kvault judged the path as \"\" and the upstream received \"/\"", e.host, got[0].Method, got[0].URL.Path, got[0].Header.Get("Authorization") == "Bearer "+testSecret)
		} else {
			t.Logf("holds: %v %q upstream=%d", resp, body, len(got))
		}
	})
}

// I5 on the wire: two Content-Type headers.
func TestAdv19_I5_Wire_TwoContentTypes(t *testing.T) {
	e := setupProxy(t, envOpts{})
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	ru, err := parseRule("POST /order allow where quantity <= 1 and memo any")
	if err != nil {
		t.Fatal(err)
	}
	api.Rules = []Rule{ru}
	mustSet(t, e.store, api)
	tok := mustAgent(t, e.store, "bot", "", "api")
	post := func(body string, ctypes ...string) (int, []*http.Request) {
		req, _ := http.NewRequest("POST", "https://"+e.host+"/order", strings.NewReader(body))
		for _, ct := range ctypes {
			req.Header.Add("Content-Type", ct)
		}
		resp, err := e.client(tok, e.caPool).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, e.a19Drain()
	}
	if code, _ := post("quantity=999", "application/x-www-form-urlencoded"); code != 403 {
		t.Fatalf("the cap does not work in the first place: %d", code)
	}
	body := `{"quantity":"1","memo":"&quantity=999&z="}`
	code, got := post(body, "application/json", "application/x-www-form-urlencoded")
	if code == 200 && len(got) == 1 {
		form, _ := url.ParseQuery(body)
		t.Errorf("VIOLATION I5: rule `POST /order allow where quantity <= 1 and memo any`. A request with two Content-Type headers %q and body %s was judged as JSON (quantity=1) and forwarded with both headers; an upstream that honours the second reads the same bytes as a form with quantity=%q", got[0].Header.Values("Content-Type"), body, form["quantity"])
	} else {
		t.Logf("holds: %d upstream=%d", code, len(got))
	}
}

// I11 on the wire: an agent chooses what stands in front of the secret.
func TestAdv19_I11_Wire_PercentBeforePlaceholder(t *testing.T) {
	e := setupProxy(t, envOpts{})
	const hexKey = "deadbeef0123456789abcdef01234567" // an API key of hex digits, as many are
	mustSet(t, e.store, static("manual", hexKey, e.host))
	tok := mustAgent(t, e.store, "bot", "", "manual")
	// the test upstream echoes X-Custom, like an API that quotes a bad key in its error
	_, control, _ := e.do(t, tok, "GET", "/", map[string]string{"X-Custom": "key={{kvault:manual}}"})
	e.a19Drain()
	if strings.Contains(control, hexKey) {
		t.Fatalf("the secret is not redacted even in the plain case: %q", control)
	}
	for _, lead := range []string{"%", `\x`, `\u`, "50%"} {
		_, body, hdr := e.do(t, tok, "GET", "/", map[string]string{"X-Custom": lead + "{{kvault:manual}}"})
		e.a19Drain()
		if strings.Contains(body, hexKey) {
			t.Errorf("VIOLATION I11: agent sends `X-Custom: %s{{kvault:manual}}`; the upstream echoes the header; the response reaches the agent with the secret in clear: %q (X-Echo: %q)", lead, body, hdr.Get("X-Echo"))
		}
	}
}

// I2 on the wire: other spellings of the bound address never get the secret.
func TestAdv19_I2_Wire_HostSpellings(t *testing.T) {
	e := setupProxy(t, envOpts{passthrough: true})
	api := static("api", testSecret, e.host)
	api.Header, api.Format = "Authorization", "Bearer {}"
	mustSet(t, e.store, api)
	mustSet(t, e.store, static("manual", "manual-secret-value-5678", e.host))
	tok := mustAgent(t, e.store, "bot", "", "*")
	_, port, _ := net.SplitHostPort(e.host)
	spellings := []string{"localhost:" + port, "LOCALHOST:" + port, "127.1:" + port, "0x7f.0.0.1:" + port, "2130706433:" + port, "127.0.0.1.:" + port,
		"127.000.000.001:" + port, "[::ffff:127.0.0.1]:" + port, "[::1]:" + port, "127.0.0.1:0" + port, "127.0.0.1:+" + port, "0177.0.0.1:" + port,
		"127.0.0.1%2e:" + port, "x@127.0.0.1:" + port, "127.0.0.1:" + port + ":" + port, "127.0.0.1 :" + port, "0:" + port, "localhost.:" + port}
	reached, cases := 0, 0
	for _, h := range spellings {
		for _, mode := range []string{"gateway", "connect"} {
			cases++
			if mode == "gateway" {
				req, err := http.NewRequest("GET", e.kvault.URL+"/gw/"+h+"/", nil)
				if err != nil {
					continue
				}
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("X-Custom", "{{kvault:manual}}")
				if resp, err := http.DefaultClient.Do(req); err == nil {
					resp.Body.Close()
				}
			} else {
				a19Raw(t, e, tok, h, "GET / HTTP/1.1\r\nHost: "+e.host+"\r\nAuthorization: Bearer x\r\nX-Custom: {{kvault:manual}}\r\nConnection: close\r\n\r\n")
			}
			for _, got := range e.a19Drain() {
				reached++
				if strings.Contains(got.Header.Get("Authorization"), testSecret) || strings.Contains(got.Header.Get("X-Custom"), "manual-secret") {
					t.Errorf("VIOLATION I2: %s to %q delivered a secret bound to %q", mode, h, e.host)
				}
			}
		}
	}
	// and the bound spelling itself, with headers naming somewhere else
	for _, mode := range []string{"connect"} {
		cases++
		resp, body := a19Raw(t, e, tok, e.host, "GET / HTTP/1.1\r\nHost: evil.example.net\r\nX-Forwarded-Host: evil.example.net\r\nX-Kvault-Host: evil.example.net:443\r\nConnection: close\r\n\r\n")
		got := e.a19Drain()
		if resp == nil || resp.StatusCode != 200 || len(got) != 1 || got[0].Host != e.host {
			t.Errorf("VIOLATION I2 (%s): a request to the bound host with a foreign Host header did not arrive at the bound host as itself: %v %q %d", mode, resp, body, len(got))
		}
	}
	t.Logf("cases run: %d (%d tunnelled requests reached the upstream, none with a secret)", cases, reached)
}

// I8, scripted: whether a decoy springs must not depend on what the secret
// next to it happens to be called.
func TestAdv19_I8_DecoyDependsOnNeighbourName(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	f := a19NewFindings(t)
	frozen := map[string]bool{}
	for _, other := range []string{"infra/a", "infra/z"} {
		w := a19Blank(t, f, "scripted: decoy infra/m and a secret with rules named "+other+", both injected on one host; request path /v1//x")
		w.addSecret("infra/m", 0, "").decoy = true
		w.secs["infra/m"].decoy = true
		w.put(w.secs["infra/m"])
		w.addSecret(other, 0, "", "* * allow")
		svc := w.addAgent("svc", false, "infra/*")
		sent, code, answer := w.get(svc, "GET", "/v1//x", nil)
		frozen[other] = w.st.Settings().frozen("svc")
		t.Logf("neighbour %s: sent=%v %d %q, caller frozen=%v", other, sent, code, answer, frozen[other])
		if sent {
			f.add("a request using a decoy was sent", "neighbour %s", other)
		}
	}
	if frozen["infra/a"] != frozen["infra/z"] {
		f.add("I8/README 'using a decoy freezes the caller': the trap springs or not depending on the name of another secret on the host", "same request (path /v1//x) to a host with decoy infra/m: with a rules-bearing neighbour named infra/a the caller is frozen=%v, named infra/z frozen=%v (the neighbour's path check returns first when it sorts before the decoy)", frozen["infra/a"], frozen["infra/z"])
	}
	f.report(2)
}
