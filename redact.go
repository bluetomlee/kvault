package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Redaction is defence in depth, not the security boundary. The boundary is
// that a secret is only ever sent to the hosts it is bound to. An upstream
// that deliberately transforms a credential before echoing it (encrypts it,
// splits it across fields, dribbles it out a byte at a time) cannot be
// stopped here.
//
// What is covered is what ordinary software does to a string on its way
// into a response. Serializers and template engines escape characters, each
// in its own way and each a different subset: System.Text.Json writes "+"
// as \u002B, Gson writes "=" as \u003d, Python writes "é" as \u00e9, Jinja2
// writes "&" as &amp;, quote() and encodeURIComponent() percent-encode
// different sets, and some text gets encoded twice.
//
// So the response is not searched as written. It is decoded, escape by
// escape, into a canonical byte stream, with a note of which stretch of the
// original each canonical byte came from. The secrets (decoded the same
// way, plus their base64, hex, UTF-16 and reversed forms) are searched for
// in that stream with one pass of a multi-pattern automaton, so the cost
// grows with the size of the response and not with how awkward it is.
// A match replaces the original stretch it came from; everything else is
// passed through exactly as it arrived.

// decodeOne decodes the escape, if any, at the start of b. It returns the
// canonical bytes, how many bytes of b they stand for, and more=true when b
// ends inside something that might be an escape and more input could tell.
func decodeOne(b []byte, final bool) (out [4]byte, n, used int, more bool) {
	lit := func() ([4]byte, int, int, bool) { return [4]byte{b[0]}, 1, 1, false }
	short := func() ([4]byte, int, int, bool) {
		if final {
			return lit()
		}
		return out, 0, 0, true
	}
	hex2 := func(p []byte) (byte, bool) {
		v, err := strconv.ParseUint(string(p), 16, 8)
		return byte(v), err == nil && len(p) == 2
	}
	rune4 := func(p []byte) (rune, bool) {
		if len(p) < 6 || p[0] != '\\' || p[1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(p[2:6]), 16, 16)
		return rune(v), err == nil
	}
	emit := func(r rune, used int) ([4]byte, int, int, bool) {
		var o [4]byte
		return o, utf8.EncodeRune(o[:], r), used, false
	}
	switch b[0] {
	case '\\':
		if len(b) < 2 {
			return short()
		}
		switch b[1] {
		case 'u':
			if len(b) < 6 {
				return short()
			}
			r, ok := rune4(b)
			if !ok {
				return lit()
			}
			if r >= 0xD800 && r < 0xDC00 { // first half of a surrogate pair
				if len(b) < 12 && !final {
					return out, 0, 0, true
				}
				if lo, ok := rune4(b[min(6, len(b)):]); ok && lo >= 0xDC00 && lo < 0xE000 {
					return emit(0x10000+(r-0xD800)<<10+(lo-0xDC00), 12)
				}
			}
			return emit(r, 6)
		case 'x':
			if len(b) < 4 {
				return short()
			}
			if v, ok := hex2(b[2:4]); ok {
				return [4]byte{v}, 1, 4, false
			}
			return lit()
		}
		return [4]byte{b[1]}, 1, 2, false // \/  \"  \\
	case '%':
		if len(b) < 3 {
			return short()
		}
		v, ok := hex2(b[1:3])
		if !ok {
			return lit()
		}
		used = 3
		// Encoded more than once: %252B is %2B is "+".
		for depth := 0; v == '%' && depth < 3; depth++ {
			if len(b) < used+2 {
				if final {
					break
				}
				return out, 0, 0, true
			}
			w, ok := hex2(b[used : used+2])
			if !ok {
				break
			}
			v, used = w, used+2
		}
		return [4]byte{v}, 1, used, false
	case '&':
		end := bytes.IndexByte(b[:min(len(b), 12)], ';')
		if end < 0 {
			if len(b) < 12 {
				return short()
			}
			return lit()
		}
		name := string(b[1:end])
		if c, ok := entities[name]; ok {
			return [4]byte{c}, 1, end + 1, false
		}
		if strings.HasPrefix(name, "#") {
			num, base := name[1:], 10
			if strings.HasPrefix(num, "x") || strings.HasPrefix(num, "X") {
				num, base = num[1:], 16
			}
			if v, err := strconv.ParseUint(num, base, 32); err == nil && v > 0 && v <= utf8.MaxRune {
				return emit(rune(v), end+1)
			}
		}
		return lit()
	}
	return lit()
}

var entities = map[string]byte{"amp": '&', "lt": '<', "gt": '>', "quot": '"', "apos": '\'', "plus": '+', "equals": '=', "sol": '/'}

// fold maps "+" to a space after decoding. Form encoding writes a space as
// "+", so a secret containing a space may come back with a "+" there; and a
// real "+" may come back as %2B or \u002B. Treating the two as one makes
// all of those meet, at the cost of also matching a response that has a
// space where the secret has a plus.
func fold(c byte) byte {
	if c == '+' {
		return ' '
	}
	return c
}

// canonical decodes every escape in v.
func canonical(v []byte) []byte {
	var out []byte
	for len(v) > 0 {
		o, n, used, _ := decodeOne(v, true)
		for _, c := range o[:n] {
			out = append(out, fold(c))
		}
		v = v[used:]
	}
	return out
}

// forms returns a secret and its re-encodings, as bytes.
func forms(v []byte) [][]byte {
	rev := make([]byte, len(v))
	le, be := make([]byte, 0, 2*len(v)), make([]byte, 0, 2*len(v))
	for i, c := range v {
		rev[len(v)-1-i] = c
		le, be = append(le, c, 0), append(be, 0, c)
	}
	return [][]byte{
		v,
		[]byte(base64.StdEncoding.EncodeToString(v)),
		[]byte(base64.RawStdEncoding.EncodeToString(v)),
		[]byte(base64.URLEncoding.EncodeToString(v)),
		[]byte(base64.RawURLEncoding.EncodeToString(v)),
		[]byte(hex.EncodeToString(v)),
		[]byte(strings.ToUpper(hex.EncodeToString(v))),
		rev, le, be,
	}
}

// variants returns what is looked for in the DECODED stream. Each form is
// there twice: decoded (a secret "a%2Bb" echoed as written decodes to
// "a+b"), and as it is (the same secret put through a JSON or URL encoder
// decodes back to exactly "a%2Bb").
func variants(v []byte) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, c := range forms(v) {
		plain := make([]byte, len(c))
		for i, x := range c {
			plain[i] = fold(x)
		}
		for _, p := range [][]byte{canonical(c), plain} {
			if len(p) == 0 || seen[string(p)] {
				continue
			}
			seen[string(p)] = true
			out = append(out, p)
		}
	}
	return out
}

// rawForms returns what is looked for in the stream AS WRITTEN, before any
// decoding. Decoding alone can be made to miss: put "%" in front of a
// secret that starts with two hex digits and the decoder reads "%de" as
// one byte, so the decoded stream no longer contains the secret.
func rawForms(v []byte) [][]byte {
	var out [][]byte
	for _, c := range forms(v) {
		if len(c) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// matcher is an Aho-Corasick automaton over the canonical forms.
type matcher struct {
	next  []map[byte]int32
	root  [256]int32
	fail  []int32
	depth []int32
	out   []int32 // pattern ending exactly at this state, or -1
	dict  []int32 // nearest shorter suffix state where a pattern ends, or 0
	plen  []int32
	label [][]byte
	raw   *matcher // the companion that searches the undecoded stream
}

func newMatcher(used []usedSecret) *matcher {
	m := buildMatcher(used, variants)
	if m != nil {
		m.raw = buildMatcher(used, rawForms)
	}
	return m
}

func buildMatcher(used []usedSecret, variants func([]byte) [][]byte) *matcher {
	m := &matcher{next: []map[byte]int32{{}}, fail: []int32{0}, depth: []int32{0}, out: []int32{-1}, dict: []int32{0}}
	seen := map[string]bool{}
	for _, u := range used {
		label := []byte("[REDACTED:" + u.name + "]")
		for _, v := range variants(u.value) {
			if seen[string(v)] {
				continue
			}
			seen[string(v)] = true
			node := int32(0)
			for _, c := range v {
				nx, ok := m.next[node][c]
				if !ok {
					nx = int32(len(m.next))
					m.next = append(m.next, map[byte]int32{})
					m.fail, m.depth, m.out, m.dict = append(m.fail, 0), append(m.depth, m.depth[node]+1), append(m.out, -1), append(m.dict, 0)
					m.next[node][c] = nx
				}
				node = nx
			}
			m.out[node] = int32(len(m.plen))
			m.plen, m.label = append(m.plen, int32(len(v))), append(m.label, label)
		}
	}
	if len(m.plen) == 0 {
		return nil
	}
	queue := []int32{}
	for c, nx := range m.next[0] {
		m.root[c] = nx
		queue = append(queue, nx)
	}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for c, nx := range m.next[node] {
			f := m.fail[node]
			for f != 0 {
				if _, ok := m.next[f][c]; ok {
					break
				}
				f = m.fail[f]
			}
			if t, ok := m.next[f][c]; ok && t != nx {
				m.fail[nx] = t
			}
			// Every pattern that ends here must be reported, not only the
			// longest: a short secret can end inside a longer one.
			if f := m.fail[nx]; m.out[f] >= 0 {
				m.dict[nx] = f
			} else {
				m.dict[nx] = m.dict[f]
			}
			queue = append(queue, nx)
		}
	}
	return m
}

func (m *matcher) step(node int32, c byte) int32 {
	for {
		if node == 0 {
			return m.root[c]
		}
		if nx, ok := m.next[node][c]; ok {
			return nx
		}
		node = m.fail[node]
	}
}

type found struct{ start, end, pat int } // a stretch of the original, in absolute offsets

// A cursor is one reading of the response so far: where it has got to, the
// automaton's state, and where in the original each byte of the match in
// progress began.
//
// There is more than one because text is ambiguous. "%41" may be an
// escaped "A", or a literal "%" followed by "41" which happens to be how a
// secret starts. A serializer that wrote the secret knows which; kvault,
// reading the result, does not. So at everything that looks like an escape
// the reading forks: one cursor takes it as an escape, another takes its
// first byte as it stands. Readings that come to agree are merged, which
// in ordinary text is at once.
type cursor struct {
	pos    int
	node   int32
	starts []int
}

const maxCursors = 16

// redactor is a streaming writer that scrubs as data passes. It holds back
// only what could be the start of a secret, or of an escape, still arriving.
type redactor struct {
	w    io.Writer
	m    *matcher
	lit  bool      // search the bytes as written, decoding nothing
	next *redactor // the pass this one writes into, closed with it
	src  []byte    // original bytes not yet written out
	base int       // absolute offset of src[0]
	cur  []*cursor
	hits []found
	out  []byte
}

func newRedactor(w io.Writer, used []usedSecret) *redactor {
	return newRedactorFor(w, newMatcher(used))
}

// newRedactorFor reuses an automaton built once for a whole response.
// Two passes: the bytes as written first, then the decoded view of what is
// left.
func newRedactorFor(w io.Writer, m *matcher) *redactor {
	if m == nil {
		return &redactor{w: w}
	}
	decoded := &redactor{w: w, m: m}
	return &redactor{w: decoded, m: m.raw, lit: true, next: decoded}
}

// redactHeaderWith scrubs a header value with an automaton already built.
func redactHeaderWith(v string, m *matcher) string {
	if m == nil {
		return v
	}
	var buf bytes.Buffer
	r := newRedactorFor(&buf, m)
	r.Write([]byte(v))
	r.Close()
	return buf.String()
}

func (r *redactor) Write(p []byte) (int, error) {
	if r.m == nil {
		return r.w.Write(p)
	}
	r.src = append(r.src, p...)
	if err := r.run(false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close flushes what was held back: nothing more is coming, so whatever had
// only begun to look like a secret is not one.
func (r *redactor) Close() error {
	if r.m == nil {
		return nil
	}
	if err := r.run(true); err != nil {
		return err
	}
	if r.next != nil {
		return r.next.Close()
	}
	return nil
}

// feed gives one canonical byte, standing for src[s:e], to a cursor.
func (r *redactor) feed(c *cursor, ch byte, s, e int) {
	m := r.m
	if !r.lit {
		ch = fold(ch)
	}
	c.node = m.step(c.node, ch)
	d := int(m.depth[c.node])
	if d == 0 {
		c.starts = c.starts[:0]
		return
	}
	c.starts = append(c.starts, s)
	if len(c.starts) > d {
		if cap(c.starts) > 4*d+64 { // do not let the slice crawl through memory
			c.starts = append([]int(nil), c.starts[len(c.starts)-d:]...)
		} else {
			c.starts = c.starts[len(c.starts)-d:]
		}
	}
	for at := c.node; at != 0; at = m.dict[at] {
		if pat := m.out[at]; pat >= 0 {
			r.hits = append(r.hits, found{c.starts[len(c.starts)-int(m.plen[pat])], e, int(pat)})
		}
	}
}

func (r *redactor) run(final bool) error {
	if len(r.cur) == 0 {
		r.cur = []*cursor{{pos: r.base}}
	}
	end := r.base + len(r.src)
	for {
		// Always the cursor that is furthest behind, so the order of work
		// depends on the text alone and not on how it was cut into writes.
		c := r.cur[0]
		for _, x := range r.cur[1:] {
			if x.pos < c.pos {
				c = x
			}
		}
		if c.pos >= end {
			break
		}
		at := c.pos - r.base
		var (
			o    [4]byte
			n    = 1
			used = 1
			more bool
		)
		if r.lit {
			o[0] = r.src[at]
		} else if o, n, used, more = decodeOne(r.src[at:], final); more {
			break
		}
		if used > 1 && len(r.cur) < maxCursors {
			f := &cursor{pos: c.pos + 1, node: c.node, starts: append([]int(nil), c.starts...)}
			r.feed(f, r.src[at], c.pos, c.pos+1)
			r.cur = append(r.cur, f)
		}
		// Text percent-encoded more than once is the same question again:
		// "%25254b" is "K" decoded three times, but "%4b" decoded twice,
		// and a secret may contain either. One more reading per level.
		if r.src[at] == '%' {
			for u := 3; u < used && len(r.cur) < maxCursors; u += 2 {
				f := &cursor{pos: c.pos + u, node: c.node, starts: append([]int(nil), c.starts...)}
				r.feed(f, '%', c.pos, c.pos+u)
				r.cur = append(r.cur, f)
			}
		}
		for k := 0; k < n; k++ {
			r.feed(c, o[k], c.pos, c.pos+used)
		}
		c.pos += used
		if len(r.cur) > 1 {
			r.merge()
		}
	}
	// What no reading is still in the middle of can go out.
	minPos := end
	for _, c := range r.cur {
		minPos = min(minPos, c.pos)
	}
	safe := minPos
	for _, c := range r.cur {
		if len(c.starts) > 0 {
			safe = min(safe, c.starts[0])
		}
	}
	if final {
		safe, minPos = end, end
	}
	r.out = r.out[:0]
	x := r.base
	for x < safe {
		// Leftmost match wins, and of those starting together the longest.
		best, nxt := -1, safe
		for i, h := range r.hits {
			if h.start == x && (best < 0 || h.end > r.hits[best].end) {
				best = i
			}
			if h.start > x && h.start < nxt {
				nxt = h.start
			}
		}
		if best >= 0 {
			h := r.hits[best]
			if h.end > minPos {
				break // some reading has not got past it yet
			}
			r.out = append(r.out, r.m.label[h.pat]...)
			x = h.end
		} else {
			r.out = append(r.out, r.src[x-r.base:nxt-r.base]...)
			x = nxt
		}
		kept := r.hits[:0]
		for _, h := range r.hits {
			if h.start >= x {
				kept = append(kept, h)
			}
		}
		r.hits = kept
	}
	if len(r.out) > 0 {
		if _, err := r.w.Write(r.out); err != nil {
			return err
		}
	}
	r.src = append(r.src[:0], r.src[x-r.base:]...)
	r.base = x
	return nil
}

// merge drops readings that have come to the same place in the same state.
func (r *redactor) merge() {
	kept := r.cur[:0]
	for _, c := range r.cur {
		dup := false
		for _, k := range kept {
			if k.pos == c.pos && k.node == c.node {
				// Keep the earlier start: it holds back, and would replace, more.
				if len(c.starts) > 0 && len(k.starts) > 0 && c.starts[0] < k.starts[0] {
					k.starts = c.starts
				}
				dup = true
				break
			}
		}
		if !dup {
			kept = append(kept, c)
		}
	}
	for i := len(kept); i < len(r.cur); i++ {
		r.cur[i] = nil
	}
	r.cur = kept
}

// redactHeader scrubs one response header value. Only whole secrets (in
// any encoding) are replaced. Matching pieces of a secret would be worse
// than useless: an agent that can get a header reflected could test guesses
// a few bytes at a time and watch for the replacement.
func redactHeader(v string, used []usedSecret) string {
	var buf bytes.Buffer
	r := newRedactor(&buf, used)
	if r.m == nil {
		return v
	}
	r.Write([]byte(v))
	r.Close()
	return buf.String()
}
