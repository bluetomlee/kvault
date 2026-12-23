package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// AuditEntry records one use (or refusal). It never contains secret values,
// only their names.
//
// Entries form a chain: each carries the MAC of the one before it, and its
// own MAC is keyed with a key derived from the master key. Editing,
// deleting or reordering a line breaks verification for anyone who does not
// hold the master key. What the chain cannot show by itself is that lines
// were cut from the end, or that the whole file was replaced by an older
// copy or removed: compare the head printed by `kvault audit verify` with a
// copy kept somewhere the writer of this file cannot reach.
type AuditEntry struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"ts"`
	Agent    string    `json:"agent,omitempty"`
	Mode     string    `json:"mode"`
	Method   string    `json:"method,omitempty"`
	Host     string    `json:"host,omitempty"`
	Path     string    `json:"path,omitempty"`
	Query    string    `json:"query,omitempty"`  // as the agent sent it, before anything was injected
	Target   string    `json:"target,omitempty"` // X-Amz-Target: the operation, for AWS JSON APIs
	Secrets  []string  `json:"secrets,omitempty"`
	Decision string    `json:"decision"`
	Status   int       `json:"status,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Approval string    `json:"approval,omitempty"`
	Prev     string    `json:"prev"`
	MAC      string    `json:"mac,omitempty"`
}

// clip bounds an attacker-controlled string before it is stored, and makes
// it valid UTF-8: a line that does not survive a JSON round trip unchanged
// could never be verified again.
func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n] + "...(truncated)"
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func entryMAC(key []byte, e AuditEntry) string {
	e.MAC = ""
	b, _ := json.Marshal(e)
	h := hmac.New(sha256.New, key)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// Audit appends chained entries as JSON lines.
type Audit struct {
	// Forward, when set, receives a copy of every line as it is written.
	Forward io.Writer

	file *os.File // set when writing to a file, to notice it being removed
	path string

	mu   sync.Mutex
	w    io.Writer
	key  []byte
	seq  uint64
	prev string

	anon    window // refusals of callers with no identity, this minute
	dropped int    // of those, how many were not written
}

// anonPerMinute is how many refusals of unidentified callers are written
// per minute. Past that they are only counted: anyone on the network can
// produce them, and a log that can be filled from outside is a way to stop
// kvault, which refuses to work when it cannot write its log.
const anonPerMinute = 600

func NewAudit(w io.Writer, key []byte) *Audit { return &Audit{w: w, key: key} }

// OpenAudit opens the log for appending and continues its chain. It refuses
// a log that does not verify, so tampering cannot be papered over by new
// entries.
func OpenAudit(path string, key []byte) (*Audit, *os.File, error) {
	a := &Audit{key: key, path: path}
	if err := dropTornTail(path); err != nil {
		return nil, nil, err
	}
	if err := quarantineTail(path, key); err != nil {
		return nil, nil, err
	}
	if f, err := os.Open(path); err == nil {
		n, head, verr := VerifyAudit(f, key)
		f.Close()
		if verr != nil {
			return nil, nil, fmt.Errorf("audit log %s failed verification: %w", path, verr)
		}
		a.seq, a.prev = n, head
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	a.w, a.file = f, f
	return a, f, nil
}

// quarantineTail deals with lines at the END of the log that do not belong
// to the chain: something other than kvault appended them. Refusing to
// start over those would let anyone who can append one line to the file
// keep kvault down. They are moved to a side file and reported loudly.
//
// This is only done when nothing genuine follows them. A bad line with a
// genuine entry after it is tampering in the middle of the log, and that
// still stops kvault. (Changing the last entries is no more than cutting
// them off, which the chain alone could never show.)
func quarantineTail(path string, key []byte) error {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return nil
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	good, prev, off := uint64(0), "", 0
	firstBad := -1
	for i, line := range lines {
		t := bytes.TrimSpace(line)
		if len(t) == 0 {
			if firstBad < 0 {
				off += len(line)
			}
			continue
		}
		e, ok := genuine(t, key)
		if firstBad < 0 {
			if ok && e.Seq == good+1 && e.Prev == prev {
				good, prev = e.Seq, e.MAC
				off += len(line)
				continue
			}
			firstBad = i
		}
		// A line kvault wrote that belongs AFTER the break means the break
		// is in the middle: leave it for VerifyAudit to refuse. (An old
		// genuine line copied to the end is not that; it is just foreign.)
		if ok && e.Seq > good {
			return nil
		}
	}
	if firstBad < 0 {
		return nil
	}
	if good == 0 {
		// Nothing in the file verifies. That is a wrong master key or a
		// replaced log, not a few stray lines: touch nothing.
		return nil
	}
	side := fmt.Sprintf("%s.foreign-%d", path, time.Now().UnixNano())
	if err := writeNew(side, b[off:], 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "kvault: WARNING: the audit log ended with %d bytes that kvault did not write; moved them to %s and continued from entry %d. Find out what appended them.\n", len(b)-off, side, good)
	return os.Truncate(path, int64(off))
}

// genuine reports whether a line is exactly what kvault wrote for an entry:
// the MAC verifies AND the bytes are the canonical encoding. Without the
// second test a line could carry a repeated member in another case, an
// extra member or other content that a reader sees and the MAC does not.
func genuine(line, key []byte) (AuditEntry, bool) {
	var e AuditEntry
	if json.Unmarshal(line, &e) != nil || !hmac.Equal([]byte(e.MAC), []byte(entryMAC(key, e))) {
		return e, false
	}
	canon, err := json.Marshal(e)
	return e, err == nil && bytes.Equal(canon, line)
}

// dropTornTail repairs the one kind of damage a crash or a full disk
// leaves: a last line that was only partly written. Complete lines are
// never touched; the fragment is kept next to the log for inspection.
func dropTornTail(path string) error {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 || b[len(b)-1] == '\n' {
		return nil
	}
	cut := bytes.LastIndexByte(b, '\n') + 1
	if json.Valid(b[cut:]) {
		// A whole entry that only lacks its newline is not torn; give it one
		// so the next entry does not run into it.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write([]byte("\n"))
		return err
	}
	side := fmt.Sprintf("%s.torn-%d", path, time.Now().UnixNano())
	if err := writeNew(side, b[cut:], 0o600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "kvault: the audit log ended in a partly written line (%d bytes); moved it to %s and continued the chain from the last complete entry\n", len(b)-cut, side)
	return os.Truncate(path, int64(cut))
}

// Log appends an entry. An error means the entry was not recorded; callers
// on the allow path must then withhold the response.
func (a *Audit) Log(e *AuditEntry) error {
	if a == nil || a.w == nil {
		return errors.New("no audit log")
	}
	e.Method, e.Host, e.Path, e.Reason = clip(e.Method, 32), clip(e.Host, 300), clip(e.Path, 2048), clip(e.Reason, 512)
	e.Agent, e.Mode, e.Target, e.Approval = clip(e.Agent, 80), clip(e.Mode, 16), clip(e.Target, 200), clip(e.Approval, 300)
	e.Query = clip(e.Query, 1024)
	a.mu.Lock()
	defer a.mu.Unlock()
	told := 0 // dropped refusals this entry reports; cleared only once it is written
	if e.Agent == "" && e.Decision == "deny" {
		if now := time.Now(); now.Sub(a.anon.start) >= time.Minute {
			a.anon = window{start: now}
		}
		if a.anon.count >= anonPerMinute {
			a.dropped++
			return nil
		}
		a.anon.count++
		if a.dropped > 0 {
			e.Reason = clip(fmt.Sprintf("%s (and %d more refusals of unidentified callers before this, not recorded)", e.Reason, a.dropped), 512)
			told = a.dropped
		}
	}
	size := int64(-1)
	if a.file != nil {
		// Writing to a file that was deleted or swapped out would succeed
		// and record nothing anyone can read.
		now, err1 := os.Stat(a.path)
		mine, err2 := a.file.Stat()
		if err1 != nil || err2 != nil || !os.SameFile(now, mine) {
			fmt.Fprintln(os.Stderr, "kvault: AUDIT LOG WAS REMOVED OR REPLACED; refusing to continue without a record")
			return errors.New("audit log file was removed or replaced")
		}
		size = mine.Size()
	}
	e.Seq, e.Prev = a.seq+1, a.prev
	e.Time = time.Now().UTC()
	e.MAC = entryMAC(a.key, *e)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if n, err := a.w.Write(append(b, '\n')); err != nil {
		fmt.Fprintln(os.Stderr, "kvault: AUDIT WRITE FAILED:", err)
		// Part of a line may have gone out. Take it back, or the next
		// entry would be glued to it and the log would not verify.
		if n > 0 {
			if a.file != nil && size >= 0 {
				a.file.Truncate(size)
			} else {
				a.w.Write([]byte("\n"))
			}
		}
		return err
	}
	a.dropped -= told
	a.seq, a.prev = e.Seq, e.MAC
	if a.Forward != nil {
		a.Forward.Write(append(b, '\n'))
	}
	return nil
}

// VerifyAudit checks the whole chain. It returns the number of entries and
// the MAC of the last one.
func VerifyAudit(r io.Reader, key []byte) (uint64, string, error) {
	br := bufio.NewReader(r)
	var n uint64
	prev := ""
	for {
		line, rerr := br.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			var e AuditEntry
			if err := json.Unmarshal(line, &e); err != nil {
				return n, prev, fmt.Errorf("entry %d is not valid JSON", n+1)
			}
			if canon, err := json.Marshal(e); err != nil || !bytes.Equal(canon, line) {
				return n, prev, fmt.Errorf("entry %d is not written the way kvault writes entries: it was edited", n+1)
			}
			if e.Seq != n+1 {
				return n, prev, fmt.Errorf("entry %d has sequence number %d: a line was removed or reordered", n+1, e.Seq)
			}
			if e.Prev != prev {
				return n, prev, fmt.Errorf("entry %d does not follow the entry before it", e.Seq)
			}
			if !hmac.Equal([]byte(e.MAC), []byte(entryMAC(key, e))) {
				return n, prev, fmt.Errorf("entry %d was modified", e.Seq)
			}
			n, prev = e.Seq, e.MAC
		}
		if rerr == io.EOF {
			return n, prev, nil
		}
		if rerr != nil {
			return n, prev, rerr
		}
	}
}
