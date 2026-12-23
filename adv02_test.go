package main

// Red-team tests against the WebAuthn implementation and its use.
// Every test FAILS when the attack succeeds and passes when kvault holds.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net/http"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- helpers

var adv02b64 = base64.RawURLEncoding.EncodeToString

type adv02Env struct {
	*teamEnv
	alice, bob, mallory string // alice, bob: approvers with keys. mallory: no role, no key.
	aliceKey, bobKey    *softKey
}

func adv02Setup(t *testing.T) *adv02Env {
	t.Helper()
	te := setupTeam(t, false)
	e := &adv02Env{teamEnv: te, aliceKey: newSoftKey(), bobKey: newSoftKey()}
	e.alice = te.login(t, "alice@corp.test", "infra", "approvers")
	e.bob = te.login(t, "bob@corp.test", "ops", "approvers")
	e.mallory = te.login(t, "mallory@corp.test", "marketing")
	te.enroll(t, e.alice, e.aliceKey)
	te.enroll(t, e.bob, e.bobKey)
	return e
}

// park puts an item up for approval that stays for an hour.
func (e *adv02Env) park(t *testing.T, need int, agent, path string) string {
	t.Helper()
	p := &Pending{Kind: "request", Agent: agent, Method: "POST", Host: "api.example.test", Path: path, Secrets: []string{"infra/deploy"}, Need: need}
	if !e.core.Approvals.add(p, time.Hour) {
		t.Fatal("could not park an item")
	}
	return p.ID
}

func (e *adv02Env) approvedBy(id string) []string {
	p := e.core.Approvals.Get(id)
	if p == nil {
		return nil
	}
	return p.Approved
}

func (e *adv02Env) chal(t *testing.T, token, id string) string {
	t.Helper()
	code, out := e.call(t, token, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
	if code != 200 {
		t.Fatalf("challenge: %d %v", code, out)
	}
	return out["challenge"].(string)
}

// raw is a goroutine-safe HTTP call (no t.Fatal).
func (e *adv02Env) raw(token, method, path string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, e.origin+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	rawb, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	json.Unmarshal(rawb, &out)
	return resp.StatusCode, out
}

func adv02AuthData(rpID string, flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rpID))
	ad := append([]byte{}, h[:]...)
	ad = append(ad, flags)
	return binary.BigEndian.AppendUint32(ad, count)
}

func adv02Sign(priv *ecdsa.PrivateKey, ad, cd []byte) []byte {
	cdh := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, d[:])
	return sig
}

func adv02Body(ad, cd, sig []byte) map[string]any {
	return map[string]any{"approve": true, "authenticatorData": adv02b64(ad), "clientDataJSON": adv02b64(cd), "signature": adv02b64(sig)}
}

// custom builds a correctly signed assertion from arbitrary pieces.
func adv02Custom(k *softKey, rpID string, flags byte, cd []byte) map[string]any {
	k.count++
	ad := adv02AuthData(rpID, flags, k.count)
	return adv02Body(ad, cd, adv02Sign(k.priv, ad, cd))
}

func adv02COSE(kty, alg, crv int64, x, y []byte) []byte {
	enc := func(v int64) []byte {
		if v >= 0 {
			if v < 24 {
				return []byte{byte(v)}
			}
			return []byte{0x19, byte(v >> 8), byte(v)}
		}
		n := -1 - v
		if n < 24 {
			return []byte{0x20 | byte(n)}
		}
		return []byte{0x39, byte(n >> 8), byte(n)}
	}
	bs := func(b []byte) []byte { return append([]byte{0x58, byte(len(b))}, b...) }
	out := []byte{0xA5, 0x01}
	out = append(out, enc(kty)...)
	out = append(out, 0x03)
	out = append(out, enc(alg)...)
	out = append(out, 0x20)
	out = append(out, enc(crv)...)
	out = append(out, 0x21)
	out = append(out, bs(x)...)
	out = append(out, 0x22)
	out = append(out, bs(y)...)
	return out
}

// attObj wraps authData (rpIdHash, flags, count, aaguid, id, cose) into a
// "none" attestation object.
func adv02Att(rpID string, flags byte, id, cose []byte) []byte {
	ad := adv02AuthData(rpID, flags, 1)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(id)))
	ad = append(ad, id...)
	ad = append(ad, cose...)
	att := []byte{0xA3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x59, byte(len(ad) >> 8), byte(len(ad))}
	return append(att, ad...)
}

func adv02NoPanic(t *testing.T, what string, in []byte, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s panicked on %x: %v", what, in, r)
		}
	}()
	fn()
}

// ---------------------------------------------------------------- parser

func TestAdv02_CBORFuzzRandom(t *testing.T) {
	rng := mrand.New(mrand.NewSource(2))
	done := make(chan string, 1)
	go func() {
		var cur []byte
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Sprintf("cborDecode panicked on %x: %v", cur, r)
			}
		}()
		for i := 0; i < 300000; i++ {
			b := make([]byte, rng.Intn(64))
			rng.Read(b)
			if len(b) > 0 && i%2 == 0 { // bias towards container and length headers
				b[0] = byte(rng.Intn(8))<<5 | byte(24+rng.Intn(8))
			}
			cur = b
			if _, rest, err := cborDecode(b); err == nil && len(rest) > len(b) {
				done <- fmt.Sprintf("rest grew on %x", b)
				return
			}
		}
		done <- ""
	}()
	select {
	case msg := <-done:
		if msg != "" {
			t.Fatal(msg)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("cborDecode hangs on random input")
	}
}

func TestAdv02_CBORDeepNestingAndHugeLengths(t *testing.T) {
	cases := map[string][]byte{
		"100k nested arrays":     bytes.Repeat([]byte{0x81}, 100000),
		"100k nested maps":       bytes.Repeat([]byte{0xA1, 0x00}, 100000),
		"100k nested tags":       bytes.Repeat([]byte{0xC0}, 100000),
		"array 2^64-1":           {0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"map 2^64-1":             {0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"bytes 2^64-1":           {0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"text 2^63":              {0x7B, 0x80, 0, 0, 0, 0, 0, 0, 0},
		"array 2^32-1":           {0x9A, 0xFF, 0xFF, 0xFF, 0xFF, 0x00},
		"indefinite array":       {0x9F, 0x01, 0xFF},
		"indefinite map":         {0xBF, 0x61, 'a', 0x01, 0xFF},
		"indefinite bytes":       {0x5F, 0x41, 0x00, 0xFF},
		"truncated uint64":       {0x1B, 0x01, 0x02},
		"negative int overflow":  {0x3B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
		"map with bytes key":     {0xA1, 0x41, 0x00, 0x00},
		"map with array key":     {0xA1, 0x80, 0x00},
		"map with map key":       {0xA1, 0xA0, 0x00},
		"map with missing value": {0xA1, 0x00},
		"empty":                  {},
	}
	for name, in := range cases {
		var ms0, ms1 runtime.MemStats
		runtime.ReadMemStats(&ms0)
		start := time.Now()
		adv02NoPanic(t, name, in[:min(len(in), 16)], func() {
			if v, _, err := cborDecode(in); err == nil {
				t.Errorf("%s: accepted as %T", name, v)
			}
		})
		runtime.ReadMemStats(&ms1)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
		if grew := ms1.TotalAlloc - ms0.TotalAlloc; grew > 8<<20 {
			t.Errorf("%s: allocated %d MiB for %d input bytes", name, grew>>20, len(in))
		}
	}
	// Negative and unsigned keys must stay distinct, and a duplicate key
	// must not smuggle a second value past validation: one decode, one value.
	v, _, err := cborDecode([]byte{0xA2, 0x01, 0x02, 0x20, 0x03})
	m, _ := v.(map[any]any)
	if err != nil || m[int64(1)] != int64(2) || m[int64(-1)] != int64(3) {
		t.Errorf("int keys confused: %v %v", v, err)
	}
}

// One request body is at most 256 KiB. How much memory can it make the
// CBOR reader allocate? Containers are pre-sized from the declared count,
// which is only bounded by the bytes that remain.
func TestAdv02_CBORAllocationAmplification(t *testing.T) {
	const size = 180 << 10
	build := func(major byte) []byte {
		var b []byte
		for lvl := 0; lvl < 9; lvl++ {
			hdr := []byte{major<<5 | 26, 0, 0, 0, 0}
			if major == 5 {
				hdr = append(hdr, 0x00) // key 0, value is the next level
			}
			b = append(b, hdr...)
		}
		b = append(b, make([]byte, size-len(b))...)
		off := 0
		for lvl := 0; lvl < 9; lvl++ {
			step := 5
			if major == 5 {
				step = 6
			}
			binary.BigEndian.PutUint32(b[off+1:], uint32(len(b)-off-5))
			off += step
		}
		return b
	}
	for _, major := range []byte{4, 5} {
		in := build(major)
		var ms0, ms1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&ms0)
		start := time.Now()
		cborDecode(in)
		el := time.Since(start)
		runtime.ReadMemStats(&ms1)
		grew := ms1.TotalAlloc - ms0.TotalAlloc
		t.Logf("major %d: %d KiB of input -> %d MiB allocated (x%d) in %s", major, len(in)>>10, grew>>20, grew/uint64(len(in)), el)
		if grew > 32<<20 {
			t.Errorf("a %d KiB attestation object makes the CBOR reader allocate %d MiB (x%d amplification); any logged-in person can send it to POST /v1/passkeys",
				len(in)>>10, grew>>20, grew/uint64(len(in)))
		}
	}
}

// The same, end to end: a person with a login and nothing else.
func TestAdv02_RegisterEndpointMemoryAmplification(t *testing.T) {
	e := adv02Setup(t)
	var b []byte
	for lvl := 0; lvl < 9; lvl++ {
		b = append(b, 0xBA, 0, 0, 0, 0, 0x00)
	}
	b = append(b, make([]byte, 180<<10-len(b))...)
	for lvl, off := 0, 0; lvl < 9; lvl, off = lvl+1, off+6 {
		binary.BigEndian.PutUint32(b[off+1:], uint32(len(b)-off-5))
	}
	att := adv02b64(b)
	var ms0, ms1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms0)
	const n = 12
	for i := 0; i < n; i++ {
		code, ch := e.call(t, e.mallory, "POST", "/v1/passkeys/challenge", map[string]string{})
		if code != 200 {
			t.Fatalf("challenge: %d", code)
		}
		cd := clientDataFor("webauthn.create", e.origin, ch["challenge"].(string))
		if c, _ := e.call(t, e.mallory, "POST", "/v1/passkeys", map[string]string{"attestationObject": att, "clientDataJSON": adv02b64(cd)}); c != 400 {
			t.Fatalf("garbage attestation: status %d", c)
		}
	}
	runtime.ReadMemStats(&ms1)
	per := (ms1.TotalAlloc - ms0.TotalAlloc) / n
	t.Logf("each 240 KiB request cost the server %d MiB of allocation", per>>20)
	if per > 32<<20 {
		t.Errorf("one 240 KiB POST /v1/passkeys from an unprivileged login allocates %d MiB on the server", per>>20)
	}
}

func TestAdv02_AttestationFuzzMutations(t *testing.T) {
	k := newSoftKey()
	rp, origin := "kvault.test", "https://kvault.test"
	chal := bytes.Repeat([]byte{7}, 32)
	cd := clientDataFor("webauthn.create", origin, adv02b64(chal))
	good := adv02Att(rp, 0x41, k.id, adv02COSE(2, -7, 1, k.priv.X.FillBytes(make([]byte, 32)), k.priv.Y.FillBytes(make([]byte, 32))))
	if pk, err := parseRegistration(good, cd, origin, rp, chal); err != nil || !bytes.Equal(pk.ID, k.id) {
		t.Fatalf("baseline registration: %v", err)
	}
	rng := mrand.New(mrand.NewSource(3))
	accepted := 0
	for i := 0; i < 60000; i++ {
		m := append([]byte{}, good...)
		switch rng.Intn(5) {
		case 0:
			m = m[:rng.Intn(len(m)+1)]
		case 1:
			for j := 0; j <= rng.Intn(3); j++ {
				m[rng.Intn(len(m))] ^= 1 << rng.Intn(8)
			}
		case 2:
			m[rng.Intn(len(m))] = byte(rng.Intn(256))
		case 3:
			at := rng.Intn(len(m))
			ins := make([]byte, rng.Intn(6))
			rng.Read(ins)
			m = append(append(append([]byte{}, m[:at]...), ins...), m[at:]...)
		case 4:
			at := rng.Intn(len(m))
			m = append(append([]byte{}, m[:at]...), m[min(len(m), at+1+rng.Intn(4)):]...)
		}
		adv02NoPanic(t, "parseRegistration", m, func() {
			pk, err := parseRegistration(m, cd, origin, rp, chal)
			if err != nil {
				return
			}
			accepted++
			if len(pk.X) != 32 || len(pk.Y) != 32 || len(pk.ID) == 0 || len(pk.ID) > 1023 ||
				!elliptic.P256().IsOnCurve(new(big.Int).SetBytes(pk.X), new(big.Int).SetBytes(pk.Y)) {
				t.Fatalf("mutated attestation stored an unusable or off-curve key: %x", m)
			}
		})
	}
	t.Logf("%d mutants accepted (all with a valid on-curve key)", accepted)
}

func TestAdv02_AssertionFuzzMutations(t *testing.T) {
	k := newSoftKey()
	rp, origin := "kvault.test", "https://kvault.test"
	chal := bytes.Repeat([]byte{9}, 32)
	pk := &Passkey{ID: k.id, X: k.priv.X.FillBytes(make([]byte, 32)), Y: k.priv.Y.FillBytes(make([]byte, 32))}
	cd := clientDataFor("webauthn.get", origin, adv02b64(chal))
	ad := adv02AuthData(rp, 0x01, 5)
	sig := adv02Sign(k.priv, ad, cd)
	if _, err := verifyAssertion(pk, origin, rp, chal, ad, cd, sig); err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewSource(4))
	mut := func(b []byte) []byte {
		m := append([]byte{}, b...)
		switch rng.Intn(4) {
		case 0:
			m = m[:rng.Intn(len(m))]
		case 1:
			m[rng.Intn(len(m))] ^= 1 << rng.Intn(8)
		case 2:
			m = append(m, byte(rng.Intn(256)))
		case 3:
			m = make([]byte, rng.Intn(80))
			rng.Read(m)
		}
		return m
	}
	for i := 0; i < 20000; i++ {
		a, c, s := ad, cd, sig
		switch i % 3 {
		case 0:
			a = mut(ad)
		case 1:
			c = mut(cd)
		case 2:
			s = mut(sig)
		}
		if bytes.Equal(a, ad) && bytes.Equal(c, cd) && bytes.Equal(s, sig) {
			continue
		}
		adv02NoPanic(t, "verifyAssertion", append(append(append([]byte{}, a...), c...), s...), func() {
			if _, err := verifyAssertion(pk, origin, rp, chal, a, c, s); err == nil {
				t.Fatalf("mutated assertion accepted\n ad=%x\n cd=%q\n sig=%x", a, c, s)
			}
		})
	}
	// Degenerate stored keys must never verify anything.
	for _, bad := range []*Passkey{{}, {X: make([]byte, 32), Y: make([]byte, 32)}, {X: []byte{1}, Y: []byte{2}}} {
		adv02NoPanic(t, "verifyAssertion(bad key)", nil, func() {
			for _, s := range [][]byte{sig, {0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}, {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, nil} {
				if _, err := verifyAssertion(bad, origin, rp, chal, ad, cd, s); err == nil {
					t.Fatalf("a degenerate public key verified a signature")
				}
			}
		})
	}
}

// ---------------------------------------------------------------- registration

func TestAdv02_RegistrationKeyAndFlagValidation(t *testing.T) {
	k := newSoftKey()
	rp, origin := "kvault.test", "https://kvault.test"
	chal := bytes.Repeat([]byte{1}, 32)
	cd := clientDataFor("webauthn.create", origin, adv02b64(chal))
	x, y := k.priv.X.FillBytes(make([]byte, 32)), k.priv.Y.FillBytes(make([]byte, 32))
	p := elliptic.P256().Params().P
	xPlusP := new(big.Int).Add(k.priv.X, p).Bytes()
	offY := append([]byte{}, y...)
	offY[31] ^= 1
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	otherRP := adv02Att("evil.test", 0x41, k.id, adv02COSE(2, -7, 1, x, y))
	dup := append([]byte{0xA6}, adv02COSE(2, -7, 1, x, y)[1:]...) // sixth pair: y again, off the curve
	dup = append(append(dup, 0x22, 0x58, 0x20), offY...)
	cases := map[string][]byte{
		"point at infinity (0,0)": adv02Att(rp, 0x41, k.id, adv02COSE(2, -7, 1, make([]byte, 32), make([]byte, 32))),
		"y off the curve":         adv02Att(rp, 0x41, k.id, adv02COSE(2, -7, 1, x, offY)),
		"x not reduced (x+p)":     adv02Att(rp, 0x41, k.id, adv02COSE(2, -7, 1, xPlusP, y)),
		"33-byte coordinates":     adv02Att(rp, 0x41, k.id, adv02COSE(2, -7, 1, append([]byte{0}, x...), append([]byte{0}, y...))),
		"P-384 key":               adv02Att(rp, 0x41, k.id, adv02COSE(2, -35, 2, p384.X.Bytes(), p384.Y.Bytes())),
		"alg RS256":               adv02Att(rp, 0x41, k.id, adv02COSE(3, -257, 1, x, y)),
		"alg EdDSA":               adv02Att(rp, 0x41, k.id, adv02COSE(1, -8, 6, x, y)),
		"crv P-384 label":         adv02Att(rp, 0x41, k.id, adv02COSE(2, -7, 2, x, y)),
		"alg ES384 on P-256":      adv02Att(rp, 0x41, k.id, adv02COSE(2, -35, 1, x, y)),
		"UP flag clear":           adv02Att(rp, 0x40, k.id, adv02COSE(2, -7, 1, x, y)),
		"AT flag clear":           adv02Att(rp, 0x01, k.id, adv02COSE(2, -7, 1, x, y)),
		"another rpId":            otherRP,
		"empty credential id":     adv02Att(rp, 0x41, nil, adv02COSE(2, -7, 1, x, y)),
		"1024-byte credential id": adv02Att(rp, 0x41, make([]byte, 1024), adv02COSE(2, -7, 1, x, y)),
		"no COSE key":             adv02Att(rp, 0x41, k.id, nil),
		"COSE key is an array":    adv02Att(rp, 0x41, k.id, []byte{0x85, 1, 2, 3, 4, 5}),
		"duplicate y, last bad":   adv02Att(rp, 0x41, k.id, dup),
		"not CBOR":                []byte("{\"authData\":\"x\"}"),
		"authData is text":        {0xA1, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x61, 'x'},
	}
	for name, att := range cases {
		adv02NoPanic(t, name, nil, func() {
			if pk, err := parseRegistration(att, cd, origin, rp, chal); err == nil {
				t.Errorf("%s: registration accepted, stored x=%x", name, pk.X)
			}
		})
	}
	// Ceremony binding.
	good := adv02Att(rp, 0x41, k.id, adv02COSE(2, -7, 1, x, y))
	for name, c := range map[string][]byte{
		"assertion-type client data": clientDataFor("webauthn.get", origin, adv02b64(chal)),
		"another origin":             clientDataFor("webauthn.create", "https://evil.test", adv02b64(chal)),
		"origin as prefix":           clientDataFor("webauthn.create", origin+".evil.test", adv02b64(chal)),
		"another challenge":          clientDataFor("webauthn.create", origin, adv02b64(bytes.Repeat([]byte{2}, 32))),
		"empty challenge":            clientDataFor("webauthn.create", origin, ""),
		"truncated challenge":        clientDataFor("webauthn.create", origin, adv02b64(chal[:31])),
	} {
		if _, err := parseRegistration(good, c, origin, rp, chal); err == nil {
			t.Errorf("%s: registration accepted", name)
		}
	}
	// A duplicate key where the LAST value is the valid one: whatever is
	// validated must be what is stored.
	dup2 := append([]byte{0xA6, 0x22, 0x58, 0x20}, offY...)
	dup2 = append(dup2, adv02COSE(2, -7, 1, x, y)[1:]...)
	if pk, err := parseRegistration(adv02Att(rp, 0x41, k.id, dup2), cd, origin, rp, chal); err == nil && !bytes.Equal(pk.Y, y) {
		t.Errorf("validated one y and stored another")
	}
}

func TestAdv02_RegisterChallengeMisuse(t *testing.T) {
	e := adv02Setup(t)
	dave := e.login(t, "dave@corp.test", "infra")
	// 1. No challenge was ever requested; client data carries an empty one.
	k := newSoftKey()
	if c, o := e.call(t, dave, "POST", "/v1/passkeys", k.register(e.origin, e.rpID, "")); c == 202 {
		t.Errorf("registered with no challenge outstanding: %v", o)
	}
	// 2. Mallory's challenge answered under dave's login.
	_, mch := e.call(t, e.mallory, "POST", "/v1/passkeys/challenge", map[string]string{})
	if c, _ := e.call(t, dave, "POST", "/v1/passkeys", k.register(e.origin, e.rpID, mch["challenge"].(string))); c == 202 {
		t.Error("a challenge issued to mallory registered a key for dave")
	}
	// 3. Expired challenge.
	_, dch := e.call(t, dave, "POST", "/v1/passkeys/challenge", map[string]string{})
	e.core.apiMu.Lock()
	for key := range e.core.api.chalAt {
		e.core.api.chalAt[key] = time.Now().Add(-121 * time.Second)
	}
	e.core.apiMu.Unlock()
	if c, _ := e.call(t, dave, "POST", "/v1/passkeys", k.register(e.origin, e.rpID, dch["challenge"].(string))); c == 202 {
		t.Error("an expired registration challenge was accepted")
	}
	// 4. Wrong rpId inside authenticator data, right origin in client data.
	_, dch = e.call(t, dave, "POST", "/v1/passkeys/challenge", map[string]string{})
	if c, _ := e.call(t, dave, "POST", "/v1/passkeys", k.register(e.origin, "evil.example", dch["challenge"].(string))); c == 202 {
		t.Error("a registration for another rpId was accepted")
	}
	// 5. A failed attempt burnt the challenge.
	if c, _ := e.call(t, dave, "POST", "/v1/passkeys", k.register(e.origin, e.rpID, dch["challenge"].(string))); c == 202 {
		t.Error("a registration challenge survived a failed attempt")
	}
	// 6. Reuse after success.
	_, dch = e.call(t, dave, "POST", "/v1/passkeys/challenge", map[string]string{})
	body := k.register(e.origin, e.rpID, dch["challenge"].(string))
	if c, o := e.call(t, dave, "POST", "/v1/passkeys", body); c != 202 {
		t.Fatalf("honest registration: %d %v", c, o)
	}
	if c, _ := e.call(t, dave, "POST", "/v1/passkeys", body); c == 202 {
		t.Error("a registration response was accepted twice")
	}
	if c, _ := e.call(t, dave, "POST", "/v1/passkeys", newSoftKey().register(e.origin, e.rpID, dch["challenge"].(string))); c == 202 {
		t.Error("a registration challenge was accepted twice")
	}
	// 7. Anonymous.
	if c, _ := e.call(t, "", "POST", "/v1/passkeys/challenge", map[string]string{}); c != 401 {
		t.Errorf("anonymous registration challenge: %d", c)
	}
}

func TestAdv02_RegisterForSomeoneElse(t *testing.T) {
	e := adv02Setup(t)
	evil := newSoftKey()
	_, ch := e.call(t, e.mallory, "POST", "/v1/passkeys/challenge", map[string]any{"email": "alice@corp.test", "user_name": "alice@corp.test"})
	body := map[string]any{}
	for k, v := range evil.register(e.origin, e.rpID, ch["challenge"].(string)) {
		body[k] = v
	}
	body["email"], body["subject"], body["user"] = "alice@corp.test", "alice@corp.test", "alice@corp.test"
	body["name"] = "x\nalice@corp.test wants to register security key"
	code, out := e.call(t, e.mallory, "POST", "/v1/passkeys", body)
	if code != 202 {
		t.Fatalf("register: %d %v", code, out)
	}
	p := e.core.Approvals.Get(out["id"].(string))
	if p == nil || p.Subject != "mallory@corp.test" {
		t.Fatalf("enrolment filed under %v, not the caller", p)
	}
	// Mallory uses alice's credential id and alice's PUBLIC key bytes are
	// not hers to sign with: vouching for mallory's item must not touch alice.
	before := *e.store.Passkey("alice@corp.test")
	if c, o := e.touch(t, e.bob, e.bobKey, p.ID); c != 200 {
		t.Fatalf("vouch: %d %v", c, o)
	}
	after := e.store.Passkey("alice@corp.test")
	if !bytes.Equal(before.X, after.X) || !bytes.Equal(before.ID, after.ID) {
		t.Error("vouching for mallory's key changed alice's key")
	}
	// Mallory, now with an active key, signs alice's challenge for an item.
	// Mallory is no approver, so she is not even allowed a challenge.
	id := e.park(t, 1, "ci", "/deploy")
	ach := e.chal(t, e.alice, id)
	if c, _ := e.call(t, e.mallory, "POST", "/v1/pending/"+id+"/decide", evil.assert(e.origin, e.rpID, ach)); c == 200 {
		t.Error("mallory approved with her own key under her own login")
	}
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", evil.assert(e.origin, e.rpID, ach)); c == 200 {
		t.Error("mallory's key was accepted as alice's")
	}
	if len(e.approvedBy(id)) != 0 {
		t.Errorf("item approved by %v", e.approvedBy(id))
	}
}

func TestAdv02_CredentialIDCollision(t *testing.T) {
	e := adv02Setup(t)
	// Carol is an approver who registers a key with the SAME credential id
	// as alice's. Her key must not become usable as alice.
	carol := e.login(t, "carol@corp.test", "ops", "approvers")
	carolKey := newSoftKey()
	carolKey.id = append([]byte{}, e.aliceKey.id...)
	e.enroll(t, carol, carolKey)
	id := e.park(t, 2, "ci", "/deploy")
	ach := e.chal(t, e.alice, id)
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", carolKey.assert(e.origin, e.rpID, ach)); c == 200 {
		t.Error("a key with a colliding credential id approved as alice")
	}
	if pk := e.store.Passkey("alice@corp.test"); !bytes.Equal(pk.X, e.aliceKey.priv.X.FillBytes(make([]byte, 32))) {
		t.Error("alice's stored key changed")
	}
}

func TestAdv02_SecondKeyForSamePerson(t *testing.T) {
	e := adv02Setup(t)
	// Someone with alice's login tries to add a key next to hers.
	if c, _ := e.call(t, e.alice, "POST", "/v1/passkeys/challenge", map[string]string{}); c != 409 {
		t.Errorf("second-key challenge: %d", c)
	}
	if c, _ := e.call(t, e.alice, "POST", "/v1/passkeys", newSoftKey().register(e.origin, e.rpID, "")); c == 202 {
		t.Error("second key accepted")
	}
	// Dave files two enrolments (his and an attacker's with his login) and
	// holds a third challenge in reserve.
	dave := e.login(t, "dave@corp.test", "infra")
	k1, k2, k3 := newSoftKey(), newSoftKey(), newSoftKey()
	var ids []string
	for _, k := range []*softKey{k1, k2} {
		_, ch := e.call(t, dave, "POST", "/v1/passkeys/challenge", map[string]string{})
		c, o := e.call(t, dave, "POST", "/v1/passkeys", k.register(e.origin, e.rpID, ch["challenge"].(string)))
		if c != 202 && len(ids) == 1 {
			return // held: only one enrolment per person may wait, so there is no second to race with
		}
		if c != 202 {
			t.Fatalf("register: %d %v", c, o)
		}
		ids = append(ids, o["id"].(string))
	}
	_, reserve := e.call(t, dave, "POST", "/v1/passkeys/challenge", map[string]string{})
	if c, o := e.touch(t, e.bob, e.bobKey, ids[0]); c != 200 {
		t.Fatalf("vouch 1: %d %v", c, o)
	}
	if c, _ := e.touch(t, e.alice, e.aliceKey, ids[1]); c == 200 {
		t.Error("a second enrolment for the same person completed")
	}
	if c, _ := e.call(t, dave, "POST", "/v1/passkeys", k3.register(e.origin, e.rpID, reserve["challenge"].(string))); c == 202 {
		t.Error("a challenge issued before activation registered another key afterwards")
	}
	if pk := e.store.Passkey("dave@corp.test"); pk == nil || !bytes.Equal(pk.X, k1.priv.X.FillBytes(make([]byte, 32))) {
		t.Error("dave's active key is not the first one vouched for")
	}
}

func TestAdv02_SelfVouchAndUnvouchedKey(t *testing.T) {
	e := adv02Setup(t)
	// Erin is an approver without a key. She registers and tries to vouch
	// for herself, also through a login whose e-mail differs only in case.
	erin := e.login(t, "erin@corp.test", "ops", "approvers")
	erinUpper := e.login(t, "ERIN@CORP.TEST", "ops", "approvers")
	k := newSoftKey()
	_, ch := e.call(t, erin, "POST", "/v1/passkeys/challenge", map[string]string{})
	_, out := e.call(t, erin, "POST", "/v1/passkeys", k.register(e.origin, e.rpID, ch["challenge"].(string)))
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("register: %v", out)
	}
	for _, tok := range []string{erin, erinUpper} {
		if c, _ := e.call(t, tok, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c == 200 {
			t.Error("erin got a challenge to vouch for her own key")
		}
		if c, _ := e.call(t, tok, "POST", "/v1/pending/"+id+"/decide", k.assert(e.origin, e.rpID, "")); c == 200 {
			t.Error("erin vouched for her own key")
		}
	}
	// The pending key must not approve anything yet.
	item := e.park(t, 1, "ci", "/x")
	if c, _ := e.call(t, erin, "POST", "/v1/pending/"+item+"/challenge", map[string]string{}); c == 200 {
		t.Error("an unvouched key was offered a challenge")
	}
	if c, _ := e.call(t, erin, "POST", "/v1/pending/"+item+"/decide", k.assert(e.origin, e.rpID, "")); c == 200 {
		t.Error("an unvouched key approved a request")
	}
	if e.store.Passkey("erin@corp.test") != nil {
		t.Error("erin's key is active without anyone vouching")
	}
}

// ---------------------------------------------------------------- assertion

func TestAdv02_AssertionMovedToAnotherItem(t *testing.T) {
	e := adv02Setup(t)
	a := e.park(t, 1, "ci", "/harmless")
	b := e.park(t, 1, "ci-2", "/withdraw-everything")
	touchA := e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, a))
	e.chal(t, e.alice, b) // a challenge for b is outstanding too
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+b+"/decide", touchA); c == 200 {
		t.Error("a touch made for one item approved another")
	}
	if len(e.approvedBy(b)) != 0 {
		t.Error("item b was approved")
	}
	// Path tricks to reach another item's challenge slot.
	for _, p := range []string{a + "%7Calice@corp.test", a + "|alice@corp.test", "reg", a + "/../" + b} {
		if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+p+"/decide", touchA); c == 200 {
			t.Errorf("decide through id %q succeeded", p)
		}
	}
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+a+"/decide", touchA); c != 200 {
		t.Errorf("the honest touch for a stopped working: %d", c)
	}
}

func TestAdv02_AssertionMovedToAnotherUser(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 2, "ci", "/critical")
	ach := e.chal(t, e.alice, id)
	aliceTouch := e.aliceKey.assert(e.origin, e.rpID, ach)
	// Bob (an approver himself) submits alice's touch as his own: one touch
	// would then count for two people.
	if c, _ := e.call(t, e.bob, "POST", "/v1/pending/"+id+"/decide", aliceTouch); c == 200 {
		t.Error("alice's touch was accepted from bob")
	}
	bch := e.chal(t, e.bob, id)
	if c, _ := e.call(t, e.bob, "POST", "/v1/pending/"+id+"/decide", aliceTouch); c == 200 {
		t.Error("alice's touch was accepted from bob (with his own challenge outstanding)")
	}
	// Bob's key answering alice's challenge, sent under alice's login.
	ach = e.chal(t, e.alice, id)
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", e.bobKey.assert(e.origin, e.rpID, ach)); c == 200 {
		t.Error("bob's key approved as alice")
	}
	// Alice's key answering BOB's challenge, sent under alice's login.
	ach = e.chal(t, e.alice, id)
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", e.aliceKey.assert(e.origin, e.rpID, bch)); c == 200 {
		t.Error("a challenge issued to bob was accepted from alice")
	}
	if got := e.approvedBy(id); len(got) != 0 {
		t.Errorf("approved by %v", got)
	}
	// Mallory (no role) cannot get or use a challenge at all.
	if c, _ := e.call(t, e.mallory, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c == 200 {
		t.Error("mallory was issued a challenge")
	}
}

func TestAdv02_ReplayAndTwoPersonRule(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 2, "ci", "/critical")
	touch := e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, id))
	if c, o := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", touch); c != 200 || o["done"] != false {
		t.Fatalf("first approval: %d %v", c, o)
	}
	// Replay, with and without a new challenge outstanding.
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", touch); c == 200 {
		t.Error("a consumed touch was replayed")
	}
	e.chal(t, e.alice, id)
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", touch); c == 200 {
		t.Error("an old touch answered a new challenge")
	}
	// Alice touches again, honestly: still one person.
	if c, o := e.touch(t, e.alice, e.aliceKey, id); c == 200 && o["done"] == true {
		t.Error("one person completed a two-person item by touching twice")
	}
	// Alice through a second login whose e-mail differs in case (the key
	// lookup is case-insensitive, so her key works there).
	upper := e.login(t, "ALICE@CORP.TEST", "infra", "approvers")
	if c, o := e.touch(t, upper, e.aliceKey, id); c == 200 && o["done"] == true {
		t.Error("one person completed a two-person item through a second login differing in case")
	}
	if got := e.approvedBy(id); len(got) != 1 {
		t.Errorf("two-person item approved by %v", got)
	}
	// A replay on another two-person item.
	other := e.park(t, 2, "ci-2", "/critical")
	e.chal(t, e.alice, other)
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+other+"/decide", touch); c == 200 {
		t.Error("a touch was replayed on another item")
	}
}

func TestAdv02_ApproveWithoutChallengeOrSignature(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 1, "ci", "/x")
	// No challenge was requested. Client data carries the empty challenge,
	// correctly signed by alice's own key (a touch collected elsewhere).
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", e.aliceKey.assert(e.origin, e.rpID, "")); c == 200 {
		t.Error("approved with no challenge outstanding")
	}
	for name, body := range map[string]any{
		"approve only":        map[string]any{"approve": true},
		"empty strings":       map[string]any{"approve": true, "authenticatorData": "", "clientDataJSON": "", "signature": ""},
		"approve as a string": map[string]any{"approve": "true"},
		"approve as a number": map[string]any{"approve": 1},
		"Approve twice":       json.RawMessage(`{"approve":false,"Approve":true}`),
	} {
		e.chal(t, e.alice, id)
		if c, o := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", body); c == 200 && o["approved"] == true {
			t.Errorf("%s: approved without a signature", name)
		}
		if e.core.Approvals.Get(id) == nil {
			id = e.park(t, 1, "ci", "/x") // it was (legitimately) denied; park another
		}
	}
	if len(e.approvedBy(id)) != 0 {
		t.Error("approved")
	}
	// Expired challenge.
	ch := e.chal(t, e.alice, id)
	e.core.apiMu.Lock()
	for key := range e.core.api.chalAt {
		e.core.api.chalAt[key] = time.Now().Add(-121 * time.Second)
	}
	e.core.apiMu.Unlock()
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", e.aliceKey.assert(e.origin, e.rpID, ch)); c == 200 {
		t.Error("an expired challenge was accepted")
	}
}

func TestAdv02_OriginRpIdTypeAndFlags(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 3, "ci", "/x")
	try := func(name string, mk func(ch string) map[string]any) {
		t.Helper()
		ch := e.chal(t, e.alice, id)
		if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", mk(ch)); c == 200 {
			t.Errorf("%s: approval accepted", name)
		}
	}
	host := strings.TrimPrefix(e.origin, "http://")
	for _, o := range []string{
		"https://evil.example", e.origin + "/", e.origin + ".evil.example", strings.ToUpper(e.origin),
		"https://" + host, "http://evil.example@" + host, "http://" + e.rpID, "http://" + e.rpID + ":1", "null", "",
		e.origin + "\x00", " " + e.origin,
	} {
		o := o
		try("origin "+o, func(ch string) map[string]any { return e.aliceKey.assert(o, e.rpID, ch) })
	}
	for _, rp := range []string{"evil.example", "", e.rpID + ".", "localhost", e.origin} {
		rp := rp
		try("rpId "+rp, func(ch string) map[string]any { return e.aliceKey.assert(e.origin, rp, ch) })
	}
	for _, typ := range []string{"webauthn.create", "Webauthn.Get", "webauthn.get ", "", "payment.get"} {
		typ := typ
		try("type "+typ, func(ch string) map[string]any {
			return adv02Custom(e.aliceKey, e.rpID, 0x01, clientDataFor(typ, e.origin, ch))
		})
	}
	try("user-present flag clear", func(ch string) map[string]any {
		return adv02Custom(e.aliceKey, e.rpID, 0x00, clientDataFor("webauthn.get", e.origin, ch))
	})
	try("user-verified but not present", func(ch string) map[string]any {
		return adv02Custom(e.aliceKey, e.rpID, 0x04, clientDataFor("webauthn.get", e.origin, ch))
	})
	try("registration response as assertion", func(ch string) map[string]any {
		r := e.aliceKey.register(e.origin, e.rpID, ch)
		return map[string]any{"approve": true, "authenticatorData": r["attestationObject"], "clientDataJSON": r["clientDataJSON"], "signature": ""}
	})
	try("authData truncated to 36 bytes", func(ch string) map[string]any {
		cd := clientDataFor("webauthn.get", e.origin, ch)
		ad := adv02AuthData(e.rpID, 0x01, 99)[:36]
		return adv02Body(ad, cd, adv02Sign(e.aliceKey.priv, ad, cd))
	})
	if got := e.approvedBy(id); len(got) != 0 {
		t.Errorf("approved by %v", got)
	}
}

func TestAdv02_ClientDataJSONTricks(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 3, "ci", "/x")
	otherID := e.park(t, 3, "ci-2", "/y")
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	// Each entry: a client-data template; the effective origin, challenge or
	// type is wrong, so it must be refused even though alice's key signed it.
	other := e.chal(t, e.alice, otherID)
	bad := map[string]func(ch string) string{
		"duplicate origin, evil last": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(ch) + `,"origin":` + q(e.origin) + `,"origin":"https://evil.example"}`
		},
		"duplicate origin by case, evil last": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(ch) + `,"origin":` + q(e.origin) + `,"Origin":"https://evil.example"}`
		},
		"duplicate challenge, other item last": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(ch) + `,"challenge":` + q(other) + `,"origin":` + q(e.origin) + `}`
		},
		"duplicate type, create last": func(ch string) string {
			return `{"type":"webauthn.get","type":"webauthn.create","challenge":` + q(ch) + `,"origin":` + q(e.origin) + `}`
		},
		"challenge nested in another object": func(ch string) string {
			return `{"type":"webauthn.get","x":{"challenge":` + q(ch) + `},"challenge":"","origin":` + q(e.origin) + `}`
		},
		"array instead of object": func(ch string) string {
			return `["webauthn.get",` + q(ch) + `,` + q(e.origin) + `]`
		},
		"trailing second object": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(other) + `,"origin":` + q(e.origin) + `}{"challenge":` + q(ch) + `}`
		},
		"challenge prefix only": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(ch[:20]) + `,"origin":` + q(e.origin) + `}`
		},
		"challenge null": func(ch string) string {
			return `{"type":"webauthn.get","challenge":null,"origin":` + q(e.origin) + `}`
		},
		"origin null": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(ch) + `,"origin":null}`
		},
	}
	for name, mk := range bad {
		ch := e.chal(t, e.alice, id)
		if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", adv02Custom(e.aliceKey, e.rpID, 0x01, []byte(mk(ch)))); c == 200 {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := e.approvedBy(id); len(got) != 0 {
		t.Errorf("approved by %v", got)
	}
	// Leniencies that no browser can be made to emit; recorded, not failures:
	// the origin, challenge and type that count are still the right ones.
	lenient := map[string]func(ch string) string{
		"duplicate origin, evil first": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(ch) + `,"origin":"https://evil.example","origin":` + q(e.origin) + `}`
		},
		"crossOrigin true": func(ch string) string {
			return `{"type":"webauthn.get","challenge":` + q(ch) + `,"origin":` + q(e.origin) + `,"crossOrigin":true,"topOrigin":"https://evil.example"}`
		},
		"upper-case member names": func(ch string) string {
			return `{"TYPE":"webauthn.get","CHALLENGE":` + q(ch) + `,"ORIGIN":` + q(e.origin) + `}`
		},
	}
	for name, mk := range lenient {
		fresh := e.park(t, 3, "ci-"+fmt.Sprint(len(name)), "/z")
		ch := e.chal(t, e.alice, fresh)
		c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+fresh+"/decide", adv02Custom(e.aliceKey, e.rpID, 0x01, []byte(mk(ch))))
		t.Logf("note: client data with %s -> status %d", name, c)
	}
}

func TestAdv02_SignatureMalleability(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 3, "ci", "/x")
	ch := e.chal(t, e.alice, id)
	orig := e.aliceKey.assert(e.origin, e.rpID, ch)
	sig, _ := base64.RawURLEncoding.DecodeString(orig["signature"].(string))
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &rs); err != nil {
		t.Fatal(err)
	}
	rs.S = new(big.Int).Sub(elliptic.P256().Params().N, rs.S)
	flipped, _ := asn1.Marshal(rs)
	twin := map[string]any{"approve": true, "authenticatorData": orig["authenticatorData"], "clientDataJSON": orig["clientDataJSON"], "signature": adv02b64(flipped)}
	c1, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", twin)
	t.Logf("note: the (r, n-s) twin of a signature -> status %d", c1)
	// Whatever the answer, one touch must count once: the original, and any
	// re-encoding, must now be dead, also against a fresh challenge.
	variants := []map[string]any{orig, twin}
	for _, extra := range [][]byte{append(append([]byte{}, sig...), 0), append([]byte{0x30, 0x81, sig[1]}, sig[2:]...)} {
		variants = append(variants, map[string]any{"approve": true, "authenticatorData": orig["authenticatorData"], "clientDataJSON": orig["clientDataJSON"], "signature": adv02b64(extra)})
	}
	for round := 0; round < 2; round++ {
		for i, v := range variants {
			if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", v); c == 200 {
				t.Errorf("round %d variant %d: one touch was accepted a second time", round, i)
			}
		}
		e.chal(t, e.alice, id)
	}
	// Non-canonical DER must not verify even on a fresh challenge.
	for name, mk := range map[string]func(s []byte) []byte{
		"trailing byte":    func(s []byte) []byte { return append(append([]byte{}, s...), 0) },
		"long-form length": func(s []byte) []byte { return append([]byte{0x30, 0x81, s[1]}, s[2:]...) },
		"base64 with junk": nil,
		"zero r and s":     func(s []byte) []byte { return []byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00} },
		"r = n, s = n": func(s []byte) []byte {
			n := elliptic.P256().Params().N
			b, _ := asn1.Marshal(struct{ R, S *big.Int }{n, n})
			return b
		},
		"negative integers": func(s []byte) []byte {
			b, _ := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(-1), big.NewInt(-1)})
			return b
		},
	} {
		if mk == nil {
			continue
		}
		fresh := e.park(t, 3, "m-"+fmt.Sprint(len(name)), "/x")
		a := e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, fresh))
		s, _ := base64.RawURLEncoding.DecodeString(a["signature"].(string))
		a["signature"] = adv02b64(mk(s))
		if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+fresh+"/decide", a); c == 200 {
			t.Errorf("%s: a non-canonical or degenerate signature verified", name)
		}
	}
}

func TestAdv02_CounterRules(t *testing.T) {
	// Unit level.
	k := newSoftKey()
	rp, origin := "kvault.test", "https://kvault.test"
	chal := bytes.Repeat([]byte{5}, 32)
	cd := clientDataFor("webauthn.get", origin, adv02b64(chal))
	pk := &Passkey{X: k.priv.X.FillBytes(make([]byte, 32)), Y: k.priv.Y.FillBytes(make([]byte, 32)), SignCount: 10}
	for _, n := range []uint32{0, 1, 9, 10} {
		ad := adv02AuthData(rp, 0x01, n)
		if _, err := verifyAssertion(pk, origin, rp, chal, ad, cd, adv02Sign(k.priv, ad, cd)); err == nil {
			t.Errorf("counter %d accepted after 10 (rollback: a cloned key)", n)
		}
	}
	// End to end.
	e := adv02Setup(t)
	id := e.park(t, 3, "ci", "/x")
	send := func(count uint32, key *softKey) int {
		ch := e.chal(t, e.alice, id)
		c := clientDataFor("webauthn.get", e.origin, ch)
		ad := adv02AuthData(e.rpID, 0x01, count)
		code, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", adv02Body(ad, c, adv02Sign(key.priv, ad, c)))
		return code
	}
	// Poisoning: a forged assertion with a huge counter must not move the
	// stored counter (that would lock alice's real key out).
	if send(0xFFFFFFFF, newSoftKey()) == 200 {
		t.Fatal("forged assertion accepted")
	}
	if got := e.store.Passkey("alice@corp.test").SignCount; got != 1 {
		t.Errorf("a forged assertion moved alice's counter to %d", got)
	}
	if send(100, e.aliceKey) != 200 {
		t.Fatal("honest assertion with counter 100 refused")
	}
	if got := e.store.Passkey("alice@corp.test").SignCount; got != 100 {
		t.Errorf("stored counter is %d, want 100", got)
	}
	// Reload from disk: the counter must have been persisted.
	st2, err := OpenStore(filepath.Dir(e.store.path))
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.Passkey("alice@corp.test").SignCount; got != 100 {
		t.Errorf("persisted counter is %d, want 100", got)
	}
	for _, n := range []uint32{100, 99, 2, 0} {
		id = e.park(t, 3, fmt.Sprintf("roll-%d", n), "/x")
		if send(n, e.aliceKey) == 200 {
			t.Errorf("counter %d accepted after 100", n)
		}
	}
}

// ---------------------------------------------------------------- binding

// Every field the approval page renders must be covered by the digest.
func TestAdv02_DigestCoversEverythingShown(t *testing.T) {
	shown := map[string]bool{}
	for _, m := range regexp.MustCompile(`\bp\.([a-z_0-9]+)`).FindAllStringSubmatch(appJS, -1) {
		shown[m[1]] = true
	}
	// Derived from the digest (code), or necessarily changing (approvals).
	exempt := map[string]bool{"code": true, "approved_by": true, "can_decide": true}
	base := Pending{ID: "aaaaaaaaaaaaaaaa", Kind: "request", Agent: "a", Method: "GET", Host: "h", Path: "/p", Query: "q=1", Target: "t",
		Body: 3, BodyHash: "ab", Secrets: []string{"s1", "s2"}, Subject: "s", Detail: "d", Need: 1, Owner: "o"}
	typ := reflect.TypeOf(base)
	checked := 0
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag == "" || !shown[tag] || exempt[tag] {
			continue
		}
		cp := base
		cp.Secrets = append([]string{}, base.Secrets...)
		f := reflect.ValueOf(&cp).Elem().Field(i)
		switch f.Kind() {
		case reflect.String:
			f.SetString(f.String() + "x")
		case reflect.Int, reflect.Int64:
			f.SetInt(f.Int() + 1)
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"s1", "s2", "s3"}))
		case reflect.Struct: // the creation time
			f.Set(reflect.ValueOf(time.Now().Add(time.Hour)))
		default:
			t.Fatalf("field %s: unhandled kind", tag)
		}
		checked++
		if bytes.Equal(cp.digest(), base.digest()) {
			t.Errorf("the page shows %q but the security-key challenge does not cover it", tag)
		}
	}
	if checked < 12 {
		t.Fatalf("only %d shown fields were checked; the page changed?", checked)
	}
	// Field boundaries: moving bytes between neighbours must change the digest.
	pairs := [][2]Pending{
		{{ID: "i", Path: "/a", Query: "b"}, {ID: "i", Path: "/a?b", Query: ""}},
		{{ID: "i", Host: "h", Path: "/p"}, {ID: "i", Host: "h/p", Path: ""}},
		{{ID: "i", Secrets: []string{"a", "b"}}, {ID: "i", Secrets: []string{"a,b"}}},
		{{ID: "i", Secrets: []string{"a"}, Subject: "b"}, {ID: "i", Secrets: []string{"a", "b"}}},
		{{ID: "i", Agent: `a","POST`, Method: ""}, {ID: "i", Agent: "a", Method: "POST"}},
		{{ID: "i", Need: 1}, {ID: "i", Need: 2}},
		{{ID: "i", Kind: "enroll"}, {ID: "i", Kind: "request"}},
		{{ID: "i", Body: 1, BodyHash: "1"}, {ID: "i", Body: 11, BodyHash: ""}},
	}
	for i, p := range pairs {
		if bytes.Equal(p[0].digest(), p[1].digest()) {
			t.Errorf("pair %d: two different items share a digest", i)
		}
	}
	// Bytes that are not UTF-8 are all encoded as U+FFFD by encoding/json.
	a, b := Pending{ID: "i", Path: "/pay/\xff"}, Pending{ID: "i", Path: "/pay/\xfe"}
	if bytes.Equal(a.digest(), b.digest()) {
		t.Logf("note: paths that differ only in invalid UTF-8 bytes share a digest (and a display); the item id still separates items")
	}
}

// The item a challenge was issued for cannot be altered through what the
// API hands out, and the challenge is not re-derivable for other content.
func TestAdv02_ItemImmutableBetweenChallengeAndDecide(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 1, "ci", "/harmless")
	ch := e.chal(t, e.alice, id)
	// Copies handed out by Get and List are mutated by a hostile caller.
	for _, p := range append(e.core.Approvals.List(), e.core.Approvals.Get(id)) {
		p.Path, p.Need, p.Kind, p.Subject = "/withdraw", 0, "enroll", "mallory@corp.test"
		if len(p.Secrets) > 0 {
			p.Secrets[0] = "tampered"
		}
	}
	got := e.core.Approvals.Get(id)
	if got.Path != "/harmless" || got.Kind != "request" {
		t.Errorf("a copy from the API aliased the stored item: %+v", got)
	}
	if got.Secrets[0] == "tampered" {
		// Not reachable from the network: the API only serialises these copies.
		t.Logf("note: Approvals.Get/List share the Secrets slice with the stored item (in-process callers only)")
	}
	// The 6-digit code and the challenge of two items with identical
	// content differ (the id is covered), so a touch cannot be moved.
	twin := e.park(t, 1, "ci", "/harmless")
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+twin+"/decide", e.aliceKey.assert(e.origin, e.rpID, ch)); c == 200 {
		t.Error("a challenge for one item approved an identical twin")
	}
	// Two challenges for the same item differ (nonce).
	if e.chal(t, e.alice, id) == e.chal(t, e.alice, id) {
		t.Error("the challenge for an item is predictable")
	}
}

func TestAdv02_EligibilityRecheckedAtDecide(t *testing.T) {
	e := adv02Setup(t)
	// Role removed after the challenge.
	id := e.park(t, 1, "ci", "/x")
	touch := e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, id))
	e.store.UpdateSettings(func(s *Settings) error { s.Roles = map[string][]string{"approver": {"bob@corp.test"}}; return nil })
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", touch); c == 200 {
		t.Error("alice approved after losing the approver role")
	}
	e.store.UpdateSettings(func(s *Settings) error { s.Roles = map[string][]string{"approver": {"approvers"}}; return nil })
	// Frozen after the challenge.
	touch = e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, id))
	e.store.UpdateSettings(func(s *Settings) error { s.Frozen = []string{"user:alice@corp.test"}; return nil })
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", touch); c == 200 {
		t.Error("a frozen person approved")
	}
	e.store.UpdateSettings(func(s *Settings) error { s.Frozen = nil; return nil })
	// Key removed after the challenge.
	touch = e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, id))
	if err := e.store.SetPasskey("alice@corp.test", nil); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+id+"/decide", touch); c == 200 {
		t.Error("a removed key approved")
	}
	if e.store.Passkey("alice@corp.test") != nil {
		t.Error("a removed key is back in the store")
	}
	if len(e.approvedBy(id)) != 0 {
		t.Error("approved")
	}
	// Denied items stay denied.
	// (Refusing someone else's item now takes a touch; decide directly here.)
	if _, err := e.core.Approvals.DecideAs(id, "bob@corp.test", false); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if c, _ := e.touch(t, e.bob, e.bobKey, id); c == 200 {
		t.Error("an item was approved after it was denied")
	}
}

// ---------------------------------------------------------------- races

func TestAdv02_ConcurrentDecideOneAssertion(t *testing.T) {
	e := adv02Setup(t)
	for round := 0; round < 10; round++ {
		id := e.park(t, 3, fmt.Sprintf("ci-%d", round), "/x")
		touch := e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, id))
		var ok atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 24; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if c, _ := e.raw(e.alice, "POST", "/v1/pending/"+id+"/decide", touch); c == 200 {
					ok.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if ok.Load() != 1 {
			t.Fatalf("one touch sent 24 times at once was accepted %d times", ok.Load())
		}
		if got := e.approvedBy(id); len(got) != 1 {
			t.Fatalf("approved by %v", got)
		}
	}
}

func TestAdv02_DecideRacingTimeout(t *testing.T) {
	e := adv02Setup(t)
	// An item that expires in 150 ms; the touch is made in time and
	// delivered late.
	p := &Pending{Kind: "request", Agent: "ci", Method: "POST", Host: "h", Path: "/x", Need: 1}
	if !e.core.Approvals.add(p, 150*time.Millisecond) {
		t.Fatal("add")
	}
	touch := e.aliceKey.assert(e.origin, e.rpID, e.chal(t, e.alice, p.ID))
	time.Sleep(200 * time.Millisecond)
	if c, _ := e.call(t, e.alice, "POST", "/v1/pending/"+p.ID+"/decide", touch); c == 200 {
		t.Error("an item was approved after it timed out")
	}
	select {
	case v := <-p.ch:
		t.Errorf("a timed-out item was decided: %v", v)
	default:
	}
	// A waiter that gives up exactly when the approval lands: the outcome
	// must be one or the other, and never "approved" without the approver.
	for i := 0; i < 15; i++ {
		ap := NewApprovals(40 * time.Millisecond)
		q := &Pending{Kind: "request", Agent: "ci", Need: 1}
		res := make(chan string, 1)
		go func() { res <- ap.Wait(t.Context(), q) }()
		time.Sleep(time.Duration(36+i%8) * time.Millisecond)
		var err error = fmt.Errorf("never listed")
		if l := ap.List(); len(l) == 1 {
			_, err = ap.DecideAs(l[0].ID, "alice@corp.test", true)
		}
		r := <-res
		if r == "approved" && err != nil {
			t.Errorf("waiter saw approved but the decision was refused: %v", err)
		}
	}
}

func TestAdv02_ChallengeMapGrowth(t *testing.T) {
	e := adv02Setup(t)
	id := e.park(t, 1, "ci", "/x")
	size := func() int {
		e.core.apiMu.Lock()
		defer e.core.apiMu.Unlock()
		if len(e.core.api.chal) != len(e.core.api.chalAt) {
			t.Errorf("challenge maps out of step: %d vs %d", len(e.core.api.chal), len(e.core.api.chalAt))
		}
		return len(e.core.api.chal)
	}
	before := size()
	for i := 0; i < 400; i++ {
		e.raw(e.mallory, "POST", fmt.Sprintf("/v1/pending/%016x/challenge", i), map[string]string{}) // unknown ids
		e.raw(e.mallory, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})                // not hers
		e.raw(e.alice, "POST", fmt.Sprintf("/v1/pending/%s%%7C%d/challenge", id, i), map[string]string{})
		e.raw(e.alice, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
		e.raw(e.mallory, "POST", "/v1/passkeys/challenge", map[string]string{})
	}
	if grew := size() - before; grew > 2 {
		t.Errorf("2000 challenge requests left %d entries behind", grew)
	}
}

// ---------------------------------------------------------------- counter writes

// apiDecide reads the key, verifies, then writes the whole key back to
// record the counter. `kvault passkey rm` in between is undone.
func TestAdv02_CounterWriteResurrectsRemovedKey(t *testing.T) {
	e := adv02Setup(t)
	dir := filepath.Dir(e.store.path)
	admin, err := OpenStore(dir) // the CLI is another process with its own handle
	if err != nil {
		t.Fatal(err)
	}
	// Bob's key reports counter 0, as many authenticators do.
	bobPK := &Passkey{ID: e.bobKey.id, X: e.bobKey.priv.X.FillBytes(make([]byte, 32)), Y: e.bobKey.priv.Y.FillBytes(make([]byte, 32)), Created: time.Now().UTC()}
	if err := admin.SetPasskey("bob@corp.test", bobPK); err != nil {
		t.Fatal(err)
	}
	// Whoever holds bob's login and bob's key (the reason it is being
	// revoked) keeps touching items he has already approved.
	const workers = 1 // a single loop, one request at a time
	ids := make([]string, workers)
	for i := range ids {
		ids[i] = e.park(t, 2, fmt.Sprintf("job-%d", i), "/x")
	}
	var gate sync.RWMutex
	var stop atomic.Bool
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			for !stop.Load() {
				gate.RLock()
				if c, ch := e.raw(e.bob, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c == 200 {
					cd := clientDataFor("webauthn.get", e.origin, ch["challenge"].(string))
					ad := adv02AuthData(e.rpID, 0x01, 0)
					c, _ := e.raw(e.bob, "POST", "/v1/pending/"+id+"/decide", adv02Body(ad, cd, adv02Sign(e.bobKey.priv, ad, cd)))
					if c == 200 || c == 409 { // 409: "already approved", after the key was verified and written back
						accepted.Add(1)
					}
				}
				gate.RUnlock()
			}
		}(ids[i])
	}
	defer func() { stop.Store(true); wg.Wait() }()

	resurrected := 0
	const trials = 60
	for trial := 0; trial < trials; trial++ {
		// (re)enrol, let the attacker get going
		gate.Lock()
		if err := admin.SetPasskey("bob@corp.test", bobPK); err != nil {
			t.Fatal(err)
		}
		was := accepted.Load()
		gate.Unlock()
		for deadline := time.Now().Add(5 * time.Second); accepted.Load() < was+2 && time.Now().Before(deadline); {
			time.Sleep(200 * time.Microsecond)
		}
		time.Sleep(time.Duration(mrand.Intn(1500)) * time.Microsecond)
		// The administrator revokes the key: kvault passkey rm bob@corp.test
		if err := admin.SetPasskey("bob@corp.test", nil); err != nil {
			t.Fatalf("passkey rm: %v", err)
		}
		// Let the request in flight finish, then look at what is on disk.
		gate.Lock()
		fresh, err := OpenStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.Passkey("bob@corp.test") != nil {
			resurrected++
		}
		gate.Unlock()
	}
	stop.Store(true)
	wg.Wait()
	if resurrected == 0 {
		return
	}
	t.Errorf("in %d of %d revocations, a key removed with `kvault passkey rm` (which reported success) was written back to store.json by one concurrent approval's counter update", resurrected, trials)
	// Show that a written-back key approves again.
	for i := 0; i < 500; i++ {
		admin.SetPasskey("bob@corp.test", bobPK)
		item := e.park(t, 2, fmt.Sprintf("x-%d", i%3), "/x")
		_, ch := e.raw(e.bob, "POST", "/v1/pending/"+item+"/challenge", map[string]string{})
		s, _ := ch["challenge"].(string)
		cd := clientDataFor("webauthn.get", e.origin, s)
		ad := adv02AuthData(e.rpID, 0x01, 0)
		res := make(chan int, 1)
		go func() {
			c, _ := e.raw(e.bob, "POST", "/v1/pending/"+item+"/decide", adv02Body(ad, cd, adv02Sign(e.bobKey.priv, ad, cd)))
			res <- c
		}()
		time.Sleep(time.Duration(mrand.Intn(900)) * time.Microsecond)
		admin.SetPasskey("bob@corp.test", nil)
		<-res
		e.core.Approvals.DecideAs(item, "local-operator", false)
		if fresh, _ := OpenStore(dir); fresh != nil && fresh.Passkey("bob@corp.test") != nil {
			after := e.park(t, 1, "after-revocation", "/withdraw")
			c, _ := e.touchZero(e.bob, e.bobKey, after)
			t.Errorf("after the revocation, the revoked key approved a new request: status %d, approved by %v", c, e.approvedBy(after))
			return
		}
	}
}

// touchZero approves with a counter-less assertion, goroutine-safe.
func (e *adv02Env) touchZero(token string, k *softKey, id string) (int, map[string]any) {
	_, ch := e.raw(token, "POST", "/v1/pending/"+id+"/challenge", map[string]string{})
	s, _ := ch["challenge"].(string)
	cd := clientDataFor("webauthn.get", e.origin, s)
	ad := adv02AuthData(e.rpID, 0x01, 0)
	return e.raw(token, "POST", "/v1/pending/"+id+"/decide", adv02Body(ad, cd, adv02Sign(k.priv, ad, cd)))
}

// Counter writes racing other writers of store.json must not lose their
// changes (freezes, role changes) or hold the store for long.
func TestAdv02_CounterWritesDoNotLoseOtherUpdates(t *testing.T) {
	e := adv02Setup(t)
	dir := filepath.Dir(e.store.path)
	admin, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	bobPK := &Passkey{ID: e.bobKey.id, X: e.bobKey.priv.X.FillBytes(make([]byte, 32)), Y: e.bobKey.priv.Y.FillBytes(make([]byte, 32))}
	if err := admin.SetPasskey("bob@corp.test", bobPK); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		id := e.park(t, 2, fmt.Sprintf("job-%d", i), "/x")
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if c, ch := e.raw(e.bob, "POST", "/v1/pending/"+id+"/challenge", map[string]string{}); c == 200 {
					cd := clientDataFor("webauthn.get", e.origin, ch["challenge"].(string))
					ad := adv02AuthData(e.rpID, 0x01, 0)
					e.raw(e.bob, "POST", "/v1/pending/"+id+"/decide", adv02Body(ad, cd, adv02Sign(e.bobKey.priv, ad, cd)))
				}
			}
		}()
	}
	const n = 60
	var slowest time.Duration
	for i := 0; i < n; i++ {
		start := time.Now()
		err := admin.UpdateSettings(func(s *Settings) error {
			s.Frozen = append(append([]string{}, s.Frozen...), fmt.Sprintf("agent-%d", i))
			return nil
		})
		if err != nil {
			t.Fatalf("freeze %d: %v", i, err)
		}
		if d := time.Since(start); d > slowest {
			slowest = d
		}
	}
	stop.Store(true)
	wg.Wait()
	fresh, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("store.json no longer verifies after concurrent writes: %v", err)
	}
	got := map[string]bool{}
	for _, f := range fresh.Settings().Frozen {
		got[f] = true
	}
	lost := 0
	for i := 0; i < n; i++ {
		if !got[fmt.Sprintf("agent-%d", i)] {
			lost++
		}
	}
	if lost > 0 {
		t.Errorf("%d of %d freezes written by the CLI were lost to concurrent counter updates", lost, n)
	}
	if slowest > 3*time.Second {
		t.Errorf("an administrator's freeze waited %s behind approval traffic", slowest)
	}
	t.Logf("slowest freeze under approval traffic: %s", slowest)
}

// An enrolment's stored key must be the one whose fingerprint was shown.
func TestAdv02_EnrolmentStoresTheKeyThatWasShown(t *testing.T) {
	e := adv02Setup(t)
	dave := e.login(t, "dave@corp.test", "infra")
	k := newSoftKey()
	_, ch := e.call(t, dave, "POST", "/v1/passkeys/challenge", map[string]string{})
	// Attestation object with trailing bytes, a second authData entry
	// (duplicate map key, a different key inside) and extension data.
	other := newSoftKey()
	ad1 := other.authData(e.rpID, true)
	ad2 := append(k.authData(e.rpID, true), 0xA0, 0xDE, 0xAD) // trailing after the COSE key
	att := []byte{0xA4, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xA0}
	for _, ad := range [][]byte{ad1, ad2} {
		att = append(att, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x58, byte(len(ad)))
		att = append(att, ad...)
	}
	att = append(att, 0xFF, 0xFF)
	code, out := e.call(t, dave, "POST", "/v1/passkeys", map[string]string{"attestationObject": adv02b64(att),
		"clientDataJSON": adv02b64(clientDataFor("webauthn.create", e.origin, ch["challenge"].(string))), "name": strings.Repeat("N", 500)})
	if code != 202 {
		t.Logf("note: attestation with a duplicate authData entry and trailing bytes -> %d (refused)", code)
		return
	}
	p := e.core.Approvals.Get(out["id"].(string))
	if len(p.Detail) > 120 {
		t.Errorf("the key name is not bounded on the approval screen: %d bytes", len(p.Detail))
	}
	if c, o := e.touch(t, e.bob, e.bobKey, p.ID); c != 200 {
		t.Fatalf("vouch: %d %v", c, o)
	}
	pk := e.store.Passkey("dave@corp.test")
	fp := sha256.Sum256(append(append([]byte{}, pk.X...), pk.Y...))
	if !strings.Contains(p.Detail, fmt.Sprintf("%x", fp[:6])) {
		t.Errorf("the approver was shown %q but the stored key has fingerprint %x", p.Detail, fp[:6])
	}
}
