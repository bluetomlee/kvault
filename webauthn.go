package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"time"
)

// WebAuthn, the part kvault needs: register one ES256 security key per
// person without attestation, and verify assertions. The private key never
// leaves the authenticator (a YubiKey, a phone, a laptop's secure chip);
// kvault stores a public key.

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func checkClientData(raw []byte, typ, origin string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("client data is not JSON")
	}
	if cd.Type != typ {
		return errors.New("wrong ceremony type")
	}
	if cd.Origin != origin {
		return errors.New("response was made for another origin")
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || !bytes.Equal(got, challenge) {
		return errors.New("response does not answer this challenge")
	}
	return nil
}

// authData layout: rpIdHash(32) flags(1) signCount(4) [attested credential].
func checkAuthData(ad []byte, rpID string) (flags byte, count uint32, rest []byte, err error) {
	if len(ad) < 37 {
		return 0, 0, nil, errors.New("authenticator data too short")
	}
	want := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], want[:]) {
		return 0, 0, nil, errors.New("authenticator data is for another site")
	}
	flags = ad[32]
	if flags&0x01 == 0 {
		return 0, 0, nil, errors.New("the key was not touched")
	}
	return flags, binary.BigEndian.Uint32(ad[33:37]), ad[37:], nil
}

// parseRegistration checks a registration response and extracts the key.
func parseRegistration(attObj, clientDataJSON []byte, origin, rpID string, challenge []byte) (*Passkey, error) {
	if err := checkClientData(clientDataJSON, "webauthn.create", origin, challenge); err != nil {
		return nil, err
	}
	v, _, err := cborDecode(attObj)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[any]any)
	ad, _ := m["authData"].([]byte)
	flags, count, rest, err := checkAuthData(ad, rpID)
	if err != nil {
		return nil, err
	}
	if flags&0x40 == 0 || len(rest) < 18 {
		return nil, errors.New("no credential in the registration")
	}
	idLen := int(binary.BigEndian.Uint16(rest[16:18]))
	if idLen == 0 || idLen > 1023 || len(rest) < 18+idLen {
		return nil, errors.New("malformed credential id")
	}
	id := rest[18 : 18+idLen]
	kv, _, err := cborDecode(rest[18+idLen:])
	if err != nil {
		return nil, err
	}
	key, _ := kv.(map[any]any)
	kty, _ := key[int64(1)].(int64)
	alg, _ := key[int64(3)].(int64)
	crv, _ := key[int64(-1)].(int64)
	x, _ := key[int64(-2)].([]byte)
	y, _ := key[int64(-3)].([]byte)
	if kty != 2 || alg != -7 || crv != 1 || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("only ES256 (P-256) security keys are supported")
	}
	if !elliptic.P256().IsOnCurve(new(big.Int).SetBytes(x), new(big.Int).SetBytes(y)) {
		return nil, errors.New("public key is not on the curve")
	}
	return &Passkey{ID: append([]byte(nil), id...), X: x, Y: y, SignCount: count, Created: time.Now().UTC()}, nil
}

// verifyAssertion checks that the holder of pk touched the key in answer to
// this exact challenge. It returns the authenticator's new signature count.
func verifyAssertion(pk *Passkey, origin, rpID string, challenge, authData, clientDataJSON, sig []byte) (uint32, error) {
	if err := checkClientData(clientDataJSON, "webauthn.get", origin, challenge); err != nil {
		return 0, err
	}
	_, count, _, err := checkAuthData(authData, rpID)
	if err != nil {
		return 0, err
	}
	// A counter that fails to advance means the key was cloned.
	if (count != 0 || pk.SignCount != 0) && count <= pk.SignCount {
		return 0, errors.New("signature counter did not advance: the key may have been cloned")
	}
	cdh := sha256.Sum256(clientDataJSON)
	digest := sha256.Sum256(append(append([]byte(nil), authData...), cdh[:]...))
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(pk.X), Y: new(big.Int).SetBytes(pk.Y)}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return 0, errors.New("signature does not verify")
	}
	return count, nil
}
