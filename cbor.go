package main

import (
	"encoding/binary"
	"errors"
)

// A minimal CBOR reader: just the definite-length subset that WebAuthn
// attestation objects and COSE keys use.

var errCBOR = errors.New("malformed CBOR")

// cborDecode reads one value and returns it with the remaining bytes. Maps
// come back as map[any]any keyed by int64 or string.
func cborDecode(b []byte) (any, []byte, error) { return cborValue(b, 0) }

func cborValue(b []byte, depth int) (any, []byte, error) {
	if len(b) == 0 || depth > 8 {
		return nil, nil, errCBOR
	}
	major, info := b[0]>>5, b[0]&31
	b = b[1:]
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info == 24 && len(b) >= 1:
		n, b = uint64(b[0]), b[1:]
	case info == 25 && len(b) >= 2:
		n, b = uint64(binary.BigEndian.Uint16(b)), b[2:]
	case info == 26 && len(b) >= 4:
		n, b = uint64(binary.BigEndian.Uint32(b)), b[4:]
	case info == 27 && len(b) >= 8:
		n, b = binary.BigEndian.Uint64(b), b[8:]
	default:
		return nil, nil, errCBOR
	}
	switch major {
	case 0:
		if n > 1<<62 {
			return nil, nil, errCBOR
		}
		return int64(n), b, nil
	case 1:
		if n > 1<<62 {
			return nil, nil, errCBOR
		}
		return -1 - int64(n), b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		if major == 2 {
			return append([]byte(nil), b[:n]...), b[n:], nil
		}
		return string(b[:n]), b[n:], nil
	case 4:
		if n > uint64(len(b)) {
			return nil, nil, errCBOR
		}
		// The declared count is only a claim: never allocate from it.
		out := make([]any, 0, min(n, 16))
		for i := uint64(0); i < n; i++ {
			var v any
			var err error
			if v, b, err = cborValue(b, depth+1); err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		return out, b, nil
	case 5:
		if n > uint64(len(b))/2 { // every entry takes at least two bytes
			return nil, nil, errCBOR
		}
		out := make(map[any]any, min(n, 16))
		for i := uint64(0); i < n; i++ {
			var k, v any
			var err error
			if k, b, err = cborValue(b, depth+1); err != nil {
				return nil, nil, err
			}
			if v, b, err = cborValue(b, depth+1); err != nil {
				return nil, nil, err
			}
			switch k.(type) {
			case int64, string:
				out[k] = v
			default:
				return nil, nil, errCBOR
			}
		}
		return out, b, nil
	case 7:
		return nil, b, nil // simple values and floats are not needed
	}
	return nil, nil, errCBOR
}
