package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// minimal CBOR decoder (RFC 8949 subset) for webauthn attestation objects
// and COSE keys. go stdlib has no CBOR, and this agent is stdlib-only by
// design (spec section 3), so the decoder is hand-rolled and deliberately
// small: unsigned/negative ints, byte strings, text strings, arrays, maps,
// false/true/null. floats, tags, indefinite lengths, and simple values
// other than false/true/null are refused loudly rather than guessed at —
// a real authenticator never needs them for the shapes verified here, and
// a parser that accepts more than it must is attack surface.
//
// decoded values: int64 (uint64 when it overflows int64), []byte, string,
// []any, map[any]any (keys int64 or string in practice), bool, nil.

const (
	cborMaxInput = 64 << 10
	cborMaxDepth = 16
	cborMaxItems = 4096
)

type cborDecoder struct {
	data  []byte
	off   int
	items int
}

// decodeCBOR decodes exactly one CBOR value and requires the whole input
// to be consumed: trailing bytes are an error, never ignored.
func decodeCBOR(data []byte) (any, error) {
	if len(data) == 0 {
		return nil, errors.New("cbor: empty input")
	}
	if len(data) > cborMaxInput {
		return nil, fmt.Errorf("cbor: input %d bytes exceeds %d cap", len(data), cborMaxInput)
	}
	d := &cborDecoder{data: data}
	v, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if d.off != len(d.data) {
		return nil, fmt.Errorf("cbor: %d trailing bytes after value", len(d.data)-d.off)
	}
	return v, nil
}

func (d *cborDecoder) byte() (byte, error) {
	if d.off >= len(d.data) {
		return 0, errors.New("cbor: unexpected end of input")
	}
	b := d.data[d.off]
	d.off++
	return b, nil
}

// argument reads the additional-information argument for a head byte.
// indefinite lengths (31) and reserved values (28-30) refuse.
func (d *cborDecoder) argument(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := d.byte()
		return uint64(b), err
	case ai == 25:
		if d.off+2 > len(d.data) {
			return 0, errors.New("cbor: truncated 16-bit argument")
		}
		v := binary.BigEndian.Uint16(d.data[d.off:])
		d.off += 2
		return uint64(v), nil
	case ai == 26:
		if d.off+4 > len(d.data) {
			return 0, errors.New("cbor: truncated 32-bit argument")
		}
		v := binary.BigEndian.Uint32(d.data[d.off:])
		d.off += 4
		return uint64(v), nil
	case ai == 27:
		if d.off+8 > len(d.data) {
			return 0, errors.New("cbor: truncated 64-bit argument")
		}
		v := binary.BigEndian.Uint64(d.data[d.off:])
		d.off += 8
		return v, nil
	default:
		return 0, fmt.Errorf("cbor: reserved or indefinite additional information %d refused", ai)
	}
}

func (d *cborDecoder) value(depth int) (any, error) {
	if depth > cborMaxDepth {
		return nil, errors.New("cbor: nesting too deep")
	}
	d.items++
	if d.items > cborMaxItems {
		return nil, errors.New("cbor: too many items")
	}
	head, err := d.byte()
	if err != nil {
		return nil, err
	}
	major, ai := head>>5, head&0x1f
	switch major {
	case 0: // unsigned int
		n, err := d.argument(ai)
		if err != nil {
			return nil, err
		}
		if n <= math.MaxInt64 {
			return int64(n), nil
		}
		return n, nil
	case 1: // negative int: -1 - n
		n, err := d.argument(ai)
		if err != nil {
			return nil, err
		}
		if n > math.MaxInt64 {
			return nil, errors.New("cbor: negative int out of range")
		}
		return -1 - int64(n), nil
	case 2, 3: // byte string / text string
		n, err := d.argument(ai)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(d.data)-d.off) {
			return nil, errors.New("cbor: string length exceeds input")
		}
		raw := d.data[d.off : d.off+int(n)]
		d.off += int(n)
		if major == 2 {
			out := make([]byte, len(raw))
			copy(out, raw)
			return out, nil
		}
		return string(raw), nil
	case 4: // array
		n, err := d.argument(ai)
		if err != nil {
			return nil, err
		}
		if n > cborMaxItems {
			return nil, errors.New("cbor: array too large")
		}
		out := make([]any, 0, n)
		for i := uint64(0); i < n; i++ {
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5: // map
		n, err := d.argument(ai)
		if err != nil {
			return nil, err
		}
		if n > cborMaxItems {
			return nil, errors.New("cbor: map too large")
		}
		out := make(map[any]any, n)
		for i := uint64(0); i < n; i++ {
			k, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, uint64, string:
			default:
				return nil, fmt.Errorf("cbor: unsupported map key type %T", k)
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("cbor: duplicate map key %v refused", k)
			}
			v, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 7: // simple / float
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		default:
			return nil, fmt.Errorf("cbor: simple/float additional information %d refused", ai)
		}
	default: // major 6: tags
		return nil, errors.New("cbor: tags refused")
	}
}

// --- typed accessors over decoded maps ---

func cborMap(v any, what string) (map[any]any, error) {
	m, ok := v.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("%s: expected cbor map, got %T", what, v)
	}
	return m, nil
}

func cborInt(m map[any]any, key any, what string) (int64, bool, error) {
	v, ok := m[key]
	if !ok {
		return 0, false, nil
	}
	n, ok := v.(int64)
	if !ok {
		return 0, true, fmt.Errorf("%s: key %v expected int, got %T", what, key, v)
	}
	return n, true, nil
}

func cborBytes(m map[any]any, key any, what string) ([]byte, bool, error) {
	v, ok := m[key]
	if !ok {
		return nil, false, nil
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, true, fmt.Errorf("%s: key %v expected byte string, got %T", what, key, v)
	}
	return b, true, nil
}

func cborString(m map[any]any, key any, what string) (string, bool, error) {
	v, ok := m[key]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, fmt.Errorf("%s: key %v expected text string, got %T", what, key, v)
	}
	return s, true, nil
}
