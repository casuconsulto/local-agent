package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"sort"
	"testing"
)

// test authenticator: generated keys signing real webauthn-shaped
// assertions/attestations, so verification is tested against the actual
// byte shapes a phone produces, not against the verifier's assumptions.

func cborEncode(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	var writeHead func(major byte, n uint64)
	writeHead = func(major byte, n uint64) {
		switch {
		case n < 24:
			buf.WriteByte(major<<5 | byte(n))
		case n < 256:
			buf.WriteByte(major<<5 | 24)
			buf.WriteByte(byte(n))
		case n < 65536:
			buf.WriteByte(major<<5 | 25)
			var b [2]byte
			binary.BigEndian.PutUint16(b[:], uint16(n))
			buf.Write(b[:])
		default:
			buf.WriteByte(major<<5 | 26)
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(n))
			buf.Write(b[:])
		}
	}
	var enc func(v any)
	enc = func(v any) {
		switch x := v.(type) {
		case int:
			enc(int64(x))
		case int64:
			if x >= 0 {
				writeHead(0, uint64(x))
			} else {
				writeHead(1, uint64(-1-x))
			}
		case []byte:
			writeHead(2, uint64(len(x)))
			buf.Write(x)
		case string:
			writeHead(3, uint64(len(x)))
			buf.WriteString(x)
		case []any:
			writeHead(4, uint64(len(x)))
			for _, e := range x {
				enc(e)
			}
		case map[any]any:
			writeHead(5, uint64(len(x)))
			keys := make([]any, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				return string(cborEncode(t, keys[i])) < string(cborEncode(t, keys[j]))
			})
			for _, k := range keys {
				enc(k)
				enc(x[k])
			}
		case bool:
			if x {
				buf.WriteByte(0xf5)
			} else {
				buf.WriteByte(0xf4)
			}
		default:
			t.Fatalf("cborEncode: unsupported %T", v)
		}
	}
	enc(v)
	return buf.Bytes()
}

type testAuthenticator struct {
	credID    []byte
	alg       int64
	signer    crypto.Signer
	cose      *coseKey
	coseCBOR  map[any]any
	signCount uint32
}

func newTestAuthenticator(t *testing.T, alg int64) *testAuthenticator {
	t.Helper()
	a := &testAuthenticator{alg: alg, signCount: 1}
	a.credID = make([]byte, 32)
	if _, err := rand.Read(a.credID); err != nil {
		t.Fatal(err)
	}
	switch alg {
	case coseAlgES256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.signer = priv
		x := make([]byte, 32)
		y := make([]byte, 32)
		priv.PublicKey.X.FillBytes(x)
		priv.PublicKey.Y.FillBytes(y)
		a.coseCBOR = map[any]any{int64(1): int64(2), int64(3): alg, int64(-1): int64(1), int64(-2): x, int64(-3): y}
	case coseAlgEdDSA:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.signer = priv
		a.coseCBOR = map[any]any{int64(1): int64(1), int64(3): alg, int64(-1): int64(6), int64(-2): []byte(pub)}
	case coseAlgRS256:
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		a.signer = priv
		e := []byte{0x01, 0x00, 0x01}
		a.coseCBOR = map[any]any{int64(1): int64(3), int64(3): alg, int64(-1): priv.PublicKey.N.Bytes(), int64(-2): e}
	default:
		t.Fatalf("test authenticator alg %d", alg)
	}
	key, err := parseCOSEKey(a.coseCBOR)
	if err != nil {
		t.Fatal(err)
	}
	a.cose = key
	return a
}

func (a *testAuthenticator) sign(t *testing.T, msg []byte) []byte {
	t.Helper()
	switch a.alg {
	case coseAlgES256:
		digest := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, a.signer.(*ecdsa.PrivateKey), digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case coseAlgEdDSA:
		return ed25519.Sign(a.signer.(ed25519.PrivateKey), msg)
	case coseAlgRS256:
		digest := sha256.Sum256(msg)
		sig, err := rsa.SignPKCS1v15(rand.Reader, a.signer.(*rsa.PrivateKey), crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	t.Fatal("unreachable")
	return nil
}

func clientDataJSON(t *testing.T, typ string, challenge []byte, origin string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"type": typ, "challenge": b64urlEncode(challenge),
		"origin": origin, "crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (a *testAuthenticator) authData(t *testing.T, flags byte, attested bool, rpID string) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, rpHash[:]...)
	out = append(out, flags)
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], a.signCount)
	out = append(out, count[:]...)
	if attested {
		out = append(out, make([]byte, 16)...) // aaguid
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(a.credID)))
		out = append(out, l[:]...)
		out = append(out, a.credID...)
		out = append(out, cborEncode(t, a.coseCBOR)...)
	}
	return out
}

// assertion builds a signed assertion; knobs let tests break one thing
// at a time (origin, flags, rpId, challenge).
func (a *testAuthenticator) assertion(t *testing.T, challenge []byte) assertion {
	t.Helper()
	return a.assertionCustom(t, challenge, approvalOrigin, flagUP|flagUV, approvalRPID)
}

func (a *testAuthenticator) assertionCustom(t *testing.T, challenge []byte, origin string, flags byte, rpID string) assertion {
	t.Helper()
	a.signCount++
	authData := a.authData(t, flags, false, rpID)
	cd := clientDataJSON(t, "webauthn.get", challenge, origin)
	cdHash := sha256.Sum256(cd)
	sig := a.sign(t, append(append([]byte{}, authData...), cdHash[:]...))
	return assertion{
		CredentialID:      b64urlEncode(a.credID),
		AuthenticatorData: b64urlEncode(authData),
		ClientDataJSON:    b64urlEncode(cd),
		Signature:         b64urlEncode(sig),
	}
}

func (a *testAuthenticator) attestation(t *testing.T, challenge []byte, format string) attestation {
	t.Helper()
	authData := a.authData(t, flagUP|flagUV|flagAT, true, approvalRPID)
	cd := clientDataJSON(t, "webauthn.create", challenge, approvalOrigin)
	cdHash := sha256.Sum256(cd)
	attStmt := map[any]any{}
	switch format {
	case "none":
	case "packed":
		sig := a.sign(t, append(append([]byte{}, authData...), cdHash[:]...))
		attStmt = map[any]any{"alg": a.alg, "sig": sig}
	case "packed-x5c":
		sig := a.sign(t, append(append([]byte{}, authData...), cdHash[:]...))
		attStmt = map[any]any{"alg": a.alg, "sig": sig, "x5c": []any{[]byte{1, 2, 3}}}
		format = "packed"
	default: // e.g. tpm, android-key, apple
		attStmt = map[any]any{"sig": []byte{1}}
	}
	obj := cborEncode(t, map[any]any{"fmt": format, "attStmt": attStmt, "authData": authData})
	return attestation{
		CredentialID:      b64urlEncode(a.credID),
		AttestationObject: b64urlEncode(obj),
		ClientDataJSON:    b64urlEncode(cd),
	}
}

func TestCBORDecoder(t *testing.T) {
	// round-trip the shapes webauthn uses
	v, err := decodeCBOR(cborEncode(t, map[any]any{
		"fmt": "none", int64(-7): []byte{1, 2}, "n": int64(-257),
		"arr": []any{int64(1), "two", true},
	}))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[any]any)
	if m["fmt"] != "none" || m["n"] != int64(-257) {
		t.Fatalf("decoded %v", m)
	}
	// refusals: trailing bytes, indefinite length, tags, floats,
	// duplicate keys, truncation, oversized
	for name, data := range map[string][]byte{
		"trailing":       {0x01, 0x02},
		"indefinite arr": {0x9f, 0x01, 0xff},
		"tag":            {0xc0, 0x01},
		"float":          {0xf9, 0x3c, 0x00},
		"duplicate keys": {0xa2, 0x01, 0x02, 0x01, 0x03},
		"truncated":      {0x42, 0x01},
		"empty":          {},
		"reserved ai":    {0x1c},
	} {
		if _, err := decodeCBOR(data); err == nil {
			t.Fatalf("%s: decoded without error", name)
		}
	}
}

func TestWebAuthnAssertionVerify(t *testing.T) {
	challenge := sha256.Sum256([]byte("test challenge"))
	for _, alg := range []int64{coseAlgES256, coseAlgEdDSA, coseAlgRS256} {
		auth := newTestAuthenticator(t, alg)
		good := auth.assertion(t, challenge[:])
		if _, err := verifyAssertion(auth.cose, good, challenge[:]); err != nil {
			t.Fatalf("alg %d valid assertion refused: %v", alg, err)
		}
		// wrong challenge (tampered scope / replay against another nonce)
		other := sha256.Sum256([]byte("other"))
		if _, err := verifyAssertion(auth.cose, good, other[:]); err == nil {
			t.Fatalf("alg %d: wrong challenge verified", alg)
		}
		// wrong origin: lookalike page cannot harvest a usable signature
		bad := auth.assertionCustom(t, challenge[:], "https://approve.casuconsulto.click.evil.example", flagUP|flagUV, approvalRPID)
		if _, err := verifyAssertion(auth.cose, bad, challenge[:]); err == nil {
			t.Fatalf("alg %d: wrong origin verified", alg)
		}
		// apex origin is not the approval origin
		bad = auth.assertionCustom(t, challenge[:], "https://casuconsulto.click", flagUP|flagUV, approvalRPID)
		if _, err := verifyAssertion(auth.cose, bad, challenge[:]); err == nil {
			t.Fatalf("alg %d: apex origin verified", alg)
		}
		// missing UV: presence without biometric/pin refuses
		bad = auth.assertionCustom(t, challenge[:], approvalOrigin, flagUP, approvalRPID)
		if _, err := verifyAssertion(auth.cose, bad, challenge[:]); err == nil {
			t.Fatalf("alg %d: missing UV verified", alg)
		}
		// missing UP
		bad = auth.assertionCustom(t, challenge[:], approvalOrigin, flagUV, approvalRPID)
		if _, err := verifyAssertion(auth.cose, bad, challenge[:]); err == nil {
			t.Fatalf("alg %d: missing UP verified", alg)
		}
		// rpIdHash for the apex rpId refuses: keys are bound to the
		// narrow rpId, no sibling subdomain can invoke them
		bad = auth.assertionCustom(t, challenge[:], approvalOrigin, flagUP|flagUV, "casuconsulto.click")
		if _, err := verifyAssertion(auth.cose, bad, challenge[:]); err == nil {
			t.Fatalf("alg %d: apex rpIdHash verified", alg)
		}
		// signature from a different key
		stranger := newTestAuthenticator(t, alg)
		bad = stranger.assertion(t, challenge[:])
		if _, err := verifyAssertion(auth.cose, bad, challenge[:]); err == nil {
			t.Fatalf("alg %d: stranger signature verified", alg)
		}
		// garbage fields
		if _, err := verifyAssertion(auth.cose, assertion{CredentialID: "x", AuthenticatorData: "!!", ClientDataJSON: "!!", Signature: "!!"}, challenge[:]); err == nil {
			t.Fatalf("alg %d: garbage verified", alg)
		}
	}
}

func TestWebAuthnAttestation(t *testing.T) {
	challenge := sha256.Sum256([]byte("enroll challenge"))
	for _, alg := range []int64{coseAlgES256, coseAlgEdDSA} {
		auth := newTestAuthenticator(t, alg)
		for _, format := range []string{"none", "packed"} {
			credID, key, _, err := verifyAttestation(auth.attestation(t, challenge[:], format), challenge[:])
			if err != nil {
				t.Fatalf("alg %d fmt %s refused: %v", alg, format, err)
			}
			if !bytes.Equal(credID, auth.credID) || key.Alg != alg {
				t.Fatalf("alg %d fmt %s: wrong credential/key pinned", alg, format)
			}
		}
		// other formats refuse loudly, by name
		for _, format := range []string{"tpm", "android-key", "apple", "fido-u2f", "packed-x5c"} {
			if _, _, _, err := verifyAttestation(auth.attestation(t, challenge[:], format), challenge[:]); err == nil {
				t.Fatalf("alg %d fmt %s accepted", alg, format)
			}
		}
		// wrong challenge
		other := sha256.Sum256([]byte("other"))
		if _, _, _, err := verifyAttestation(auth.attestation(t, challenge[:], "none"), other[:]); err == nil {
			t.Fatalf("alg %d: attestation wrong challenge accepted", alg)
		}
		// credential id mismatch between envelope and attested data
		att := auth.attestation(t, challenge[:], "none")
		att.CredentialID = b64urlEncode([]byte("not-the-credential"))
		if _, _, _, err := verifyAttestation(att, challenge[:]); err == nil {
			t.Fatalf("alg %d: credential id mismatch accepted", alg)
		}
	}
	// unsupported COSE alg refuses at parse
	if _, err := parseCOSEKey(map[any]any{int64(1): int64(2), int64(3): int64(-35), int64(-1): int64(2)}); err == nil {
		t.Fatal("ES384 COSE key accepted")
	}
}
