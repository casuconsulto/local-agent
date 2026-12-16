package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// webauthn verification, hand-rolled on the stdlib (spec section 4, phone
// approval; phase 2b slice 1). the agent is a relying party for exactly
// one origin and one rpId, and it verifies assertions itself: the relay,
// the page, and the transport are all untrusted, so nothing here trusts a
// field it did not check.
//
// rpId choice: approve.casuconsulto.click (the narrowest binding), NOT
// casuconsulto.click. this is permanent once keys enroll — changing it
// means re-enrolling every key — so the reasoning is recorded here and in
// SPEC.md section 4. with rpId = the apex, any subdomain of
// casuconsulto.click could ask the authenticator for these credentials
// (webauthn allows an rpId that is a registrable-domain suffix of the
// origin), so a compromised or careless sibling property (hub, blog, a
// toy, a preview host) could drive a signing ceremony for approval keys
// and phish a signature over attacker-chosen challenge bytes. with
// rpId = approve.casuconsulto.click, only pages served from that exact
// host can ever invoke the enrolled credentials; no other subdomain can
// ask. the cost is that the approval page can never move to another host
// without re-enrollment, which is the correct trade for a trust root:
// the origin https://approve.casuconsulto.click is chosen once and kept.
//
// verification contract (every check refuses loudly, nothing is
// approximate):
//   - clientDataJSON: type matches the ceremony, challenge decodes
//     (base64url, unpadded or padded) to exactly the expected challenge,
//     origin is exactly https://approve.casuconsulto.click, crossOrigin
//     is false or absent.
//   - authenticatorData: rpIdHash is sha256(rpId), UP and UV flags both
//     set (UV required: biometric/pin, not mere presence), signCount
//     parsed for clone detection by the caller.
//   - signature over authenticatorData || sha256(clientDataJSON) with
//     the enrolled COSE key: ES256 (-7), EdDSA (-8), RS256 (-257).
//   - attestation at enrollment: fmt "none" and packed self-attestation
//     (no x5c) only; every other fmt refuses by name. attestation proves
//     possession of the new key, not a vendor chain — enrollment trust
//     comes from the local ceremony (one-time code + local confirmation),
//     not from attestation PKI.

const (
	approvalOrigin = "https://approve.casuconsulto.click"
	approvalRPID   = "approve.casuconsulto.click"
)

// COSE algorithm identifiers accepted for approver keys.
const (
	coseAlgES256 = -7
	coseAlgEdDSA = -8
	coseAlgRS256 = -257
)

// coseKey is a parsed COSE_Key, stored in approvers.json in this shape so
// the pinned public key survives restarts without a CBOR re-encode step.
type coseKey struct {
	KTY int64  `json:"kty"`
	Alg int64  `json:"alg"`
	Crv int64  `json:"crv,omitempty"` // EC2 / OKP curve
	X   string `json:"x,omitempty"`   // base64url, EC2 x / OKP public key
	Y   string `json:"y,omitempty"`   // base64url, EC2 y
	N   string `json:"n,omitempty"`   // base64url, RSA modulus
	E   string `json:"e,omitempty"`   // base64url, RSA exponent
}

func b64urlEncode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64urlDecode(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// parseCOSEKey validates a decoded COSE_Key map and returns the storable
// form. only ES256 (P-256), EdDSA (Ed25519), and RS256 keys are accepted;
// anything else refuses by name so an authenticator offering only an
// unsupported algorithm fails enrollment loudly instead of silently.
func parseCOSEKey(v any) (*coseKey, error) {
	m, err := cborMap(v, "cose key")
	if err != nil {
		return nil, err
	}
	kty, ok, err := cborInt(m, int64(1), "cose key")
	if err != nil || !ok {
		return nil, fmt.Errorf("cose key: missing or invalid kty (1)")
	}
	alg, ok, err := cborInt(m, int64(3), "cose key")
	if err != nil || !ok {
		return nil, fmt.Errorf("cose key: missing or invalid alg (3)")
	}
	key := &coseKey{KTY: kty, Alg: alg}
	switch {
	case kty == 2 && alg == coseAlgES256: // EC2
		crv, ok, err := cborInt(m, int64(-1), "cose key")
		if err != nil || !ok || crv != 1 {
			return nil, fmt.Errorf("cose key: ES256 requires crv 1 (P-256), got %d", crv)
		}
		x, okX, err := cborBytes(m, int64(-2), "cose key")
		if err != nil || !okX || len(x) != 32 {
			return nil, errors.New("cose key: ES256 x (-2) must be 32 bytes")
		}
		y, okY, err := cborBytes(m, int64(-3), "cose key")
		if err != nil || !okY || len(y) != 32 {
			return nil, errors.New("cose key: ES256 y (-3) must be 32 bytes")
		}
		key.Crv, key.X, key.Y = crv, b64urlEncode(x), b64urlEncode(y)
	case kty == 1 && alg == coseAlgEdDSA: // OKP
		crv, ok, err := cborInt(m, int64(-1), "cose key")
		if err != nil || !ok || crv != 6 {
			return nil, fmt.Errorf("cose key: EdDSA requires crv 6 (Ed25519), got %d", crv)
		}
		x, okX, err := cborBytes(m, int64(-2), "cose key")
		if err != nil || !okX || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("cose key: EdDSA x (-2) must be 32 bytes")
		}
		key.Crv, key.X = crv, b64urlEncode(x)
	case kty == 3 && alg == coseAlgRS256: // RSA
		n, okN, err := cborBytes(m, int64(-1), "cose key")
		if err != nil || !okN || len(n) < 256 || len(n) > 512 {
			return nil, errors.New("cose key: RS256 modulus (-1) must be 2048-4096 bits")
		}
		e, okE, err := cborBytes(m, int64(-2), "cose key")
		if err != nil || !okE || len(e) == 0 || len(e) > 8 {
			return nil, errors.New("cose key: RS256 exponent (-2) missing or oversized")
		}
		key.N, key.E = b64urlEncode(n), b64urlEncode(e)
	default:
		return nil, fmt.Errorf("cose key: unsupported kty %d / alg %d (accepted: ES256 -7, EdDSA -8, RS256 -257)", kty, alg)
	}
	// prove the stored form parses back into a usable public key now, at
	// enrollment, not at first approval.
	if _, err := key.publicKey(); err != nil {
		return nil, err
	}
	return key, nil
}

func (k *coseKey) publicKey() (crypto.PublicKey, error) {
	switch k.Alg {
	case coseAlgES256:
		xb, err := b64urlDecode(k.X)
		if err != nil {
			return nil, fmt.Errorf("stored ES256 x: %w", err)
		}
		yb, err := b64urlDecode(k.Y)
		if err != nil {
			return nil, fmt.Errorf("stored ES256 y: %w", err)
		}
		x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, errors.New("ES256 public key point is not on P-256")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	case coseAlgEdDSA:
		xb, err := b64urlDecode(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("stored EdDSA public key invalid")
		}
		return ed25519.PublicKey(xb), nil
	case coseAlgRS256:
		nb, err := b64urlDecode(k.N)
		if err != nil {
			return nil, fmt.Errorf("stored RS256 modulus: %w", err)
		}
		eb, err := b64urlDecode(k.E)
		if err != nil || len(eb) == 0 {
			return nil, errors.New("stored RS256 exponent invalid")
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		if e < 3 || e%2 == 0 {
			return nil, errors.New("RS256 exponent must be odd and >= 3")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil
	}
	return nil, fmt.Errorf("unsupported cose alg %d", k.Alg)
}

// verifySignature checks sig over msg (authenticatorData ||
// sha256(clientDataJSON)) under this key. ES256/RS256 hash with sha256
// first; EdDSA signs the message directly, per COSE.
func (k *coseKey) verifySignature(msg, sig []byte) error {
	pub, err := k.publicKey()
	if err != nil {
		return err
	}
	switch k.Alg {
	case coseAlgES256:
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
			return errors.New("ES256 signature does not verify")
		}
	case coseAlgEdDSA:
		if !ed25519.Verify(pub.(ed25519.PublicKey), msg, sig) {
			return errors.New("EdDSA signature does not verify")
		}
	case coseAlgRS256:
		digest := sha256.Sum256(msg)
		if err := rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("RS256 signature does not verify")
		}
	default:
		return fmt.Errorf("unsupported cose alg %d", k.Alg)
	}
	return nil
}

// clientData is the parsed clientDataJSON. unknown fields are tolerated
// (browsers add tokenBinding etc.); the checked fields are exact.
type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin *bool  `json:"crossOrigin,omitempty"`
}

func verifyClientData(raw []byte, wantType string, wantChallenge []byte) error {
	if len(raw) == 0 || len(raw) > 16<<10 {
		return errors.New("clientDataJSON missing or oversized")
	}
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("clientDataJSON does not parse: %w", err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("clientDataJSON type %q, want %q", cd.Type, wantType)
	}
	got, err := b64urlDecode(cd.Challenge)
	if err != nil {
		return fmt.Errorf("clientDataJSON challenge is not base64url: %w", err)
	}
	if subtle.ConstantTimeCompare(got, wantChallenge) != 1 {
		return errors.New("clientDataJSON challenge does not match the expected challenge")
	}
	if cd.Origin != approvalOrigin {
		return fmt.Errorf("clientDataJSON origin %q, want exactly %q", cd.Origin, approvalOrigin)
	}
	if cd.CrossOrigin != nil && *cd.CrossOrigin {
		return errors.New("clientDataJSON crossOrigin=true refused")
	}
	return nil
}

// authenticatorData is the parsed authData structure.
type authenticatorData struct {
	flags     byte
	signCount uint32
	// attested credential data, present only when the AT flag is set
	credentialID []byte
	coseKey      *coseKey
}

const (
	flagUP = 0x01 // user present
	flagUV = 0x04 // user verified (biometric/pin) — required here
	flagAT = 0x40 // attested credential data included
	flagED = 0x80 // extension data included
)

// parseAuthenticatorData checks rpIdHash and the UP/UV flags, and parses
// attested credential data when present. extension data (ED) is decoded
// to prove it is well-formed CBOR and then ignored: extensions never
// widen what a signature means here.
func parseAuthenticatorData(raw []byte, wantAttested bool) (*authenticatorData, error) {
	if len(raw) < 37 {
		return nil, fmt.Errorf("authenticatorData %d bytes, want at least 37", len(raw))
	}
	rpHash := sha256.Sum256([]byte(approvalRPID))
	if subtle.ConstantTimeCompare(raw[:32], rpHash[:]) != 1 {
		return nil, fmt.Errorf("authenticatorData rpIdHash does not match rpId %q", approvalRPID)
	}
	ad := &authenticatorData{flags: raw[32], signCount: binary.BigEndian.Uint32(raw[33:37])}
	if ad.flags&flagUP == 0 {
		return nil, errors.New("authenticatorData UP (user present) flag missing")
	}
	if ad.flags&flagUV == 0 {
		return nil, errors.New("authenticatorData UV (user verified) flag missing: approval requires biometric/pin, not mere presence")
	}
	rest := raw[37:]
	if ad.flags&flagAT != 0 {
		if !wantAttested {
			return nil, errors.New("authenticatorData carries attested credential data in an assertion; refused")
		}
		// aaguid(16) || credentialIdLength(2) || credentialId || COSE key
		if len(rest) < 18 {
			return nil, errors.New("attested credential data truncated")
		}
		credLen := int(binary.BigEndian.Uint16(rest[16:18]))
		if credLen == 0 || credLen > 1024 || len(rest) < 18+credLen {
			return nil, errors.New("attested credential id length invalid")
		}
		ad.credentialID = append([]byte{}, rest[18:18+credLen]...)
		rest = rest[18+credLen:]
		// the COSE key is one CBOR value; extension data may follow it.
		keyVal, consumed, err := decodeCBORPrefix(rest)
		if err != nil {
			return nil, fmt.Errorf("attested COSE key: %w", err)
		}
		key, err := parseCOSEKey(keyVal)
		if err != nil {
			return nil, err
		}
		ad.coseKey = key
		rest = rest[consumed:]
	} else if wantAttested {
		return nil, errors.New("authenticatorData AT flag missing in attestation")
	}
	if ad.flags&flagED != 0 {
		if _, err := decodeCBOR(rest); err != nil {
			return nil, fmt.Errorf("authenticatorData extension data: %w", err)
		}
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("authenticatorData has %d unexpected trailing bytes", len(rest))
	}
	return ad, nil
}

// decodeCBORPrefix decodes one CBOR value from the front of data and
// reports how many bytes it consumed (attested credential data embeds a
// COSE key followed by optional extensions).
func decodeCBORPrefix(data []byte) (any, int, error) {
	if len(data) > cborMaxInput {
		return nil, 0, fmt.Errorf("cbor: input %d bytes exceeds %d cap", len(data), cborMaxInput)
	}
	d := &cborDecoder{data: data}
	v, err := d.value(0)
	if err != nil {
		return nil, 0, err
	}
	return v, d.off, nil
}

// assertion is a webauthn assertion as it travels over the untrusted
// relay / admin channel: base64url fields, exactly what the approval
// page's navigator.credentials.get() produces.
type assertion struct {
	CredentialID      string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// verifyAssertion checks an assertion against an enrolled key and the
// expected challenge. returns the authenticator signCount for clone
// detection. the caller owns challenge derivation, key lookup, and nonce
// burning; this function owns the cryptography and the origin binding.
func verifyAssertion(key *coseKey, a assertion, wantChallenge []byte) (uint32, error) {
	authData, err := b64urlDecode(a.AuthenticatorData)
	if err != nil {
		return 0, fmt.Errorf("authenticator_data is not base64url: %w", err)
	}
	clientData, err := b64urlDecode(a.ClientDataJSON)
	if err != nil {
		return 0, fmt.Errorf("client_data_json is not base64url: %w", err)
	}
	sig, err := b64urlDecode(a.Signature)
	if err != nil {
		return 0, fmt.Errorf("signature is not base64url: %w", err)
	}
	if err := verifyClientData(clientData, "webauthn.get", wantChallenge); err != nil {
		return 0, err
	}
	ad, err := parseAuthenticatorData(authData, false)
	if err != nil {
		return 0, err
	}
	clientHash := sha256.Sum256(clientData)
	msg := append(append([]byte{}, authData...), clientHash[:]...)
	if err := key.verifySignature(msg, sig); err != nil {
		return 0, err
	}
	return ad.signCount, nil
}

// attestation is an enrollment attestation as it travels over the relay.
type attestation struct {
	CredentialID      string `json:"credential_id"`
	AttestationObject string `json:"attestation_object"`
	ClientDataJSON    string `json:"client_data_json"`
}

// verifyAttestation parses an attestation object, checks clientData and
// authData, and returns the credential id and public key to pin. fmt
// "none" and packed self-attestation are accepted; everything else
// refuses by name. packed with an x5c chain refuses too: vendor-chain
// validation is deliberately not implemented, because enrollment trust
// comes from the local ceremony, and a half-checked chain would be worse
// than none.
func verifyAttestation(att attestation, wantChallenge []byte) (credentialID []byte, key *coseKey, signCount uint32, err error) {
	objRaw, err := b64urlDecode(att.AttestationObject)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("attestation_object is not base64url: %w", err)
	}
	clientData, err := b64urlDecode(att.ClientDataJSON)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("client_data_json is not base64url: %w", err)
	}
	if err := verifyClientData(clientData, "webauthn.create", wantChallenge); err != nil {
		return nil, nil, 0, err
	}
	objVal, err := decodeCBOR(objRaw)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("attestation object: %w", err)
	}
	obj, err := cborMap(objVal, "attestation object")
	if err != nil {
		return nil, nil, 0, err
	}
	format, ok, err := cborString(obj, "fmt", "attestation object")
	if err != nil || !ok {
		return nil, nil, 0, errors.New("attestation object: missing fmt")
	}
	authData, ok, err := cborBytes(obj, "authData", "attestation object")
	if err != nil || !ok {
		return nil, nil, 0, errors.New("attestation object: missing authData")
	}
	attStmtVal, ok := obj["attStmt"]
	if !ok {
		return nil, nil, 0, errors.New("attestation object: missing attStmt")
	}
	attStmt, err := cborMap(attStmtVal, "attStmt")
	if err != nil {
		return nil, nil, 0, err
	}
	ad, err := parseAuthenticatorData(authData, true)
	if err != nil {
		return nil, nil, 0, err
	}
	claimedCred, err := b64urlDecode(att.CredentialID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("credential_id is not base64url: %w", err)
	}
	if !bytes.Equal(claimedCred, ad.credentialID) {
		return nil, nil, 0, errors.New("credential_id does not match attested credential data")
	}
	clientHash := sha256.Sum256(clientData)
	switch format {
	case "none":
		if len(attStmt) != 0 {
			return nil, nil, 0, errors.New("attestation fmt none with non-empty attStmt refused")
		}
	case "packed":
		if _, hasX5C := attStmt["x5c"]; hasX5C {
			return nil, nil, 0, errors.New("attestation fmt packed with x5c chain refused: only packed self-attestation is accepted (enrollment trust is the local ceremony, not vendor PKI)")
		}
		alg, ok, err := cborInt(attStmt, "alg", "attStmt")
		if err != nil || !ok {
			return nil, nil, 0, errors.New("packed attStmt: missing alg")
		}
		if alg != ad.coseKey.Alg {
			return nil, nil, 0, fmt.Errorf("packed attStmt alg %d does not match credential key alg %d (self-attestation must use the credential key)", alg, ad.coseKey.Alg)
		}
		sig, ok, err := cborBytes(attStmt, "sig", "attStmt")
		if err != nil || !ok {
			return nil, nil, 0, errors.New("packed attStmt: missing sig")
		}
		msg := append(append([]byte{}, authData...), clientHash[:]...)
		if err := ad.coseKey.verifySignature(msg, sig); err != nil {
			return nil, nil, 0, fmt.Errorf("packed self-attestation signature: %w", err)
		}
	default:
		return nil, nil, 0, fmt.Errorf("attestation fmt %q refused (accepted: none, packed self-attestation)", format)
	}
	return ad.credentialID, ad.coseKey, ad.signCount, nil
}

// assertionHash is the audit fingerprint of an assertion: sha256 over the
// raw signature bytes, hex. recorded so an approval is provable after
// the fact without storing the assertion itself.
func assertionHash(a assertion) string {
	sig, err := b64urlDecode(a.Signature)
	if err != nil {
		sig = []byte(a.Signature)
	}
	sum := sha256.Sum256(sig)
	return fmt.Sprintf("%x", sum)
}
