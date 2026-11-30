package pantheon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	// AlgEdDSA is the JWS algorithm identifier for Ed25519 signatures.
	AlgEdDSA = "EdDSA"
	// AlgHS256 is the JWS algorithm identifier for HMAC-SHA256.
	AlgHS256 = "HS256"
	// MaxTokenBytes is the largest accepted compact token.
	MaxTokenBytes = 8192
	// MinHMACSecretBytes is the shortest accepted HS256 secret.
	MinHMACSecretBytes = 16
	// RecommendedHMACSecretBytes is the recommended HS256 secret length.
	RecommendedHMACSecretBytes = 32
)

type jwsHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

var (
	b64 = base64.RawURLEncoding.Strict()

	kidPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

	headerFields  = map[string]bool{"alg": true, "typ": true, "kid": true}
	payloadFields = map[string]bool{
		"iss": true, "sub": true, "kind": true, "role_profile": true,
		"execution": true, "supervisor": true, "host": true,
		"iat": true, "exp": true, "jti": true,
	}
)

// ValidateKeyID reports whether kid is a well-formed key identifier:
// 1..64 bytes of [A-Za-z0-9._-] starting with a letter or digit.
func ValidateKeyID(kid string) bool {
	return len(kid) <= 64 && kidPattern.MatchString(kid)
}

func unauthenticated(reason string) error {
	return fmt.Errorf("%w: %s", ErrUnauthenticated, reason)
}

func invalidKey(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidKey, reason)
}

// compactToken is a syntactically valid, not yet verified, compact JWS.
type compactToken struct {
	header       jwsHeader
	identity     PantheonIdentity
	signingInput string
	signature    []byte
}

// isBase64URLChar reports whether c belongs to the unpadded base64url
// alphabet. The standard decoder silently skips CR/LF, so the alphabet is
// enforced explicitly before decoding.
func isBase64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') || c == '-' || c == '_'
}

func decodeSegment(seg string) ([]byte, bool) {
	if seg == "" {
		return nil, false
	}
	for i := 0; i < len(seg); i++ {
		if !isBase64URLChar(seg[i]) {
			return nil, false
		}
	}
	out, err := b64.DecodeString(seg)
	if err != nil {
		return nil, false
	}
	// Defense in depth: the decoded bytes must re-encode to the exact input.
	if b64.EncodeToString(out) != seg {
		return nil, false
	}
	return out, true
}

// parseCompact splits and strictly decodes a compact JWS without verifying
// its signature or claims. Errors never contain token material.
func parseCompact(raw string) (compactToken, error) {
	var tok compactToken
	if raw == "" {
		return tok, unauthenticated("empty token")
	}
	if len(raw) > MaxTokenBytes {
		return tok, unauthenticated("token too large")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return tok, unauthenticated("malformed token")
	}
	headerBytes, ok := decodeSegment(parts[0])
	if !ok {
		return tok, unauthenticated("malformed token header encoding")
	}
	payloadBytes, ok := decodeSegment(parts[1])
	if !ok {
		return tok, unauthenticated("malformed token payload encoding")
	}
	sig, ok := decodeSegment(parts[2])
	if !ok {
		return tok, unauthenticated("malformed token signature encoding")
	}
	if err := strictUnmarshal(headerBytes, headerFields, &tok.header); err != nil {
		return tok, unauthenticated("malformed token header")
	}
	if err := strictUnmarshal(payloadBytes, payloadFields, &tok.identity); err != nil {
		return tok, unauthenticated("malformed token payload")
	}
	if tok.header.Typ != TokenType {
		return tok, unauthenticated("unsupported token type")
	}
	if tok.header.Alg != AlgEdDSA && tok.header.Alg != AlgHS256 {
		return tok, unauthenticated("unsupported algorithm")
	}
	if tok.header.Kid != "" && !ValidateKeyID(tok.header.Kid) {
		return tok, unauthenticated("malformed key id")
	}
	tok.signingInput = parts[0] + "." + parts[1]
	tok.signature = sig
	return tok, nil
}

var errStrictJSON = errors.New("strict json violation")

// strictUnmarshal decodes a single JSON object into dst. It rejects
// non-object documents, keys outside allowed (matched case-sensitively, since
// encoding/json itself matches case-insensitively), duplicate keys, null
// values, unknown fields and trailing data.
func strictUnmarshal(data []byte, allowed map[string]bool, dst any) error {
	if err := checkObjectKeys(data, allowed); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errStrictJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return errStrictJSON
	}
	return nil
}

func checkObjectKeys(data []byte, allowed map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return errStrictJSON
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errStrictJSON
	}
	seen := make(map[string]bool, len(allowed))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return errStrictJSON
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] || seen[key] {
			return errStrictJSON
		}
		seen[key] = true
		// Every claim and header member is a scalar; nested values and nulls
		// are rejected outright.
		valTok, err := dec.Token()
		if err != nil {
			return errStrictJSON
		}
		switch valTok.(type) {
		case string, json.Number:
		default:
			return errStrictJSON
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return errStrictJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return errStrictJSON
	}
	return nil
}

func encodeSigningInput(h jwsHeader, id PantheonIdentity) (string, error) {
	hb, err := json.Marshal(h)
	if err != nil {
		return "", invalidKey("cannot encode header")
	}
	pb, err := json.Marshal(id)
	if err != nil {
		return "", unauthenticated("cannot encode claims")
	}
	return b64.EncodeToString(hb) + "." + b64.EncodeToString(pb), nil
}

func prepareSign(id PantheonIdentity, kid string) (PantheonIdentity, error) {
	if id.Issuer == "" {
		id.Issuer = DefaultIssuer
	}
	if kid != "" && !ValidateKeyID(kid) {
		return id, invalidKey("malformed key id")
	}
	// Lifetime is not checked against the clock here so that callers can
	// mint tokens for a chosen validity window; verifiers enforce it.
	if err := id.validateStatic(); err != nil {
		return id, err
	}
	return id, nil
}

// SignHS256 signs id as a compact JWS with HMAC-SHA256. An empty issuer
// defaults to DefaultIssuer. The secret must be at least MinHMACSecretBytes.
func SignHS256(id PantheonIdentity, secret []byte, kid string) (string, error) {
	if len(secret) < MinHMACSecretBytes {
		return "", invalidKey("hmac secret too short")
	}
	id, err := prepareSign(id, kid)
	if err != nil {
		return "", err
	}
	input, err := encodeSigningInput(jwsHeader{Alg: AlgHS256, Typ: TokenType, Kid: kid}, id)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + b64.EncodeToString(mac.Sum(nil)), nil
}

// SignEdDSA signs id as a compact JWS with Ed25519. An empty issuer defaults
// to DefaultIssuer.
func SignEdDSA(id PantheonIdentity, priv ed25519.PrivateKey, kid string) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", invalidKey("ed25519 private key has wrong size")
	}
	id, err := prepareSign(id, kid)
	if err != nil {
		return "", err
	}
	input, err := encodeSigningInput(jwsHeader{Alg: AlgEdDSA, Typ: TokenType, Kid: kid}, id)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + b64.EncodeToString(sig), nil
}
