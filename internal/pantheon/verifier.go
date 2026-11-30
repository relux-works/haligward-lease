package pantheon

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"time"
)

// IdentityVerifier authenticates a raw bearer token and returns the verified
// identity. Implementations must fail closed and must not echo token
// material or secrets in errors. A unified Pantheon SSO backend can satisfy
// this interface without changes to callers.
type IdentityVerifier interface {
	Verify(ctx context.Context, rawToken string) (PantheonIdentity, error)
}

// VerifierConfig configures a MultiKeyJWSVerifier.
type VerifierConfig struct {
	// HMACSecret enables HS256 when non-empty; it must be at least
	// MinHMACSecretBytes long.
	HMACSecret []byte
	// Ed25519Keys maps key IDs to public keys. The empty key ID names the
	// default key, used only by tokens that carry no "kid".
	Ed25519Keys map[string]ed25519.PublicKey
	// AllowedIssuers defaults to the Haligward and legacy Archon issuers when empty.
	AllowedIssuers []string
	// Now defaults to time.Now.
	Now func() time.Time
}

// MultiKeyJWSVerifier verifies HS256 and EdDSA Pantheon tokens against a
// fixed key set. It is safe for concurrent use.
type MultiKeyJWSVerifier struct {
	hmacSecret []byte
	edKeys     map[string]ed25519.PublicKey
	issuers    map[string]bool
	now        func() time.Time
}

var _ IdentityVerifier = (*MultiKeyJWSVerifier)(nil)

// NewMultiKeyJWSVerifier validates cfg and returns a verifier holding
// private copies of the configured key material.
func NewMultiKeyJWSVerifier(cfg VerifierConfig) (*MultiKeyJWSVerifier, error) {
	if len(cfg.HMACSecret) == 0 && len(cfg.Ed25519Keys) == 0 {
		return nil, invalidKey("no verification keys configured")
	}
	if len(cfg.HMACSecret) > 0 && len(cfg.HMACSecret) < MinHMACSecretBytes {
		return nil, invalidKey("hmac secret too short")
	}
	v := &MultiKeyJWSVerifier{
		edKeys:  make(map[string]ed25519.PublicKey, len(cfg.Ed25519Keys)),
		issuers: make(map[string]bool),
		now:     cfg.Now,
	}
	if len(cfg.HMACSecret) > 0 {
		v.hmacSecret = append([]byte(nil), cfg.HMACSecret...)
	}
	for kid, key := range cfg.Ed25519Keys {
		if kid != "" && !ValidateKeyID(kid) {
			return nil, invalidKey("malformed key id")
		}
		if len(key) != ed25519.PublicKeySize {
			return nil, invalidKey("ed25519 public key has wrong size")
		}
		v.edKeys[kid] = append(ed25519.PublicKey(nil), key...)
	}
	issuers := cfg.AllowedIssuers
	if len(issuers) == 0 {
		issuers = []string{DefaultIssuer, LegacyArchonIssuer}
	}
	for _, iss := range issuers {
		if !ValidateIssuer(iss) {
			return nil, invalidKey("malformed allowed issuer")
		}
		v.issuers[iss] = true
	}
	if v.now == nil {
		v.now = time.Now
	}
	return v, nil
}

// Verify authenticates rawToken. Every failure wraps ErrUnauthenticated.
func (v *MultiKeyJWSVerifier) Verify(ctx context.Context, rawToken string) (PantheonIdentity, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return PantheonIdentity{}, unauthenticated("verification cancelled")
		}
	}
	tok, err := parseCompact(rawToken)
	if err != nil {
		return PantheonIdentity{}, err
	}
	switch tok.header.Alg {
	case AlgHS256:
		if len(v.hmacSecret) == 0 {
			return PantheonIdentity{}, unauthenticated("algorithm not enabled")
		}
		if len(tok.signature) != sha256.Size {
			return PantheonIdentity{}, unauthenticated("invalid signature")
		}
		mac := hmac.New(sha256.New, v.hmacSecret)
		mac.Write([]byte(tok.signingInput))
		if !hmac.Equal(mac.Sum(nil), tok.signature) {
			return PantheonIdentity{}, unauthenticated("invalid signature")
		}
	case AlgEdDSA:
		key, ok := v.edKeys[tok.header.Kid]
		if !ok {
			return PantheonIdentity{}, unauthenticated("unknown key id")
		}
		if len(tok.signature) != ed25519.SignatureSize ||
			!ed25519.Verify(key, []byte(tok.signingInput), tok.signature) {
			return PantheonIdentity{}, unauthenticated("invalid signature")
		}
	default:
		return PantheonIdentity{}, unauthenticated("unsupported algorithm")
	}
	if !v.issuers[tok.identity.Issuer] {
		return PantheonIdentity{}, unauthenticated("issuer not allowed")
	}
	if err := tok.identity.ValidateClaims(v.now()); err != nil {
		return PantheonIdentity{}, err
	}
	return tok.identity, nil
}
