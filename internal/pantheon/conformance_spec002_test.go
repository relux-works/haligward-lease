package pantheon

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

var (
	testNow    = time.Unix(1_800_000_000, 0)
	testSecret = []byte("pantheon-test-hmac-secret-0123456789")
)

func fixedNow() time.Time { return testNow }

func baseIdentity() PantheonIdentity {
	return PantheonIdentity{
		Issuer:      DefaultIssuer,
		Subject:     "pantheon:agent:build-runner-agent",
		Kind:        KindAgent,
		RoleProfile: "ap-role-tech-lead",
		Execution:   "exec-01",
		Supervisor:  "sysadmin-lead",
		Host:        "build-host",
		IssuedAt:    testNow.Unix() - 60,
		ExpiresAt:   testNow.Unix() + 600,
		TokenID:     "jti-0001",
	}
}

func mustEdKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func mustVerifier(t *testing.T, cfg VerifierConfig) *MultiKeyJWSVerifier {
	t.Helper()
	if cfg.Now == nil {
		cfg.Now = fixedNow
	}
	v, err := NewMultiKeyJWSVerifier(cfg)
	if err != nil {
		t.Fatalf("NewMultiKeyJWSVerifier: %v", err)
	}
	return v
}

func enc(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// rawHS256 builds a compact token from arbitrary header/payload JSON and
// signs it with HMAC-SHA256, bypassing every signer-side validation so that
// verifier-side rejections can be isolated from signature failures.
func rawHS256(header, payload string, secret []byte) string {
	input := enc(header) + "." + enc(payload)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func rawEdDSA(header, payload string, priv ed25519.PrivateKey) string {
	input := enc(header) + "." + enc(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

func payloadJSON(t *testing.T, id PantheonIdentity) string {
	t.Helper()
	b, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const hsHeader = `{"alg":"HS256","typ":"pantheon+jwt"}`

func requireUnauthenticated(t *testing.T, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected rejection (%q), got success", reason)
	}
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated, got %v", err)
	}
	if reason != "" && !strings.Contains(err.Error(), reason) {
		t.Fatalf("expected rejection reason %q, got %q", reason, err.Error())
	}
}

// ---------------------------------------------------------------------------
// C2-01: envelope sign/verify
// ---------------------------------------------------------------------------

// Claim: EdDSA (named kid and default key) and HS256 (with and without kid)
// tokens round-trip through the verifier and return the exact signed claims.
func TestC2_01_SignVerifyRoundTrip(t *testing.T) {
	pubA, privA := mustEdKey(t)
	pubDef, privDef := mustEdKey(t)
	v := mustVerifier(t, VerifierConfig{
		HMACSecret:  testSecret,
		Ed25519Keys: map[string]ed25519.PublicKey{"k1": pubA, "": pubDef},
	})
	want := baseIdentity()

	cases := map[string]func() (string, error){
		"eddsa-kid":    func() (string, error) { return SignEdDSA(want, privA, "k1") },
		"eddsa-nokid":  func() (string, error) { return SignEdDSA(want, privDef, "") },
		"hs256-nokid":  func() (string, error) { return SignHS256(want, testSecret, "") },
		"hs256-kid":    func() (string, error) { return SignHS256(want, testSecret, "hmac-1") },
		"minimal-only": func() (string, error) { return SignHS256(minimalIdentity(), testSecret, "") },
	}
	for name, sign := range cases {
		t.Run(name, func(t *testing.T) {
			tok, err := sign()
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			got, err := v.Verify(context.Background(), tok)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			exp := want
			if name == "minimal-only" {
				exp = minimalIdentity()
				exp.Issuer = DefaultIssuer
			}
			if got != exp {
				t.Fatalf("claims mismatch:\n got %+v\nwant %+v", got, exp)
			}
		})
	}
}

func minimalIdentity() PantheonIdentity {
	return PantheonIdentity{
		Subject:   "alice",
		Kind:      KindHuman,
		IssuedAt:  testNow.Unix(),
		ExpiresAt: testNow.Unix() + 60,
	}
}

// Claim: a key-less EdDSA token is never verified against a named key; with
// no default ("") key configured, kid-less tokens are rejected even when the
// signing key is registered under a kid.
func TestC2_01_EdDSAKidlessRequiresDefaultKey(t *testing.T) {
	pub, priv := mustEdKey(t)
	v := mustVerifier(t, VerifierConfig{Ed25519Keys: map[string]ed25519.PublicKey{"k1": pub}})
	tok, err := SignEdDSA(baseIdentity(), priv, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(context.Background(), tok)
	requireUnauthenticated(t, err, "unknown key id")

	// Positive control: same key under its kid verifies.
	tok, _ = SignEdDSA(baseIdentity(), priv, "k1")
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("positive control: %v", err)
	}
}

// Claim: each listed forgery, malformation or invalid claim is rejected with
// ErrUnauthenticated and the specific reason, while the unmodified token
// (positive control) verifies with the same verifier.
func TestC2_01_VerifierRejections(t *testing.T) {
	pub, priv := mustEdKey(t)
	_, otherPriv := mustEdKey(t)
	v := mustVerifier(t, VerifierConfig{
		HMACSecret:  testSecret,
		Ed25519Keys: map[string]ed25519.PublicKey{"k1": pub},
	})
	ctx := context.Background()

	good, err := SignHS256(baseIdentity(), testSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, good); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	parts := strings.Split(good, ".")
	goodPayload := payloadJSON(t, baseIdentity())

	withID := func(mut func(*PantheonIdentity)) string {
		id := baseIdentity()
		mut(&id)
		return rawHS256(hsHeader, payloadJSON(t, id), testSecret)
	}
	flipSig := func(tok string) string {
		p := strings.Split(tok, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(p[2])
		sig[0] ^= 0x01
		return p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	cases := []struct {
		name   string
		token  string
		reason string
	}{
		{"empty", "", "empty token"},
		{"two-segments", parts[0] + "." + parts[1], "malformed token"},
		{"four-segments", good + ".x", "malformed token"},
		{"oversized", parts[0] + "." + strings.Repeat("A", MaxTokenBytes) + "." + parts[2], "token too large"},
		{"newline-inside", parts[0] + ".\n" + parts[1] + "." + parts[2], "encoding"},
		{"trailing-crlf", good + "\r\n", "encoding"},
		{"space-inside", parts[0] + " ." + parts[1] + "." + parts[2], "encoding"},
		{"padding-on-signature", good + "=", "encoding"},
		{"std-base64-alphabet", parts[0] + "." + parts[1] + "." + strings.NewReplacer("-", "+", "_", "/").Replace(parts[2]) + "+", "encoding"},
		{"non-canonical-trailing-bits", nonCanonical(good), "encoding"},
		{"empty-signature", parts[0] + "." + parts[1] + ".", "encoding"},

		{"alg-none", enc(`{"alg":"none","typ":"pantheon+jwt"}`) + "." + parts[1] + "." + parts[2], "unsupported algorithm"},
		{"alg-empty", rawHS256(`{"alg":"","typ":"pantheon+jwt"}`, goodPayload, testSecret), "unsupported algorithm"},
		{"alg-rs256", rawHS256(`{"alg":"RS256","typ":"pantheon+jwt"}`, goodPayload, testSecret), "unsupported algorithm"},
		{"alg-lowercase-hs256", rawHS256(`{"alg":"hs256","typ":"pantheon+jwt"}`, goodPayload, testSecret), "unsupported algorithm"},
		{"typ-jwt", rawHS256(`{"alg":"HS256","typ":"JWT"}`, goodPayload, testSecret), "unsupported token type"},
		{"typ-missing", rawHS256(`{"alg":"HS256"}`, goodPayload, testSecret), "unsupported token type"},
		{"header-unknown-crit", rawHS256(`{"alg":"HS256","typ":"pantheon+jwt","crit":"x"}`, goodPayload, testSecret), "malformed token header"},
		{"header-duplicate-alg", rawHS256(`{"alg":"none","alg":"HS256","typ":"pantheon+jwt"}`, goodPayload, testSecret), "malformed token header"},
		{"header-case-variant-key", rawHS256(`{"ALG":"HS256","typ":"pantheon+jwt"}`, goodPayload, testSecret), "malformed token header"},
		{"header-bad-kid", rawHS256(`{"alg":"HS256","typ":"pantheon+jwt","kid":"../k"}`, goodPayload, testSecret), "malformed key id"},

		{"tampered-header", enc(`{"alg":"HS256","typ":"pantheon+jwt","kid":"x"}`) + "." + parts[1] + "." + parts[2], "invalid signature"},
		{"tampered-payload", parts[0] + "." + enc(strings.Replace(goodPayload, "build-runner-agent", "sysadmin-lead", 1)) + "." + parts[2], "invalid signature"},
		{"tampered-signature", flipSig(good), "invalid signature"},
		{"truncated-signature", parts[0] + "." + parts[1] + "." + parts[2][:20], "invalid signature"},
		{"wrong-hmac-secret", rawHS256(hsHeader, goodPayload, []byte("another-secret-0123456789abcdef")), "invalid signature"},
		{"eddsa-unknown-kid", rawEdDSA(`{"alg":"EdDSA","typ":"pantheon+jwt","kid":"k2"}`, goodPayload, priv), "unknown key id"},
		{"eddsa-wrong-key", rawEdDSA(`{"alg":"EdDSA","typ":"pantheon+jwt","kid":"k1"}`, goodPayload, otherPriv), "invalid signature"},
		{"hs256-keyed-with-ed-pubkey", rawHS256(hsHeader, goodPayload, pub), "invalid signature"},

		{"payload-trailing-garbage", rawHS256(hsHeader, goodPayload+"x", testSecret), "malformed token payload"},
		{"payload-second-object", rawHS256(hsHeader, goodPayload+"{}", testSecret), "malformed token payload"},
		{"payload-duplicate-sub", rawHS256(hsHeader, strings.Replace(goodPayload, `{`, `{"sub":"sysadmin-lead",`, 1), testSecret), "malformed token payload"},
		{"payload-case-variant-sub", rawHS256(hsHeader, strings.Replace(goodPayload, `"sub"`, `"Sub"`, 1), testSecret), "malformed token payload"},
		{"payload-unknown-aud", rawHS256(hsHeader, strings.Replace(goodPayload, `{`, `{"aud":"x",`, 1), testSecret), "malformed token payload"},
		{"payload-null-sub", rawHS256(hsHeader, strings.Replace(goodPayload, `"sub":"pantheon:agent:build-runner-agent"`, `"sub":null`, 1), testSecret), "malformed token payload"},
		{"payload-array", rawHS256(hsHeader, `[]`, testSecret), "malformed token payload"},
		{"payload-float-exp", rawHS256(hsHeader, strings.Replace(goodPayload, `"exp":1800000600`, `"exp":1800000600.0`, 1), testSecret), "malformed token payload"},
		{"payload-string-exp", rawHS256(hsHeader, strings.Replace(goodPayload, `"exp":1800000600`, `"exp":"1800000600"`, 1), testSecret), "malformed token payload"},

		{"expired-beyond-skew", withID(func(id *PantheonIdentity) { id.ExpiresAt = testNow.Unix() - 31 }), "token expired"},
		{"iat-future-beyond-skew", withID(func(id *PantheonIdentity) {
			id.IssuedAt = testNow.Unix() + 31
			id.ExpiresAt = testNow.Unix() + 600
		}), "issued in the future"},
		{"exp-negative", withID(func(id *PantheonIdentity) { id.IssuedAt = 1; id.ExpiresAt = -1 }), "invalid claim exp"},
		{"iat-zero", withID(func(id *PantheonIdentity) { id.IssuedAt = 0 }), "invalid claim iat"},
		{"exp-equals-iat", withID(func(id *PantheonIdentity) { id.ExpiresAt = id.IssuedAt }), "invalid claim exp"},
		{"unknown-issuer", withID(func(id *PantheonIdentity) { id.Issuer = "evil-pantheon" }), "issuer not allowed"},
		{"sub-uppercase", withID(func(id *PantheonIdentity) { id.Subject = "Sysadmin-Lead" }), "invalid claim sub"},
		{"sub-space", withID(func(id *PantheonIdentity) { id.Subject = "sysadmin lead" }), "invalid claim sub"},
		{"sub-path-traversal", withID(func(id *PantheonIdentity) { id.Subject = "pantheon/../root" }), "invalid claim sub"},
		{"sub-leading-dotdot", withID(func(id *PantheonIdentity) { id.Subject = "../etc/passwd" }), "invalid claim sub"},
		{"sub-shell", withID(func(id *PantheonIdentity) { id.Subject = "a;rm" }), "invalid claim sub"},
		{"sub-empty", withID(func(id *PantheonIdentity) { id.Subject = "" }), "invalid claim sub"},
		{"sub-too-long", withID(func(id *PantheonIdentity) { id.Subject = strings.Repeat("a", 129) }), "invalid claim sub"},
		{"kind-invalid", withID(func(id *PantheonIdentity) { id.Kind = "robot" }), "invalid claim kind"},
		{"kind-case", withID(func(id *PantheonIdentity) { id.Kind = "Agent" }), "invalid claim kind"},
		{"execution-invalid", withID(func(id *PantheonIdentity) { id.Execution = "Exec 1" }), "invalid claim execution"},
		{"supervisor-invalid", withID(func(id *PantheonIdentity) { id.Supervisor = "Boss!" }), "invalid claim supervisor"},
		{"role-profile-invalid", withID(func(id *PantheonIdentity) { id.RoleProfile = "ap role" }), "invalid claim role_profile"},
		{"host-invalid", withID(func(id *PantheonIdentity) { id.Host = "host/evil" }), "invalid claim host"},
		{"jti-invalid", withID(func(id *PantheonIdentity) { id.TokenID = "jti with space" }), "invalid claim jti"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.Verify(ctx, tc.token)
			requireUnauthenticated(t, err, tc.reason)
			if got != (PantheonIdentity{}) {
				t.Fatalf("rejected token leaked claims: %+v", got)
			}
		})
	}
}

// nonCanonical flips the unused low bits of the final signature character so
// the segment still decodes under a lenient decoder but is not canonical.
func nonCanonical(tok string) string {
	p := strings.Split(tok, ".")
	sig := p[2]
	// A 32-byte HMAC encodes to 43 chars; the last char carries 2 unused bits.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, sig[len(sig)-1])
	sig = sig[:len(sig)-1] + string(alphabet[last^0x01])
	return p[0] + "." + p[1] + "." + sig
}

// Claim: the 30s clock-skew window is inclusive at its edge: exp exactly 30s
// in the past and iat exactly 30s in the future verify; one second further
// is rejected (covered in TestC2_01_VerifierRejections).
func TestC2_01_ClockSkewBoundary(t *testing.T) {
	v := mustVerifier(t, VerifierConfig{HMACSecret: testSecret})
	for name, mut := range map[string]func(*PantheonIdentity){
		"exp-30s-ago": func(id *PantheonIdentity) { id.ExpiresAt = testNow.Unix() - 30; id.IssuedAt = testNow.Unix() - 300 },
		"iat-30s-ahead": func(id *PantheonIdentity) {
			id.IssuedAt = testNow.Unix() + 30
			id.ExpiresAt = testNow.Unix() + 300
		},
	} {
		t.Run(name, func(t *testing.T) {
			id := baseIdentity()
			mut(&id)
			tok, err := SignHS256(id, testSecret, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Verify(context.Background(), tok); err != nil {
				t.Fatalf("boundary token rejected: %v", err)
			}
		})
	}
}

// Claim: an algorithm is only accepted when its key material is configured:
// an HS256 token is rejected by an EdDSA-only verifier and vice versa, even
// when the token is otherwise valid.
func TestC2_01_AlgorithmRequiresConfiguredKey(t *testing.T) {
	pub, priv := mustEdKey(t)
	edOnly := mustVerifier(t, VerifierConfig{Ed25519Keys: map[string]ed25519.PublicKey{"": pub}})
	hsOnly := mustVerifier(t, VerifierConfig{HMACSecret: testSecret})

	hs, _ := SignHS256(baseIdentity(), testSecret, "")
	ed, _ := SignEdDSA(baseIdentity(), priv, "")

	_, err := edOnly.Verify(context.Background(), hs)
	requireUnauthenticated(t, err, "algorithm not enabled")
	_, err = hsOnly.Verify(context.Background(), ed)
	requireUnauthenticated(t, err, "unknown key id")

	// Positive controls.
	if _, err := edOnly.Verify(context.Background(), ed); err != nil {
		t.Fatal(err)
	}
	if _, err := hsOnly.Verify(context.Background(), hs); err != nil {
		t.Fatal(err)
	}
}

// Claim: a custom issuer allowlist replaces the default: listed issuers
// verify, the default issuer is then rejected.
func TestC2_01_IssuerAllowlist(t *testing.T) {
	v := mustVerifier(t, VerifierConfig{HMACSecret: testSecret, AllowedIssuers: []string{"pantheon-sso"}})
	id := baseIdentity()
	id.Issuer = "pantheon-sso"
	tok, _ := SignHS256(id, testSecret, "")
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("allowed issuer rejected: %v", err)
	}
	tok, _ = SignHS256(baseIdentity(), testSecret, "")
	_, err := v.Verify(context.Background(), tok)
	requireUnauthenticated(t, err, "issuer not allowed")
}

// Claim: a cancelled context fails closed before any verification.
func TestC2_01_CancelledContext(t *testing.T) {
	v := mustVerifier(t, VerifierConfig{HMACSecret: testSecret})
	tok, _ := SignHS256(baseIdentity(), testSecret, "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := v.Verify(ctx, tok)
	requireUnauthenticated(t, err, "cancelled")
}

// Claim: signers refuse weak or malformed key material and structurally
// invalid claims, and fill the default issuer when it is empty.
func TestC2_01_SignerValidation(t *testing.T) {
	_, priv := mustEdKey(t)
	if _, err := SignHS256(baseIdentity(), []byte("short-secret-15"), ""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("15-byte secret: got %v", err)
	}
	if _, err := SignHS256(baseIdentity(), testSecret[:16], ""); err != nil {
		t.Fatalf("16-byte secret must be accepted: %v", err)
	}
	if _, err := SignEdDSA(baseIdentity(), priv[:32], ""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short private key: got %v", err)
	}
	if _, err := SignHS256(baseIdentity(), testSecret, "bad kid"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("bad kid: got %v", err)
	}
	bad := baseIdentity()
	bad.Subject = "Bad Subject"
	if _, err := SignEdDSA(bad, priv, ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("invalid claims: got %v", err)
	}
	bad = baseIdentity()
	bad.ExpiresAt = bad.IssuedAt
	if _, err := SignHS256(bad, testSecret, ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("exp<=iat: got %v", err)
	}

	id := baseIdentity()
	id.Issuer = ""
	tok, err := SignHS256(id, testSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := mustVerifier(t, VerifierConfig{HMACSecret: testSecret}).Verify(context.Background(), tok)
	if err != nil || got.Issuer != DefaultIssuer {
		t.Fatalf("default issuer not filled: %+v %v", got, err)
	}
}

// TestC2_DefaultAndExplicitIssuerAllowLists verifies migration compatibility and strict configured allowlists.
func TestC2_DefaultAndExplicitIssuerAllowLists(t *testing.T) {
	defaultVerifier := mustVerifier(t, VerifierConfig{HMACSecret: testSecret})
	for _, issuer := range []string{DefaultIssuer, LegacyArchonIssuer} {
		id := baseIdentity()
		id.Issuer = issuer
		tok, err := SignHS256(id, testSecret, "")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := defaultVerifier.Verify(context.Background(), tok); err != nil || got.Issuer != issuer {
			t.Errorf("default verifier rejected %q: identity=%+v err=%v", issuer, got, err)
		}
	}
	unknown := baseIdentity()
	unknown.Issuer = "evil-issuer"
	tok, err := SignHS256(unknown, testSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultVerifier.Verify(context.Background(), tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("default verifier accepted unknown issuer: %v", err)
	}
	strict := mustVerifier(t, VerifierConfig{HMACSecret: testSecret, AllowedIssuers: []string{DefaultIssuer}})
	legacy := baseIdentity()
	legacy.Issuer = LegacyArchonIssuer
	tok, err = SignHS256(legacy, testSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.Verify(context.Background(), tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("strict verifier accepted legacy issuer: %v", err)
	}
}

// Claim: the field validators accept the documented examples and reject
// uppercase, whitespace, shell syntax, empty and over-long inputs.
func TestC2_01_FieldValidators(t *testing.T) {
	for _, s := range []string{"sysadmin-lead", "haligward-lease-lead", "pantheon:agent:build-runner-agent", "pantheon:human:alice", "a", strings.Repeat("a", 128)} {
		if !ValidateSubject(s) {
			t.Errorf("ValidateSubject(%q) = false", s)
		}
	}
	for _, s := range []string{"", "Sysadmin", "a b", "a\tb", "a\x00", "-lead", "a$(x)", "a/../b", "a/..", strings.Repeat("a", 129), "ä"} {
		if ValidateSubject(s) {
			t.Errorf("ValidateSubject(%q) = true", s)
		}
	}
	for _, s := range []string{"", "ap-role-sysadmin", "ap-role-tech-lead", "development_go_developer", strings.Repeat("a", 64)} {
		if !ValidateRoleProfile(s) || !ValidateExecutionID(s) || !ValidateHost(s) {
			t.Errorf("short-id validators rejected %q", s)
		}
	}
	for _, s := range []string{"AP-ROLE", "a:b", "a/b", " a", "_a", strings.Repeat("a", 65)} {
		if ValidateRoleProfile(s) || ValidateExecutionID(s) || ValidateHost(s) {
			t.Errorf("short-id validators accepted %q", s)
		}
	}
	for _, k := range []PrincipalKind{KindAgent, KindHuman, KindService} {
		if !ValidateKind(k) {
			t.Errorf("ValidateKind(%q) = false", k)
		}
	}
	for _, k := range []PrincipalKind{"", "Agent", "robot", "agent "} {
		if ValidateKind(k) {
			t.Errorf("ValidateKind(%q) = true", k)
		}
	}
	for _, s := range []string{"haligward-pantheon", "archon-pantheon", "https://sso.example/realm"} {
		if !ValidateIssuer(s) {
			t.Errorf("ValidateIssuer(%q) = false", s)
		}
	}
	for _, s := range []string{"", "a b", "a\n", "é", strings.Repeat("a", 129)} {
		if ValidateIssuer(s) {
			t.Errorf("ValidateIssuer(%q) = true", s)
		}
	}
}

// ---------------------------------------------------------------------------
// C2-02: keys, rotation, privacy
// ---------------------------------------------------------------------------

// Claim: two kids verify simultaneously during rotation; a verifier built
// without the retired kid rejects tokens signed by it while the new kid keeps
// verifying.
func TestC2_02_KeyRotation(t *testing.T) {
	oldPub, oldPriv := mustEdKey(t)
	newPub, newPriv := mustEdKey(t)
	oldTok, _ := SignEdDSA(baseIdentity(), oldPriv, "2026-10")
	newTok, _ := SignEdDSA(baseIdentity(), newPriv, "2026-11")

	both := mustVerifier(t, VerifierConfig{Ed25519Keys: map[string]ed25519.PublicKey{"2026-10": oldPub, "2026-11": newPub}})
	for _, tok := range []string{oldTok, newTok} {
		if _, err := both.Verify(context.Background(), tok); err != nil {
			t.Fatalf("overlap window: %v", err)
		}
	}

	retired := mustVerifier(t, VerifierConfig{Ed25519Keys: map[string]ed25519.PublicKey{"2026-11": newPub}})
	_, err := retired.Verify(context.Background(), oldTok)
	requireUnauthenticated(t, err, "unknown key id")
	if _, err := retired.Verify(context.Background(), newTok); err != nil {
		t.Fatalf("new kid after retirement: %v", err)
	}

	// A token claiming the new kid but signed by the old key is a forgery.
	forged := rawEdDSA(`{"alg":"EdDSA","typ":"pantheon+jwt","kid":"2026-11"}`, payloadJSON(t, baseIdentity()), oldPriv)
	_, err = retired.Verify(context.Background(), forged)
	requireUnauthenticated(t, err, "invalid signature")
}

// Claim: the verifier copies its key material, so mutating the caller's
// config after construction does not change verification results.
func TestC2_02_VerifierCopiesKeys(t *testing.T) {
	pub, priv := mustEdKey(t)
	keys := map[string]ed25519.PublicKey{"k": append(ed25519.PublicKey(nil), pub...)}
	secret := append([]byte(nil), testSecret...)
	v := mustVerifier(t, VerifierConfig{HMACSecret: secret, Ed25519Keys: keys})
	keys["k"][0] ^= 0xff
	delete(keys, "k")
	secret[0] ^= 0xff

	ed, _ := SignEdDSA(baseIdentity(), priv, "k")
	hs, _ := SignHS256(baseIdentity(), testSecret, "")
	for _, tok := range []string{ed, hs} {
		if _, err := v.Verify(context.Background(), tok); err != nil {
			t.Fatalf("verifier affected by caller mutation: %v", err)
		}
	}
}

// Claim: the constructor fails closed on missing keys, short secrets,
// wrong-size public keys, malformed kids and malformed issuers.
func TestC2_02_ConstructorRejects(t *testing.T) {
	pub, _ := mustEdKey(t)
	cases := map[string]VerifierConfig{
		"no-keys":                 {},
		"empty-key-map":           {Ed25519Keys: map[string]ed25519.PublicKey{}},
		"short-secret":            {HMACSecret: []byte("fifteen-bytes!!")},
		"short-ed-key":            {Ed25519Keys: map[string]ed25519.PublicKey{"k": pub[:31]}},
		"long-ed-key":             {Ed25519Keys: map[string]ed25519.PublicKey{"k": append(append([]byte(nil), pub...), 0)}},
		"bad-kid":                 {Ed25519Keys: map[string]ed25519.PublicKey{"k/1": pub}},
		"bad-issuer":              {HMACSecret: testSecret, AllowedIssuers: []string{"bad issuer"}},
		"short+valid-ed":          {HMACSecret: []byte("short"), Ed25519Keys: map[string]ed25519.PublicKey{"k": pub}},
		"valid-secret+nil-ed-key": {HMACSecret: testSecret, Ed25519Keys: map[string]ed25519.PublicKey{"k": nil}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if v, err := NewMultiKeyJWSVerifier(cfg); err == nil || !errors.Is(err, ErrInvalidKey) || v != nil {
				t.Fatalf("expected ErrInvalidKey, got v=%v err=%v", v, err)
			}
		})
	}
	// Positive control: exactly 16 bytes is the minimum accepted secret.
	if _, err := NewMultiKeyJWSVerifier(VerifierConfig{HMACSecret: []byte("sixteen-bytes!!!")}); err != nil {
		t.Fatalf("16-byte secret rejected: %v", err)
	}
}

// Claim: generated PEM key pairs load back through the file helpers and the
// loaded keys sign/verify; the map loader accepts "kid=path" and bare "path"
// (default key) and rejects duplicates, wrong PEM types and garbage.
func TestC2_02_PEMRoundTrip(t *testing.T) {
	dir := t.TempDir()
	privPEM, pubPEM, err := GenerateEd25519KeypairPEM()
	if err != nil {
		t.Fatal(err)
	}
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	eqPath := filepath.Join(dir, "a=b.pem") // a path containing '='
	mustWrite(t, privPath, privPEM)
	mustWrite(t, pubPath, pubPEM)
	mustWrite(t, eqPath, pubPEM)

	priv, err := LoadEd25519PrivateKeyPEM(privPath)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := LoadEd25519PublicKeyMap([]string{"k1=" + pubPath, eqPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys["k1"] == nil || keys[""] == nil {
		t.Fatalf("unexpected key map: %v", keys)
	}
	v := mustVerifier(t, VerifierConfig{Ed25519Keys: keys})
	for _, kid := range []string{"k1", ""} {
		tok, err := SignEdDSA(baseIdentity(), priv, kid)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(context.Background(), tok); err != nil {
			t.Fatalf("kid %q: %v", kid, err)
		}
	}

	garbage := filepath.Join(dir, "garbage.pem")
	mustWrite(t, garbage, []byte("not a pem file"))
	trailing := filepath.Join(dir, "trailing.pem")
	mustWrite(t, trailing, append(append([]byte(nil), pubPEM...), pubPEM...))

	failures := map[string]func() error{
		"private-loader-on-public": func() error { _, err := LoadEd25519PrivateKeyPEM(pubPath); return err },
		"public-loader-on-private": func() error { _, err := LoadEd25519PublicKeyPEM(privPath); return err },
		"garbage":                  func() error { _, err := LoadEd25519PublicKeyPEM(garbage); return err },
		"two-blocks":               func() error { _, err := LoadEd25519PublicKeyPEM(trailing); return err },
		"missing-file":             func() error { _, err := LoadEd25519PublicKeyPEM(filepath.Join(dir, "nope")); return err },
		"empty-path":               func() error { _, err := LoadEd25519PrivateKeyPEM(""); return err },
		"duplicate-kid":            func() error { _, err := LoadEd25519PublicKeyMap([]string{"k=" + pubPath, "k=" + pubPath}); return err },
		"duplicate-default":        func() error { _, err := LoadEd25519PublicKeyMap([]string{pubPath, pubPath}); return err },
		"empty-list":               func() error { _, err := LoadEd25519PublicKeyMap(nil); return err },
		"kid-without-path":         func() error { _, err := LoadEd25519PublicKeyMap([]string{"k="}); return err },
	}
	for name, fn := range failures {
		t.Run(name, func(t *testing.T) {
			if err := fn(); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("expected ErrInvalidKey, got %v", err)
			}
		})
	}
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Claim: the HMAC secret loader strips trailing CR/LF only, requires 16 bytes
// after trimming, and the result verifies tokens signed with the trimmed
// secret.
func TestC2_02_HMACSecretFile(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	mustWrite(t, ok, append(append([]byte(nil), testSecret...), '\r', '\n', '\n'))
	got, err := LoadHMACSecretFile(ok)
	if err != nil || string(got) != string(testSecret) {
		t.Fatalf("load: %q %v", got, err)
	}

	short := filepath.Join(dir, "short")
	mustWrite(t, short, []byte("fifteen-bytes!!\n\n\n\n"))
	if _, err := LoadHMACSecretFile(short); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short secret: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	mustWrite(t, empty, nil)
	if _, err := LoadHMACSecretFile(empty); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty secret: %v", err)
	}
	huge := filepath.Join(dir, "huge")
	mustWrite(t, huge, make([]byte, maxKeyFileBytes+1))
	if _, err := LoadHMACSecretFile(huge); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("huge file: %v", err)
	}
	// Leading/inner whitespace is part of the secret, not trimmed.
	spaced := filepath.Join(dir, "spaced")
	mustWrite(t, spaced, []byte(" 0123456789abcdef \n"))
	if got, err := LoadHMACSecretFile(spaced); err != nil || string(got) != " 0123456789abcdef " {
		t.Fatalf("spaced: %q %v", got, err)
	}
}

// Claim: no error returned by the verifier, signers, constructor or key
// loaders contains the HMAC secret, a raw token, or any token segment.
func TestC2_02_ErrorsDoNotLeakSecretsOrTokens(t *testing.T) {
	secret := []byte("TOPSECRET-hmac-value-do-not-leak-0001")
	shortSecret := []byte("LEAKME-short15!")
	v := mustVerifier(t, VerifierConfig{HMACSecret: secret})
	good, _ := SignHS256(baseIdentity(), secret, "")
	parts := strings.Split(good, ".")
	expired := baseIdentity()
	expired.ExpiresAt = testNow.Unix() - 3600
	expired.IssuedAt = expired.ExpiresAt - 60
	expTok, _ := SignHS256(expired, secret, "")
	otherTok, _ := SignHS256(baseIdentity(), []byte("TOPSECRET-other-secret-value-0002"), "")
	evilIss := baseIdentity()
	evilIss.Issuer = "LEAKISSUER"
	evilTok, _ := SignHS256(evilIss, secret, "")
	futureIat := baseIdentity()
	futureIat.IssuedAt = testNow.Unix() + 3600
	futureIat.ExpiresAt = futureIat.IssuedAt + 60
	futureTok, _ := SignHS256(futureIat, secret, "")
	payload := payloadJSON(t, baseIdentity())

	tokens := []string{
		good + "x", good[:len(good)-2], expTok, otherTok, evilTok, futureTok,
		"TOKENSECRET." + parts[1] + "." + parts[2],
		"", good + "." + good, strings.Repeat("A", MaxTokenBytes+1),
		rawHS256(`{"alg":"none","typ":"pantheon+jwt"}`, payload, secret),
		rawHS256(`{"alg":"HS256","typ":"JWT"}`, payload, secret),
		rawHS256(`{"alg":"HS256","typ":"pantheon+jwt","kid":"LEAK/KID"}`, payload, secret),
		rawEdDSA(`{"alg":"EdDSA","typ":"pantheon+jwt","kid":"leakkid"}`, payload, ed25519.NewKeyFromSeed(make([]byte, 32))),
		parts[0] + "." + enc(`{"sub":"LEAKSUB"}`) + "." + parts[2],
		rawHS256(hsHeader, `{"LEAKKEY":1}`, secret),
		rawHS256(hsHeader, strings.Replace(payloadJSON(t, baseIdentity()), "build-runner-agent", "LEAK SUB", 1), secret),
	}
	var errs []error
	for _, tok := range tokens {
		_, err := v.Verify(context.Background(), tok)
		if err == nil {
			t.Fatalf("token unexpectedly verified")
		}
		errs = append(errs, err)
	}
	_, err := NewMultiKeyJWSVerifier(VerifierConfig{HMACSecret: shortSecret})
	errs = append(errs, err)
	_, err = SignHS256(baseIdentity(), shortSecret, "")
	errs = append(errs, err)
	dir := t.TempDir()
	p := filepath.Join(dir, "s")
	mustWrite(t, p, shortSecret)
	_, err = LoadHMACSecretFile(p)
	errs = append(errs, err)

	forbidden := []string{string(secret), string(shortSecret), "TOPSECRET", "LEAKME", "TOKENSECRET", "LEAKSUB", "LEAKKEY", "LEAK SUB", "LEAKISSUER", "LEAK/KID", "leakkid", good, parts[0], parts[1], parts[2]}
	for _, tok := range tokens {
		forbidden = append(forbidden, tok)
	}
	for _, e := range errs {
		if e == nil {
			t.Fatal("expected an error")
		}
		msg := e.Error()
		for _, f := range forbidden {
			if f != "" && strings.Contains(msg, f) {
				t.Fatalf("error %q leaks forbidden material", msg)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// C2-04 / C2-05 / C2-06: RBAC
// ---------------------------------------------------------------------------

// Claim: scope validation accepts global, exact-tag and prefix scopes
// (including a trailing separator) and rejects everything else.
func TestC2_04_ValidateScopeAndSubjectPattern(t *testing.T) {
	for _, s := range []string{"*", "tag:lab-host.usb-reader-a", "prefix:build-host.", "prefix:build-host", "prefix:a"} {
		if !ValidateScope(s) {
			t.Errorf("ValidateScope(%q) = false", s)
		}
	}
	for _, s := range []string{"", "**", "tag:", "tag:Work", "tag:a..b", "tag:a.", "prefix:", "prefix:.x", "prefix:A", "prefix:" + strings.Repeat("a", 129), "global", "tag:*"} {
		if ValidateScope(s) {
			t.Errorf("ValidateScope(%q) = true", s)
		}
	}
	for _, s := range []string{"sysadmin-lead", "role:ap-role-sysadmin", "pantheon:human:alice"} {
		if !ValidateSubjectPattern(s) {
			t.Errorf("ValidateSubjectPattern(%q) = false", s)
		}
	}
	for _, s := range []string{"", "role:", "role:Bad", "role:a:b", "Sysadmin"} {
		if ValidateSubjectPattern(s) {
			t.Errorf("ValidateSubjectPattern(%q) = true", s)
		}
	}
	for _, r := range []Role{"", "Admin", "root", "owner"} {
		if ValidateRole(r) {
			t.Errorf("ValidateRole(%q) = true", r)
		}
	}
}

// Claim: prefix scopes match only on separator boundaries; in particular
// "prefix:build-host" never matches "build-host2.go-test", global ops (empty
// tag) match only "*", and malformed tags never match.
func TestC2_04_ScopeMatches(t *testing.T) {
	cases := []struct {
		scope, tag string
		want       bool
	}{
		{"*", "", true},
		{"*", "anything.at-all", true},
		{"*", "Bad Tag", false},
		{"tag:lab-host.usb-reader-a", "lab-host.usb-reader-a", true},
		{"tag:lab-host.usb-reader-a", "lab-host.usb-reader-a0", false},
		{"tag:lab-host.usb-reader-a", "lab-host", false},
		{"tag:lab-host.usb-reader-a", "", false},
		{"prefix:build-host", "build-host", true},
		{"prefix:build-host", "build-host.go-test", true},
		{"prefix:build-host", "build-host-01", true},
		{"prefix:build-host", "build-host_vm", true},
		{"prefix:build-host", "build-host2.go-test", false},
		{"prefix:build-host", "build-host2", false},
		{"prefix:build-host", "build-hos", false},
		{"prefix:build-host", "", false},
		{"prefix:build-host.", "build-host.go-test", true},
		{"prefix:build-host.", "build-host.a.b", true},
		{"prefix:build-host.", "build-host", false},
		{"prefix:build-host.", "build-host2.foo", false},
		{"prefix:build-host.", "build-host-01", false},
		{"prefix:build-host.", "", false},
		{"prefix:build-host.", "build-host..x", false}, // malformed tag
		{"bogus", "build-host", false},
		{"tag:", "", false},
	}
	for _, c := range cases {
		if got := ScopeMatches(c.scope, c.tag); got != c.want {
			t.Errorf("ScopeMatches(%q, %q) = %v, want %v", c.scope, c.tag, got, c.want)
		}
	}
}

// Principals used by the RBAC matrix.
var (
	idSysadmin  = PantheonIdentity{Subject: "sysadmin-lead", Kind: KindAgent}
	idRoleAdmin = PantheonIdentity{Subject: "pantheon:agent:ops-bot", Kind: KindAgent, RoleProfile: "ap-role-sysadmin"}
	idCodex     = PantheonIdentity{Subject: "build-runner-agent", Kind: KindAgent, RoleProfile: "development_go_developer"}
	idAlice     = PantheonIdentity{Subject: "alice", Kind: KindHuman}
	idHardware  = PantheonIdentity{Subject: "hardware-lead", Kind: KindAgent}
	idPulse     = PantheonIdentity{Subject: "haligward-pulse", Kind: KindService}
	idTagAdmin  = PantheonIdentity{Subject: "hardware-admin", Kind: KindAgent}
	idStranger  = PantheonIdentity{Subject: "stranger", Kind: KindAgent}
	idRoleImpos = PantheonIdentity{Subject: "role:ap-role-sysadmin", Kind: KindAgent}
)

func matrixGrants() []Grant {
	return []Grant{
		{Subject: "sysadmin-lead", Role: RoleAdmin, Scope: "*"},
		{Subject: "role:ap-role-sysadmin", Role: RoleAdmin, Scope: "*"},
		{Subject: "build-runner-agent", Role: RoleConsumer, Scope: "prefix:build-host."},
		{Subject: "alice", Role: RoleConsumer, Scope: "prefix:build-host"},
		{Subject: "hardware-lead", Role: RoleConsumer, Scope: "tag:lab-host.usb-reader-a"},
		{Subject: "hardware-lead", Role: RoleWatcher, Scope: "*"},
		{Subject: "haligward-pulse", Role: RoleWatcher, Scope: "*"},
		{Subject: "hardware-admin", Role: RoleAdmin, Scope: "tag:lab-host.usb-reader-a"},
		// Malformed grants must be ignored, never honoured.
		{Subject: "stranger", Role: "root", Scope: "*"},
		{Subject: "stranger", Role: RoleAdmin, Scope: "everything"},
		{Subject: "Stranger", Role: RoleAdmin, Scope: "*"},
	}
}

var allActions = []Action{
	ActionResourceAdd, ActionResourceDisable, ActionResourceEnable, ActionResourceRecover,
	ActionPoolConfigure, ActionLeaseAcquire, ActionLeaseWait, ActionLeaseRenew,
	ActionLeaseCancel, ActionLeaseRelease, ActionLeaseEvict, ActionLeaseStatus,
	ActionServiceStatus, ActionQueueStatus, ActionAuditList, ActionEvictionList,
	ActionRBACGrant, ActionRBACRevoke, ActionRBACList,
}

var mutatingActions = []Action{
	ActionResourceAdd, ActionResourceDisable, ActionResourceEnable, ActionResourceRecover,
	ActionPoolConfigure, ActionLeaseAcquire, ActionLeaseWait, ActionLeaseRenew,
	ActionLeaseCancel, ActionLeaseRelease, ActionLeaseEvict,
	ActionRBACGrant, ActionRBACRevoke, ActionRBACList,
}

var adminOnlyActions = []Action{
	ActionResourceAdd, ActionResourceDisable, ActionResourceEnable, ActionResourceRecover,
	ActionPoolConfigure, ActionLeaseEvict, ActionRBACGrant, ActionRBACRevoke, ActionRBACList,
}

// Claim: highest role wins across overlapping grants, role-profile grants
// apply only to the matching RoleProfile claim, and a subject literally named
// "role:..." cannot impersonate a role-profile grant.
func TestC2_04_EffectiveRole(t *testing.T) {
	g := matrixGrants()
	cases := []struct {
		name string
		id   PantheonIdentity
		tag  string
		want Role
	}{
		{"sysadmin-global", idSysadmin, "", RoleAdmin},
		{"role-profile-admin", idRoleAdmin, "build-host.go-test", RoleAdmin},
		{"hw-consumer-beats-watcher", idHardware, "lab-host.usb-reader-a", RoleConsumer},
		{"hw-watcher-elsewhere", idHardware, "build-host.go-test", RoleWatcher},
		{"codex-in-prefix", idCodex, "build-host.go-test", RoleConsumer},
		{"codex-outside-prefix", idCodex, "build-host2.go-test", ""},
		{"codex-global", idCodex, "", ""},
		{"stranger-malformed-grants", idStranger, "build-host.go-test", ""},
		{"role-subject-impostor", idRoleImpos, "", ""},
		{"tag-admin-other-tag", idTagAdmin, "lab-host.other", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := EffectiveRole(c.id, g, c.tag)
			if got != c.want || ok != (c.want != "") {
				t.Fatalf("EffectiveRole = (%q,%v), want %q", got, ok, c.want)
			}
		})
	}
	// Role-profile grant does not apply when the identity lacks the profile.
	noProfile := idRoleAdmin
	noProfile.RoleProfile = ""
	if r, ok := EffectiveRole(noProfile, g, ""); ok {
		t.Fatalf("profile-less identity got %q", r)
	}
}

// Claim: the full action matrix for admin, consumer and watcher principals
// over global, exact-tag, prefix and role-profile grants matches SPEC-002,
// including consumer ownership isolation and admin override.
func TestC2_05_AuthorizeMatrix(t *testing.T) {
	g := matrixGrants()
	const (
		wm      = "build-host.go-test"
		wm2     = "build-host2.go-test"
		omni    = "lab-host.usb-reader-a"
		noOwner = ""
	)
	type row struct {
		name   string
		id     PantheonIdentity
		action Action
		tag    string
		owner  string
		want   bool
	}
	rows := []row{
		// Global admin (subject and role-profile).
		{"sysadmin rbac.grant", idSysadmin, ActionRBACGrant, "", noOwner, true},
		{"role-admin rbac.revoke", idRoleAdmin, ActionRBACRevoke, "", noOwner, true},
		{"role-admin resource.add", idRoleAdmin, ActionResourceAdd, wm2, noOwner, true},
		{"sysadmin pool.configure", idSysadmin, ActionPoolConfigure, omni, noOwner, true},
		{"sysadmin evict B's lease", idSysadmin, ActionLeaseEvict, wm, "alice", true},
		{"sysadmin release B's lease", idSysadmin, ActionLeaseRelease, wm, "alice", true},
		{"sysadmin cancel B's lease", idSysadmin, ActionLeaseCancel, wm, "alice", true},
		{"sysadmin renew legacy lease", idSysadmin, ActionLeaseRenew, wm, noOwner, true},
		{"sysadmin resource.add needs tag", idSysadmin, ActionResourceAdd, "", noOwner, false},
		{"sysadmin acquire needs tag", idSysadmin, ActionLeaseAcquire, "", noOwner, false},
		{"sysadmin release needs tag", idSysadmin, ActionLeaseRelease, "", "sysadmin-lead", false},

		// Scoped admin: in-scope admin ops, but never rbac.*.
		{"tag-admin evict in scope", idTagAdmin, ActionLeaseEvict, omni, "hardware-lead", true},
		{"tag-admin resource.recover in scope", idTagAdmin, ActionResourceRecover, omni, noOwner, true},
		{"tag-admin resource.add out of scope", idTagAdmin, ActionResourceAdd, wm, noOwner, false},
		{"tag-admin rbac.grant", idTagAdmin, ActionRBACGrant, "", noOwner, false},
		{"tag-admin rbac.grant with tag", idTagAdmin, ActionRBACGrant, omni, noOwner, false},
		{"tag-admin rbac.list", idTagAdmin, ActionRBACList, omni, noOwner, false},
		{"tag-admin audit.list (no global)", idTagAdmin, ActionAuditList, "", noOwner, false},
		{"tag-admin eviction.list scoped", idTagAdmin, ActionEvictionList, omni, noOwner, true},

		// Consumer via "prefix:build-host." (codex) and "prefix:build-host" (alice).
		{"codex acquire build-host.go-test", idCodex, ActionLeaseAcquire, wm, noOwner, true},
		{"codex wait build-host.go-test", idCodex, ActionLeaseWait, wm, noOwner, true},
		{"codex acquire build-host2", idCodex, ActionLeaseAcquire, wm2, noOwner, false},
		{"codex acquire bare build-host (dot prefix)", idCodex, ActionLeaseAcquire, "build-host", noOwner, false},
		{"alice acquire bare build-host", idAlice, ActionLeaseAcquire, "build-host", noOwner, true},
		{"alice acquire build-host-01", idAlice, ActionLeaseAcquire, "build-host-01", noOwner, true},
		{"alice acquire build-host_vm", idAlice, ActionLeaseAcquire, "build-host_vm", noOwner, true},
		{"alice acquire build-host2.go-test", idAlice, ActionLeaseAcquire, wm2, noOwner, false},
		{"hw acquire exact tag", idHardware, ActionLeaseAcquire, omni, noOwner, true},
		{"hw acquire other tag (watcher only)", idHardware, ActionLeaseAcquire, wm, noOwner, false},

		// Ownership isolation.
		{"codex renew own", idCodex, ActionLeaseRenew, wm, "build-runner-agent", true},
		{"codex cancel own", idCodex, ActionLeaseCancel, wm, "build-runner-agent", true},
		{"codex release own", idCodex, ActionLeaseRelease, wm, "build-runner-agent", true},
		{"codex renew alice's", idCodex, ActionLeaseRenew, wm, "alice", false},
		{"codex cancel alice's", idCodex, ActionLeaseCancel, wm, "alice", false},
		{"codex release alice's", idCodex, ActionLeaseRelease, wm, "alice", false},
		{"codex release legacy unattributed", idCodex, ActionLeaseRelease, wm, noOwner, false},
		{"codex release own out of scope", idCodex, ActionLeaseRelease, wm2, "build-runner-agent", false},
		{"codex evict own", idCodex, ActionLeaseEvict, wm, "build-runner-agent", false},
		{"hw release own where only watcher", idHardware, ActionLeaseRelease, wm, "hardware-lead", false},

		// Consumer denied admin operations.
		{"codex resource.add", idCodex, ActionResourceAdd, wm, noOwner, false},
		{"codex resource.disable", idCodex, ActionResourceDisable, wm, noOwner, false},
		{"codex pool.configure", idCodex, ActionPoolConfigure, wm, noOwner, false},
		{"codex rbac.grant", idCodex, ActionRBACGrant, "", noOwner, false},
		{"codex rbac.list", idCodex, ActionRBACList, "", noOwner, false},

		// Reads.
		{"pulse service.status", idPulse, ActionServiceStatus, "", noOwner, true},
		{"pulse audit.list", idPulse, ActionAuditList, "", noOwner, true},
		{"pulse eviction.list", idPulse, ActionEvictionList, "", noOwner, true},
		{"pulse queue.status class", idPulse, ActionQueueStatus, "", noOwner, true},
		{"pulse lease.status tag", idPulse, ActionLeaseStatus, wm2, noOwner, true},
		{"codex queue.status in scope", idCodex, ActionQueueStatus, wm, noOwner, true},
		{"codex lease.status in scope", idCodex, ActionLeaseStatus, wm, noOwner, true},
		{"codex queue.status class (no global)", idCodex, ActionQueueStatus, "", noOwner, false},
		{"codex lease.status out of scope", idCodex, ActionLeaseStatus, wm2, noOwner, false},
		{"codex service.status (no global)", idCodex, ActionServiceStatus, "", noOwner, false},
		{"codex audit.list (no global)", idCodex, ActionAuditList, wm, noOwner, false},
		{"codex eviction.list scoped", idCodex, ActionEvictionList, wm, noOwner, true},
		{"codex eviction.list global", idCodex, ActionEvictionList, "", noOwner, false},
		{"hw service.status (global watcher)", idHardware, ActionServiceStatus, "", noOwner, true},
		{"sysadmin audit.list", idSysadmin, ActionAuditList, "", noOwner, true},

		// Unknown action / malformed identity / impostor.
		{"sysadmin unknown action", idSysadmin, Action("lease.steal"), wm, noOwner, false},
		{"sysadmin empty action", idSysadmin, Action(""), wm, noOwner, false},
		{"empty subject", PantheonIdentity{RoleProfile: "ap-role-sysadmin"}, ActionServiceStatus, "", noOwner, false},
		{"role-subject impostor", idRoleImpos, ActionRBACGrant, "", noOwner, false},
		{"stranger malformed grants", idStranger, ActionServiceStatus, "", noOwner, false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if got := Authorize(r.id, g, r.action, r.tag, r.owner); got != r.want {
				t.Fatalf("Authorize(%s, %s, %q, owner=%q) = %v, want %v", r.id.Subject, r.action, r.tag, r.owner, got, r.want)
			}
		})
	}
}

// Claim: a global watcher is denied every mutating action on every target
// (including its own lease), while all read actions are allowed.
func TestC2_05_WatcherDeniedAllMutations(t *testing.T) {
	g := matrixGrants()
	for _, a := range mutatingActions {
		for _, tag := range []string{"", "build-host.go-test", "lab-host.usb-reader-a"} {
			if Authorize(idPulse, g, a, tag, idPulse.Subject) {
				t.Errorf("watcher allowed %s on %q", a, tag)
			}
		}
	}
	for _, a := range []Action{ActionServiceStatus, ActionAuditList, ActionEvictionList, ActionQueueStatus, ActionLeaseStatus} {
		if !Authorize(idPulse, g, a, "", "") {
			t.Errorf("watcher denied read %s", a)
		}
	}
}

// Claim: consumers are denied every admin-only action in and out of scope,
// while a global admin is allowed each of them on a tag (positive control).
func TestC2_05_ConsumerDeniedAdminOps(t *testing.T) {
	g := matrixGrants()
	for _, a := range adminOnlyActions {
		for _, id := range []PantheonIdentity{idCodex, idAlice, idHardware} {
			for _, tag := range []string{"", "build-host.go-test", "lab-host.usb-reader-a"} {
				if Authorize(id, g, a, tag, id.Subject) {
					t.Errorf("consumer %s allowed %s on %q", id.Subject, a, tag)
				}
			}
		}
		tag := "build-host.go-test"
		if a == ActionRBACGrant || a == ActionRBACRevoke || a == ActionRBACList {
			tag = ""
		}
		if !Authorize(idSysadmin, g, a, tag, "") {
			t.Errorf("admin denied %s", a)
		}
	}
}

// Claim: with no grants (nil or empty) every action is denied for every
// principal, including would-be admins.
func TestC2_06_ZeroGrantDefaultDeny(t *testing.T) {
	for _, grants := range [][]Grant{nil, {}} {
		for _, id := range []PantheonIdentity{idSysadmin, idRoleAdmin, idCodex, idPulse} {
			for _, a := range allActions {
				for _, tag := range []string{"", "build-host.go-test"} {
					if Authorize(id, grants, a, tag, id.Subject) {
						t.Errorf("%s allowed %s on %q without grants", id.Subject, a, tag)
					}
				}
			}
		}
	}
}

// Claim: rbac.* requires a global "*" admin grant: admin grants on an exact
// tag or prefix never authorize rbac.grant/revoke/list, regardless of the
// target passed in.
func TestC2_06_RBACRequiresGlobalAdmin(t *testing.T) {
	scoped := []Grant{
		{Subject: "hardware-admin", Role: RoleAdmin, Scope: "tag:foo"},
		{Subject: "hardware-admin", Role: RoleAdmin, Scope: "prefix:build-host"},
	}
	for _, a := range []Action{ActionRBACGrant, ActionRBACRevoke, ActionRBACList} {
		for _, tag := range []string{"", "foo", "build-host"} {
			if Authorize(idTagAdmin, scoped, a, tag, "") {
				t.Errorf("scoped admin allowed %s on %q", a, tag)
			}
		}
	}
	// Positive control: same subject with a "*" admin grant is allowed.
	global := append(scoped, Grant{Subject: "hardware-admin", Role: RoleAdmin, Scope: "*"})
	if !Authorize(idTagAdmin, global, ActionRBACGrant, "", "") {
		t.Fatal("global admin denied rbac.grant")
	}
	// A global non-admin role is not enough either.
	watcherGlobal := append(scoped, Grant{Subject: "hardware-admin", Role: RoleWatcher, Scope: "*"})
	if Authorize(idTagAdmin, watcherGlobal, ActionRBACList, "", "") {
		t.Fatal("global watcher + scoped admin allowed rbac.list")
	}
}

// Claim: grants survive a JSON round-trip with the documented field names.
func TestC2_06_GrantJSONShape(t *testing.T) {
	g := Grant{Subject: "role:ap-role-sysadmin", Role: RoleAdmin, Scope: "*", GrantedBy: "sysadmin-lead", CreatedAt: "2026-11-30T00:00:00Z"}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"subject":"role:ap-role-sysadmin","role":"admin","scope":"*","granted_by":"sysadmin-lead","created_at":"2026-11-30T00:00:00Z"}`
	if string(b) != want {
		t.Fatalf("got %s", b)
	}
}
