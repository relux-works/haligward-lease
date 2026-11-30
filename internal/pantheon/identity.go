// Package pantheon implements the Pantheon Identity Envelope (a compact JWS
// carrying a PantheonIdentity, signed with EdDSA or HS256) and the three-role
// RBAC policy engine (admin, consumer, watcher) used by Haligward Lease.
//
// The package depends only on the Go standard library and fails closed: any
// malformed, ambiguous or unverifiable input is rejected.
package pantheon

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

const (
	// DefaultIssuer is the issuer used when a signer or verifier is not told
	// otherwise.
	DefaultIssuer = "haligward-pantheon"
	// LegacyArchonIssuer remains accepted by default verifiers during migration.
	LegacyArchonIssuer = "archon-pantheon"
	// TokenType is the mandatory JWS header "typ" value.
	TokenType = "pantheon+jwt"
	// MaxClockSkew is the tolerated clock difference for "exp" and "iat".
	MaxClockSkew = 30 * time.Second
)

var (
	// ErrUnauthenticated reports that a token or identity was rejected.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrInvalidKey reports unusable key material or verifier configuration.
	ErrInvalidKey = errors.New("invalid_key")
)

// PrincipalKind classifies the principal behind an identity.
type PrincipalKind string

// Supported principal kinds.
const (
	KindAgent   PrincipalKind = "agent"
	KindHuman   PrincipalKind = "human"
	KindService PrincipalKind = "service"
)

// PantheonIdentity is the claim set carried by a Pantheon identity token.
type PantheonIdentity struct {
	Issuer      string        `json:"iss"`
	Subject     string        `json:"sub"`
	Kind        PrincipalKind `json:"kind"`
	RoleProfile string        `json:"role_profile,omitempty"`
	Execution   string        `json:"execution,omitempty"`
	Supervisor  string        `json:"supervisor,omitempty"`
	Host        string        `json:"host,omitempty"`
	IssuedAt    int64         `json:"iat"`
	ExpiresAt   int64         `json:"exp"`
	TokenID     string        `json:"jti,omitempty"`
}

var (
	subjectPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,127}$`)
	shortIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	tokenIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// ValidateSubject reports whether sub is a well-formed principal subject:
// 1..128 bytes of lowercase ASCII letters, digits and "._:/-", starting with a
// letter or digit. Path traversal segments ("..") are rejected.
func ValidateSubject(sub string) bool {
	if len(sub) == 0 || len(sub) > 128 || !subjectPattern.MatchString(sub) {
		return false
	}
	return !containsDotDotSegment(sub)
}

// containsDotDotSegment reports whether s contains ".." as a "/"-separated
// path segment, which would let a subject masquerade as a relative path.
func containsDotDotSegment(s string) bool {
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '/' {
			if s[start:i] == ".." {
				return true
			}
			start = i + 1
		}
	}
	return false
}

// ValidateKind reports whether k is one of the supported principal kinds.
func ValidateKind(k PrincipalKind) bool {
	switch k {
	case KindAgent, KindHuman, KindService:
		return true
	default:
		return false
	}
}

func validateShortID(s string) bool {
	if s == "" {
		return true
	}
	return len(s) <= 64 && shortIDPattern.MatchString(s)
}

// ValidateRoleProfile reports whether rp is empty or a well-formed role
// profile name such as "ap-role-sysadmin".
func ValidateRoleProfile(rp string) bool { return validateShortID(rp) }

// ValidateExecutionID reports whether exec is empty or a well-formed
// execution identifier.
func ValidateExecutionID(exec string) bool { return validateShortID(exec) }

// ValidateHost reports whether host is empty or a well-formed host label.
func ValidateHost(host string) bool { return validateShortID(host) }

// ValidateIssuer reports whether iss is 1..128 bytes of printable ASCII
// without whitespace.
func ValidateIssuer(iss string) bool {
	if len(iss) == 0 || len(iss) > 128 {
		return false
	}
	for i := 0; i < len(iss); i++ {
		if iss[i] < 0x21 || iss[i] > 0x7e {
			return false
		}
	}
	return true
}

// validateSupervisor reports whether sup is empty or a well-formed subject.
func validateSupervisor(sup string) bool {
	return sup == "" || ValidateSubject(sup)
}

// validateTokenID reports whether jti is empty or 1..128 bytes of
// [A-Za-z0-9._:-] starting with a letter or digit.
func validateTokenID(jti string) bool {
	return jti == "" || (len(jti) <= 128 && tokenIDPattern.MatchString(jti))
}

func claimError(field string) error {
	return fmt.Errorf("%w: invalid claim %s", ErrUnauthenticated, field)
}

// validateStatic validates every claim that does not depend on the clock.
func (id PantheonIdentity) validateStatic() error {
	switch {
	case !ValidateIssuer(id.Issuer):
		return claimError("iss")
	case !ValidateSubject(id.Subject):
		return claimError("sub")
	case !ValidateKind(id.Kind):
		return claimError("kind")
	case !ValidateRoleProfile(id.RoleProfile):
		return claimError("role_profile")
	case !ValidateExecutionID(id.Execution):
		return claimError("execution")
	case !validateSupervisor(id.Supervisor):
		return claimError("supervisor")
	case !ValidateHost(id.Host):
		return claimError("host")
	case !validateTokenID(id.TokenID):
		return claimError("jti")
	case id.IssuedAt <= 0:
		return claimError("iat")
	case id.ExpiresAt <= id.IssuedAt:
		return claimError("exp")
	}
	return nil
}

// ValidateClaims validates every claim and the token lifetime against now,
// tolerating MaxClockSkew in both directions. Failures wrap
// ErrUnauthenticated and never include claim values.
func (id PantheonIdentity) ValidateClaims(now time.Time) error {
	if err := id.validateStatic(); err != nil {
		return err
	}
	skew := int64(MaxClockSkew / time.Second)
	nowUnix := now.Unix()
	// Written as subtractions from nowUnix so attacker-chosen exp/iat values
	// near the int64 limits cannot overflow the comparison.
	if id.ExpiresAt < nowUnix-skew {
		return fmt.Errorf("%w: token expired", ErrUnauthenticated)
	}
	if id.IssuedAt > nowUnix+skew {
		return fmt.Errorf("%w: token issued in the future", ErrUnauthenticated)
	}
	return nil
}
