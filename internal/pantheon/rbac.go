package pantheon

import (
	"regexp"
	"strings"
)

// Role is an RBAC role. Roles are totally ordered:
// RoleAdmin > RoleConsumer > RoleWatcher.
type Role string

// Supported roles.
const (
	RoleAdmin    Role = "admin"
	RoleConsumer Role = "consumer"
	RoleWatcher  Role = "watcher"
)

// Grant binds a subject (or "role:<profile>" pattern) to a role within a
// scope ("*", "tag:<tag>" or "prefix:<prefix>").
type Grant struct {
	Subject   string `json:"subject"`
	Role      Role   `json:"role"`
	Scope     string `json:"scope"`
	GrantedBy string `json:"granted_by"`
	CreatedAt string `json:"created_at"`
}

// Action is a Haligward Lease operation subject to authorization.
type Action string

// Authorized actions.
const (
	ActionResourceAdd     Action = "resource.add"
	ActionResourceDisable Action = "resource.disable"
	ActionResourceEnable  Action = "resource.enable"
	ActionResourceRecover Action = "resource.recover"
	ActionPoolConfigure   Action = "pool.configure"
	ActionLeaseAcquire    Action = "lease.acquire"
	ActionLeaseWait       Action = "lease.wait"
	ActionLeaseRenew      Action = "lease.renew"
	ActionLeaseCancel     Action = "lease.cancel"
	ActionLeaseRelease    Action = "lease.release"
	ActionLeaseEvict      Action = "lease.evict"
	ActionLeaseStatus     Action = "lease.status"
	ActionServiceStatus   Action = "service.status"
	ActionQueueStatus     Action = "queue.status"
	ActionAuditList       Action = "audit.list"
	ActionEvictionList    Action = "eviction.list"
	ActionRBACGrant       Action = "rbac.grant"
	ActionRBACRevoke      Action = "rbac.revoke"
	ActionRBACList        Action = "rbac.list"
)

const (
	// ScopeGlobal matches every target, including global (tag-less) ones.
	ScopeGlobal = "*"
	// ScopeTagPrefix introduces an exact-tag scope.
	ScopeTagPrefix = "tag:"
	// ScopePrefixPrefix introduces a tag-prefix scope.
	ScopePrefixPrefix = "prefix:"
	// SubjectRolePrefix introduces a role-profile subject pattern.
	SubjectRolePrefix = "role:"

	maxTagBytes = 128
)

var (
	tagPattern         = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
	scopePrefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
)

// ValidateRole reports whether r is a supported role.
func ValidateRole(r Role) bool {
	switch r {
	case RoleAdmin, RoleConsumer, RoleWatcher:
		return true
	default:
		return false
	}
}

func roleRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleConsumer:
		return 2
	case RoleWatcher:
		return 1
	default:
		return 0
	}
}

// ValidateSubjectPattern reports whether s is a valid subject or a
// "role:<profile>" pattern with a non-empty valid role profile.
func ValidateSubjectPattern(s string) bool {
	if rp, ok := strings.CutPrefix(s, SubjectRolePrefix); ok {
		return rp != "" && ValidateRoleProfile(rp)
	}
	return ValidateSubject(s)
}

func validateTag(tag string) bool {
	return len(tag) > 0 && len(tag) <= maxTagBytes && tagPattern.MatchString(tag)
}

// ValidateScope reports whether scope is "*", "tag:<tag>" or
// "prefix:<prefix>". A prefix may end with a separator ("prefix:build-host.").
func ValidateScope(scope string) bool {
	if scope == ScopeGlobal {
		return true
	}
	if tag, ok := strings.CutPrefix(scope, ScopeTagPrefix); ok {
		return validateTag(tag)
	}
	if p, ok := strings.CutPrefix(scope, ScopePrefixPrefix); ok {
		return len(p) > 0 && len(p) <= 128 && scopePrefixPattern.MatchString(p)
	}
	return false
}

func isTagSeparator(c byte) bool { return c == '.' || c == '-' || c == '_' }

// ScopeMatches reports whether scope covers targetTag. The empty targetTag
// denotes a global operation and is covered only by "*". A prefix scope
// matches on separator boundaries only: "prefix:build-host" covers "build-host",
// "build-host.go-test", "build-host-01" and "build-host_vm" but not
// "build-host2.go-test". Invalid scopes and malformed tags never match.
func ScopeMatches(scope, targetTag string) bool {
	if !ValidateScope(scope) {
		return false
	}
	if scope == ScopeGlobal {
		return targetTag == "" || validateTag(targetTag)
	}
	if !validateTag(targetTag) {
		return false
	}
	if tag, ok := strings.CutPrefix(scope, ScopeTagPrefix); ok {
		return targetTag == tag
	}
	p := strings.TrimPrefix(scope, ScopePrefixPrefix)
	if isTagSeparator(p[len(p)-1]) {
		return strings.HasPrefix(targetTag, p)
	}
	if targetTag == p {
		return true
	}
	return len(targetTag) > len(p) && strings.HasPrefix(targetTag, p) &&
		isTagSeparator(targetTag[len(p)])
}

// SubjectMatches reports whether grantSubject designates id, either by exact
// subject or by "role:<profile>" matching id.RoleProfile.
func SubjectMatches(grantSubject string, id PantheonIdentity) bool {
	if !ValidateSubjectPattern(grantSubject) {
		return false
	}
	if rp, ok := strings.CutPrefix(grantSubject, SubjectRolePrefix); ok {
		return id.RoleProfile != "" && ValidateRoleProfile(id.RoleProfile) && rp == id.RoleProfile
	}
	return ValidateSubject(id.Subject) && grantSubject == id.Subject
}

// EffectiveRole returns the highest role granted to id whose scope covers
// targetTag. Malformed grants are ignored (fail closed).
func EffectiveRole(id PantheonIdentity, grants []Grant, targetTag string) (Role, bool) {
	if !ValidateSubject(id.Subject) {
		return "", false
	}
	best := Role("")
	for _, g := range grants {
		if !ValidateRole(g.Role) || !SubjectMatches(g.Subject, id) || !ScopeMatches(g.Scope, targetTag) {
			continue
		}
		if roleRank(g.Role) > roleRank(best) {
			best = g.Role
		}
	}
	return best, best != ""
}

// Authorize decides whether id may perform action on targetTag. ownerSub is
// the subject owning the affected lease ("" when unknown or unattributed).
// The decision is default-deny.
func Authorize(id PantheonIdentity, grants []Grant, action Action, targetTag string, ownerSub string) bool {
	if !ValidateSubject(id.Subject) {
		return false
	}
	scoped := func() Role {
		if targetTag == "" {
			return ""
		}
		r, _ := EffectiveRole(id, grants, targetTag)
		return r
	}
	global := func() Role {
		r, _ := EffectiveRole(id, grants, "")
		return r
	}
	switch action {
	case ActionRBACGrant, ActionRBACRevoke, ActionRBACList:
		return global() == RoleAdmin

	case ActionResourceAdd, ActionResourceDisable, ActionResourceEnable,
		ActionResourceRecover, ActionPoolConfigure, ActionLeaseEvict:
		return scoped() == RoleAdmin

	case ActionLeaseAcquire, ActionLeaseWait:
		r := scoped()
		return r == RoleAdmin || r == RoleConsumer

	case ActionLeaseRenew, ActionLeaseCancel, ActionLeaseRelease:
		switch scoped() {
		case RoleAdmin:
			return true
		case RoleConsumer:
			return ownerSub != "" && id.Subject == ownerSub
		default:
			return false
		}

	case ActionServiceStatus, ActionAuditList:
		return global() != ""

	case ActionEvictionList:
		if global() != "" {
			return true
		}
		return scoped() != ""

	case ActionQueueStatus, ActionLeaseStatus:
		if targetTag == "" {
			return global() != ""
		}
		return scoped() != ""

	default:
		return false
	}
}
