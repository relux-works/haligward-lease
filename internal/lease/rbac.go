package lease

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/relux-works/haligward-lease/internal/authstub"
	"github.com/relux-works/haligward-lease/internal/sqlite"
	"github.com/relux-works/seallink-sso/pkg/rbacadmin"
)

// EnsureBootstrapAdmins idempotently seeds global admin grants for the named
// Identity subjects (e.g. "sysadmin-lead" or "role:ap-role-sysadmin").
func (s *Store) EnsureBootstrapAdmins(subjects []string) error {
	cleaned := make([]string, 0, len(subjects))
	for _, raw := range subjects {
		for _, part := range strings.Split(raw, ",") {
			sub := strings.TrimSpace(part)
			if sub == "" {
				continue
			}
			if !authstub.ValidateSubjectPattern(sub) {
				return errInvalidRequest
			}
			cleaned = append(cleaned, sub)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	return s.withClockTransaction(func(tx *sqlite.Tx, sample Sample) error {
		at := timestamp(sample.Wall)
		for _, sub := range cleaned {
			if _, err := tx.Exec(
				`INSERT OR IGNORE INTO rbac_grants(subject,role,scope,granted_by,created_at) VALUES(?,?,?,?,?)`,
				sub, string(authstub.RoleAdmin), authstub.ScopeGlobal, "bootstrap", at,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func loadAllRBACGrants(tx *sqlite.Tx) ([]authstub.Grant, error) {
	rows, err := tx.Query(`SELECT subject,role,scope,granted_by,created_at FROM rbac_grants ORDER BY subject COLLATE BINARY,scope COLLATE BINARY,role COLLATE BINARY`)
	if err != nil {
		return nil, err
	}
	grants := make([]authstub.Grant, 0, len(rows))
	for _, row := range rows {
		grants = append(grants, authstub.Grant{
			Subject:   rowString(row, "subject"),
			Role:      authstub.Role(rowString(row, "role")),
			Scope:     rowString(row, "scope"),
			GrantedBy: rowString(row, "granted_by"),
			CreatedAt: rowString(row, "created_at"),
		})
	}
	return grants, nil
}

func (s *Store) GrantRBAC(subject, role, scope, grantedBy string) (string, map[string]any, string) {
	if !authstub.ValidateSubjectPattern(subject) || !authstub.ValidateRole(authstub.Role(role)) || !authstub.ValidateScope(scope) {
		return "error", emptyData(), "invalid_request"
	}
	if !ValidRequesterID(grantedBy) {
		return "error", emptyData(), "invalid_requester_id"
	}
	var grant authstub.Grant
	err := s.withClockTransaction(func(tx *sqlite.Tx, sample Sample) error {
		existing, err := tx.Query(`SELECT subject,role,scope,granted_by,created_at FROM rbac_grants WHERE subject=? AND role=? AND scope=?`, subject, role, scope)
		if err != nil {
			return err
		}
		if len(existing) == 1 {
			grant = authstub.Grant{
				Subject:   rowString(existing[0], "subject"),
				Role:      authstub.Role(rowString(existing[0], "role")),
				Scope:     rowString(existing[0], "scope"),
				GrantedBy: rowString(existing[0], "granted_by"),
				CreatedAt: rowString(existing[0], "created_at"),
			}
			return nil
		}
		at := timestamp(sample.Wall)
		if _, err := tx.Exec(
			`INSERT INTO rbac_grants(subject,role,scope,granted_by,created_at) VALUES(?,?,?,?,?)`,
			subject, role, scope, grantedBy, at,
		); err != nil {
			return err
		}
		if err := insertAuditForCaller(tx, sample, "rbac.grant", grantedBy, &subject, "ok", nil, stringPtr(role)); err != nil {
			return err
		}
		grant = authstub.Grant{
			Subject:   subject,
			Role:      authstub.Role(role),
			Scope:     scope,
			GrantedBy: grantedBy,
			CreatedAt: at,
		}
		return nil
	})
	if err != nil {
		return "error", emptyData(), storageCode(err)
	}
	return "granted", map[string]any{"grant": grant}, ""
}

func (s *Store) RevokeRBAC(subject, role, scope, revokedBy string) (string, map[string]any, string) {
	if !authstub.ValidateSubjectPattern(subject) || !authstub.ValidateRole(authstub.Role(role)) || !authstub.ValidateScope(scope) {
		return "error", emptyData(), "invalid_request"
	}
	if !ValidRequesterID(revokedBy) {
		return "error", emptyData(), "invalid_requester_id"
	}
	var state, code string
	var data map[string]any
	err := s.withClockTransaction(func(tx *sqlite.Tx, sample Sample) error {
		existing, err := tx.Query(`SELECT subject FROM rbac_grants WHERE subject=? AND role=? AND scope=?`, subject, role, scope)
		if err != nil {
			return err
		}
		if len(existing) == 0 {
			state = "revoked"
			data = map[string]any{"subject": subject, "role": role, "scope": scope, "revoked": false}
			return nil
		}
		// Self-lockout protection (AL-RBAC-004): never remove the final global admin grant.
		if role == string(authstub.RoleAdmin) && scope == authstub.ScopeGlobal {
			countRows, err := tx.Query(`SELECT COUNT(*) AS n FROM rbac_grants WHERE role='admin' AND scope='*'`)
			if err != nil || len(countRows) != 1 {
				return sqlite.ErrStorage
			}
			if rowInt(countRows[0], "n") <= 1 {
				state, code, data = "error", "invalid_transition", emptyData()
				return nil
			}
		}
		if _, err := tx.Exec(`DELETE FROM rbac_grants WHERE subject=? AND role=? AND scope=?`, subject, role, scope); err != nil {
			return err
		}
		if err := insertAuditForCaller(tx, sample, "rbac.revoke", revokedBy, &subject, "ok", stringPtr(role), nil); err != nil {
			return err
		}
		state = "revoked"
		data = map[string]any{"subject": subject, "role": role, "scope": scope, "revoked": true}
		return nil
	})
	if err != nil {
		return "error", emptyData(), storageCode(err)
	}
	return state, data, code
}

func (s *Store) RBACList(subject, scope string) (map[string]any, string) {
	if subject != "" && !authstub.ValidateSubjectPattern(subject) {
		return emptyData(), "invalid_request"
	}
	if scope != "" && !authstub.ValidateScope(scope) {
		return emptyData(), "invalid_request"
	}
	var grants []authstub.Grant
	err := s.db.View(func(tx *sqlite.Tx) error {
		query := `SELECT subject,role,scope,granted_by,created_at FROM rbac_grants`
		var clauses []string
		var args []any
		if subject != "" {
			clauses = append(clauses, "subject=?")
			args = append(args, subject)
		}
		if scope != "" {
			clauses = append(clauses, "scope=?")
			args = append(args, scope)
		}
		if len(clauses) > 0 {
			query += " WHERE " + strings.Join(clauses, " AND ")
		}
		query += " ORDER BY subject COLLATE BINARY,scope COLLATE BINARY,role COLLATE BINARY"
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		grants = make([]authstub.Grant, 0, len(rows))
		for _, row := range rows {
			grants = append(grants, authstub.Grant{
				Subject:   rowString(row, "subject"),
				Role:      authstub.Role(rowString(row, "role")),
				Scope:     rowString(row, "scope"),
				GrantedBy: rowString(row, "granted_by"),
				CreatedAt: rowString(row, "created_at"),
			})
		}
		return nil
	})
	if err != nil {
		return emptyData(), storageCode(err)
	}
	return map[string]any{"grants": grants}, ""
}

// resolveAuthorizationTarget inspects the requested operation and persisted
// metadata to determine the target pool tag and owning subject (if any).
// found indicates whether a looked-up target object exists in SQLite.
func (s *Store) resolveAuthorizationTarget(op, requestID string, data map[string]json.RawMessage) (targetTag, ownerSub string, found bool, err error) {
	switch op {
	case "lease.acquire", "resource.add", "pool.configure":
		tag, ok := jsonStringValue(data["tag"])
		if !ok || !tagIDPattern.MatchString(tag) {
			return "", "", false, nil
		}
		return tag, "", true, nil
	case "queue.status":
		if raw, ok := data["tag"]; ok {
			tag, valid := jsonStringValue(raw)
			if valid && tagIDPattern.MatchString(tag) {
				return tag, "", true, nil
			}
		}
		return "", "", true, nil
	case "service.status", "audit.list", "rbac.grant", "rbac.revoke", "rbac.list":
		return "", "", true, nil
	}

	err = s.db.View(func(tx *sqlite.Tx) error {
		switch op {
		case "resource.disable", "resource.enable", "resource.recover":
			id, ok := jsonStringValue(data["resource_id"])
			if !ok || !tagIDPattern.MatchString(id) {
				return nil
			}
			rows, qErr := tx.Query(`SELECT tag FROM resources WHERE id=?`, id)
			if qErr != nil {
				return qErr
			}
			if len(rows) == 1 {
				targetTag = rowString(rows[0], "tag")
				found = true
			}
		case "lease.wait", "lease.cancel":
			if !requestIDPattern.MatchString(requestID) {
				return nil
			}
			rows, qErr := tx.Query(`SELECT tag,requester_id FROM requests WHERE request_id=?`, requestID)
			if qErr != nil {
				return qErr
			}
			if len(rows) == 1 {
				targetTag = rowString(rows[0], "tag")
				ownerSub = stringValue(nullableString(rows[0], "requester_id"))
				found = true
			}
		case "lease.renew", "lease.release", "lease.evict":
			id, ok := jsonStringValue(data["lease_id"])
			if !ok || !leaseIDPattern.MatchString(id) {
				return nil
			}
			rows, qErr := tx.Query(`SELECT r.tag,l.holder_id FROM leases l JOIN resources r ON r.id=l.resource_id WHERE l.id=?`, id)
			if qErr != nil {
				return qErr
			}
			if len(rows) == 1 {
				targetTag = rowString(rows[0], "tag")
				ownerSub = stringValue(nullableString(rows[0], "holder_id"))
				found = true
			}
		case "eviction.list":
			raw, hasLease := data["lease_id"]
			if !hasLease {
				found = true
				return nil
			}
			id, ok := jsonStringValue(raw)
			if !ok || !leaseIDPattern.MatchString(id) {
				return nil
			}
			rows, qErr := tx.Query(`SELECT r.tag FROM leases l JOIN resources r ON r.id=l.resource_id WHERE l.id=?`, id)
			if qErr != nil {
				return qErr
			}
			if len(rows) == 1 {
				targetTag = rowString(rows[0], "tag")
				found = true
			}
		case "lease.status":
			if raw, hasReq := data["request_id"]; hasReq {
				id, ok := jsonStringValue(raw)
				if !ok || !requestIDPattern.MatchString(id) {
					return nil
				}
				rows, qErr := tx.Query(`SELECT tag,requester_id FROM requests WHERE request_id=?`, id)
				if qErr != nil {
					return qErr
				}
				if len(rows) == 1 {
					targetTag = rowString(rows[0], "tag")
					ownerSub = stringValue(nullableString(rows[0], "requester_id"))
					found = true
				}
				return nil
			}
			if raw, hasLease := data["lease_id"]; hasLease {
				id, ok := jsonStringValue(raw)
				if !ok || !leaseIDPattern.MatchString(id) {
					return nil
				}
				rows, qErr := tx.Query(`SELECT r.tag,l.holder_id FROM leases l JOIN resources r ON r.id=l.resource_id WHERE l.id=?`, id)
				if qErr != nil {
					return qErr
				}
				if len(rows) == 1 {
					targetTag = rowString(rows[0], "tag")
					ownerSub = stringValue(nullableString(rows[0], "holder_id"))
					found = true
				}
			}
		}
		return nil
	})
	return targetTag, ownerSub, found, err
}

func (s *Server) authenticateToken(ctx context.Context, rawToken string) (authstub.Identity, error) {
	if s.config.IdentityVerifier == nil || rawToken == "" {
		return authstub.Identity{}, authstub.ErrUnauthenticated
	}
	return s.config.IdentityVerifier.Verify(ctx, rawToken)
}

func (s *Server) authorizeCaller(caller authCaller, op, requestID string, data map[string]json.RawMessage) (bool, string) {
	if !caller.isSealLink {
		return s.authorizeIdentity(caller.identity, op, requestID, data)
	}
	if caller.record == nil || caller.principal == nil || caller.record.Disabled {
		return false, ""
	}
	switch caller.principal.GlobalRole {
	case rbacadmin.RoleGuest:
		return false, ""
	case rbacadmin.RoleSuperAdmin, rbacadmin.RoleAdmin:
		extra := []authstub.Grant{{
			Subject:   caller.identity.Subject,
			Role:      authstub.RoleAdmin,
			Scope:     authstub.ScopeGlobal,
			GrantedBy: "seallink",
		}}
		return s.authorizeIdentityWithExtraGrants(caller.identity, extra, op, requestID, data)
	case rbacadmin.RoleUser:
		extra := translateSealLinkScopes(caller.identity.Subject, caller.record.Scopes)
		return s.authorizeIdentityWithExtraGrants(caller.identity, extra, op, requestID, data)
	default:
		return false, ""
	}
}

func (s *Server) authorizeIdentity(id authstub.Identity, op, requestID string, data map[string]json.RawMessage) (bool, string) {
	return s.authorizeIdentityWithExtraGrants(id, nil, op, requestID, data)
}

func (s *Server) authorizeIdentityWithExtraGrants(id authstub.Identity, extraGrants []authstub.Grant, op, requestID string, data map[string]json.RawMessage) (bool, string) {
	var grants []authstub.Grant
	if err := s.store.db.View(func(tx *sqlite.Tx) error {
		var err error
		grants, err = loadAllRBACGrants(tx)
		return err
	}); err != nil {
		return false, storageCode(err)
	}
	if len(extraGrants) > 0 {
		grants = append(grants, extraGrants...)
	}

	targetTag, ownerSub, found, err := s.store.resolveAuthorizationTarget(op, requestID, data)
	if err != nil {
		return false, storageCode(err)
	}

	action := authstub.Action(op)
	if !found {
		// Target object does not exist (or input failed syntax check). Avoid
		// leaking object existence to unauthorized callers: only allow through
		// to normal syntax/unknown_* handling if the caller has global authority
		// for this operation's role tier.
		globalRole, ok := authstub.EffectiveRole(id, grants, "")
		if !ok {
			return false, ""
		}
		switch action {
		case authstub.ActionResourceDisable, authstub.ActionResourceEnable, authstub.ActionResourceRecover, authstub.ActionLeaseEvict:
			return globalRole == authstub.RoleAdmin, ""
		case authstub.ActionLeaseWait, authstub.ActionLeaseCancel, authstub.ActionLeaseRenew, authstub.ActionLeaseRelease:
			return globalRole == authstub.RoleAdmin || globalRole == authstub.RoleConsumer, ""
		case authstub.ActionLeaseStatus, authstub.ActionEvictionList:
			return true, ""
		default:
			// For syntax-invalid tag on tag-bearing ops (acquire/add/configure),
			// allow caller with appropriate role on ANY scope to receive the syntax error,
			// while denying completely unauthorized roles (e.g. watcher on acquire).
			return hasAnyGrantAtLeast(id, grants, requiredRoleForAction(action)), ""
		}
	}
	return authstub.Authorize(id, grants, action, targetTag, ownerSub), ""
}

func requiredRoleForAction(action authstub.Action) authstub.Role {
	switch action {
	case authstub.ActionResourceAdd, authstub.ActionResourceDisable, authstub.ActionResourceEnable,
		authstub.ActionResourceRecover, authstub.ActionPoolConfigure, authstub.ActionLeaseEvict,
		authstub.ActionRBACGrant, authstub.ActionRBACRevoke, authstub.ActionRBACList:
		return authstub.RoleAdmin
	case authstub.ActionLeaseAcquire, authstub.ActionLeaseWait, authstub.ActionLeaseRenew,
		authstub.ActionLeaseCancel, authstub.ActionLeaseRelease:
		return authstub.RoleConsumer
	default:
		return authstub.RoleWatcher
	}
}

func hasAnyGrantAtLeast(id authstub.Identity, grants []authstub.Grant, minRole authstub.Role) bool {
	minRank := rbacRoleRank(minRole)
	for _, g := range grants {
		if authstub.SubjectMatches(g.Subject, id) && authstub.ValidateScope(g.Scope) && rbacRoleRank(g.Role) >= minRank {
			return true
		}
	}
	return false
}

func rbacRoleRank(r authstub.Role) int {
	switch r {
	case authstub.RoleAdmin:
		return 3
	case authstub.RoleConsumer:
		return 2
	case authstub.RoleWatcher:
		return 1
	default:
		return 0
	}
}

func parseBearerToken(header string) (string, error) {
	if header == "" {
		return "", authstub.ErrUnauthenticated
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", authstub.ErrUnauthenticated
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("unauthenticated")
	}
	return token, nil
}
