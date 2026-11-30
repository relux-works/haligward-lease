package lease

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/relux-works/haligward-lease/internal/pantheon"
	"github.com/relux-works/haligward-lease/internal/sqlite"
)

// EnsureBootstrapAdmins idempotently seeds global admin grants for the named
// Pantheon subjects (e.g. "sysadmin-lead" or "role:ap-role-sysadmin").
func (s *Store) EnsureBootstrapAdmins(subjects []string) error {
	cleaned := make([]string, 0, len(subjects))
	for _, raw := range subjects {
		for _, part := range strings.Split(raw, ",") {
			sub := strings.TrimSpace(part)
			if sub == "" {
				continue
			}
			if !pantheon.ValidateSubjectPattern(sub) {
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
				sub, string(pantheon.RoleAdmin), pantheon.ScopeGlobal, "bootstrap", at,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func loadAllRBACGrants(tx *sqlite.Tx) ([]pantheon.Grant, error) {
	rows, err := tx.Query(`SELECT subject,role,scope,granted_by,created_at FROM rbac_grants ORDER BY subject COLLATE BINARY,scope COLLATE BINARY,role COLLATE BINARY`)
	if err != nil {
		return nil, err
	}
	grants := make([]pantheon.Grant, 0, len(rows))
	for _, row := range rows {
		grants = append(grants, pantheon.Grant{
			Subject:   rowString(row, "subject"),
			Role:      pantheon.Role(rowString(row, "role")),
			Scope:     rowString(row, "scope"),
			GrantedBy: rowString(row, "granted_by"),
			CreatedAt: rowString(row, "created_at"),
		})
	}
	return grants, nil
}

func (s *Store) GrantRBAC(subject, role, scope, grantedBy string) (string, map[string]any, string) {
	if !pantheon.ValidateSubjectPattern(subject) || !pantheon.ValidateRole(pantheon.Role(role)) || !pantheon.ValidateScope(scope) {
		return "error", emptyData(), "invalid_request"
	}
	if !ValidRequesterID(grantedBy) {
		return "error", emptyData(), "invalid_requester_id"
	}
	var grant pantheon.Grant
	err := s.withClockTransaction(func(tx *sqlite.Tx, sample Sample) error {
		existing, err := tx.Query(`SELECT subject,role,scope,granted_by,created_at FROM rbac_grants WHERE subject=? AND role=? AND scope=?`, subject, role, scope)
		if err != nil {
			return err
		}
		if len(existing) == 1 {
			grant = pantheon.Grant{
				Subject:   rowString(existing[0], "subject"),
				Role:      pantheon.Role(rowString(existing[0], "role")),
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
		grant = pantheon.Grant{
			Subject:   subject,
			Role:      pantheon.Role(role),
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
	if !pantheon.ValidateSubjectPattern(subject) || !pantheon.ValidateRole(pantheon.Role(role)) || !pantheon.ValidateScope(scope) {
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
		if role == string(pantheon.RoleAdmin) && scope == pantheon.ScopeGlobal {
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
	if subject != "" && !pantheon.ValidateSubjectPattern(subject) {
		return emptyData(), "invalid_request"
	}
	if scope != "" && !pantheon.ValidateScope(scope) {
		return emptyData(), "invalid_request"
	}
	var grants []pantheon.Grant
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
		grants = make([]pantheon.Grant, 0, len(rows))
		for _, row := range rows {
			grants = append(grants, pantheon.Grant{
				Subject:   rowString(row, "subject"),
				Role:      pantheon.Role(rowString(row, "role")),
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

func (s *Server) authenticateToken(ctx context.Context, rawToken string) (pantheon.PantheonIdentity, error) {
	if s.config.IdentityVerifier == nil || rawToken == "" {
		return pantheon.PantheonIdentity{}, pantheon.ErrUnauthenticated
	}
	return s.config.IdentityVerifier.Verify(ctx, rawToken)
}

func (s *Server) authorizeIdentity(id pantheon.PantheonIdentity, op, requestID string, data map[string]json.RawMessage) (bool, string) {
	var grants []pantheon.Grant
	if err := s.store.db.View(func(tx *sqlite.Tx) error {
		var err error
		grants, err = loadAllRBACGrants(tx)
		return err
	}); err != nil {
		return false, storageCode(err)
	}

	targetTag, ownerSub, found, err := s.store.resolveAuthorizationTarget(op, requestID, data)
	if err != nil {
		return false, storageCode(err)
	}

	action := pantheon.Action(op)
	if !found {
		// Target object does not exist (or input failed syntax check). Avoid
		// leaking object existence to unauthorized callers: only allow through
		// to normal syntax/unknown_* handling if the caller has global authority
		// for this operation's role tier.
		globalRole, ok := pantheon.EffectiveRole(id, grants, "")
		if !ok {
			return false, ""
		}
		switch action {
		case pantheon.ActionResourceDisable, pantheon.ActionResourceEnable, pantheon.ActionResourceRecover, pantheon.ActionLeaseEvict:
			return globalRole == pantheon.RoleAdmin, ""
		case pantheon.ActionLeaseWait, pantheon.ActionLeaseCancel, pantheon.ActionLeaseRenew, pantheon.ActionLeaseRelease:
			return globalRole == pantheon.RoleAdmin || globalRole == pantheon.RoleConsumer, ""
		case pantheon.ActionLeaseStatus, pantheon.ActionEvictionList:
			return true, ""
		default:
			// For syntax-invalid tag on tag-bearing ops (acquire/add/configure),
			// allow caller with appropriate role on ANY scope to receive the syntax error,
			// while denying completely unauthorized roles (e.g. watcher on acquire).
			return hasAnyGrantAtLeast(id, grants, requiredRoleForAction(action)), ""
		}
	}
	return pantheon.Authorize(id, grants, action, targetTag, ownerSub), ""
}

func requiredRoleForAction(action pantheon.Action) pantheon.Role {
	switch action {
	case pantheon.ActionResourceAdd, pantheon.ActionResourceDisable, pantheon.ActionResourceEnable,
		pantheon.ActionResourceRecover, pantheon.ActionPoolConfigure, pantheon.ActionLeaseEvict,
		pantheon.ActionRBACGrant, pantheon.ActionRBACRevoke, pantheon.ActionRBACList:
		return pantheon.RoleAdmin
	case pantheon.ActionLeaseAcquire, pantheon.ActionLeaseWait, pantheon.ActionLeaseRenew,
		pantheon.ActionLeaseCancel, pantheon.ActionLeaseRelease:
		return pantheon.RoleConsumer
	default:
		return pantheon.RoleWatcher
	}
}

func hasAnyGrantAtLeast(id pantheon.PantheonIdentity, grants []pantheon.Grant, minRole pantheon.Role) bool {
	minRank := rbacRoleRank(minRole)
	for _, g := range grants {
		if pantheon.SubjectMatches(g.Subject, id) && pantheon.ValidateScope(g.Scope) && rbacRoleRank(g.Role) >= minRank {
			return true
		}
	}
	return false
}

func rbacRoleRank(r pantheon.Role) int {
	switch r {
	case pantheon.RoleAdmin:
		return 3
	case pantheon.RoleConsumer:
		return 2
	case pantheon.RoleWatcher:
		return 1
	default:
		return 0
	}
}

func parseBearerToken(header string) (string, error) {
	if header == "" {
		return "", pantheon.ErrUnauthenticated
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", pantheon.ErrUnauthenticated
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("unauthenticated")
	}
	return token, nil
}
