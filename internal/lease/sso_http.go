package lease

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/relux-works/seallink-sso/pkg/rbacadmin"
	"github.com/relux-works/seallink-sso/pkg/seallinksso"
	"github.com/relux-works/seallink-sso/pkg/seallinkwire"
)

const maxSSOVerifyBody = 256 << 10

func writeNoStoreJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeSSOError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	var re *rbacadmin.Error
	if errors.As(err, &re) {
		status := http.StatusBadRequest
		switch re.Code {
		case rbacadmin.CodeUnauthenticated:
			status = http.StatusUnauthorized
			w.Header().Set("WWW-Authenticate", `Bearer realm="seallink-sso"`)
		case rbacadmin.CodeForbidden, rbacadmin.CodeSuperadminRequired, rbacadmin.CodePrivilegeEscalationDenied:
			status = http.StatusForbidden
		case rbacadmin.CodeNotFound:
			status = http.StatusNotFound
		case rbacadmin.CodeConflict:
			status = http.StatusConflict
		case rbacadmin.CodeStorageError:
			status = http.StatusServiceUnavailable
		case rbacadmin.CodeInvalidRequest:
			status = http.StatusBadRequest
		}
		writeNoStoreJSON(w, status, map[string]any{
			"code":    re.Code,
			"error":   re.Message,
			"message": re.Message,
		})
		return
	}
	seallinksso.WriteError(w, err)
}

func (s *Server) handleHealthz(w http.ResponseWriter) {
	provider := s.effectiveAuthProvider()
	authMeta := map[string]any{
		"provider":         provider,
		"seallink_enabled": s.seallink != nil,
		"service_id":       "",
	}
	if s.seallink != nil {
		authMeta["service_id"] = s.seallink.serviceID
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"ok":     true,
		"auth":   authMeta,
	})
}

func (s *Server) handleAuthMethods(w http.ResponseWriter) {
	provider := s.effectiveAuthProvider()
	tokenEnabled := provider == AuthProviderStub || provider == AuthProviderDual
	if provider == AuthProviderStub && s.config.IdentityVerifier == nil {
		tokenEnabled = false
	}
	out := map[string]any{
		"provider":         provider,
		"token_enabled":    tokenEnabled,
		"seallink_enabled": s.seallink != nil,
	}
	if s.seallink != nil {
		out["service_id"] = s.seallink.serviceID
		out["network"] = s.seallink.network
		out["genesis"] = s.seallink.genesis
	}
	writeNoStoreJSON(w, http.StatusOK, out)
}

// handleSSORoute handles public and authenticated /auth/*, /v1/auth/*, /v1/sso/*,
// and /v1/roles/* routes. Returns true when the path was handled.
func (s *Server) handleSSORoute(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	switch {
	case path == "/healthz" && r.Method == http.MethodGet:
		s.handleHealthz(w)
		return true
	case path == "/v1/auth/methods" && r.Method == http.MethodGet:
		s.handleAuthMethods(w)
		return true
	case path == "/auth/challenge" && r.Method == http.MethodPost:
		s.handleSSOChallenge(w, r)
		return true
	case path == "/auth/verify" && r.Method == http.MethodPost:
		s.handleSSOVerify(w, r)
		return true
	case path == "/auth/me" && r.Method == http.MethodGet:
		s.handleSSOMe(w, r)
		return true
	case (path == "/auth/logout" && r.Method == http.MethodPost) || (path == "/v1/auth/session" && r.Method == http.MethodDelete):
		s.handleSSOLogout(w, r)
		return true
	case path == "/auth/invites/redeem" && r.Method == http.MethodPost:
		s.handleSSORedeemInvite(w, r)
		return true
	case (path == "/auth/invites/revoke" || path == "/v1/sso/invites/revoke") && r.Method == http.MethodPost:
		s.handleSSORevokeInvite(w, r)
		return true
	case path == "/v1/sso/status" && r.Method == http.MethodGet:
		s.handleSSOStatus(w, r)
		return true
	case path == "/v1/sso/identities" && r.Method == http.MethodGet:
		s.handleSSOIdentities(w, r)
		return true
	case (path == "/v1/sso/guests" || path == "/auth/admin/guests") && r.Method == http.MethodGet:
		s.handleSSOGuests(w, r)
		return true
	case (path == "/v1/sso/approve" || path == "/auth/admin/approve") && r.Method == http.MethodPost:
		s.handleSSOApprove(w, r)
		return true
	case path == "/v1/sso/revoke" && r.Method == http.MethodPost:
		s.handleSSORevokeIdentity(w, r)
		return true
	case path == "/v1/sso/invites" && r.Method == http.MethodGet:
		s.handleSSOListInvites(w, r)
		return true
	case path == "/v1/sso/invites" && r.Method == http.MethodPost:
		s.handleSSOMintInvite(w, r)
		return true
	case path == "/v1/roles" && r.Method == http.MethodGet:
		s.handleRolesList(w, r)
		return true
	case path == "/v1/roles" && r.Method == http.MethodPost:
		s.handleRolesSave(w, r)
		return true
	case strings.HasPrefix(path, "/v1/roles/"):
		slug := strings.TrimPrefix(path, "/v1/roles/")
		if slug != "" && !strings.Contains(slug, "/") {
			if r.Method == http.MethodGet {
				s.handleRolesGet(w, r, slug)
				return true
			}
			if r.Method == http.MethodDelete {
				s.handleRolesDelete(w, r, slug)
				return true
			}
		}
	}
	return false
}

func (s *Server) requireSealLinkRuntime(w http.ResponseWriter) bool {
	if s.seallink == nil || s.seallink.sdk == nil {
		writeSSOError(w, rbacadmin.ErrSSOUnavailable())
		return false
	}
	return true
}

func decodeStrictJSONBody(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFrameBytes))
	if err != nil {
		return rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "request body unreadable or too large")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if allowEmpty {
			return nil
		}
		return rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "request body required")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "malformed JSON body")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "trailing data after JSON body")
	}
	return nil
}

func extractSignedChallenge(raw json.RawMessage) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, rbacadmin.NewError(rbacadmin.CodeUnauthenticated, "signed challenge required")
	}
	switch raw[0] {
	case '{':
		return raw, nil
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || s == "" {
			return nil, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "malformed challenge string")
		}
		if s[0] == '{' {
			return []byte(s), nil
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(s); err == nil && len(b) > 0 && b[0] == '{' {
				return b, nil
			}
		}
		return nil, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "challenge string is neither JSON nor base64 JSON")
	default:
		return nil, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "challenge must be a JSON object or string")
	}
}

func (s *Server) handleSSOChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.requireSealLinkRuntime(w) {
		return
	}
	var opts seallinksso.ChallengeOptions
	if err := decodeStrictJSONBody(w, r, &opts, true); err != nil {
		writeSSOError(w, err)
		return
	}
	resp, err := s.seallink.sdk.IssueChallenge(r.Context(), opts)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSSOVerify(w http.ResponseWriter, r *http.Request) {
	if !s.requireSealLinkRuntime(w) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSSOVerifyBody))
	if err != nil {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "request body unreadable or too large"))
		return
	}
	body = bytes.TrimSpace(body)
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(body, &probe); err != nil {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "malformed JSON body"))
		return
	}
	var (
		raw    []byte
		proof  *seallinkwire.AuthEntryProof
		invite string
	)
	if _, direct := probe["payload"]; direct {
		raw = body
	} else {
		var req struct {
			Challenge   json.RawMessage              `json:"challenge"`
			AuthProof   *seallinkwire.AuthEntryProof `json:"auth_proof,omitempty"`
			InviteToken string                       `json:"invite_token,omitempty"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "malformed verify request"))
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "trailing data after verify request"))
			return
		}
		raw, err = extractSignedChallenge(req.Challenge)
		if err != nil {
			writeSSOError(w, err)
			return
		}
		proof, invite = req.AuthProof, req.InviteToken
	}
	res, err := s.seallink.sdk.VerifyLogin(r.Context(), raw, proof, invite)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	p := s.seallink.principalFor(&res.Record)
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"token":              res.Token,
		"token_type":         "Bearer",
		"session_id":         res.SessionID,
		"expires_at":         res.ExpiresAt,
		"session_expires_at": res.ExpiresAt,
		"sub":                res.Record.Sub,
		"name":               res.Record.Name,
		"role":               p.GlobalRole,
		"record_role":        res.Record.Role,
		"is_superadmin":      p.GlobalRole == rbacadmin.RoleSuperAdmin,
		"capabilities":       p.Capabilities,
		"record":             res.Record,
	})
}

func (s *Server) authenticateSSORequest(r *http.Request) (authCaller, error) {
	if s.seallink == nil || s.seallink.sdk == nil {
		return authCaller{}, rbacadmin.ErrSSOUnavailable()
	}
	tok, err := parseBearerToken(r.Header.Get("Authorization"))
	if err != nil {
		return authCaller{}, rbacadmin.NewError(rbacadmin.CodeUnauthenticated, "Authorization: Bearer <session token> required")
	}
	caller, err := s.seallink.authenticateSealLink(r.Context(), tok)
	if err != nil {
		if errors.Is(err, errForbidden) {
			return authCaller{}, rbacadmin.NewError(rbacadmin.CodeForbidden, "auth record disabled")
		}
		return authCaller{}, rbacadmin.NewError(rbacadmin.CodeUnauthenticated, "invalid, expired, or revoked session token")
	}
	return caller, nil
}

func (s *Server) handleSSOMe(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	scopes := caller.record.Scopes
	if scopes == nil {
		scopes = []seallinksso.ProjectScope{}
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"sub":                caller.record.Sub,
		"actor_id":           caller.identity.Subject,
		"name":               caller.record.Name,
		"role":               caller.principal.GlobalRole,
		"record_role":        caller.record.Role,
		"is_superadmin":      caller.principal.GlobalRole == rbacadmin.RoleSuperAdmin,
		"scopes":             scopes,
		"capabilities":       caller.principal.Capabilities,
		"card_digest":        caller.record.CardDigest,
		"session_id":         caller.session.SessionID,
		"expires_at":         caller.session.ExpiresAt,
		"session_expires_at": caller.session.ExpiresAt,
		"record":             *caller.record,
	})
}

func (s *Server) handleSSOLogout(w http.ResponseWriter, r *http.Request) {
	if !s.requireSealLinkRuntime(w) {
		return
	}
	tok, err := parseBearerToken(r.Header.Get("Authorization"))
	if err != nil {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeUnauthenticated, "Authorization: Bearer <session token> required"))
		return
	}
	if err := s.seallink.sdk.Logout(r.Context(), tok); err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleSSORedeemInvite(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	var req struct {
		InviteToken string `json:"invite_token"`
	}
	if err := decodeStrictJSONBody(w, r, &req, false); err != nil {
		writeSSOError(w, err)
		return
	}
	if strings.TrimSpace(req.InviteToken) == "" {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeInvalidRequest, "invite_token required"))
		return
	}
	rec, inv, err := s.seallink.sdk.RedeemInviteForRecord(r.Context(), caller.record, req.InviteToken)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"record": *rec, "invite": *inv})
}

func (s *Server) handleSSOStatus(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	if caller.principal.GlobalRole == rbacadmin.RoleGuest {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeForbidden, "guest role pending admin approval or invite redemption"))
		return
	}
	writeNoStoreJSON(w, http.StatusOK, s.seallink.ssoAdmin.Status(r.Context(), *caller.principal))
}

func (s *Server) handleSSOIdentities(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	views, err := s.seallink.ssoAdmin.ListIdentities(r.Context(), *caller.principal, r.URL.Query().Get("role"))
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"identities": views})
}

func (s *Server) handleSSOGuests(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	views, err := s.seallink.ssoAdmin.ListGuests(r.Context(), *caller.principal)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"guests": views, "records": views})
}

func (s *Server) handleSSOApprove(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	var req struct {
		Name       string   `json:"name"`
		Sub        string   `json:"sub"`
		Role       string   `json:"role"`
		ProjectID  string   `json:"project_id"`
		Scope      string   `json:"scope"`
		Level      string   `json:"level"`
		Dimensions []string `json:"dimensions,omitempty"`
	}
	if err := decodeStrictJSONBody(w, r, &req, false); err != nil {
		writeSSOError(w, err)
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if projectID == "" {
		projectID = strings.TrimSpace(req.Scope)
	}
	view, err := s.seallink.ssoAdmin.ApproveGuest(r.Context(), *caller.principal, rbacadmin.ApproveInput{
		RecordRef:  rbacadmin.RecordRef{Name: strings.TrimSpace(req.Name), Sub: strings.TrimSpace(req.Sub)},
		Role:       strings.TrimSpace(req.Role),
		ProjectID:  projectID,
		Level:      strings.TrimSpace(req.Level),
		Dimensions: req.Dimensions,
	})
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"identity": view, "record": view})
}

func (s *Server) handleSSORevokeIdentity(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	var req struct {
		Name      string `json:"name"`
		Sub       string `json:"sub"`
		ProjectID string `json:"project_id"`
		Scope     string `json:"scope"`
	}
	if err := decodeStrictJSONBody(w, r, &req, false); err != nil {
		writeSSOError(w, err)
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if projectID == "" {
		projectID = strings.TrimSpace(req.Scope)
	}
	res, err := s.seallink.ssoAdmin.RevokeIdentity(r.Context(), *caller.principal, rbacadmin.RevokeInput{
		RecordRef: rbacadmin.RecordRef{Name: strings.TrimSpace(req.Name), Sub: strings.TrimSpace(req.Sub)},
		ProjectID: projectID,
	})
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, res)
}

func (s *Server) handleSSOListInvites(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	invites, err := s.seallink.ssoAdmin.ListInvites(r.Context(), *caller.principal, r.URL.Query().Get("project_id"))
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"invites": invites})
}

func (s *Server) handleSSOMintInvite(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	var req struct {
		ProjectID   string   `json:"project_id"`
		Scope       string   `json:"scope"`
		Level       string   `json:"level"`
		RolePreset  string   `json:"role_preset"`
		Role        string   `json:"role"`
		TargetName  string   `json:"target_name"`
		Dimensions  []string `json:"dimensions,omitempty"`
		TTL         string   `json:"ttl"`
		InviteToken string   `json:"invite_token"`
	}
	if err := decodeStrictJSONBody(w, r, &req, false); err != nil {
		writeSSOError(w, err)
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if projectID == "" {
		projectID = strings.TrimSpace(req.Scope)
	}
	res, err := s.seallink.ssoAdmin.MintInvite(r.Context(), *caller.principal, rbacadmin.MintInviteInput{
		ProjectID:   projectID,
		Level:       strings.TrimSpace(req.Level),
		RolePreset:  strings.TrimSpace(req.RolePreset),
		Role:        strings.TrimSpace(req.Role),
		TargetName:  strings.TrimSpace(req.TargetName),
		Dimensions:  req.Dimensions,
		TTL:         strings.TrimSpace(req.TTL),
		InviteToken: strings.TrimSpace(req.InviteToken),
	})
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, res)
}

func (s *Server) handleSSORevokeInvite(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	var req struct {
		JTI string `json:"jti"`
	}
	if err := decodeStrictJSONBody(w, r, &req, false); err != nil {
		writeSSOError(w, err)
		return
	}
	res, err := s.seallink.ssoAdmin.RevokeInvite(r.Context(), *caller.principal, req.JTI)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, res)
}

func (s *Server) handleRolesList(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	if !s.seallink.roles.HasAnyAdminGrant(*caller.principal) {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeForbidden, "admin role required to list role presets"))
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"capabilities": s.seallink.roles.Catalog().Capabilities,
		"roles":        s.seallink.roles.List(),
	})
}

func (s *Server) handleRolesGet(w http.ResponseWriter, r *http.Request, slug string) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	if !s.seallink.roles.HasAnyAdminGrant(*caller.principal) {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeForbidden, "admin role required to inspect role presets"))
		return
	}
	p, ok := s.seallink.roles.Get(slug)
	if !ok {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeNotFound, "role preset not found", slug))
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"role": p})
}

func (s *Server) handleRolesSave(w http.ResponseWriter, r *http.Request) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	if caller.principal.GlobalRole == rbacadmin.RoleGuest {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeForbidden, "guest role pending admin approval"))
		return
	}
	if !s.seallink.roles.HasCapability(*caller.principal, rbacadmin.CapRolesManage, "") {
		writeSSOError(w, rbacadmin.SuperadminRequired("roles.save"))
		return
	}
	var preset rbacadmin.RolePreset
	if err := decodeStrictJSONBody(w, r, &preset, false); err != nil {
		writeSSOError(w, err)
		return
	}
	if err := s.seallink.roles.CheckCapabilitySubset(*caller.principal, preset.Capabilities, ""); err != nil {
		writeSSOError(w, err)
		return
	}
	saved, err := s.seallink.roles.Save(r.Context(), preset)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"role": saved})
}

func (s *Server) handleRolesDelete(w http.ResponseWriter, r *http.Request, slug string) {
	caller, err := s.authenticateSSORequest(r)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	if caller.principal.GlobalRole == rbacadmin.RoleGuest {
		writeSSOError(w, rbacadmin.NewError(rbacadmin.CodeForbidden, "guest role pending admin approval"))
		return
	}
	if !s.seallink.roles.HasCapability(*caller.principal, rbacadmin.CapRolesManage, "") {
		writeSSOError(w, rbacadmin.SuperadminRequired("roles.delete"))
		return
	}
	if err := s.seallink.roles.Delete(r.Context(), slug); err != nil {
		writeSSOError(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"status": "deleted", "slug": slug})
}
