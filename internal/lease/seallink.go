package lease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/relux-works/haligward-lease/internal/authstub"
	"github.com/relux-works/seallink-sso/pkg/rbacadmin"
	"github.com/relux-works/seallink-sso/pkg/seallinksso"
	"github.com/relux-works/seallink-sso/pkg/seallinkwire"
)

const (
	AuthProviderSealLink = "seallink"
	AuthProviderDual     = "dual"
	AuthProviderStub     = "stub"

	DefaultSealLinkRegistryURL = "http://127.0.0.1:9106"
	DefaultSealLinkNetwork     = "regtest"

	capLeasesRead      = "leases.read"
	capLeasesAcquire   = "leases.acquire"
	capLeasesEvict     = "leases.evict"
	capResourcesManage = "resources.manage"
	capPoolsConfigure  = "pools.configure"
	capRBACManage      = "rbac.manage"
)

var errForbidden = errors.New("forbidden")

// LeaseRoleCatalog returns the closed Haligward Lease capability catalog and
// immutable built-in presets registered with seallink-sso/pkg/rbacadmin.
func LeaseRoleCatalog() rbacadmin.Catalog {
	return rbacadmin.Catalog{
		Capabilities: []string{
			capLeasesRead,
			capLeasesAcquire,
			capLeasesEvict,
			capResourcesManage,
			capPoolsConfigure,
			capRBACManage,
			rbacadmin.CapUsersManage,
			rbacadmin.CapSSOApprove,
			rbacadmin.CapSSOInvite,
			rbacadmin.CapRolesManage,
			rbacadmin.CapSuperadminManage,
		},
		Builtins: []rbacadmin.RolePreset{
			{
				Slug:         rbacadmin.RoleSuperAdmin,
				Scope:        rbacadmin.ScopeGlobal,
				Description:  "Break-glass root operator with full lease, RBAC, role-preset, and SSO administration.",
				Capabilities: []string{rbacadmin.CapWildcard},
				Builtin:      true,
			},
			{
				Slug:        rbacadmin.RoleAdmin,
				Scope:       rbacadmin.ScopeGlobal,
				Description: "Daily global lease/pool/resource operator and SSO onboarding admin.",
				Capabilities: []string{
					capLeasesRead,
					capLeasesAcquire,
					capLeasesEvict,
					capResourcesManage,
					capPoolsConfigure,
					capRBACManage,
					rbacadmin.CapUsersManage,
					rbacadmin.CapSSOApprove,
					rbacadmin.CapSSOInvite,
				},
				Builtin: true,
			},
			{
				Slug:        "pool_admin",
				Scope:       rbacadmin.ScopeProject,
				Description: "Pool-scoped administrator able to configure resources, evict leases, and invite consumers.",
				Capabilities: []string{
					capLeasesRead,
					capLeasesAcquire,
					capLeasesEvict,
					capResourcesManage,
					capPoolsConfigure,
					rbacadmin.CapSSOInvite,
				},
				Builtin: true,
			},
			{
				Slug:         "consumer",
				Scope:        rbacadmin.ScopeProject,
				Description:  "Pool-scoped lease consumer able to acquire, wait, renew, cancel, and release own leases.",
				Capabilities: []string{capLeasesRead, capLeasesAcquire},
				Builtin:      true,
			},
			{
				Slug:         "watcher",
				Scope:        rbacadmin.ScopeProject,
				Description:  "Pool-scoped read-only observer for queue, lease, and eviction visibility.",
				Capabilities: []string{capLeasesRead},
				Builtin:      true,
			},
			{
				Slug:         rbacadmin.RoleUser,
				Scope:        rbacadmin.ScopeGlobal,
				Description:  "Authenticated user authorized strictly by explicit pool grants or scopes.",
				Capabilities: []string{},
				Builtin:      true,
			},
			{
				Slug:         rbacadmin.RoleGuest,
				Scope:        rbacadmin.ScopeGlobal,
				Description:  "Fail-closed unapproved identity pending admin approval or invite redemption.",
				Capabilities: []string{},
				Builtin:      true,
			},
		},
		LevelToPreset: map[string]string{
			seallinksso.LevelRead:  "watcher",
			seallinksso.LevelWrite: "consumer",
			seallinksso.LevelAdmin: "pool_admin",
		},
		PresetToLevel: map[string]string{
			"watcher":    seallinksso.LevelRead,
			"consumer":   seallinksso.LevelWrite,
			"pool_admin": seallinksso.LevelAdmin,
		},
		CapabilityLevelOrder: []rbacadmin.CapabilityLevel{
			{Cap: capPoolsConfigure, Level: seallinksso.LevelAdmin},
			{Cap: capLeasesAcquire, Level: seallinksso.LevelWrite},
			{Cap: capLeasesRead, Level: seallinksso.LevelRead},
		},
	}
}

// canonicalSealLinkSubject derives a deterministic 67-byte immutable actor ID
// ("sl:" + sha256(sub)) that satisfies authstub.ValidateSubject and SQLite
// schema v4 1..128 byte requester_id/holder_id constraints while binding
// cryptographically to the full immutable SealLink sub.
func canonicalSealLinkSubject(sub string) string {
	sum := sha256.Sum256([]byte(sub))
	return "sl:" + hex.EncodeToString(sum[:])
}

type fileKVStore struct {
	mu   sync.RWMutex
	path string
	data map[string][]byte
}

func openFileKVStore(path string) (*fileKVStore, error) {
	kv := &fileKVStore{path: path, data: map[string][]byte{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return kv, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return kv, nil
	}
	var encoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return nil, err
	}
	for k, v := range encoded {
		kv.data[k] = append([]byte(nil), v...)
	}
	return kv, nil
}

func (kv *fileKVStore) GetSystemState(_ context.Context, key string) ([]byte, bool, error) {
	kv.mu.RLock()
	defer kv.mu.RUnlock()
	v, ok := kv.data[key]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), v...), true, nil
}

func (kv *fileKVStore) PutSystemState(_ context.Context, key string, value []byte) error {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	kv.data[key] = append([]byte(nil), value...)
	encoded := make(map[string]json.RawMessage, len(kv.data))
	for k, v := range kv.data {
		encoded[k] = json.RawMessage(v)
	}
	raw, err := json.MarshalIndent(encoded, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(kv.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rbac-kv-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = tmp.Chmod(0o600); err == nil {
		_, err = tmp.Write(append(raw, '\n'))
	}
	if err == nil {
		err = tmp.Sync()
	}
	if ce := tmp.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(tmpName, kv.path)
}

type sealLinkRuntime struct {
	provider      string
	serviceID     string
	network       string
	genesis       string
	superadminTTL time.Duration
	sessionTTL    time.Duration
	sdk           *seallinksso.AuthSDK
	roles         *rbacadmin.RoleRegistry
	ssoAdmin      *rbacadmin.SSOAdmin
}

type authCaller struct {
	identity   authstub.Identity
	principal  *rbacadmin.Principal
	record     *seallinksso.AuthRecord
	session    *seallinksso.SessionRecord
	isSealLink bool
}

func resolveAuthProvider(config Config) (string, error) {
	p := strings.ToLower(strings.TrimSpace(config.AuthProvider))
	switch p {
	case "":
		if strings.TrimSpace(config.SealLinkServiceID) != "" {
			return AuthProviderSealLink, nil
		}
		return AuthProviderStub, nil
	case AuthProviderSealLink, AuthProviderDual, AuthProviderStub:
		return p, nil
	default:
		return "", errInvalidRequest
	}
}

func initSealLinkRuntime(config Config, stateDir string) (*sealLinkRuntime, error) {
	provider, err := resolveAuthProvider(config)
	if err != nil {
		return nil, err
	}
	if provider == AuthProviderStub {
		return nil, nil
	}
	serviceID := strings.TrimSpace(config.SealLinkServiceID)
	if serviceID == "" {
		return nil, errInvalidRequest
	}
	network := strings.TrimSpace(config.SealLinkNetwork)
	if network == "" {
		network = DefaultSealLinkNetwork
	}
	genesis := strings.TrimSpace(config.SealLinkGenesis)
	if genesis == "" {
		genesis = seallinkwire.DefaultMockGenesis
	}
	superTTL := config.SuperadminTTL
	if superTTL == 0 {
		superTTL = rbacadmin.DefaultBreakGlassSessionTTL
	}
	sessionTTL := config.SessionTTL
	if sessionTTL == 0 {
		sessionTTL = rbacadmin.DefaultDailySessionTTL
	}
	if superTTL < time.Second || sessionTTL < time.Second {
		return nil, errInvalidRequest
	}
	var bootAdmins []string
	seenBoot := map[string]bool{}
	for _, raw := range config.SealLinkBootstrapSuperadmins {
		for _, part := range strings.Split(raw, ",") {
			name := strings.TrimSpace(part)
			if name == "" || seenBoot[name] {
				continue
			}
			if err := seallinkwire.ValidateNameStr(name); err != nil {
				return nil, errInvalidRequest
			}
			seenBoot[name] = true
			bootAdmins = append(bootAdmins, name)
		}
	}
	resolver := config.SealLinkResolver
	if resolver == nil {
		regURL := strings.TrimSpace(config.SealLinkRegistry)
		if regURL == "" {
			regURL = DefaultSealLinkRegistryURL
		}
		resolver, err = seallinksso.NewResolver(seallinksso.ResolverConfig{
			Mode:       seallinksso.ModeCentralized,
			BaseURL:    regURL,
			Network:    network,
			Genesis:    genesis,
			HTTPClient: config.HTTPClient,
		})
		if err != nil {
			return nil, errInvalidRequest
		}
	}
	authFile := strings.TrimSpace(config.SealLinkStateFile)
	if authFile == "" {
		authFile = filepath.Join(stateDir, "seallink-auth.json")
	}
	authStore, err := seallinksso.OpenAuthRecordStore(authFile)
	if err != nil {
		return nil, errUnsafePath
	}
	nowFn := time.Now
	if config.Clock != nil {
		clk := config.Clock
		nowFn = func() time.Time {
			if s, err := readClockSample(clk); err == nil {
				return s.Wall
			}
			return time.Now()
		}
	}
	sdk, err := seallinksso.NewAuthSDK(seallinksso.Config{
		Network:         network,
		Genesis:         genesis,
		ServiceID:       serviceID,
		BootstrapAdmins: bootAdmins,
		SessionTTL:      sessionTTL,
		SessionTTLFor:   rbacadmin.BreakGlassSessionTTLFor(bootAdmins, superTTL, sessionTTL),
		Now:             nowFn,
		RolePresets: map[string]seallinksso.RolePreset{
			"watcher":    {Level: seallinksso.LevelRead, Role: seallinksso.RoleUser},
			"consumer":   {Level: seallinksso.LevelWrite, Role: seallinksso.RoleUser},
			"pool_admin": {Level: seallinksso.LevelAdmin, Role: seallinksso.RoleUser},
		},
	}, resolver, authStore)
	if err != nil {
		return nil, errInvalidRequest
	}
	kvPath := filepath.Join(stateDir, "rbac-admin-state.json")
	kv, err := openFileKVStore(kvPath)
	if err != nil {
		return nil, errUnsafePath
	}
	roles, err := rbacadmin.NewRoleRegistry(context.Background(), LeaseRoleCatalog(), stateDir, kv)
	if err != nil {
		return nil, errInvalidRequest
	}
	adminSvc := &rbacadmin.SSOAdmin{
		SDK:          sdk,
		Roles:        roles,
		KV:           kv,
		ProviderName: provider,
	}
	return &sealLinkRuntime{
		provider:      provider,
		serviceID:     serviceID,
		network:       network,
		genesis:       genesis,
		superadminTTL: superTTL,
		sessionTTL:    sessionTTL,
		sdk:           sdk,
		roles:         roles,
		ssoAdmin:      adminSvc,
	}, nil
}

func (rt *sealLinkRuntime) principalFor(rec *seallinksso.AuthRecord) rbacadmin.Principal {
	effRole := rt.ssoAdmin.EffectiveGlobalRole(rec.Role, rec.Name)
	p := rbacadmin.Principal{
		ActorID:    rec.Sub,
		GlobalRole: effRole,
		Verified:   true,
	}
	if effRole != rbacadmin.RoleGuest {
		for _, sc := range rec.Scopes {
			p.Scopes = append(p.Scopes, rbacadmin.ScopeGrant{
				ProjectID:  sc.ProjectID,
				Level:      sc.Level,
				Dimensions: append([]string(nil), sc.Dimensions...),
				Role:       sc.Preset,
			})
		}
	}
	p.Capabilities = rt.roles.PrincipalCapabilities(p, "")
	return p
}

func (rt *sealLinkRuntime) authenticateSealLink(ctx context.Context, rawToken string) (authCaller, error) {
	if rt == nil || rt.sdk == nil || rawToken == "" {
		return authCaller{}, authstub.ErrUnauthenticated
	}
	rec, sess, err := rt.sdk.AuthenticateBearer(ctx, rawToken)
	if err != nil {
		if seallinksso.HTTPStatus(err) == http.StatusForbidden {
			return authCaller{}, errForbidden
		}
		return authCaller{}, authstub.ErrUnauthenticated
	}
	p := rt.principalFor(rec)
	id := authstub.Identity{
		Issuer:    "seallink:" + rt.network,
		Subject:   canonicalSealLinkSubject(rec.Sub),
		Kind:      authstub.KindHuman,
		IssuedAt:  sess.IssuedAt,
		ExpiresAt: sess.ExpiresAt,
		TokenID:   sess.SessionID,
	}
	return authCaller{
		identity:   id,
		principal:  &p,
		record:     rec,
		session:    sess,
		isSealLink: true,
	}, nil
}

func (s *Server) effectiveAuthProvider() string {
	if s.seallink != nil {
		return s.seallink.provider
	}
	return AuthProviderStub
}

func (s *Server) authenticateCaller(ctx context.Context, rawToken string) (authCaller, error) {
	if rawToken == "" {
		return authCaller{}, authstub.ErrUnauthenticated
	}
	provider := s.effectiveAuthProvider()
	switch provider {
	case AuthProviderSealLink:
		return s.seallink.authenticateSealLink(ctx, rawToken)
	case AuthProviderDual:
		if strings.HasPrefix(rawToken, "slsso_") {
			return s.seallink.authenticateSealLink(ctx, rawToken)
		}
		id, err := s.authenticateToken(ctx, rawToken)
		if err != nil {
			return authCaller{}, err
		}
		return authCaller{identity: id}, nil
	default:
		id, err := s.authenticateToken(ctx, rawToken)
		if err != nil {
			return authCaller{}, err
		}
		return authCaller{identity: id}, nil
	}
}

func translateSealLinkScopes(subject string, scopes []seallinksso.ProjectScope) []authstub.Grant {
	if len(scopes) == 0 {
		return nil
	}
	out := make([]authstub.Grant, 0, len(scopes))
	for _, sc := range scopes {
		var role authstub.Role
		switch sc.Level {
		case seallinksso.LevelAdmin:
			role = authstub.RoleAdmin
		case seallinksso.LevelWrite:
			role = authstub.RoleConsumer
		case seallinksso.LevelRead:
			role = authstub.RoleWatcher
		default:
			continue
		}
		scope := strings.TrimSpace(sc.ProjectID)
		if scope == "" {
			continue
		}
		if scope != authstub.ScopeGlobal && !strings.HasPrefix(scope, authstub.ScopeTagPrefix) && !strings.HasPrefix(scope, authstub.ScopePrefixPrefix) {
			scope = authstub.ScopeTagPrefix + scope
		}
		if !authstub.ValidateScope(scope) {
			continue
		}
		out = append(out, authstub.Grant{
			Subject:   subject,
			Role:      role,
			Scope:     scope,
			GrantedBy: "seallink",
		})
	}
	return out
}
