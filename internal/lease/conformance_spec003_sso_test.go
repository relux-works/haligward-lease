package lease

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/haligward-lease/internal/authstub"
	"github.com/relux-works/seallink-sso/pkg/rbacadmin"
	"github.com/relux-works/seallink-sso/pkg/seallinksso"
	"github.com/relux-works/seallink-sso/pkg/seallinkwire"
)

type ssoTestResolver struct {
	identities map[string]*seallinksso.ResolvedIdentity
	keys       map[string]seallinkwire.KeyPair
}

func newSSOTestResolver(t *testing.T, names ...string) *ssoTestResolver {
	t.Helper()
	r := &ssoTestResolver{
		identities: map[string]*seallinksso.ResolvedIdentity{},
		keys:       map[string]seallinkwire.KeyPair{},
	}
	for i, name := range names {
		kp, err := seallinkwire.GenerateKeyPair(seallinkwire.AlgEd25519)
		if err != nil {
			t.Fatalf("generate keypair %s: %v", name, err)
		}
		txHash := sha256.Sum256([]byte("tx:" + name))
		ownerPub, _, err := seallinkwire.GenerateOwnerKeyPair()
		if err != nil {
			t.Fatalf("generate owner key %s: %v", name, err)
		}
		ownerPolicy := seallinkwire.KeyPolicy(ownerPub)
		policyJCS, _ := seallinkwire.Canonicalize(ownerPolicy)
		sub := "seallink:" + seallinkwire.DefaultMockNetwork + ":" + name + ":" + hex.EncodeToString(txHash[:]) + ":0:" + seallinkwire.SHA256Hex(policyJCS)
		card := &seallinkwire.Card{
			Type:       seallinkwire.TypeCard,
			Network:    seallinkwire.DefaultMockNetwork,
			Name:       name,
			Seq:        1,
			Kind:       "person",
			Display:    strings.TrimPrefix(name, "id/"),
			Transports: []seallinkwire.CardTransport{},
			Relays:     []string{},
			Role:       "member",
		}
		cardJCS, _ := seallinkwire.Canonicalize(card)
		r.keys[name] = kp
		r.identities[name] = &seallinksso.ResolvedIdentity{
			Name:         name,
			Network:      seallinkwire.DefaultMockNetwork,
			Genesis:      seallinkwire.DefaultMockGenesis,
			Sub:          sub,
			TipHeight:    500000 + uint64(i),
			Registration: seallinkwire.Outpoint{Txid: hex.EncodeToString(txHash[:]), Vout: 0},
			OwnerPolicy:  ownerPolicy,
			Card:         card,
			CardSHA256:   seallinkwire.SHA256Hex(cardJCS),
		}
	}
	return r
}

func (r *ssoTestResolver) ChainInfo(context.Context) (seallinksso.ChainInfo, error) {
	return seallinksso.ChainInfo{
		Network:   seallinkwire.DefaultMockNetwork,
		Genesis:   seallinkwire.DefaultMockGenesis,
		TipHeight: 500010,
	}, nil
}

func (r *ssoTestResolver) ResolveIdentity(_ context.Context, name string) (*seallinksso.ResolvedIdentity, error) {
	id, ok := r.identities[name]
	if !ok {
		return nil, errors.New("unknown name")
	}
	return id, nil
}

func (r *ssoTestResolver) ResolveAuthProof(_ context.Context, name, alg, pub string) (*seallinksso.ResolvedAuthBundle, error) {
	id, ok := r.identities[name]
	if !ok {
		return nil, errors.New("unknown name")
	}
	kp, ok := r.keys[name]
	if !ok || alg != seallinkwire.AlgEd25519 || pub != kp.PublicKeyHex {
		return nil, errors.New("auth key not registered")
	}
	return &seallinksso.ResolvedAuthBundle{
		Identity: id,
		Proof: seallinkwire.AuthEntryProof{
			Entry: seallinkwire.AuthEntry{
				Type:    "seallink-auth-entry/1",
				Network: seallinkwire.DefaultMockNetwork,
				Owner:   name,
				Salt:    strings.Repeat("a", 32),
				Label:   "default",
				Alg:     seallinkwire.AlgEd25519,
				Key:     kp.PublicKeyHex,
				Seal:    seallinkwire.Seal{Txid: id.Registration.Txid, Vout: 1},
			},
		},
		Seal: seallinksso.SealObservation{
			State:           seallinkwire.SealStateUnspent,
			ConfirmedHeight: 100,
			TipHeight:       500010,
		},
	}, nil
}

func (r *ssoTestResolver) CheckSeal(context.Context, seallinkwire.Seal) (seallinksso.SealObservation, error) {
	return seallinksso.SealObservation{State: seallinkwire.SealStateUnspent, ConfirmedHeight: 100, TipHeight: 500010}, nil
}

func (r *ssoTestResolver) LookupCard(_ context.Context, name string) (*seallinkwire.Card, string, error) {
	id, ok := r.identities[name]
	if !ok {
		return nil, "", errors.New("unknown name")
	}
	return id.Card, id.CardSHA256, nil
}

func ssoHTTPJSON(t *testing.T, baseURL, method, path, bearer string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, rd)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var out map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal %s %s (HTTP %d) %q: %v", method, path, resp.StatusCode, string(raw), err)
		}
	}
	return resp.StatusCode, out, resp.Header
}

func ssoLoginAs(t *testing.T, baseURL string, res *ssoTestResolver, name, inviteToken string) (string, map[string]any) {
	t.Helper()
	status, ch, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/auth/challenge", "", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("challenge status=%d body=%v", status, ch)
	}
	kp := res.keys[name]
	payload := seallinkwire.AuthChallengePayload{
		Type:       "seallink-auth-challenge/1",
		Network:    ch["network"].(string),
		Genesis:    ch["genesis"].(string),
		ServiceID:  ch["service_id"].(string),
		Nonce:      ch["nonce"].(string),
		Name:       name,
		AuthAlg:    seallinkwire.AlgEd25519,
		AuthPubkey: kp.PublicKeyHex,
		IssuedAt:   uint64(ch["issued_at"].(float64)),
		ExpiresAt:  uint64(ch["expires_at"].(float64)),
	}
	digest, err := payload.SigningDigest()
	if err != nil {
		t.Fatalf("signing digest: %v", err)
	}
	sig, err := seallinkwire.SignDigest(seallinkwire.AlgEd25519, kp.PrivateKeyHex, digest)
	if err != nil {
		t.Fatalf("sign challenge: %v", err)
	}
	env := seallinkwire.AuthChallenge{
		Payload: payload,
		Signatures: seallinkwire.DeviceSignatureSet{
			Policy: seallinkwire.SingleKeyPolicy(seallinkwire.AlgEd25519, kp.PublicKeyHex),
			Sigs:   []seallinkwire.DeviceSignatureEntry{{PK: kp.PublicKeyHex, Sig: sig}},
		},
	}
	envBytes, err := seallinkwire.Canonicalize(env)
	if err != nil {
		t.Fatalf("canonicalize env: %v", err)
	}
	verifyReq := map[string]any{"challenge": json.RawMessage(envBytes)}
	if inviteToken != "" {
		verifyReq["invite_token"] = inviteToken
	}
	status, vresp, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/auth/verify", "", verifyReq)
	if status != http.StatusOK {
		t.Fatalf("verify login %s status=%d body=%v", name, status, vresp)
	}
	return vresp["token"].(string), vresp
}

func ssoShortDir(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		base = "/private/tmp"
	}
	if len(base) > 30 {
		if resolved, rerr := filepath.EvalSymlinks("/tmp"); rerr == nil {
			base = resolved
		}
	}
	dir, err := os.MkdirTemp(base, "hl-sso-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// TestConformanceSPEC003SealLinkSSOAndRBACAdmin verifies CONF-003 vectors
// C3-01..C3-04 end-to-end: discovery endpoints, superadmin 20m TTL vs daily 8h
// TTL, pre-approval by name before first login, RBAC enforcement, fail-closed
// guest/disabled checks, SUPERADMIN_REQUIRED, custom roles, and dual mode.
func TestConformanceSPEC003SealLinkSSOAndRBACAdmin(t *testing.T) {
	// C3-01 negative: startup fails closed without service_id or invalid TTL.
	badDir := t.TempDir()
	if _, err := Start(Config{StateDir: badDir, AuthProvider: AuthProviderSealLink}); err == nil {
		t.Fatal("expected Start with auth-provider=seallink and empty service_id to fail closed")
	}
	if _, err := Start(Config{
		StateDir:          badDir,
		AuthProvider:      AuthProviderSealLink,
		SealLinkServiceID: "haligward-lease.local",
		SuperadminTTL:     100 * time.Millisecond,
	}); err == nil {
		t.Fatal("expected Start with sub-second superadmin TTL to fail closed")
	}

	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clk := newControlledLeaseClock(Sample{Wall: baseTime, MonotonicNS: 1000, BootSessionID: "11111111-1111-1111-1111-111111111111"})
	res := newSSOTestResolver(t, "id/owner", "id/owner.admin", "id/owner.agent", "id/stranger")

	stubSecret := []byte("0123456789abcdef0123456789abcdef")
	stubVerifier, err := authstub.NewMultiKeyJWSVerifier(authstub.VerifierConfig{
		HMACSecret: stubSecret,
		Now:        func() time.Time { s, _ := readClockSample(clk); return s.Wall },
	})
	if err != nil {
		t.Fatalf("new stub verifier: %v", err)
	}

	dir := ssoShortDir(t)
	srv, err := Start(Config{
		StateDir:                     dir,
		SocketPath:                   filepath.Join(dir, "s.sock"),
		HTTPListenAddr:               "127.0.0.1:0",
		Clock:                        clk,
		AuthProvider:                 AuthProviderSealLink,
		SealLinkServiceID:            "haligward-lease.local",
		SealLinkNetwork:              seallinkwire.DefaultMockNetwork,
		SealLinkGenesis:              seallinkwire.DefaultMockGenesis,
		SealLinkBootstrapSuperadmins: []string{"id/owner"},
		SealLinkResolver:             res,
		SuperadminTTL:                20 * time.Minute,
		SessionTTL:                   8 * time.Hour,
		IdentityVerifier:             stubVerifier,
	})
	if err != nil {
		t.Fatalf("Start seallink server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	baseURL := "http://" + srv.HTTPAddr()

	// C3-04: Public discovery endpoints (/healthz and /v1/auth/methods) require no auth & expose zero secrets.
	status, hz, hzHdr := ssoHTTPJSON(t, baseURL, http.MethodGet, "/healthz", "", nil)
	if status != http.StatusOK || hz["status"] != "ok" || hz["ok"] != true {
		t.Fatalf("/healthz = (%d, %v)", status, hz)
	}
	if hzHdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("/healthz Cache-Control = %q, want no-store", hzHdr.Get("Cache-Control"))
	}
	authInfo, _ := hz["auth"].(map[string]any)
	if authInfo["provider"] != "seallink" || authInfo["seallink_enabled"] != true || authInfo["service_id"] != "haligward-lease.local" {
		t.Fatalf("/healthz auth = %v", authInfo)
	}

	status, methods, mHdr := ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/auth/methods", "", nil)
	if status != http.StatusOK || methods["provider"] != "seallink" || methods["seallink_enabled"] != true || methods["token_enabled"] != false || methods["service_id"] != "haligward-lease.local" {
		t.Fatalf("/v1/auth/methods = (%d, %v)", status, methods)
	}
	if mHdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("/v1/auth/methods Cache-Control = %q, want no-store", mHdr.Get("Cache-Control"))
	}
	for _, secretKey := range []string{"bootstrap_admins", "state_file", "registry"} {
		if _, leaked := methods[secretKey]; leaked {
			t.Fatalf("/v1/auth/methods leaked %q", secretKey)
		}
	}

	// C3-01 negative: unauthenticated & legacy authstub tokens rejected in seallink mode.
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/status = %d, want 401", status)
	}
	stubTok, err := authstub.SignHS256(authstub.Identity{
		Issuer:    authstub.DefaultIssuer,
		Subject:   "legacy-admin",
		Kind:      authstub.KindAgent,
		IssuedAt:  baseTime.Unix(),
		ExpiresAt: baseTime.Add(time.Hour).Unix(),
	}, stubSecret, "")
	if err != nil {
		t.Fatalf("sign stub token: %v", err)
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", stubTok, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("legacy stub token in seallink mode = %d, want 401", status)
	}

	// C3-02: Superadmin login gets 20m TTL, role=superadmin, is_superadmin=true.
	superTok, superResp := ssoLoginAs(t, baseURL, res, "id/owner", "")
	if superResp["role"] != rbacadmin.RoleSuperAdmin || superResp["is_superadmin"] != true {
		t.Fatalf("superadmin verify resp = %v", superResp)
	}
	superExp := int64(superResp["expires_at"].(float64))
	if superExp-baseTime.Unix() != int64((20*time.Minute)/time.Second) {
		t.Fatalf("superadmin TTL = %ds, want 1200s", superExp-baseTime.Unix())
	}

	status, me, _ := ssoHTTPJSON(t, baseURL, http.MethodGet, "/auth/me", superTok, nil)
	if status != http.StatusOK || me["role"] != rbacadmin.RoleSuperAdmin || me["is_superadmin"] != true {
		t.Fatalf("superadmin /auth/me = (%d, %v)", status, me)
	}

	// C3-04: Pre-approve id/owner.admin as daily admin BEFORE first login (zero guest-queue dance!).
	status, appResp, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/sso/approve", superTok, map[string]any{
		"name": "id/owner.admin",
		"role": "admin",
	})
	if status != http.StatusOK {
		t.Fatalf("pre-approve id/owner.admin = (%d, %v)", status, appResp)
	}
	// Pre-approving unknown registry name returns 404.
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/sso/approve", superTok, map[string]any{
		"name": "id/nobody",
		"role": "user",
	})
	if status != http.StatusNotFound {
		t.Fatalf("pre-approve unknown name = %d, want 404", status)
	}

	// First login of pre-approved id/owner.admin gets role=admin and 8h TTL immediately!
	adminTok, adminResp := ssoLoginAs(t, baseURL, res, "id/owner.admin", "")
	if adminResp["role"] != rbacadmin.RoleAdmin || adminResp["is_superadmin"] != false {
		t.Fatalf("daily admin verify resp = %v", adminResp)
	}
	adminExp := int64(adminResp["expires_at"].(float64))
	if adminExp-baseTime.Unix() != int64((8*time.Hour)/time.Second) {
		t.Fatalf("daily admin TTL = %ds, want 28800s", adminExp-baseTime.Unix())
	}

	// C3-03: Daily admin manages resources/pools, pre-approves scoped user, but gets 403 SUPERADMIN_REQUIRED on break-glass ops.
	status, addResp, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/resources", adminTok, map[string]any{
		"tag": "build.go-test", "resource_id": "runner-01", "mode": "manual",
	})
	if status != http.StatusOK || addResp["state"] != "added" {
		t.Fatalf("daily admin resource.add = (%d, %v)", status, addResp)
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/resources", adminTok, map[string]any{
		"tag": "build.other", "resource_id": "other-01", "mode": "manual",
	})
	if status != http.StatusOK {
		t.Fatalf("daily admin add build.other = %d", status)
	}

	// Daily admin cannot save custom roles or revoke superadmin -> 403 SUPERADMIN_REQUIRED.
	status, roleErr, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/roles", adminTok, map[string]any{
		"slug": "ops_observer", "scope": "project", "capabilities": []string{"leases.read"},
	})
	if status != http.StatusForbidden || roleErr["code"] != rbacadmin.CodeSuperadminRequired {
		t.Fatalf("daily admin roles.save = (%d, %v), want 403 SUPERADMIN_REQUIRED", status, roleErr)
	}
	status, revSuperErr, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/sso/revoke", adminTok, map[string]any{
		"name": "id/owner",
	})
	if status != http.StatusForbidden || revSuperErr["code"] != rbacadmin.CodeSuperadminRequired {
		t.Fatalf("daily admin revoke superadmin = (%d, %v), want 403 SUPERADMIN_REQUIRED", status, revSuperErr)
	}

	// Superadmin CAN save & delete custom role preset; immutable built-ins refused.
	status, savedRole, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/roles", superTok, map[string]any{
		"slug": "ops_observer", "scope": "project", "capabilities": []string{"leases.read"},
	})
	if status != http.StatusOK || savedRole["role"] == nil {
		t.Fatalf("superadmin roles.save = (%d, %v)", status, savedRole)
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodDelete, "/v1/roles/ops_observer", superTok, nil)
	if status != http.StatusOK {
		t.Fatalf("superadmin roles.delete = %d, want 200", status)
	}

	// Daily admin pre-approves id/owner.agent as scoped consumer on tag:build.go-test.
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/sso/approve", adminTok, map[string]any{
		"name":       "id/owner.agent",
		"role":       "user",
		"project_id": "tag:build.go-test",
		"level":      "consumer",
	})
	if status != http.StatusOK {
		t.Fatalf("approve scoped user = %d", status)
	}
	agentTok, _ := ssoLoginAs(t, baseURL, res, "id/owner.agent", "")
	// Scoped user acquires build.go-test -> 200 granted; build.other -> 403 forbidden.
	status, acqResp, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/leases/acquire", agentTok, map[string]any{
		"tag": "build.go-test", "duration_ns": int64(5 * time.Minute), "wait_mode": "no_wait",
	})
	if status != http.StatusOK || acqResp["state"] != "granted" {
		t.Fatalf("scoped consumer acquire build.go-test = (%d, %v)", status, acqResp)
	}
	status, denyOther, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/leases/acquire", agentTok, map[string]any{
		"tag": "build.other", "duration_ns": int64(5 * time.Minute), "wait_mode": "no_wait",
	})
	if status != http.StatusForbidden || denyOther["code"] != "forbidden" {
		t.Fatalf("scoped consumer acquire build.other = (%d, %v), want 403 forbidden", status, denyOther)
	}

	// C3-03: Guest is strictly fail-closed (403) on all lease & SSO admin endpoints, allowed /auth/me.
	guestTok, guestResp := ssoLoginAs(t, baseURL, res, "id/stranger", "")
	if guestResp["role"] != rbacadmin.RoleGuest {
		t.Fatalf("guest verify role = %v, want guest", guestResp["role"])
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, "/auth/me", guestTok, nil)
	if status != http.StatusOK {
		t.Fatalf("guest /auth/me = %d, want 200", status)
	}
	for _, ep := range []string{"/v1/status", "/v1/sso/status", "/v1/sso/identities"} {
		status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, ep, guestTok, nil)
		if status != http.StatusForbidden {
			t.Fatalf("guest GET %s = %d, want 403", ep, status)
		}
	}

	// Invite draft + revoke via rbacadmin.
	status, invDraft, _ := ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/sso/invites", adminTok, map[string]any{
		"project_id": "tag:build.go-test", "level": "consumer", "ttl": "1h",
	})
	if status != http.StatusOK || invDraft["cli_command"] == "" || invDraft["jti"] == "" {
		t.Fatalf("mint invite draft = (%d, %v)", status, invDraft)
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/sso/invites/revoke", adminTok, map[string]any{
		"jti": invDraft["jti"],
	})
	if status != http.StatusOK {
		t.Fatalf("revoke invite = %d, want 200", status)
	}

	// Revoking/disabling id/owner.agent immediately blocks unexpired session with 403 forbidden.
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodPost, "/v1/sso/revoke", adminTok, map[string]any{
		"name": "id/owner.agent",
	})
	if status != http.StatusOK {
		t.Fatalf("revoke id/owner.agent = %d, want 200", status)
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", agentTok, nil)
	if status != http.StatusForbidden {
		t.Fatalf("disabled agent /v1/status = %d, want 403", status)
	}

	// C3-02: Advance clock 25m -> superadmin 20m session expired (401), daily admin 8h session still valid (200)!
	clk.set(Sample{Wall: baseTime.Add(25 * time.Minute), MonotonicNS: 1000 + int64(25*time.Minute), BootSessionID: "11111111-1111-1111-1111-111111111111"})
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", superTok, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("expired superadmin /v1/status = %d, want 401", status)
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", adminTok, nil)
	if status != http.StatusOK {
		t.Fatalf("active daily admin after 25m /v1/status = %d, want 200", status)
	}

	// DELETE /v1/auth/session durably revokes daily admin session -> 401 afterwards.
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodDelete, "/v1/auth/session", adminTok, nil)
	if status != http.StatusOK {
		t.Fatalf("DELETE /v1/auth/session = %d, want 200", status)
	}
	status, _, _ = ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", adminTok, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("logged-out daily admin /v1/status = %d, want 401", status)
	}
}

// TestConformanceSPEC003DualAuthMode verifies dual mode accepts both SealLink
// slsso_ bearers and legacy authstub tokens cleanly.
func TestConformanceSPEC003DualAuthMode(t *testing.T) {
	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clk := newControlledLeaseClock(Sample{Wall: baseTime, MonotonicNS: 1000, BootSessionID: "22222222-2222-2222-2222-222222222222"})
	res := newSSOTestResolver(t, "id/owner")
	secret := []byte("0123456789abcdef0123456789abcdef")
	verifier, err := authstub.NewMultiKeyJWSVerifier(authstub.VerifierConfig{
		HMACSecret: secret,
		Now:        func() time.Time { s, _ := readClockSample(clk); return s.Wall },
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := ssoShortDir(t)
	srv, err := Start(Config{
		StateDir:                     dir,
		SocketPath:                   filepath.Join(dir, "s.sock"),
		HTTPListenAddr:               "127.0.0.1:0",
		Clock:                        clk,
		AuthProvider:                 AuthProviderDual,
		SealLinkServiceID:            "haligward-lease.local",
		SealLinkBootstrapSuperadmins: []string{"id/owner"},
		SealLinkResolver:             res,
		IdentityVerifier:             verifier,
		BootstrapAdmins:              []string{"legacy-admin"},
	})
	if err != nil {
		t.Fatalf("Start dual server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	baseURL := "http://" + srv.HTTPAddr()

	ssoTok, _ := ssoLoginAs(t, baseURL, res, "id/owner", "")
	if st, _, _ := ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", ssoTok, nil); st != http.StatusOK {
		t.Fatalf("dual mode seallink token status = %d, want 200", st)
	}
	stubTok, err := authstub.SignHS256(authstub.Identity{
		Issuer: authstub.DefaultIssuer, Subject: "legacy-admin", Kind: authstub.KindAgent,
		IssuedAt: baseTime.Unix(), ExpiresAt: baseTime.Add(time.Hour).Unix(),
	}, secret, "")
	if err != nil {
		t.Fatal(err)
	}
	if st, _, _ := ssoHTTPJSON(t, baseURL, http.MethodGet, "/v1/status", stubTok, nil); st != http.StatusOK {
		t.Fatalf("dual mode stub token status = %d, want 200", st)
	}
}
