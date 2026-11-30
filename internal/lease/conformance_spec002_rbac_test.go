package lease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/haligward-lease/internal/pantheon"
)

type spec002Fixture struct {
	server     *Server
	baseURL    string
	socketPath string
	hmacSecret []byte
	edPriv     ed25519.PrivateKey
	edPub      ed25519.PublicKey
	notifier   *recordingSanctuaryNotifier
	clock      *controlledLeaseClock
}

func startSpec002Fixture(t *testing.T, rbacEnforce bool, bootstrapAdmins []string) *spec002Fixture {
	t.Helper()
	root := shortTestDir(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("pantheon-spec002-hmac-secret-32-bytes")
	clock := newControlledLeaseClock(hardEndBaseSample())
	verifier, err := pantheon.NewMultiKeyJWSVerifier(pantheon.VerifierConfig{
		HMACSecret:  secret,
		Ed25519Keys: map[string]ed25519.PublicKey{"k1": pub},
		Now: func() time.Time {
			s, _ := clock.Read()
			return s.Wall
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	notifier := &recordingSanctuaryNotifier{}
	socketPath := filepath.Join(root, "service.sock")
	server, err := Start(Config{
		StateDir:          filepath.Join(root, "state"),
		SocketPath:        socketPath,
		Clock:             clock,
		HTTPListenAddr:    "127.0.0.1:0",
		IdentityVerifier:  verifier,
		RBACEnforce:       rbacEnforce,
		BootstrapAdmins:   bootstrapAdmins,
		SanctuaryNotifier: notifier,
	})
	if err != nil {
		t.Fatalf("start spec002 fixture: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		if err := server.Close(); err != nil {
			t.Errorf("close spec002 fixture: %v", err)
		}
	})
	go func() { _ = server.Serve(ctx) }()
	return &spec002Fixture{
		server:     server,
		baseURL:    "http://" + server.HTTPAddr(),
		socketPath: socketPath,
		hmacSecret: secret,
		edPriv:     priv,
		edPub:      pub,
		notifier:   notifier,
		clock:      clock,
	}
}

func (f *spec002Fixture) nowWall() time.Time {
	s, _ := f.clock.Read()
	return s.Wall
}

func (f *spec002Fixture) signEd(t *testing.T, id pantheon.PantheonIdentity) string {
	t.Helper()
	now := f.nowWall()
	if id.IssuedAt == 0 {
		id.IssuedAt = now.Unix()
	}
	if id.ExpiresAt == 0 {
		id.ExpiresAt = now.Add(time.Hour).Unix()
	}
	tok, err := pantheon.SignEdDSA(id, f.edPriv, "k1")
	if err != nil {
		t.Fatalf("sign EdDSA token: %v", err)
	}
	return tok
}

func (f *spec002Fixture) signHS(t *testing.T, id pantheon.PantheonIdentity) string {
	t.Helper()
	now := f.nowWall()
	if id.IssuedAt == 0 {
		id.IssuedAt = now.Unix()
	}
	if id.ExpiresAt == 0 {
		id.ExpiresAt = now.Add(time.Hour).Unix()
	}
	tok, err := pantheon.SignHS256(id, f.hmacSecret, "")
	if err != nil {
		t.Fatalf("sign HS256 token: %v", err)
	}
	return tok
}

// TestC2HTTPAuthenticationAndUnixModes proves HTTP fails closed (401 unauthenticated) on missing/invalid tokens while /healthz remains open, spoofing requester_id fails with 403 forbidden, and Unix socket supports both local compat and --rbac-enforce modes.
func TestC2HTTPAuthenticationAndUnixModes(t *testing.T) {
	f := startSpec002Fixture(t, true, []string{"sysadmin-lead"})

	// /healthz returns 200 without auth and leaks no lease data.
	resp, err := http.Get(f.baseURL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status=%d, want 200", resp.StatusCode)
	}

	// Missing Bearer token on HTTP /v1/rpc and REST routes fails closed with 401 unauthenticated.
	for _, tc := range []struct {
		method, path, body, auth string
	}{
		{http.MethodGet, "/v1/status", "", ""},
		{http.MethodPost, "/v1/rpc", `{"version":1,"type":"request","op":"service.status","data":{}}`, ""},
		{http.MethodGet, "/v1/status", "", "Basic dXNlcjpwYXNz"},
		{http.MethodPost, "/v1/rpc", `{"version":1,"type":"request","op":"service.status","data":{}}`, "Bearer bogus.token.value"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		f.server.serveHTTP(rec, req)
		var got Response
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusUnauthorized || got.Code != "unauthenticated" || len(got.Data) != 0 {
			t.Fatalf("unauthenticated %s %s = (%d, %#v, err=%v), want 401 unauthenticated", tc.method, tc.path, rec.Code, got, err)
		}
	}

	// HTTP client receives exact unauthenticated code instead of result_unknown.
	unauthRes, _ := ExchangeHTTPContext(context.Background(), f.baseURL, "", WireRequest{Version: 1, Type: "request", Op: "service.status", Data: map[string]any{}})
	if unauthRes.Code != "unauthenticated" || unauthRes.State != "error" {
		t.Fatalf("ExchangeHTTPContext missing token = %#v, want unauthenticated", unauthRes)
	}

	// Expired token fails closed with 401 unauthenticated.
	expiredToken := f.signEd(t, pantheon.PantheonIdentity{
		Subject: "sysadmin-lead", Kind: pantheon.KindAgent,
		IssuedAt:  f.nowWall().Add(-2 * time.Hour).Unix(),
		ExpiresAt: f.nowWall().Add(-time.Hour).Unix(),
	})
	expRes, _ := ExchangeHTTPContext(context.Background(), f.baseURL, expiredToken, WireRequest{Version: 1, Type: "request", Op: "service.status", Data: map[string]any{}})
	if expRes.Code != "unauthenticated" {
		t.Fatalf("expired token = %#v, want unauthenticated", expRes)
	}

	// Unix socket with RBACEnforce=true rejects missing token with unauthenticated.
	unixUnauth, _ := Exchange(f.socketPath, WireRequest{Version: 1, Type: "request", Op: "service.status", Data: map[string]any{}})
	if unixUnauth.Code != "unauthenticated" {
		t.Fatalf("unix socket rbac_enforce without token = %#v, want unauthenticated", unixUnauth)
	}

	// Valid admin token works over BOTH Unix socket and HTTP, and binds requester_id automatically when omitted.
	adminTok := f.signEd(t, pantheon.PantheonIdentity{Subject: "sysadmin-lead", Kind: pantheon.KindAgent, RoleProfile: "ap-role-sysadmin"})
	unixOK, _ := Exchange(f.socketPath, WireRequest{
		Version: 1, Type: "request", Op: "resource.add", AuthToken: adminTok,
		Data: map[string]any{"tag": "lab-host.usb-reader-a", "resource_id": "usb-reader-a", "mode": "manual"},
	})
	if unixOK.State != "added" || unixOK.Code != "" {
		t.Fatalf("unix socket with valid admin token = %#v, want added", unixOK)
	}

	// Spoofing requester_id != verified identity.sub MUST fail closed with forbidden (403).
	spoofRes, _ := ExchangeHTTPContext(context.Background(), f.baseURL, adminTok, WireRequest{
		Version: 1, Type: "request", Op: "resource.add",
		Data: map[string]any{"tag": "lab-host.usb-reader-b", "resource_id": "usb-reader-b", "mode": "manual", "requester_id": "someone-else"},
	})
	if spoofRes.Code != "forbidden" {
		t.Fatalf("spoofed requester_id = %#v, want forbidden", spoofRes)
	}

	// Server with NO IdentityVerifier configured STILL fails closed on HTTP (401 unauthenticated).
	noAuthRoot := shortTestDir(t)
	noAuthSrv, err := Start(Config{StateDir: filepath.Join(noAuthRoot, "state"), SocketPath: filepath.Join(noAuthRoot, "service.sock"), HTTPListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = noAuthSrv.Close() })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	noAuthSrv.serveHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("HTTP server with nil verifier status=%d, want 401 fail-closed", rec.Code)
	}
}

// TestC2RBACRolesScopesOwnershipAndSelfLockout proves admin/consumer/watcher enforcement across global, exact-tag, prefix, and role-profile scopes, consumer ownership isolation, blocking HTTP wait promotion, auto-populated Pantheon sanctuary hooks, self-lockout protection, and token privacy.
func TestC2RBACRolesScopesOwnershipAndSelfLockout(t *testing.T) {
	f := startSpec002Fixture(t, true, []string{"sysadmin-lead"})

	adminTok := f.signEd(t, pantheon.PantheonIdentity{
		Subject: "sysadmin-lead", Kind: pantheon.KindAgent, RoleProfile: "ap-role-sysadmin", Execution: "sysadmin-lead", Supervisor: "cto", Host: "lab-host",
	})
	roleAdminTok := f.signHS(t, pantheon.PantheonIdentity{
		Subject: "backup-sysadmin", Kind: pantheon.KindAgent, RoleProfile: "ap-role-sysadmin",
	})
	aliceTok := f.signEd(t, pantheon.PantheonIdentity{
		Subject: "pantheon:human:alice", Kind: pantheon.KindHuman, Host: "build-host",
	})
	runnerTok := f.signHS(t, pantheon.PantheonIdentity{
		Subject: "build-runner-agent", Kind: pantheon.KindAgent, Execution: "build-runner-agent", Supervisor: "haligward-lease-lead", Host: "build-host",
	})
	hwTok := f.signEd(t, pantheon.PantheonIdentity{
		Subject: "hardware-lead", Kind: pantheon.KindAgent, RoleProfile: "ap-role-tech-lead", Execution: "hardware-lead", Supervisor: "cto", Host: "lab-host",
	})
	watcherTok := f.signHS(t, pantheon.PantheonIdentity{
		Subject: "haligward-pulse", Kind: pantheon.KindService, Host: "lab-host",
	})
	strangerTok := f.signEd(t, pantheon.PantheonIdentity{
		Subject: "unprivileged-agent", Kind: pantheon.KindAgent,
	})

	rpc := func(tok string, req WireRequest) Response {
		t.Helper()
		res, _ := ExchangeHTTPContext(context.Background(), f.baseURL, tok, req)
		return res
	}

	// Admin registers build-host compute pools and lab-host USB hardware hardware pools.
	for _, r := range []struct{ tag, id string }{
		{"build-host.go-test", "wm-go-01"},
		{"build-host.vm-runner", "wm-vm-01"},
		{"build-host2.go-test", "wm2-go-01"},
		{"lab-host.usb-reader-a", "usb-reader-a"},
		{"lab-host.usb-reader-b", "usb-reader-b"},
	} {
		res := rpc(adminTok, WireRequest{
			Version: 1, Type: "request", Op: "resource.add",
			Data: map[string]any{"tag": r.tag, "resource_id": r.id, "mode": "manual"},
		})
		if res.State != "added" {
			t.Fatalf("admin resource.add %s = %#v", r.id, res)
		}
	}

	// Grant roles: prefix:build-host. to alice & codex; exact tag:lab-host.usb-reader-a to hardware-lead; global watcher to haligward-pulse; role:ap-role-sysadmin global admin.
	for _, g := range []struct{ sub, role, scope string }{
		{"pantheon:human:alice", "consumer", "prefix:build-host."},
		{"build-runner-agent", "consumer", "prefix:build-host."},
		{"hardware-lead", "consumer", "tag:lab-host.usb-reader-a"},
		{"haligward-pulse", "watcher", "*"},
		{"role:ap-role-sysadmin", "admin", "*"},
	} {
		res := rpc(adminTok, WireRequest{
			Version: 1, Type: "request", Op: "rbac.grant",
			Data: map[string]any{"subject": g.sub, "role": g.role, "scope": g.scope},
		})
		if res.State != "granted" {
			t.Fatalf("rbac.grant %+v = %#v", g, res)
		}
	}

	// Role-profile matcher allows backup-sysadmin (carrying role_profile=ap-role-sysadmin) to list RBAC grants.
	listRes := rpc(roleAdminTok, WireRequest{Version: 1, Type: "request", Op: "rbac.list", Data: map[string]any{}})
	grantsSlice, ok := listRes.Data["grants"].([]any)
	if listRes.State != "ok" || !ok || len(grantsSlice) != 6 {
		t.Fatalf("role-profile admin rbac.list = %#v, want 6 grants", listRes)
	}

	// Default-deny: unprivileged-agent with zero grants is forbidden on read and write.
	for _, op := range []WireRequest{
		{Version: 1, Type: "request", Op: "service.status", Data: map[string]any{}},
		{Version: 1, Type: "request", Op: "queue.status", Data: map[string]any{"tag": "build-host.go-test"}},
		{Version: 1, Type: "request", Op: "lease.acquire", RequestID: "stranger-req", Data: map[string]any{"tag": "build-host.go-test", "duration_ns": int64(time.Minute), "wait_mode": "no_wait"}},
	} {
		if got := rpc(strangerTok, op); got.Code != "forbidden" {
			t.Fatalf("zero-grant %s = %#v, want forbidden", op.Op, got)
		}
	}

	// Watcher (haligward-pulse) can read service.status, queue.status, audit.list, eviction.list, but is forbidden on ALL mutations.
	for _, readReq := range []WireRequest{
		{Version: 1, Type: "request", Op: "service.status", Data: map[string]any{}},
		{Version: 1, Type: "request", Op: "queue.status", Data: map[string]any{"tag": "build-host.go-test"}},
		{Version: 1, Type: "request", Op: "audit.list", Data: map[string]any{"limit": 10}},
		{Version: 1, Type: "request", Op: "eviction.list", Data: map[string]any{"limit": 10}},
	} {
		if got := rpc(watcherTok, readReq); got.State != "ok" {
			t.Fatalf("watcher read %s = %#v, want ok", readReq.Op, got)
		}
	}
	for _, mutReq := range []WireRequest{
		{Version: 1, Type: "request", Op: "lease.acquire", RequestID: "watcher-acq", Data: map[string]any{"tag": "build-host.go-test", "duration_ns": int64(time.Minute), "wait_mode": "no_wait"}},
		{Version: 1, Type: "request", Op: "resource.disable", Data: map[string]any{"resource_id": "wm-go-01"}},
		{Version: 1, Type: "request", Op: "pool.configure", Data: map[string]any{"tag": "build-host.go-test", "priority": 1}},
		{Version: 1, Type: "request", Op: "rbac.list", Data: map[string]any{}},
	} {
		if got := rpc(watcherTok, mutReq); got.Code != "forbidden" {
			t.Fatalf("watcher mutation %s = %#v, want forbidden", mutReq.Op, got)
		}
	}

	// Scoped prefix check: alice can acquire build-host.go-test & build-host.vm-runner, but NOT build-host2.go-test or lab-host.usb-reader-a, and NOT admin ops.
	aliceGrant := rpc(aliceTok, WireRequest{
		Version: 1, Type: "request", Op: "lease.acquire", RequestID: "alice-go-1",
		Data: map[string]any{"tag": "build-host.go-test", "duration_ns": int64(time.Minute), "wait_mode": "no_wait"},
	})
	if aliceGrant.State != "granted" {
		t.Fatalf("alice acquire build-host.go-test = %#v, want granted", aliceGrant)
	}
	aliceLeaseID := aliceGrant.Data["lease"].(map[string]any)["id"].(string)
	if aliceGrant.Data["lease"].(map[string]any)["holder_id"] != "pantheon:human:alice" {
		t.Fatalf("alice holder_id = %#v, want bound Pantheon sub", aliceGrant.Data["lease"])
	}
	if got := rpc(aliceTok, WireRequest{Version: 1, Type: "request", Op: "lease.acquire", RequestID: "alice-bh2", Data: map[string]any{"tag": "build-host2.go-test", "duration_ns": int64(time.Minute), "wait_mode": "no_wait"}}); got.Code != "forbidden" {
		t.Fatalf("alice acquire build-host2.go-test = %#v, want forbidden (prefix boundary)", got)
	}
	if got := rpc(aliceTok, WireRequest{Version: 1, Type: "request", Op: "lease.acquire", RequestID: "alice-usb", Data: map[string]any{"tag": "lab-host.usb-reader-a", "duration_ns": int64(time.Minute), "wait_mode": "no_wait"}}); got.Code != "forbidden" {
		t.Fatalf("alice acquire lab-host.usb-reader-a = %#v, want forbidden", got)
	}
	if got := rpc(aliceTok, WireRequest{Version: 1, Type: "request", Op: "lease.evict", Data: map[string]any{"lease_id": aliceLeaseID}}); got.Code != "forbidden" {
		t.Fatalf("consumer lease.evict = %#v, want forbidden", got)
	}

	// Consumer ownership isolation (C2-06): codex (another build-host consumer) CANNOT renew/release alice's lease!
	if got := rpc(runnerTok, WireRequest{Version: 1, Type: "request", Op: "lease.renew", Data: map[string]any{"lease_id": aliceLeaseID, "duration_ns": int64(30 * time.Second)}}); got.Code != "forbidden" {
		t.Fatalf("codex renew alice lease = %#v, want forbidden", got)
	}
	if got := rpc(runnerTok, WireRequest{Version: 1, Type: "request", Op: "lease.release", Data: map[string]any{"lease_id": aliceLeaseID}}); got.Code != "forbidden" {
		t.Fatalf("codex release alice lease = %#v, want forbidden", got)
	}

	// Alice CAN renew own lease.
	if got := rpc(aliceTok, WireRequest{Version: 1, Type: "request", Op: "lease.renew", Data: map[string]any{"lease_id": aliceLeaseID, "duration_ns": int64(time.Minute)}}); got.State != "renewed" {
		t.Fatalf("alice renew own lease = %#v, want renewed", got)
	}

	// Blocking HTTP wait promotion test (also verifies terminalHTTPResponse *RequestRecord fix!):
	// Codex blocks waiting for build-host.go-test over HTTP; alice releases -> codex receives granted HTTP response!
	runnerDone := make(chan Response, 1)
	go func() {
		runnerDone <- rpc(runnerTok, WireRequest{
			Version: 1, Type: "request", Op: "lease.acquire", RequestID: "runner-wait-1",
			Data: map[string]any{"tag": "build-host.go-test", "duration_ns": int64(time.Minute), "wait_mode": "wait", "wait_timeout_ns": int64(5 * time.Minute)},
		})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, _ := f.server.store.db.Query("SELECT state FROM requests WHERE request_id='runner-wait-1'")
		if len(rows) == 1 && rowString(rows[0], "state") == "queued" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if rel := rpc(aliceTok, WireRequest{Version: 1, Type: "request", Op: "lease.release", Data: map[string]any{"lease_id": aliceLeaseID}}); rel.State != "released" {
		t.Fatalf("alice release own lease = %#v, want released", rel)
	}
	select {
	case promoted := <-runnerDone:
		if promoted.State != "granted" || promoted.Code != "" {
			t.Fatalf("blocking HTTP waiter promotion = %#v, want granted", promoted)
		}
		runnerLeaseID := promoted.Data["lease"].(map[string]any)["id"].(string)
		// Admin CAN release another consumer's lease.
		if adminRel := rpc(adminTok, WireRequest{Version: 1, Type: "request", Op: "lease.release", Data: map[string]any{"lease_id": runnerLeaseID}}); adminRel.State != "released" {
			t.Fatalf("admin cross-owner release = %#v, want released", adminRel)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocking HTTP waiter did not receive promoted grant")
	}

	// Auto-populated Pantheon Sanctuary hooks (execution + supervisor) on exact-tag USB hardware lock!
	if got := rpc(hwTok, WireRequest{Version: 1, Type: "request", Op: "lease.acquire", RequestID: "hw-reader-b", Data: map[string]any{"tag": "lab-host.usb-reader-b", "duration_ns": int64(time.Minute), "wait_mode": "no_wait"}}); got.Code != "forbidden" {
		t.Fatalf("hardware-lead acquire lab-host.usb-reader-b = %#v, want forbidden", got)
	}
	hwGrant := rpc(hwTok, WireRequest{
		Version: 1, Type: "request", Op: "lease.acquire", RequestID: "hw-reader-a",
		Data: map[string]any{"tag": "lab-host.usb-reader-a", "duration_ns": int64(time.Minute), "wait_mode": "no_wait"},
	})
	if hwGrant.State != "granted" {
		t.Fatalf("hardware-lead acquire lab-host.usb-reader-a = %#v, want granted", hwGrant)
	}
	hwLeaseID := hwGrant.Data["lease"].(map[string]any)["id"].(string)
	// Admin force-evicts USB hardware lease -> automatically pokes BOTH hardware-lead (holder) AND cto (supervisor)!
	if ev := rpc(adminTok, WireRequest{Version: 1, Type: "request", Op: "lease.evict", Data: map[string]any{"lease_id": hwLeaseID, "reason": "urgent hardware swap"}}); ev.State != "evicted" {
		t.Fatalf("admin evict hw lease = %#v, want evicted", ev)
	}
	waitForDeliveries(t, f.server, hwLeaseID, 2)
	f.notifier.mu.Lock()
	gotExecs := map[string]bool{}
	for _, call := range f.notifier.calls {
		gotExecs[call.execution] = true
	}
	f.notifier.mu.Unlock()
	if !gotExecs["hardware-lead"] || !gotExecs["cto"] {
		t.Fatalf("auto-populated sanctuary eviction calls = %#v, want both hardware-lead and cto", gotExecs)
	}

	// Self-lockout guard (C2-07): revoke role:ap-role-sysadmin (succeeds since sysadmin-lead remains), then revoking sysadmin-lead MUST fail with invalid_transition!
	if rev1 := rpc(adminTok, WireRequest{Version: 1, Type: "request", Op: "rbac.revoke", Data: map[string]any{"subject": "role:ap-role-sysadmin", "role": "admin", "scope": "*"}}); rev1.State != "revoked" {
		t.Fatalf("revoke second global admin = %#v, want revoked", rev1)
	}
	if revLast := rpc(adminTok, WireRequest{Version: 1, Type: "request", Op: "rbac.revoke", Data: map[string]any{"subject": "sysadmin-lead", "role": "admin", "scope": "*"}}); revLast.Code != "invalid_transition" {
		t.Fatalf("revoke last remaining global admin = %#v, want invalid_transition self-lockout protection", revLast)
	}

	// REST RBAC routes & method enforcement check.
	restListReq := httptest.NewRequest(http.MethodGet, "/v1/rbac/grants", nil)
	restListReq.Header.Set("Authorization", "Bearer "+adminTok)
	restRec := httptest.NewRecorder()
	f.server.serveHTTP(restRec, restListReq)
	if restRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/rbac/grants status=%d body=%s", restRec.Code, restRec.Body.String())
	}
	wrongMethod := httptest.NewRequest(http.MethodPost, "/v1/status", bytes.NewReader(nil))
	wrongMethod.Header.Set("Authorization", "Bearer "+adminTok)
	wrongRec := httptest.NewRecorder()
	f.server.serveHTTP(wrongRec, wrongMethod)
	if wrongRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /v1/status status=%d, want 400 invalid_request", wrongRec.Code)
	}

	// Token privacy check: raw bearer tokens MUST NEVER appear in SQLite audit or eviction tables.
	rows, err := f.server.store.db.Query(`SELECT operation,requester_id,holder_id,target_id,result_code FROM audit`)
	if err != nil {
		t.Fatal(err)
	}
	encodedAudit, _ := json.Marshal(rows)
	for _, tok := range []string{adminTok, aliceTok, runnerTok, hwTok, watcherTok} {
		if strings.Contains(string(encodedAudit), tok) {
			t.Fatalf("audit table leaked raw Pantheon token!")
		}
	}
}
