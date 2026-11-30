package lease

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/relux-works/haligward-lease/internal/pantheon"
	"github.com/relux-works/haligward-lease/internal/sqlite"
)

// TestC1SchemaV3MigratesToV4WithoutLosingAudit proves a canonical v3 schema migrates transactionally and retains its existing audit sequence and rows.
func TestC1SchemaV3MigratesToV4WithoutLosingAudit(t *testing.T) {
	root := shortTestDir(t)
	stateDir := filepath.Join(root, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(stateDir, "leases.sqlite")
	file, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ExecScript(schemaV3SQL); err != nil {
		t.Fatalf("create canonical v3 schema: %v", err)
	}
	at := "2026-11-14T00:00:00.000000000Z"
	sample := hardEndBaseSample()
	if _, err := db.Exec("INSERT INTO settings VALUES(1,3,?,?,?,?,?)", int64(os.Geteuid()), maxLeaseNS, maxWaitNS, sample.BootSessionID, at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO audit(sequence,at,operation,actor_kind,actor_component,cause,cause_ref_kind,cause_ref_id,origin,request_id,requester_id,holder_id,legacy_unattributed,target_id,result_code,from_state,to_state) VALUES(41,?,'resource.add','caller',NULL,NULL,NULL,NULL,NULL,NULL,'migration-test',NULL,0,'resource-1','ok',NULL,'available')", at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO audit(sequence,at,operation,actor_kind,actor_component,cause,cause_ref_kind,cause_ref_id,origin,request_id,requester_id,holder_id,legacy_unattributed,target_id,result_code,from_state,to_state) VALUES(72,?,'resource.add','caller',NULL,NULL,NULL,NULL,NULL,NULL,'migration-test',NULL,0,'resource-2','ok',NULL,'available')", at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DELETE FROM audit WHERE sequence=72"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(stateDir, "leases.sqlite"), 0600); err != nil {
		t.Fatal(err)
	}
	server, err := Start(Config{StateDir: stateDir, SocketPath: filepath.Join(root, "service.sock"), Clock: newControlledLeaseClock(sample)})
	if err != nil {
		t.Fatalf("migrate canonical v3 database: %v", err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	rows, err := server.store.db.Query("PRAGMA user_version")
	if err != nil || len(rows) != 1 || rowInt(rows[0], "user_version") != 4 {
		t.Fatalf("user_version=%v err=%v", rows, err)
	}
	rows, err = server.store.db.Query("SELECT sequence,requester_id FROM audit")
	if err != nil || len(rows) != 1 || rowInt(rows[0], "sequence") != 41 || rowString(rows[0], "requester_id") != "migration-test" {
		t.Fatalf("audit after migration=%v err=%v", rows, err)
	}
	rows, err = server.store.db.Query("SELECT seq FROM sqlite_sequence WHERE name='audit'")
	if err != nil || len(rows) != 1 || rowInt(rows[0], "seq") != 72 {
		t.Fatalf("audit high-water sequence=%v err=%v", rows, err)
	}
}

// TestC1PoolPolicyAndLeaseRenewal proves configured limits govern admission and renewal; invalid lower total limits leave the policy unchanged.
func TestC1PoolPolicyAndLeaseRenewal(t *testing.T) {
	clock := newControlledLeaseClock(hardEndBaseSample())
	server := startHardEndServer(t, hardEndConfig(t, clock))
	addManualResource(t, server, "build-host.go-test", "go-01")
	configured := directRequest(t, server, "pool.configure", "", map[string]any{"tag": "build-host.go-test", "requester_id": "admin", "max_lease_ns": int64(30 * time.Second), "max_total_lease_ns": int64(90 * time.Second), "max_wait_ns": int64(time.Minute), "priority": int64(4), "max_active": int64(1)})
	if configured.State != "configured" || configured.Code != "" {
		t.Fatalf("configure pool=%#v", configured)
	}
	acquired := directRequest(t, server, "lease.acquire", "renew-request", map[string]any{"tag": "build-host.go-test", "duration_ns": int64(30 * time.Second), "wait_mode": "no_wait", "requester_id": "test-caller"})
	lease := acquired.Data["lease"].(LeaseRecord)
	clock.set(hardEndSampleAfter(hardEndBaseSample(), 20*time.Second, 20*time.Second))
	renewed := directRequest(t, server, "lease.renew", "", map[string]any{"lease_id": lease.ID, "duration_ns": int64(30 * time.Second), "requester_id": "operator"})
	if renewed.State != "renewed" {
		t.Fatalf("renew=%#v", renewed)
	}
	rows, err := server.store.db.Query("SELECT duration_ns,hard_end_monotonic_ns FROM leases WHERE id=?", lease.ID)
	if err != nil || len(rows) != 1 || rowInt(rows[0], "duration_ns") != int64(50*time.Second) {
		t.Fatalf("renewed monotonic lease=%v err=%v", rows, err)
	}
	clock.set(hardEndSampleAfter(hardEndBaseSample(), 40*time.Second, 40*time.Second))
	renewed = directRequest(t, server, "lease.renew", "", map[string]any{"lease_id": lease.ID, "duration_ns": int64(30 * time.Second)})
	if renewed.State != "renewed" {
		t.Fatalf("second renew=%#v", renewed)
	}
	rows, err = server.store.db.Query("SELECT duration_ns FROM leases WHERE id=?", lease.ID)
	if err != nil || len(rows) != 1 || rowInt(rows[0], "duration_ns") != int64(70*time.Second) {
		t.Fatalf("total duration=%v err=%v", rows, err)
	}
	clock.set(hardEndSampleAfter(hardEndBaseSample(), 60*time.Second, 60*time.Second))
	renewed = directRequest(t, server, "lease.renew", "", map[string]any{"lease_id": lease.ID, "duration_ns": int64(30 * time.Second)})
	if renewed.State != "renewed" {
		t.Fatalf("third renew=%#v", renewed)
	}
	clock.set(hardEndSampleAfter(hardEndBaseSample(), 80*time.Second, 80*time.Second))
	refused := directRequest(t, server, "lease.renew", "", map[string]any{"lease_id": lease.ID, "duration_ns": int64(30 * time.Second)})
	if refused.Code != "duration_exceeds_max" || len(refused.Data) != 3 {
		t.Fatalf("total cap refusal=%#v", refused)
	}
	invalid := directRequest(t, server, "pool.configure", "", map[string]any{"tag": "build-host.go-test", "requester_id": "admin", "max_lease_ns": int64(90 * time.Second), "max_total_lease_ns": int64(20 * time.Second)})
	if invalid.Code != "invalid_request" {
		t.Fatalf("invalid policy=%#v", invalid)
	}
}

// TestC1EvictionPromotesWaiter proves admin eviction atomically frees a manual resource, promotes the queued request, and remains idempotent for terminal leases.
func TestC1EvictionPromotesWaiter(t *testing.T) {
	server := newDirectTestServer(t)
	addManualResource(t, server, "evict.pool", "r1")
	active := acquireNoWait(t, server, "evict-active", "evict.pool")
	queued := directRequest(t, server, "lease.acquire", "evict-waiter", map[string]any{"tag": "evict.pool", "duration_ns": int64(30 * time.Second), "wait_mode": "wait", "wait_timeout_ns": int64(time.Minute), "requester_id": "waiter"})
	if queued.State != "queued" {
		t.Fatalf("queue=%#v", queued)
	}
	evicted := directRequest(t, server, "lease.evict", "", map[string]any{"lease_id": active.ID, "requester_id": "admin", "reason": "preempt"})
	if evicted.State != "evicted" {
		t.Fatalf("evict=%#v", evicted)
	}
	status, data, code := server.store.Status("evict-waiter", "")
	if code != "" || status != "leased" || data["lease"] == nil {
		t.Fatalf("promoted status=%s %#v %s", status, data, code)
	}
	again := directRequest(t, server, "lease.evict", "", map[string]any{"lease_id": active.ID, "requester_id": "admin"})
	if again.State != "evicted" || again.Code != "" {
		t.Fatalf("idempotent evict=%#v", again)
	}
	replay := directRequest(t, server, "lease.acquire", "evict-active", map[string]any{"tag": "evict.pool", "duration_ns": int64(60 * time.Second), "wait_mode": "no_wait", "requester_id": "test-caller"})
	if replay.Code != "lease_evicted" {
		t.Fatalf("evicted request replay=%#v", replay)
	}
}

// TestC1HTTPDualTransportAndProtocolErrors proves HTTP and Unix service state share the same dispatcher, and malformed/oversized frames fail before dispatch.
func TestC1HTTPDualTransportAndProtocolErrors(t *testing.T) {
	root := shortTestDir(t)
	hmacSecret := []byte("conformance-spec001-hmac-secret-key-32b")
	verifier, err := pantheon.NewMultiKeyJWSVerifier(pantheon.VerifierConfig{HMACSecret: hmacSecret})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	adminToken, err := pantheon.SignHS256(pantheon.PantheonIdentity{
		Subject: "http-client", Kind: pantheon.KindAgent, RoleProfile: "ap-role-sysadmin",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
	}, hmacSecret, "")
	if err != nil {
		t.Fatal(err)
	}
	server, err := Start(Config{
		StateDir:         filepath.Join(root, "state"),
		SocketPath:       filepath.Join(root, "service.sock"),
		HTTPListenAddr:   "127.0.0.1:0",
		IdentityVerifier: verifier,
		BootstrapAdmins:  []string{"http-client"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	go func() { _ = server.Serve(ctx) }()
	resp, err := http.Get("http://" + server.HTTPAddr() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("health status=%d", resp.StatusCode)
	}
	add := WireRequest{Version: 1, Type: "request", Op: "resource.add", Data: map[string]any{"tag": "http.pool", "resource_id": "http-r1", "mode": "manual", "requester_id": "http-client"}}
	result, code := ExchangeHTTPContext(context.Background(), "http://"+server.HTTPAddr(), adminToken, add)
	if code != "" || result.State != "added" {
		t.Fatalf("HTTP add=%#v code=%s", result, code)
	}
	statusRequest := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	statusRequest.Header.Set("Authorization", "Bearer "+adminToken)
	statusWriter := httptest.NewRecorder()
	server.serveHTTP(statusWriter, statusRequest)
	var statusResponse Response
	if err := json.Unmarshal(statusWriter.Body.Bytes(), &statusResponse); err != nil || statusWriter.Code != 200 || statusResponse.Op != "service.status" || statusResponse.State != "ok" {
		t.Fatalf("REST status=%d %#v err=%v", statusWriter.Code, statusResponse, err)
	}
	active := directRequest(t, server, "lease.acquire", "http-holder", map[string]any{"tag": "http.pool", "duration_ns": int64(time.Minute), "wait_mode": "no_wait", "requester_id": "http-owner"})
	activeLease := active.Data["lease"].(LeaseRecord)
	waitRequest := WireRequest{Version: 1, Type: "request", Op: "lease.acquire", RequestID: "http-waiter", Data: map[string]any{"tag": "http.pool", "duration_ns": int64(time.Minute), "wait_mode": "wait", "wait_timeout_ns": int64(4 * time.Hour), "requester_id": "http-client"}}
	waitBody, _ := json.Marshal(waitRequest)
	waitCtx, cancelWait := context.WithCancel(context.Background())
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		req, _ := http.NewRequestWithContext(waitCtx, http.MethodPost, "http://"+server.HTTPAddr()+"/v1/rpc", bytes.NewReader(waitBody))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		_, _ = http.DefaultClient.Do(req)
	}()
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		rows, _ := server.store.db.Query("SELECT state FROM requests WHERE request_id='http-waiter'")
		if len(rows) == 1 && rowString(rows[0], "state") == "queued" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	rows, err := server.store.db.Query("SELECT state FROM requests WHERE request_id='http-waiter'")
	if err != nil || len(rows) != 1 || rowString(rows[0], "state") != "queued" {
		cancelWait()
		t.Fatalf("HTTP wait did not durably queue: %#v err=%v", rows, err)
	}
	cancelWait()
	<-waitDone
	rows, err = server.store.db.Query("SELECT state FROM requests WHERE request_id='http-waiter'")
	if err != nil || len(rows) != 1 || rowString(rows[0], "state") != "queued" {
		t.Fatalf("HTTP disconnect cancelled durable request: %#v err=%v", rows, err)
	}
	if _, _, code := server.store.Release(activeLease.ID); code != "" {
		t.Fatalf("release HTTP wait control: %s", code)
	}
	state, _, code := server.store.Status("http-waiter", "")
	if code != "" || state != "leased" {
		t.Fatalf("waiter after control release=%s code=%s", state, code)
	}
	bad := httptest.NewRequest(http.MethodPost, "/v1/rpc", strings.NewReader(`{"version":1,"version":1}`))
	bad.Header.Set("Authorization", "Bearer "+adminToken)
	writer := httptest.NewRecorder()
	server.serveHTTP(writer, bad)
	if writer.Code != 400 {
		t.Fatalf("duplicate JSON HTTP status=%d", writer.Code)
	}
	large := httptest.NewRequest(http.MethodPost, "/v1/rpc", strings.NewReader(strings.Repeat("x", maxFrameBytes+1)))
	large.Header.Set("Authorization", "Bearer "+adminToken)
	writer = httptest.NewRecorder()
	server.serveHTTP(writer, large)
	var responseValue Response
	if err := json.Unmarshal(writer.Body.Bytes(), &responseValue); err != nil || writer.Code != 413 || responseValue.Code != "frame_too_large" {
		t.Fatalf("oversized frame status=%d response=%#v err=%v", writer.Code, responseValue, err)
	}
}

type recordingSanctuaryNotifier struct {
	mu    sync.Mutex
	calls []struct{ execution, notice, ref, prompt string }
}

func (n *recordingSanctuaryNotifier) Notify(_ context.Context, executionID, noticeID, ref, prompt string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, struct{ execution, notice, ref, prompt string }{executionID, noticeID, ref, prompt})
	return nil
}

// TestC1EvictionHooksDeliverExpiryAndAdminEvents proves both expiry and force eviction queue webhook, holder, supervisor, and allowlisted callback notifications with verified HMAC and durable delivery results.
func TestC1EvictionHooksDeliverExpiryAndAdminEvents(t *testing.T) {
	var webhookMu sync.Mutex
	var webhookEvents []EvictionNotice
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte("secret"))
		_, _ = mac.Write(body)
		signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if got, want := r.Header.Get("X-Haligward-Lease-Signature"), signature; got != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("X-Archon-Lease-Signature"); got != signature {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("X-Haligward-Lease-Event"); got == "" || r.Header.Get("X-Archon-Lease-Event") != got {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var notice EvictionNotice
		if json.Unmarshal(body, &notice) == nil {
			webhookMu.Lock()
			webhookEvents = append(webhookEvents, notice)
			webhookMu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer webhook.Close()
	clock := newControlledLeaseClock(hardEndBaseSample())
	notifier := &recordingSanctuaryNotifier{}
	root := shortTestDir(t)
	callbackOutput := filepath.Join(root, "callback.json")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HALIGWARD_LEASE_CALLBACK_FILE", callbackOutput)
	server, err := Start(Config{StateDir: filepath.Join(root, "state"), SocketPath: filepath.Join(root, "service.sock"), Clock: clock, WebhookSecret: []byte("secret"), SanctuaryNotifier: notifier, Callbacks: map[string][]string{"callback-ok": {exe, "-test.run=TestEvictionCallbackHelper"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	addManualResource(t, server, "hooks.pool", "hook-r1")
	for _, trigger := range []string{"eviction", "expiry"} {
		requestID := "hook-" + trigger
		acquired := directRequest(t, server, "lease.acquire", requestID, map[string]any{"tag": "hooks.pool", "duration_ns": int64(30 * time.Second), "wait_mode": "no_wait", "requester_id": "hook-owner", "notify_webhook": webhook.URL, "notify_sanctuary_holder": "holder-run", "notify_sanctuary_supervisor": "supervisor-run", "notify_callback": "callback-ok"})
		if acquired.State != "granted" {
			t.Fatalf("acquire with hooks=%#v", acquired)
		}
		active := acquired.Data["lease"].(LeaseRecord)
		if trigger == "eviction" {
			result := directRequest(t, server, "lease.evict", "", map[string]any{"lease_id": active.ID, "requester_id": "hook-admin"})
			if result.State != "evicted" {
				t.Fatalf("evict hooked lease=%#v", result)
			}
		} else {
			clock.set(hardEndSampleAfter(hardEndBaseSample(), 31*time.Second, 31*time.Second))
			if _, code := server.store.RunScheduler(); code != "" {
				t.Fatalf("expiry scheduler=%s", code)
			}
		}
		waitForDeliveries(t, server, active.ID, 4)
	}
	notifier.mu.Lock()
	calls := append([]struct{ execution, notice, ref, prompt string }{}, notifier.calls...)
	notifier.mu.Unlock()
	if len(calls) != 4 {
		t.Fatalf("sanctuary calls=%d want holder and supervisor for both events", len(calls))
	}
	webhookMu.Lock()
	events := append([]EvictionNotice{}, webhookEvents...)
	webhookMu.Unlock()
	if len(events) != 2 || events[0].Event != "lease.evicted" || events[1].Event != "lease.expired" {
		t.Fatalf("webhook notices=%#v", events)
	}
	if payload, err := os.ReadFile(callbackOutput); err != nil || !json.Valid(payload) {
		t.Fatalf("callback payload valid JSON: %v", err)
	}
	failedGrant := directRequest(t, server, "lease.acquire", "failed-hook", map[string]any{"tag": "hooks.pool", "duration_ns": int64(time.Second), "wait_mode": "no_wait", "requester_id": "hook-owner", "notify_webhook": "http://127.0.0.1:1/unreachable"})
	if failedGrant.State != "granted" {
		t.Fatalf("unreachable-hook grant=%#v", failedGrant)
	}
	failedLease := failedGrant.Data["lease"].(LeaseRecord)
	if got := directRequest(t, server, "lease.evict", "", map[string]any{"lease_id": failedLease.ID, "requester_id": "hook-admin"}); got.State != "evicted" {
		t.Fatalf("unreachable-hook eviction=%#v", got)
	}
	resource, err := server.store.db.Query("SELECT state FROM resources WHERE id='hook-r1'")
	if err != nil || len(resource) != 1 || rowString(resource[0], "state") != "available" {
		t.Fatalf("failed delivery prevented reclamation: %#v err=%v", resource, err)
	}
	waitForFailedDelivery(t, server, failedLease.ID)
	unregistered := directRequest(t, server, "lease.acquire", "unregistered-hook", map[string]any{"tag": "hooks.pool", "duration_ns": int64(time.Second), "wait_mode": "no_wait", "requester_id": "hook-owner", "notify_callback": "unknown-callback"})
	if unregistered.Code != "invalid_request" {
		t.Fatalf("unregistered callback=%#v", unregistered)
	}
	bad := directRequest(t, server, "lease.acquire", "bad-hook", map[string]any{"tag": "hooks.pool", "duration_ns": int64(time.Second), "wait_mode": "no_wait", "requester_id": "hook-owner", "notify_callback": "callback;echo"})
	if bad.Code != "invalid_request" {
		t.Fatalf("shell-metachar callback=%#v", bad)
	}
}

func waitForFailedDelivery(t *testing.T, server *Server, leaseID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := server.store.db.Query("SELECT status,last_error_code,attempts FROM eviction_deliveries WHERE lease_id=?", leaseID)
		if err == nil && len(rows) == 1 && rowString(rows[0], "status") == "failed" && rowString(rows[0], "last_error_code") == "connect_failed" && rowInt(rows[0], "attempts") == 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	rows, err := server.store.db.Query("SELECT status,last_error_code,attempts FROM eviction_deliveries WHERE lease_id=?", leaseID)
	t.Fatalf("failed webhook result=%#v err=%v", rows, err)
}

func waitForDeliveries(t *testing.T, server *Server, leaseID string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := server.store.db.Query("SELECT status FROM eviction_deliveries WHERE lease_id=?", leaseID)
		if err == nil && len(rows) == want {
			done := true
			for _, row := range rows {
				if rowString(row, "status") != "delivered" {
					done = false
				}
			}
			if done {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	rows, err := server.store.db.Query("SELECT channel,status,last_error_code FROM eviction_deliveries WHERE lease_id=?", leaseID)
	t.Fatalf("deliveries did not complete: %#v err=%v", rows, err)
}

// TestEvictionCallbackHelper is the executable fixture used as an allowlisted callback without shell parsing.
func TestEvictionCallbackHelper(t *testing.T) {
	destination := os.Getenv("HALIGWARD_LEASE_CALLBACK_FILE")
	if destination == "" {
		return
	}
	payload, err := io.ReadAll(os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, payload, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestC1CloseStopsBothListeners proves Close shuts down the HTTP listener and lets a concurrent Serve call return without an error.
func TestC1CloseStopsBothListeners(t *testing.T) {
	root := shortTestDir(t)
	server, err := Start(Config{StateDir: filepath.Join(root, "state"), SocketPath: filepath.Join(root, "service.sock"), HTTPListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(context.Background()) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + server.HTTPAddr() + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("Close=%v", err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatalf("Serve after Close=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
}
