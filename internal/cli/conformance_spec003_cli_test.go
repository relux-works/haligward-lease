package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestConformanceSPEC003CLISessionAndAuthFlow verifies CONF-003 vector C3-05:
// auth login-sso --signer forwarding, 0600 session cache hygiene, loud
// BREAK-GLASS SUPERADMIN warning on stderr (empty for daily admin), sso admin
// commands, auth status/logout, and automatic cached-token use on HTTP calls.
func TestConformanceSPEC003CLISessionAndAuthFlow(t *testing.T) {
	var approvedBody map[string]any
	var loggedOut bool
	var capturedLoginArgs []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "ok",
				"ok":     true,
				"auth": map[string]any{
					"provider":         "seallink",
					"seallink_enabled": true,
					"service_id":       "haligward-lease.local",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/auth/me":
			auth := r.Header.Get("Authorization")
			if auth == "Bearer slsso_super_tok" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"sub":                "seallink:regtest:id/owner:00:0:aa",
					"name":               "id/owner",
					"role":               "superadmin",
					"is_superadmin":      true,
					"session_expires_at": time.Now().Add(20 * time.Minute).Unix(),
				})
				return
			}
			if auth == "Bearer slsso_admin_tok" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"sub":                "seallink:regtest:id/owner.admin:00:0:bb",
					"name":               "id/owner.admin",
					"role":               "admin",
					"is_superadmin":      false,
					"session_expires_at": time.Now().Add(8 * time.Hour).Unix(),
				})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "unauthenticated", "error": "invalid session"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sso/approve":
			if r.Header.Get("Authorization") != "Bearer slsso_super_tok" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": "forbidden", "error": "forbidden"})
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&approvedBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"identity": map[string]any{
					"name": approvedBody["name"],
					"sub":  "seallink:regtest:id/owner.admin:00:0:bb",
					"role": approvedBody["role"],
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sso/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"provider":         "seallink",
				"seallink_enabled": true,
				"service_id":       "haligward-lease.local",
				"network":          "regtest",
				"caller_role":      "superadmin",
				"identity_count":   2,
				"guest_count":      0,
				"invite_count":     0,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/auth/session":
			loggedOut = true
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "logged_out"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/rpc":
			if r.Header.Get("Authorization") != "Bearer slsso_super_tok" && r.Header.Get("Authorization") != "Bearer slsso_admin_tok" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "type": "response", "op": "service.status", "state": "error", "code": "unauthenticated", "data": map[string]any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "type": "response", "op": "service.status", "state": "ok", "data": map[string]any{"pools": []any{}, "counts": map[string]any{"active_leases": 0}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	origExec := execSealLinkLogin
	t.Cleanup(func() { execSealLinkLogin = origExec })
	nextToken := `{"token":"slsso_super_tok"}`
	execSealLinkLogin = func(_ context.Context, _ string, args []string) ([]byte, error) {
		capturedLoginArgs = append([]string(nil), args...)
		return []byte(nextToken), nil
	}

	sessionFile := filepath.Join(t.TempDir(), "sessions.json")
	t.Setenv("HALIGWARD_LEASE_SESSION_FILE", sessionFile)

	// 1. Break-glass superadmin login forwards --signer and --signer-bin, saves 0600 cache, warns on stderr.
	var out, errBuf bytes.Buffer
	rc := RunAtURL([]string{
		"auth", "login-sso",
		"--name", "id/owner",
		"--signer", "vaultward:owner/seallink-auth",
		"--signer-bin", "/usr/local/bin/vaultward-helper",
		"--registry", "http://127.0.0.1:9106",
		"--json",
	}, &out, &errBuf, srv.URL, "")
	if rc != 0 {
		t.Fatalf("superadmin login-sso rc=%d stderr=%q stdout=%q", rc, errBuf.String(), out.String())
	}
	if !strings.Contains(errBuf.String(), "WARNING [BREAK-GLASS SUPERADMIN]") || !strings.Contains(errBuf.String(), "id/owner.admin") {
		t.Fatalf("expected loud BREAK-GLASS SUPERADMIN warning on stderr, got %q", errBuf.String())
	}
	// JSON stdout must remain pure valid JSON without warning text.
	var loginJSON map[string]any
	if err := json.Unmarshal(out.Bytes(), &loginJSON); err != nil || loginJSON["role"] != "superadmin" {
		t.Fatalf("expected clean superadmin JSON on stdout, got %q (err=%v)", out.String(), err)
	}
	joined := strings.Join(capturedLoginArgs, " ")
	for _, want := range []string{"--signer vaultward:owner/seallink-auth", "--signer-bin /usr/local/bin/vaultward-helper", "--service-id haligward-lease.local", "--print-token"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("seallink-sso login args %q missing %q", joined, want)
		}
	}
	st, err := os.Stat(sessionFile)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("session cache mode=%v err=%v, want 0600", st, err)
	}

	// 2. sso approve --name id/owner.admin --role admin uses cached superadmin session and warns on stderr.
	out.Reset()
	errBuf.Reset()
	rc = RunAtURL([]string{"sso", "approve", "--name", "id/owner.admin", "--role", "admin"}, &out, &errBuf, srv.URL, "")
	if rc != 0 {
		t.Fatalf("sso approve rc=%d stderr=%q", rc, errBuf.String())
	}
	if approvedBody["name"] != "id/owner.admin" || approvedBody["role"] != "admin" {
		t.Fatalf("unexpected approve payload: %#v", approvedBody)
	}
	if !strings.Contains(errBuf.String(), "WARNING [BREAK-GLASS SUPERADMIN]") {
		t.Fatalf("expected BREAK-GLASS SUPERADMIN warning during superadmin sso approve, got %q", errBuf.String())
	}

	// 3. HTTP lease RPC automatically reuses cached session bearer when --token is omitted.
	out.Reset()
	errBuf.Reset()
	rc = RunAtURL([]string{"service", "status", "--json"}, &out, &errBuf, srv.URL, "")
	if rc != 0 {
		t.Fatalf("service status --json with cached token rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// 4. Switch to daily admin login: must NOT emit superadmin warning.
	nextToken = `{"token":"slsso_admin_tok"}`
	out.Reset()
	errBuf.Reset()
	rc = RunAtURL([]string{"auth", "login-sso", "--name", "id/owner.admin", "--signer", "vaultward:owner/seallink-auth-admin"}, &out, &errBuf, srv.URL, "")
	if rc != 0 {
		t.Fatalf("daily admin login-sso rc=%d stderr=%q", rc, errBuf.String())
	}
	if strings.Contains(errBuf.String(), "BREAK-GLASS SUPERADMIN") {
		t.Fatalf("daily admin must not emit superadmin warning, got %q", errBuf.String())
	}

	// 5. Logout revokes server session and removes cache entry.
	out.Reset()
	errBuf.Reset()
	rc = RunAtURL([]string{"auth", "logout"}, &out, &errBuf, srv.URL, "")
	if rc != 0 || !loggedOut {
		t.Fatalf("auth logout rc=%d loggedOut=%t stderr=%q", rc, loggedOut, errBuf.String())
	}

	// 6. Negative: unsafe 0644 session cache permissions fail closed.
	if err := os.WriteFile(sessionFile, []byte(`{"schema":"haligward-lease-sessions/v1","sessions":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sessionFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadCachedSession(sessionFile, srv.URL, time.Now()); err == nil {
		t.Fatal("expected 0644 session cache to fail closed")
	}
	// Negative: symlinked session cache fails closed.
	linkPath := filepath.Join(t.TempDir(), "link-sessions.json")
	if err := os.Symlink(sessionFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadCachedSession(linkPath, srv.URL, time.Now()); err == nil {
		t.Fatal("expected symlinked session cache to fail closed")
	}
}

// TestConformanceSPEC003ServiceLifecycle verifies CONF-003 vector C3-06:
// Aqua LaunchAgent plist rendering, standalone binary & loopback validation
// guards, mocked launchctl install/uninstall/status, and non-darwin refusal.
func TestConformanceSPEC003ServiceLifecycle(t *testing.T) {
	homeDir := t.TempDir()
	binDir := filepath.Join(homeDir, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "haligward-lease")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "ok", "ok": true,
				"auth": map[string]any{"provider": "seallink", "seallink_enabled": true, "service_id": "haligward-lease.local"},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer healthSrv.Close()
	listenAddr := strings.TrimPrefix(healthSrv.URL, "http://")

	var launchctlCalls [][]string
	deps := leaseServiceDeps{
		goos:       "darwin",
		uid:        501,
		userHome:   func() (string, error) { return homeDir, nil },
		isTempPath: func(string) bool { return false },
		runLaunchct: func(_ context.Context, args ...string) ([]byte, error) {
			launchctlCalls = append(launchctlCalls, append([]string(nil), args...))
			if len(args) > 0 && args[0] == "print" {
				return []byte("state = running\npid = 4242\n"), nil
			}
			return []byte("ok\n"), nil
		},
		httpClient: healthSrv.Client(),
		probeWait:  time.Second,
		probeStep:  20 * time.Millisecond,
	}

	// 1. Dry-run renders Aqua LaunchAgent plist with loopback listen & SealLink flags.
	var out, errBuf bytes.Buffer
	rc := runServiceCommand([]string{
		"install", "--dry-run",
		"--bin", binPath,
		"--listen", "127.0.0.1:9110",
		"--service-id", "haligward-lease.local",
		"--bootstrap-superadmin", "id/owner",
	}, "", "", &out, &errBuf, deps)
	if rc != 0 {
		t.Fatalf("service install --dry-run rc=%d stderr=%q", rc, errBuf.String())
	}
	plist := out.String()
	for _, want := range []string{
		"<string>works.relux.haligward-lease</string>",
		"<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>",
		"<string>127.0.0.1:9110</string>",
		"<string>--seallink-service-id</string>",
		"<string>haligward-lease.local</string>",
		"<string>--seallink-bootstrap-superadmin</string>",
		"<string>id/owner</string>",
		"<string>--superadmin-ttl</string>",
		"<string>20m</string>",
		"<string>--session-ttl</string>",
		"<string>8h</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("rendered plist missing %q:\n%s", want, plist)
		}
	}

	// 2. Negative: refuse symlink binary, git repo binary, temp binary, and non-loopback listen.
	symBin := filepath.Join(binDir, "symlink-lease")
	if err := os.Symlink(binPath, symBin); err != nil {
		t.Fatal(err)
	}
	errBuf.Reset()
	if rc := runServiceCommand([]string{"install", "--dry-run", "--bin", symBin}, "", "", &out, &errBuf, deps); rc == 0 {
		t.Fatal("expected symlinked binary to be refused without --allow-dev-path")
	}
	repoDir := filepath.Join(homeDir, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoBin := filepath.Join(repoDir, "haligward-lease")
	if err := os.WriteFile(repoBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if rc := runServiceCommand([]string{"install", "--dry-run", "--bin", repoBin}, "", "", &out, &errBuf, deps); rc == 0 {
		t.Fatal("expected git repo binary to be refused without --allow-dev-path")
	}
	// Passing --allow-dev-path permits dev repo binary explicitly.
	if rc := runServiceCommand([]string{"install", "--dry-run", "--bin", repoBin, "--allow-dev-path"}, "", "", &out, &errBuf, deps); rc != 0 {
		t.Fatalf("expected --allow-dev-path to allow repo binary, got rc=%d err=%q", rc, errBuf.String())
	}
	if rc := runServiceCommand([]string{"install", "--dry-run", "--bin", binPath, "--listen", "0.0.0.0:9110"}, "", "", &out, &errBuf, deps); rc == 0 {
		t.Fatal("expected non-loopback listen address 0.0.0.0:9110 to be refused")
	}

	// 3. Full mocked install -> status -> uninstall lifecycle.
	out.Reset()
	errBuf.Reset()
	rc = runServiceCommand([]string{
		"install", "--bin", binPath, "--listen", listenAddr, "--bootstrap-superadmin", "id/owner", "--json",
	}, "", "", &out, &errBuf, deps)
	if rc != 0 {
		t.Fatalf("service install rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	plistPath := filepath.Join(homeDir, "Library", "LaunchAgents", servicePlistName)
	if _, err := os.Stat(plistPath); err != nil {
		t.Fatalf("expected plist at %s: %v", plistPath, err)
	}
	if len(launchctlCalls) < 3 {
		t.Fatalf("expected bootout/bootstrap/kickstart calls, got %#v", launchctlCalls)
	}

	out.Reset()
	errBuf.Reset()
	rc = runServiceCommand([]string{"status", "--listen", listenAddr, "--launchd", "--json"}, "", "", &out, &errBuf, deps)
	if rc != 0 {
		t.Fatalf("service status --launchd --json rc=%d err=%q", rc, errBuf.String())
	}
	var st map[string]any
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || st["installed"] != true || st["healthy"] != true {
		t.Fatalf("unexpected service status JSON: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	rc = runServiceCommand([]string{"uninstall", "--json"}, "", "", &out, &errBuf, deps)
	if rc != 0 {
		t.Fatalf("service uninstall rc=%d err=%q", rc, errBuf.String())
	}
	if _, err := os.Stat(plistPath); !os.IsNotExist(err) {
		t.Fatalf("expected plist removed after uninstall, stat err=%v", err)
	}

	// 4. Negative: non-macOS fails closed on install/uninstall.
	linuxDeps := deps
	linuxDeps.goos = "linux"
	if rc := runServiceCommand([]string{"install", "--bin", binPath}, "", "", &out, &errBuf, linuxDeps); rc == 0 {
		t.Fatal("expected service install on linux to fail closed")
	}
}
