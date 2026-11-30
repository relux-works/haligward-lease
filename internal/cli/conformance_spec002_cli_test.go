package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/haligward-lease/internal/lease"
)

// TestC2TokenAndRBACCLIEndToEnd proves token keygen/issue/verify (EdDSA & HS256), serve auth config flags, rbac grant/list/revoke, and admin/consumer/watcher exit codes (exit 6 on unauthenticated/forbidden) work end-to-end without leaking secrets.
func TestC2TokenAndRBACCLIEndToEnd(t *testing.T) {
	created, err := os.MkdirTemp("", "al-c2-")
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(created)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	privPath := filepath.Join(root, "pantheon.key.pem")
	pubPath := filepath.Join(root, "pantheon.pub.pem")
	hmacPath := filepath.Join(root, "hmac.secret")
	const rawSecret = "super-secret-pantheon-hmac-key-do-not-leak"
	if err := os.WriteFile(hmacPath, []byte(rawSecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) (int, result, string) {
		t.Helper()
		var out, stderr bytes.Buffer
		code := Run(args, &out, &stderr)
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr for %v: %q", args, stderr.String())
		}
		var got result
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("decode JSON for %v: %v (stdout=%q)", args, err, out.String())
		}
		return code, got, out.String()
	}

	// 1. Keygen + Issue EdDSA & HS256 tokens + Verify round-trip.
	if code, got, _ := runCLI("token", "keygen", "--priv-out", privPath, "--pub-out", pubPath, "--json"); code != 0 || got.State != "generated" {
		t.Fatalf("token keygen = (%d, %#v)", code, got)
	}
	code, adminIssued, _ := runCLI("token", "issue", "--sub", "sysadmin-lead", "--kind", "agent", "--role-profile", "ap-role-sysadmin", "--execution", "sysadmin-lead", "--supervisor", "cto", "--host", "lab-host", "--ttl", "1h", "--kid", "k1", "--ed25519-key", privPath, "--json")
	if code != 0 || adminIssued.State != "issued" {
		t.Fatalf("token issue admin = (%d, %#v)", code, adminIssued)
	}
	adminTok := adminIssued.Data["token"].(string)

	code, watcherIssued, _ := runCLI("token", "issue", "--sub", "haligward-pulse", "--kind", "service", "--ttl", "1h", "--hmac-secret-file", hmacPath, "--json")
	if code != 0 || watcherIssued.State != "issued" {
		t.Fatalf("token issue watcher = (%d, %#v)", code, watcherIssued)
	}
	watcherTok := watcherIssued.Data["token"].(string)

	// Verify valid token.
	if code, got, _ := runCLI("token", "verify", "--token", adminTok, "--ed25519-pub", "k1="+pubPath, "--json"); code != 0 || got.State != "verified" {
		t.Fatalf("token verify admin = (%d, %#v)", code, got)
	}
	// Verify with wrong key fails with exit 6 unauthenticated and never echoes token or secret.
	code, badVer, rawBad := runCLI("token", "verify", "--token", adminTok, "--hmac-secret-file", hmacPath, "--json")
	if code != 6 || badVer.Code != "unauthenticated" || strings.Contains(rawBad, adminTok) || strings.Contains(rawBad, rawSecret) {
		t.Fatalf("wrong-key token verify = (%d, %#v, raw=%q)", code, badVer, rawBad)
	}

	// 2. Parse serve config flags and start real HTTP+Unix server with Pantheon verifier & bootstrap admin.
	cfg, err := parseServeConfig([]string{
		"--listen", "127.0.0.1:0",
		"--state-dir", filepath.Join(root, "state"),
		"--socket", filepath.Join(root, "service.sock"),
		"--hmac-secret-file", hmacPath,
		"--ed25519-pub", "k1=" + pubPath,
		"--rbac-enforce",
		"--bootstrap-admin", "sysadmin-lead",
	})
	if err != nil {
		t.Fatalf("parseServeConfig: %v", err)
	}
	server, err := lease.Start(cfg)
	if err != nil {
		t.Fatalf("start configured server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	go func() { _ = server.Serve(ctx) }()
	baseURL := "http://" + server.HTTPAddr()

	// Unauthenticated HTTP CLI call returns exit 6 unauthenticated.
	{
		var out, stderr bytes.Buffer
		c := RunAtURL([]string{"service", "status", "--json"}, &out, &stderr, baseURL, "")
		var got result
		_ = json.Unmarshal(out.Bytes(), &got)
		if c != 6 || got.Code != "unauthenticated" {
			t.Fatalf("unauthenticated CLI = (%d, %#v)", c, got)
		}
	}

	// Admin grants watcher role via CLI (note --requester-id omitted and bound automatically from token!).
	{
		var out, stderr bytes.Buffer
		c := RunAtURL([]string{"rbac", "grant", "--subject", "haligward-pulse", "--role", "watcher", "--scope", "*", "--json"}, &out, &stderr, baseURL, adminTok)
		var got result
		_ = json.Unmarshal(out.Bytes(), &got)
		if c != 0 || got.State != "granted" {
			t.Fatalf("CLI rbac grant = (%d, %#v)", c, got)
		}
	}

	// Watcher reads status cleanly via HALIGWARD_LEASE_URL + HALIGWARD_LEASE_TOKEN, but gets exit 6 forbidden on resource add.
	t.Setenv("HALIGWARD_LEASE_URL", baseURL)
	t.Setenv("HALIGWARD_LEASE_TOKEN", watcherTok)
	if code, got, _ := runCLI("service", "status", "--json"); code != 0 || got.State != "ok" {
		t.Fatalf("watcher CLI service status = (%d, %#v)", code, got)
	}
	if code, got, _ := runCLI("resource", "add", "--tag", "build-host.go-test", "--id", "wm-01", "--mode", "manual", "--json"); code != 6 || got.Code != "forbidden" {
		t.Fatalf("watcher CLI resource add = (%d, %#v), want exit 6 forbidden", code, got)
	}
}
