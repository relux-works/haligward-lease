package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/relux-works/haligward-lease/internal/lease"
	"github.com/relux-works/haligward-lease/internal/pantheon"
)

// TestC1HTTPCLICommands proves the requested management and lease CLI commands work through explicit URL and environment transport against one live HTTP-enabled service authenticated via Pantheon tokens.
func TestC1HTTPCLICommands(t *testing.T) {
	created, err := os.MkdirTemp("", "al-")
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(created)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	secret := []byte("conformance-spec001-cli-secret-32bytes")
	verifier, err := pantheon.NewMultiKeyJWSVerifier(pantheon.VerifierConfig{HMACSecret: secret})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	adminToken, err := pantheon.SignHS256(pantheon.PantheonIdentity{
		Subject: "cli-admin", Kind: pantheon.KindAgent, RoleProfile: "ap-role-sysadmin",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
	}, secret, "")
	if err != nil {
		t.Fatal(err)
	}
	userToken, err := pantheon.SignHS256(pantheon.PantheonIdentity{
		Subject: "cli-user", Kind: pantheon.KindHuman,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
	}, secret, "")
	if err != nil {
		t.Fatal(err)
	}

	server, err := lease.Start(lease.Config{
		StateDir:         filepath.Join(root, "state"),
		SocketPath:       filepath.Join(root, "service.sock"),
		HTTPListenAddr:   "127.0.0.1:0",
		IdentityVerifier: verifier,
		BootstrapAdmins:  []string{"cli-admin"},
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
	baseURL := "http://" + server.HTTPAddr()
	runAs := func(tok string, args ...string) result {
		t.Helper()
		var out, stderr bytes.Buffer
		code := RunAtURL(args, &out, &stderr, baseURL, tok)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("command %v: exit=%d stdout=%s stderr=%s", args, code, out.String(), stderr.String())
		}
		var got result
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("decode command %v: %v (%s)", args, err, out.String())
		}
		return got
	}
	if got := runAs(adminToken, "rbac", "grant", "--subject", "cli-user", "--role", "consumer", "--scope", "tag:cli.http", "--json"); got.State != "granted" {
		t.Fatalf("rbac grant=%#v", got)
	}
	if got := runAs(adminToken, "resource", "add", "--tag", "cli.http", "--id", "cli-r1", "--mode", "manual", "--requester-id", "cli-admin", "--json"); got.State != "added" {
		t.Fatalf("resource add=%#v", got)
	}
	if got := runAs(adminToken, "pool", "configure", "--tag", "cli.http", "--requester-id", "cli-admin", "--max-lease", "1m", "--max-total-lease", "4m", "--max-wait", "4h", "--priority", "2", "--max-active", "1", "--json"); got.State != "configured" {
		t.Fatalf("pool configure=%#v", got)
	}
	grant := runAs(userToken, "lease", "request", "--tag", "cli.http", "--duration", "30s", "--wait", "--wait-timeout", "1m", "--requester-id", "cli-user", "--json")
	leaseRecord, ok := grant.Data["lease"].(map[string]any)
	if grant.State != "granted" || !ok {
		t.Fatalf("lease request --wait=%#v", grant)
	}
	leaseID := leaseRecord["id"].(string)
	if got := runAs(userToken, "lease", "renew", "--id", leaseID, "--duration", "20s", "--requester-id", "cli-user", "--json"); got.State != "renewed" {
		t.Fatalf("lease renew=%#v", got)
	}
	if got := runAs(adminToken, "lease", "evict", "--id", leaseID, "--requester-id", "cli-admin", "--reason", "preempt", "--json"); got.State != "evicted" {
		t.Fatalf("lease evict=%#v", got)
	}
	if got := runAs(adminToken, "eviction", "list", "--lease-id", leaseID, "--json"); got.State != "ok" {
		t.Fatalf("eviction list=%#v", got)
	}
	if got := runAs(adminToken, "service", "status", "--json"); got.State != "ok" {
		t.Fatalf("service status=%#v", got)
	}
	t.Setenv("ARCHON_LEASE_URL", baseURL)
	t.Setenv("ARCHON_LEASE_TOKEN", adminToken)
	for _, args := range [][]string{{"queue", "status", "--tag", "cli.http", "--json"}, {"history", "--limit", "20", "--json"}} {
		var out, stderr bytes.Buffer
		if code := Run(args, &out, &stderr); code != 0 || stderr.Len() != 0 {
			t.Fatalf("environment transport %v: exit=%d stdout=%s stderr=%s", args, code, out.String(), stderr.String())
		}
	}
}
