package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultServiceListen    = "127.0.0.1:9110"
	defaultServiceID        = "haligward-lease.local"
	defaultSealLinkRegistry = "http://127.0.0.1:9106"
	servicePlistName        = launchAgentLabel + ".plist"
)

type leaseServiceSpec struct {
	Label               string
	PlistPath           string
	BinaryPath          string
	StateDir            string
	ListenAddr          string
	AuthProvider        string
	ServiceID           string
	RegistryURL         string
	Network             string
	Genesis             string
	BootstrapSuperadmin []string
	SuperadminTTL       string
	SessionTTL          string
	LogPath             string
	HomeDir             string
	PathEnv             string
}

func validateLoopbackListen(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "", errors.New("listen address required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", raw, err)
	}
	if port == "" {
		return "", fmt.Errorf("listen address %q requires a port", raw)
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", fmt.Errorf("refusing non-loopback listen address %q (use 127.0.0.1:<port> or [::1]:<port>)", raw)
		}
	}
	return net.JoinHostPort(host, port), nil
}

func validateInstalledBinary(binPath string, allowDevPath bool, isTemp func(string) bool) (string, error) {
	if strings.TrimSpace(binPath) == "" {
		return "", errors.New("binary path required")
	}
	absPath, err := filepath.Abs(binPath)
	if err != nil {
		return "", fmt.Errorf("binary path %q: %w", binPath, err)
	}
	lst, err := os.Lstat(absPath)
	if err != nil {
		return "", fmt.Errorf("binary %s: %w (install standalone binary to ~/.local/bin/haligward-lease)", absPath, err)
	}
	isSymlink := lst.Mode()&os.ModeSymlink != 0
	resolved, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("resolve binary %s: %w", absPath, err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("resolve binary %s: %w", absPath, err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat binary %s: %w", resolved, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("binary %s must be a regular file", resolved)
	}
	if st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("binary %s is not executable (mode %04o)", resolved, st.Mode().Perm())
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("binary %s has unsafe group/other write permissions (mode %04o)", resolved, st.Mode().Perm())
	}
	if !allowDevPath {
		if isSymlink {
			return "", fmt.Errorf("refusing symlinked binary %s -> %s: install a standalone binary to ~/.local/bin/haligward-lease (or pass --allow-dev-path)", absPath, resolved)
		}
		if hasGitAncestor(resolved) {
			return "", fmt.Errorf("refusing mutable git repo binary path %s: install a standalone binary to ~/.local/bin/haligward-lease (or pass --allow-dev-path)", resolved)
		}
		if isTemp != nil && isTemp(resolved) {
			return "", fmt.Errorf("refusing temporary binary path %s: install a standalone binary to ~/.local/bin/haligward-lease (or pass --allow-dev-path)", resolved)
		}
	}
	return resolved, nil
}

func hasGitAncestor(path string) bool {
	dir := filepath.Dir(path)
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

func isTempPath(path string) bool {
	clean := filepath.Clean(path)
	for _, prefix := range []string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/"} {
		if strings.HasPrefix(clean, prefix) {
			return true
		}
	}
	return false
}
