package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const sessionsSchemaV1 = "haligward-lease-sessions/v1"

// CachedSession stores one host-scoped SealLink SSO session in a 0600 file.
type CachedSession struct {
	HostURL   string `json:"host_url"`
	ServiceID string `json:"service_id,omitempty"`
	Sub       string `json:"sub,omitempty"`
	Name      string `json:"name,omitempty"`
	Role      string `json:"role,omitempty"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

// SessionCache is the on-disk haligward-lease-sessions/v1 JSON document.
type SessionCache struct {
	Schema   string                   `json:"schema"`
	Sessions map[string]CachedSession `json:"sessions"`
}

// SessionCachePath resolves the host-scoped session cache file path:
// explicit (--session-file) > HALIGWARD_LEASE_SESSION_FILE >
// $XDG_CONFIG_HOME/haligward-lease/sessions.json > ~/.config/haligward-lease/sessions.json.
func SessionCachePath(explicit string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	if p := firstNonEmptyEnv("HALIGWARD_LEASE_SESSION_FILE", "ARCHON_LEASE_SESSION_FILE"); p != "" {
		return p
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "haligward-lease", "sessions.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "haligward-lease", "sessions.json")
}

func normalizeSessionURL(raw string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
}

func sessionCacheKey(hostURL string) string {
	return "url:" + normalizeSessionURL(hostURL)
}

func checkSessionFileHygiene(path string) (bool, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("session cache %s must not be a symlink", path)
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("session cache %s must be a regular file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return false, fmt.Errorf("session cache %s has unsafe permissions %04o (require 0600)", path, st.Mode().Perm())
	}
	return true, nil
}

// LoadSessionCache reads path enforcing 0600 non-symlink hygiene.
func LoadSessionCache(path string) (SessionCache, error) {
	c := SessionCache{Schema: sessionsSchemaV1, Sessions: map[string]CachedSession{}}
	exists, err := checkSessionFileHygiene(path)
	if err != nil || !exists {
		return c, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return c, nil
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("parse session cache: %w", err)
	}
	if c.Schema != "" && c.Schema != sessionsSchemaV1 {
		return c, fmt.Errorf("unsupported session cache schema %q", c.Schema)
	}
	c.Schema = sessionsSchemaV1
	if c.Sessions == nil {
		c.Sessions = map[string]CachedSession{}
	}
	return c, nil
}

// SaveSessionCache atomically persists c to path (0700 dir, 0600 file, fsync + rename).
func SaveSessionCache(path string, c SessionCache) error {
	if _, err := checkSessionFileHygiene(path); err != nil {
		return err
	}
	c.Schema = sessionsSchemaV1
	if c.Sessions == nil {
		c.Sessions = map[string]CachedSession{}
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".sessions-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(append(raw, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func isCachedSessionActive(s CachedSession, now time.Time) bool {
	if strings.TrimSpace(s.Token) == "" {
		return false
	}
	if s.ExpiresAt > 0 && now.Unix() >= s.ExpiresAt {
		return false
	}
	return true
}

// LoadCachedSession returns the active cached session for hostURL if present.
func LoadCachedSession(explicitPath, hostURL string, now time.Time) (CachedSession, bool, error) {
	path := SessionCachePath(explicitPath)
	cache, err := LoadSessionCache(path)
	if err != nil {
		return CachedSession{}, false, err
	}
	if s, ok := cache.Sessions[sessionCacheKey(hostURL)]; ok && isCachedSessionActive(s, now) {
		return s, true, nil
	}
	return CachedSession{}, false, nil
}

// SaveCachedSession persists entry under hostURL in the 0600 session cache.
func SaveCachedSession(explicitPath, hostURL string, entry CachedSession) error {
	path := SessionCachePath(explicitPath)
	cache, err := LoadSessionCache(path)
	if err != nil {
		return err
	}
	entry.HostURL = strings.TrimRight(strings.TrimSpace(hostURL), "/")
	entry.Token = strings.TrimSpace(entry.Token)
	if entry.UpdatedAt == 0 {
		entry.UpdatedAt = time.Now().Unix()
	}
	cache.Sessions[sessionCacheKey(hostURL)] = entry
	return SaveSessionCache(path, cache)
}

// DeleteCachedSession removes the session entry for hostURL if present.
func DeleteCachedSession(explicitPath, hostURL string) error {
	path := SessionCachePath(explicitPath)
	exists, err := checkSessionFileHygiene(path)
	if err != nil || !exists {
		return err
	}
	cache, err := LoadSessionCache(path)
	if err != nil {
		return err
	}
	delete(cache.Sessions, sessionCacheKey(hostURL))
	return SaveSessionCache(path, cache)
}

// FormatSuperadminWarning returns an unmistakable stderr warning banner when operating
// under a break-glass superadmin session, or "" for non-superadmin sessions.
func FormatSuperadminWarning(s CachedSession, now time.Time) string {
	if !strings.EqualFold(strings.TrimSpace(s.Role), "superadmin") {
		return ""
	}
	host := s.ServiceID
	if host == "" {
		host = s.HostURL
	}
	who := s.Name
	if who == "" {
		who = "superadmin"
	}
	ttl := ""
	if s.ExpiresAt > 0 {
		rem := s.ExpiresAt - now.Unix()
		if rem <= 0 {
			ttl = "EXPIRED"
		} else if rem < 60 {
			ttl = fmt.Sprintf("expires in %ds", rem)
		} else {
			ttl = fmt.Sprintf("expires in %dm", (rem+59)/60)
		}
	}
	hint := who + ".admin"
	if strings.HasSuffix(who, ".admin") || !strings.HasPrefix(who, "id/") {
		hint = "id/<owner>.admin"
	}
	if ttl != "" {
		return fmt.Sprintf("WARNING [BREAK-GLASS SUPERADMIN]: acting as %s on %s (%s). Switch to daily admin: haligward-lease auth login-sso --name %s", who, host, ttl, hint)
	}
	return fmt.Sprintf("WARNING [BREAK-GLASS SUPERADMIN]: acting as %s on %s. Switch to daily admin: haligward-lease auth login-sso --name %s", who, host, hint)
}
