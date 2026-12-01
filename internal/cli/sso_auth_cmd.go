package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type ssoHTTPClient struct {
	baseURL string
	token   string
	client  *http.Client
}

func newSSOHTTPClient(baseURL, token string) *ssoHTTPClient {
	return &ssoHTTPClient{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *ssoHTTPClient) doJSON(ctx context.Context, method, path string, input any) (int, []byte, error) {
	var body io.Reader
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return 0, nil, err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, raw, nil
}

func formatHTTPError(method, path string, status int, body []byte) error {
	var errObj struct {
		Code    string `json:"code"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &errObj) == nil && (errObj.Code != "" || errObj.Error != "" || errObj.Message != "") {
		msg := errObj.Message
		if msg == "" {
			msg = errObj.Error
		}
		if errObj.Code != "" && msg != "" {
			return fmt.Errorf("%s %s: HTTP %d (%s: %s)", method, path, status, errObj.Code, msg)
		}
		if errObj.Code != "" {
			return fmt.Errorf("%s %s: HTTP %d (%s)", method, path, status, errObj.Code)
		}
		return fmt.Errorf("%s %s: HTTP %d (%s)", method, path, status, msg)
	}
	return fmt.Errorf("%s %s: HTTP %d", method, path, status)
}

func resolveSSOURL(baseURL string) string {
	if u := strings.TrimSpace(baseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	if u := firstNonEmptyEnv("HALIGWARD_LEASE_URL", "ARCHON_LEASE_URL", "SWARMA_LEASE_URL"); u != "" {
		return strings.TrimRight(u, "/")
	}
	return "http://" + defaultServiceListen
}

func resolveActiveBearer(baseURL, explicitToken, sessionFile string, stderr io.Writer) (string, *CachedSession, error) {
	if tok := strings.TrimSpace(explicitToken); tok != "" {
		return tok, nil, nil
	}
	cs, ok, err := LoadCachedSession(sessionFile, baseURL, time.Now())
	if err != nil {
		return "", nil, err
	}
	if !ok {
		return "", nil, nil
	}
	if stderr != nil {
		if warn := FormatSuperadminWarning(cs, time.Now()); warn != "" {
			_, _ = fmt.Fprintln(stderr, warn)
		}
	}
	return cs.Token, &cs, nil
}

type ssoLoginOptions struct {
	name, serviceID, invite, bin, keyDir, registry, signer, signerBin string
	sessionFile                                                       string
	jsonOut                                                           bool
}

var execSealLinkLogin = func(ctx context.Context, bin string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg != "" && !strings.Contains(msg, "slsso_") {
			return nil, fmt.Errorf("seallink-sso login failed: %s", msg)
		}
		return nil, fmt.Errorf("seallink-sso login failed: %w", err)
	}
	return out, nil
}

func runSealLinkLogin(ctx context.Context, baseURL string, o ssoLoginOptions) (string, string, error) {
	if strings.TrimSpace(o.name) == "" {
		return "", "", errors.New("--name is required")
	}
	serviceID := strings.TrimSpace(o.serviceID)
	if serviceID == "" {
		hc := newSSOHTTPClient(baseURL, "")
		status, raw, err := hc.doJSON(ctx, http.MethodGet, "/healthz", nil)
		if err != nil {
			return "", "", fmt.Errorf("probe %s/healthz: %w", baseURL, err)
		}
		if status != http.StatusOK {
			return "", "", formatHTTPError(http.MethodGet, "/healthz", status, raw)
		}
		var h struct {
			Auth struct {
				ServiceID string `json:"service_id"`
			} `json:"auth"`
		}
		if err := json.Unmarshal(raw, &h); err != nil {
			return "", "", fmt.Errorf("decode healthz: %w", err)
		}
		serviceID = strings.TrimSpace(h.Auth.ServiceID)
		if serviceID == "" {
			return "", "", errors.New("healthz auth.service_id is empty; pass --service-id explicitly")
		}
	}
	bin := strings.TrimSpace(o.bin)
	if bin == "" {
		bin = firstNonEmptyEnv("HALIGWARD_LEASE_SEALLINK_BIN", "SEALLINK_SSO_BIN")
	}
	if bin == "" {
		bin = "seallink-sso"
	}
	args := []string{"login", "--name", o.name, "--service", baseURL, "--service-id", serviceID, "--print-token"}
	if o.invite != "" {
		args = append(args, "--invite", o.invite)
	}
	if o.keyDir != "" {
		args = append(args, "--home", o.keyDir)
	}
	if o.registry != "" {
		args = append(args, "--registry", o.registry)
	}
	if o.signer != "" {
		args = append(args, "--signer", o.signer)
	}
	if o.signerBin != "" {
		args = append(args, "--signer-bin", o.signerBin)
	}
	raw, err := execSealLinkLogin(ctx, bin, args)
	if err != nil {
		return "", "", err
	}
	token := strings.TrimSpace(string(raw))
	if strings.HasPrefix(token, "{") {
		var result struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return "", "", errors.New("seallink-sso returned invalid login JSON")
		}
		token = strings.TrimSpace(result.Token)
	}
	if token == "" || strings.ContainsAny(token, " \t\r\n{}[]\"") {
		return "", "", errors.New("seallink-sso returned an empty or invalid session token")
	}
	return token, serviceID, nil
}

func runAuthCommand(args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: haligward-lease auth <login-sso|status|logout|redeem-invite> [flags]")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	urlStr := resolveSSOURL(baseURL)
	switch args[0] {
	case "login-sso", "sso-login":
		return runAuthLoginSSO(ctx, args[1:], urlStr, stdout, stderr)
	case "status":
		return runAuthStatus(ctx, args[1:], urlStr, explicitToken, stdout, stderr)
	case "logout":
		return runAuthLogout(ctx, args[1:], urlStr, explicitToken, stdout, stderr)
	case "redeem-invite":
		return runAuthRedeemInvite(ctx, args[1:], urlStr, explicitToken, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown auth subcommand %q (expected login-sso, status, logout, redeem-invite)\n", args[0])
		return 2
	}
}

func runAuthLoginSSO(ctx context.Context, args []string, baseURL string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, []string{"--name", "--service-id", "--invite", "--bin", "--key-dir", "--registry", "--signer", "--signer-bin", "--session-file", "--url"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth login-sso: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	if !validHTTPBaseURL(baseURL) {
		_, _ = fmt.Fprintf(stderr, "auth login-sso: invalid URL %q\n", baseURL)
		return 2
	}
	o := ssoLoginOptions{
		name:        flags.values["--name"],
		serviceID:   flags.values["--service-id"],
		invite:      flags.values["--invite"],
		bin:         flags.values["--bin"],
		keyDir:      flags.values["--key-dir"],
		registry:    flags.values["--registry"],
		signer:      flags.values["--signer"],
		signerBin:   flags.values["--signer-bin"],
		sessionFile: flags.values["--session-file"],
		jsonOut:     flags.bools["--json"],
	}
	token, serviceID, err := runSealLinkLogin(ctx, baseURL, o)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth login-sso: %v\n", err)
		return 1
	}
	hc := newSSOHTTPClient(baseURL, token)
	status, raw, err := hc.doJSON(ctx, http.MethodGet, "/auth/me", nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth login-sso: verify session: %v\n", err)
		return 1
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "auth login-sso: %v\n", formatHTTPError(http.MethodGet, "/auth/me", status, raw))
		return 6
	}
	var me struct {
		Sub              string `json:"sub"`
		Name             string `json:"name"`
		Role             string `json:"role"`
		IsSuperadmin     bool   `json:"is_superadmin"`
		ExpiresAt        int64  `json:"expires_at"`
		SessionExpiresAt int64  `json:"session_expires_at"`
	}
	if err := json.Unmarshal(raw, &me); err != nil {
		_, _ = fmt.Fprintf(stderr, "auth login-sso: decode /auth/me: %v\n", err)
		return 1
	}
	if me.Name == "" {
		me.Name = o.name
	}
	if me.IsSuperadmin && me.Role == "" {
		me.Role = "superadmin"
	}
	expAt := me.SessionExpiresAt
	if expAt == 0 {
		expAt = me.ExpiresAt
	}
	cached := CachedSession{
		HostURL:   baseURL,
		ServiceID: serviceID,
		Sub:       me.Sub,
		Name:      me.Name,
		Role:      me.Role,
		Token:     token,
		ExpiresAt: expAt,
	}
	if err := SaveCachedSession(o.sessionFile, baseURL, cached); err != nil {
		_, _ = fmt.Fprintf(stderr, "auth login-sso: save session cache: %v\n", err)
		return 1
	}
	if warn := FormatSuperadminWarning(cached, time.Now()); warn != "" {
		_, _ = fmt.Fprintln(stderr, warn)
	}
	if o.jsonOut {
		out := map[string]any{
			"ok":         true,
			"name":       me.Name,
			"sub":        me.Sub,
			"role":       me.Role,
			"service_id": serviceID,
			"url":        baseURL,
		}
		if expAt > 0 {
			out["expires_at"] = expAt
		}
		_ = json.NewEncoder(stdout).Encode(out)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "logged in as %s (role=%s, service_id=%s, url=%s)\n", me.Name, me.Role, serviceID, baseURL)
	return 0
}

func runAuthStatus(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, []string{"--url", "--session-file"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth status: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	tok, cached, err := resolveActiveBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth status: %v\n", err)
		return 1
	}
	if tok == "" {
		if flags.bools["--json"] {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"authenticated": false, "url": baseURL})
		} else {
			_, _ = fmt.Fprintf(stdout, "not authenticated on %s (run: haligward-lease auth login-sso --name <id/...>)\n", baseURL)
		}
		return 6
	}
	hc := newSSOHTTPClient(baseURL, tok)
	status, raw, err := hc.doJSON(ctx, http.MethodGet, "/auth/me", nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth status: %v\n", err)
		return 69
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "auth status: %v\n", formatHTTPError(http.MethodGet, "/auth/me", status, raw))
		return 6
	}
	var me map[string]any
	if err := json.Unmarshal(raw, &me); err != nil {
		_, _ = fmt.Fprintf(stderr, "auth status: decode /auth/me: %v\n", err)
		return 1
	}
	// If token came from --token rather than cache, still emit superadmin warning when applicable.
	if cached == nil {
		role, _ := me["role"].(string)
		name, _ := me["name"].(string)
		var exp int64
		if v, ok := me["session_expires_at"].(float64); ok {
			exp = int64(v)
		} else if v, ok := me["expires_at"].(float64); ok {
			exp = int64(v)
		}
		if warn := FormatSuperadminWarning(CachedSession{HostURL: baseURL, Name: name, Role: role, ExpiresAt: exp}, time.Now()); warn != "" {
			_, _ = fmt.Fprintln(stderr, warn)
		}
	}
	if flags.bools["--json"] {
		me["authenticated"] = true
		me["url"] = baseURL
		_ = json.NewEncoder(stdout).Encode(me)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "authenticated as %v (role=%v, sub=%v, url=%s)\n", me["name"], me["role"], me["sub"], baseURL)
	return 0
}

func runAuthLogout(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, []string{"--url", "--session-file"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth logout: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	sessionFile := flags.values["--session-file"]
	tok, _, err := resolveActiveBearer(baseURL, explicitToken, sessionFile, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth logout: %v\n", err)
		return 1
	}
	revoked := false
	if tok != "" {
		hc := newSSOHTTPClient(baseURL, tok)
		status, raw, reqErr := hc.doJSON(ctx, http.MethodDelete, "/v1/auth/session", nil)
		if reqErr != nil {
			_, _ = fmt.Fprintf(stderr, "auth logout: %v\n", reqErr)
			return 69
		}
		if status >= 200 && status < 300 {
			revoked = true
		} else if status != http.StatusUnauthorized {
			_, _ = fmt.Fprintf(stderr, "auth logout: %v\n", formatHTTPError(http.MethodDelete, "/v1/auth/session", status, raw))
			return 1
		}
	}
	if err := DeleteCachedSession(sessionFile, baseURL); err != nil {
		_, _ = fmt.Fprintf(stderr, "auth logout: clear session cache: %v\n", err)
		return 1
	}
	if flags.bools["--json"] {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"ok": true, "status": "logged_out", "revoked": revoked, "url": baseURL})
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "logged out from %s\n", baseURL)
	return 0
}

func runAuthRedeemInvite(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, []string{"--token", "--url", "--session-file"}, []string{"--token-stdin", "--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth redeem-invite: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	invite := strings.TrimSpace(flags.values["--token"])
	if flags.bools["--token-stdin"] {
		if invite != "" {
			_, _ = fmt.Fprintln(stderr, "auth redeem-invite: pass either --token or --token-stdin, not both")
			return 2
		}
		rawIn, readErr := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if readErr != nil {
			_, _ = fmt.Fprintf(stderr, "auth redeem-invite: read stdin: %v\n", readErr)
			return 1
		}
		invite = strings.TrimSpace(string(rawIn))
	}
	if invite == "" {
		_, _ = fmt.Fprintln(stderr, "auth redeem-invite: --token or --token-stdin is required")
		return 2
	}
	tok, _, err := resolveActiveBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth redeem-invite: %v\n", err)
		return 1
	}
	if tok == "" {
		_, _ = fmt.Fprintln(stderr, "auth redeem-invite: session bearer required; run haligward-lease auth login-sso first")
		return 6
	}
	hc := newSSOHTTPClient(baseURL, tok)
	status, raw, err := hc.doJSON(ctx, http.MethodPost, "/auth/invites/redeem", map[string]string{"invite_token": invite})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "auth redeem-invite: %v\n", err)
		return 69
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "auth redeem-invite: %v\n", formatHTTPError(http.MethodPost, "/auth/invites/redeem", status, raw))
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return 6
		}
		return 1
	}
	_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
	return 0
}
