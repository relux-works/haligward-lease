package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func runSSOCommand(args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: haligward-lease sso <status|list|identities|guests|approve|invite|revoke|login> [flags]")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	urlStr := resolveSSOURL(baseURL)
	switch args[0] {
	case "login":
		return runAuthLoginSSO(ctx, args[1:], urlStr, stdout, stderr)
	case "status":
		return runSSOStatus(ctx, args[1:], urlStr, explicitToken, stdout, stderr)
	case "list", "identities", "guests":
		roleDefault := ""
		if args[0] == "guests" {
			roleDefault = "guest"
		}
		return runSSOList(ctx, args[1:], urlStr, explicitToken, roleDefault, stdout, stderr)
	case "approve":
		return runSSOApprove(ctx, args[1:], urlStr, explicitToken, stdout, stderr)
	case "invite":
		return runSSOInvite(ctx, args[1:], urlStr, explicitToken, stdout, stderr)
	case "revoke":
		return runSSORevoke(ctx, args[1:], urlStr, explicitToken, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown sso subcommand %q\n", args[0])
		return 2
	}
}

func requireSSOBearer(baseURL, explicitToken, sessionFile string, stderr io.Writer) (string, int) {
	tok, _, err := resolveActiveBearer(baseURL, explicitToken, sessionFile, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso: %v\n", err)
		return "", 1
	}
	if tok == "" {
		_, _ = fmt.Fprintf(stderr, "sso: not authenticated on %s (run: haligward-lease auth login-sso --name <id/...>)\n", baseURL)
		return "", 6
	}
	return tok, 0
}

func httpExitCode(status int) int {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return 6
	case http.StatusNotFound:
		return 3
	case http.StatusBadRequest:
		return 2
	case http.StatusConflict:
		return 5
	default:
		return 1
	}
}

func runSSOStatus(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, []string{"--url", "--session-file"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso status: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	tok, code := requireSSOBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
	if code != 0 {
		return code
	}
	hc := newSSOHTTPClient(baseURL, tok)
	status, raw, err := hc.doJSON(ctx, http.MethodGet, "/v1/sso/status", nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso status: %v\n", err)
		return 69
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "sso status: %v\n", formatHTTPError(http.MethodGet, "/v1/sso/status", status, raw))
		return httpExitCode(status)
	}
	if flags.bools["--json"] {
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	var st struct {
		Provider        string `json:"provider"`
		CallerRole      string `json:"caller_role"`
		SealLinkEnabled bool   `json:"seallink_enabled"`
		ServiceID       string `json:"service_id"`
		Network         string `json:"network"`
		IdentityCount   int    `json:"identity_count"`
		GuestCount      int    `json:"guest_count"`
		InviteCount     int    `json:"invite_count"`
	}
	_ = json.Unmarshal(raw, &st)
	_, _ = fmt.Fprintf(stdout, "provider=%s seallink=%t service_id=%s network=%s caller_role=%s identities=%d guests=%d invites=%d\n",
		st.Provider, st.SealLinkEnabled, st.ServiceID, st.Network, st.CallerRole, st.IdentityCount, st.GuestCount, st.InviteCount)
	return 0
}

func runSSOList(ctx context.Context, args []string, baseURL, explicitToken, roleDefault string, stdout, stderr io.Writer) int {
	flags, err := parseFlags(args, []string{"--role", "--url", "--session-file"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso list: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	role := flags.values["--role"]
	if role == "" {
		role = roleDefault
	}
	tok, code := requireSSOBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
	if code != 0 {
		return code
	}
	path := "/v1/sso/identities"
	if role != "" {
		path += "?role=" + url.QueryEscape(role)
	}
	hc := newSSOHTTPClient(baseURL, tok)
	status, raw, err := hc.doJSON(ctx, http.MethodGet, path, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso list: %v\n", err)
		return 69
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "sso list: %v\n", formatHTTPError(http.MethodGet, path, status, raw))
		return httpExitCode(status)
	}
	if flags.bools["--json"] {
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	var resp struct {
		Identities []struct {
			Name     string `json:"name"`
			Sub      string `json:"sub"`
			Role     string `json:"role"`
			Disabled bool   `json:"disabled"`
		} `json:"identities"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	if len(resp.Identities) == 0 {
		_, _ = fmt.Fprintln(stdout, "no identities")
		return 0
	}
	for _, id := range resp.Identities {
		state := "active"
		if id.Disabled {
			state = "disabled"
		}
		_, _ = fmt.Fprintf(stdout, "%s\trole=%s\tstate=%s\tsub=%s\n", id.Name, id.Role, state, id.Sub)
	}
	return 0
}

func runSSOApprove(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	// Support optional positional SealLink name before flags: `sso approve id/owner.admin --role admin`
	var positionalName string
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		positionalName = args[0]
		args = args[1:]
	}
	flags, err := parseFlags(args, []string{"--name", "--sub", "--role", "--scope", "--project", "--level", "--dims", "--url", "--session-file"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso approve: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	name := flags.values["--name"]
	if name == "" {
		name = positionalName
	}
	sub := flags.values["--sub"]
	if name == "" && sub == "" {
		_, _ = fmt.Fprintln(stderr, "sso approve: --name or --sub is required")
		return 2
	}
	role := flags.values["--role"]
	if role == "" {
		role = "user"
	}
	body := map[string]any{"role": role}
	if name != "" {
		body["name"] = name
	}
	if sub != "" {
		body["sub"] = sub
	}
	scope := flags.values["--scope"]
	if scope == "" {
		scope = flags.values["--project"]
	}
	if scope != "" {
		body["project_id"] = scope
	}
	if lvl := flags.values["--level"]; lvl != "" {
		body["level"] = lvl
	}
	if dims := flags.values["--dims"]; dims != "" {
		parts := strings.Split(dims, ",")
		cleaned := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				cleaned = append(cleaned, t)
			}
		}
		if len(cleaned) > 0 {
			body["dimensions"] = cleaned
		}
	}
	tok, code := requireSSOBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
	if code != 0 {
		return code
	}
	hc := newSSOHTTPClient(baseURL, tok)
	status, raw, err := hc.doJSON(ctx, http.MethodPost, "/v1/sso/approve", body)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso approve: %v\n", err)
		return 69
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "sso approve: %v\n", formatHTTPError(http.MethodPost, "/v1/sso/approve", status, raw))
		return httpExitCode(status)
	}
	if flags.bools["--json"] {
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	var resp struct {
		Identity struct {
			Name string `json:"name"`
			Sub  string `json:"sub"`
			Role string `json:"role"`
		} `json:"identity"`
	}
	if json.Unmarshal(raw, &resp) == nil && resp.Identity.Name != "" {
		_, _ = fmt.Fprintf(stdout, "approved %s (role=%s, sub=%s)\n", resp.Identity.Name, resp.Identity.Role, resp.Identity.Sub)
		return 0
	}
	_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
	return 0
}

func runSSOInvite(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "list" {
		flags, err := parseFlags(args[1:], []string{"--scope", "--project", "--url", "--session-file"}, []string{"--json"})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "sso invite list: %v\n", err)
			return 2
		}
		if u := flags.values["--url"]; u != "" {
			baseURL = resolveSSOURL(u)
		}
		tok, code := requireSSOBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
		if code != 0 {
			return code
		}
		path := "/v1/sso/invites"
		scope := flags.values["--scope"]
		if scope == "" {
			scope = flags.values["--project"]
		}
		if scope != "" {
			path += "?project_id=" + url.QueryEscape(scope)
		}
		hc := newSSOHTTPClient(baseURL, tok)
		status, raw, err := hc.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "sso invite list: %v\n", err)
			return 69
		}
		if status != http.StatusOK {
			_, _ = fmt.Fprintf(stderr, "sso invite list: %v\n", formatHTTPError(http.MethodGet, path, status, raw))
			return httpExitCode(status)
		}
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	if len(args) > 0 && args[0] == "revoke" {
		flags, err := parseFlags(args[1:], []string{"--jti", "--url", "--session-file"}, []string{"--json"})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "sso invite revoke: %v\n", err)
			return 2
		}
		if u := flags.values["--url"]; u != "" {
			baseURL = resolveSSOURL(u)
		}
		jti := strings.TrimSpace(flags.values["--jti"])
		if jti == "" {
			_, _ = fmt.Fprintln(stderr, "sso invite revoke: --jti is required")
			return 2
		}
		tok, code := requireSSOBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
		if code != 0 {
			return code
		}
		hc := newSSOHTTPClient(baseURL, tok)
		status, raw, err := hc.doJSON(ctx, http.MethodPost, "/v1/sso/invites/revoke", map[string]string{"jti": jti})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "sso invite revoke: %v\n", err)
			return 69
		}
		if status != http.StatusOK {
			_, _ = fmt.Fprintf(stderr, "sso invite revoke: %v\n", formatHTTPError(http.MethodPost, "/v1/sso/invites/revoke", status, raw))
			return httpExitCode(status)
		}
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	if len(args) > 0 && args[0] == "mint" {
		args = args[1:]
	}
	flags, err := parseFlags(args, []string{"--scope", "--project", "--level", "--role-preset", "--role", "--target", "--ttl", "--dims", "--token", "--url", "--session-file"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso invite: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	body := map[string]any{}
	if v := flags.values["--scope"]; v != "" {
		body["project_id"] = v
	} else if v := flags.values["--project"]; v != "" {
		body["project_id"] = v
	}
	if v := flags.values["--level"]; v != "" {
		body["level"] = v
	}
	if v := flags.values["--role-preset"]; v != "" {
		body["role_preset"] = v
	}
	if v := flags.values["--role"]; v != "" {
		body["role"] = v
	}
	if v := flags.values["--target"]; v != "" {
		body["target_name"] = v
	}
	if v := flags.values["--ttl"]; v != "" {
		body["ttl"] = v
	}
	if v := flags.values["--token"]; v != "" {
		body["invite_token"] = v
	}
	if dims := flags.values["--dims"]; dims != "" {
		parts := strings.Split(dims, ",")
		cleaned := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				cleaned = append(cleaned, t)
			}
		}
		if len(cleaned) > 0 {
			body["dimensions"] = cleaned
		}
	}
	tok, code := requireSSOBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
	if code != 0 {
		return code
	}
	hc := newSSOHTTPClient(baseURL, tok)
	status, raw, err := hc.doJSON(ctx, http.MethodPost, "/v1/sso/invites", body)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso invite: %v\n", err)
		return 69
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "sso invite: %v\n", formatHTTPError(http.MethodPost, "/v1/sso/invites", status, raw))
		return httpExitCode(status)
	}
	_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
	return 0
}

func runSSORevoke(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer) int {
	var positionalName string
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		positionalName = args[0]
		args = args[1:]
	}
	flags, err := parseFlags(args, []string{"--name", "--sub", "--scope", "--project", "--url", "--session-file"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso revoke: %v\n", err)
		return 2
	}
	if u := flags.values["--url"]; u != "" {
		baseURL = resolveSSOURL(u)
	}
	name := flags.values["--name"]
	if name == "" {
		name = positionalName
	}
	sub := flags.values["--sub"]
	if name == "" && sub == "" {
		_, _ = fmt.Fprintln(stderr, "sso revoke: --name or --sub is required")
		return 2
	}
	body := map[string]any{}
	if name != "" {
		body["name"] = name
	}
	if sub != "" {
		body["sub"] = sub
	}
	if v := flags.values["--scope"]; v != "" {
		body["project_id"] = v
	} else if v := flags.values["--project"]; v != "" {
		body["project_id"] = v
	}
	tok, code := requireSSOBearer(baseURL, explicitToken, flags.values["--session-file"], stderr)
	if code != 0 {
		return code
	}
	hc := newSSOHTTPClient(baseURL, tok)
	status, raw, err := hc.doJSON(ctx, http.MethodPost, "/v1/sso/revoke", body)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sso revoke: %v\n", err)
		return 69
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "sso revoke: %v\n", formatHTTPError(http.MethodPost, "/v1/sso/revoke", status, raw))
		return httpExitCode(status)
	}
	if flags.bools["--json"] {
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	var resp struct {
		Action   string `json:"action"`
		Identity struct {
			Name string `json:"name"`
			Sub  string `json:"sub"`
		} `json:"identity"`
	}
	if json.Unmarshal(raw, &resp) == nil && resp.Action != "" {
		_, _ = fmt.Fprintf(stdout, "revoked %s (action=%s, sub=%s)\n", resp.Identity.Name, resp.Action, resp.Identity.Sub)
		return 0
	}
	_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
	return 0
}
