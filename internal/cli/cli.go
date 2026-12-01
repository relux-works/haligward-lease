package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/haligward-lease/internal/authstub"
	"github.com/relux-works/haligward-lease/internal/lease"
)

type commandError struct {
	op        string
	requestID string
	code      string
}

type parsedFlags struct {
	values    map[string]string
	bools     map[string]bool
	ambiguous map[string]bool
}

func firstNonEmptyEnv(keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

func Run(args []string, stdout, stderr io.Writer) int {
	return runWithTransport(args, stdout, stderr, firstNonEmptyEnv("HALIGWARD_LEASE_URL", "ARCHON_LEASE_URL", "SWARMA_LEASE_URL"), firstNonEmptyEnv("HALIGWARD_LEASE_TOKEN", "ARCHON_LEASE_TOKEN", "SWARMA_LEASE_TOKEN"))
}

// RunAtURL runs the CLI against a remote HTTP server and is useful for end-to-end callers.
func RunAtURL(args []string, stdout, stderr io.Writer, url, token string) int {
	return runWithTransport(args, stdout, stderr, url, token)
}

func runWithTransport(args []string, stdout, stderr io.Writer, baseURL, token string) int {
	if len(args) > 0 && args[0] == "launch-agent" {
		if len(args) != 1 {
			_, _ = fmt.Fprintln(stderr, "usage: haligward-lease launch-agent")
			return 2
		}
		return writeLaunchAgent(stdout, stderr)
	}
	if len(args) > 0 && args[0] == "token" {
		return runToken(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "serve" {
		config, err := parseServeConfig(args[1:])
		if err != nil {
			return writeCLIError(stdout, "cli", "", "invalid_request")
		}
		return runServeConfig(stderr, config)
	}
	if len(args) > 0 && args[0] == "auth" {
		return runAuthCommand(args[1:], baseURL, token, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "sso" {
		return runSSOCommand(args[1:], baseURL, token, stdout, stderr)
	}
	if isServiceLifecycleInvocation(args) {
		return runServiceCommand(args[1:], baseURL, token, stdout, stderr, defaultLeaseServiceDeps())
	}
	args, baseURL, token, err := extractTransportFlags(args, baseURL, token)
	if err != nil {
		return writeCLIError(stdout, "cli", "", "invalid_request")
	}
	if len(args) > 0 && args[0] == "auth" {
		return runAuthCommand(args[1:], baseURL, token, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "sso" {
		return runSSOCommand(args[1:], baseURL, token, stdout, stderr)
	}
	if isServiceLifecycleInvocation(args) {
		return runServiceCommand(args[1:], baseURL, token, stdout, stderr, defaultLeaseServiceDeps())
	}
	if baseURL != "" {
		if !validHTTPBaseURL(baseURL) {
			return writeCLIError(stdout, "cli", "", "invalid_request")
		}
		if token == "" {
			if cachedTok, _, cerr := resolveActiveBearer(baseURL, "", "", stderr); cerr == nil && cachedTok != "" {
				token = cachedTok
			}
		}
		request, parseErr := buildRequestWithAuth(args, token != "")
		if parseErr != nil {
			return writeCLIError(stdout, parseErr.op, parseErr.requestID, parseErr.code)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		result, _ := lease.ExchangeHTTPContext(ctx, baseURL, token, request)
		return writeResponse(stdout, result)
	}
	socket, err := lease.DefaultSocketPath()
	if err != nil {
		return writeCLIError(stdout, "cli", "", lease.ErrorCode(err))
	}
	return RunAtSocketWithToken(args, stdout, stderr, socket, token)
}

func extractTransportFlags(args []string, baseURL, token string) ([]string, string, string, error) {
	remaining := make([]string, 0, len(args))
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		name, inline, hasInline := strings.Cut(args[i], "=")
		if name != "--url" && name != "--token" {
			remaining = append(remaining, args[i])
			continue
		}
		if seen[name] {
			return nil, "", "", errors.New("duplicate transport flag")
		}
		seen[name] = true
		value := inline
		if !hasInline {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return nil, "", "", errors.New("missing transport flag value")
			}
			i++
			value = args[i]
		}
		if value == "" {
			return nil, "", "", errors.New("empty transport flag value")
		}
		if name == "--url" {
			baseURL = value
		} else {
			token = value
		}
	}
	return remaining, baseURL, token, nil
}

func validHTTPBaseURL(raw string) bool {
	parsed, err := url.ParseRequestURI(raw)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

func RunAtSocket(args []string, stdout, stderr io.Writer, socket string) int {
	return RunAtSocketWithToken(args, stdout, stderr, socket, "")
}

func RunAtSocketWithToken(args []string, stdout, stderr io.Writer, socket, token string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAtSocketContextWithToken(ctx, args, stdout, stderr, socket, token)
}

func runAtSocketContext(ctx context.Context, args []string, stdout, stderr io.Writer, socket string) int {
	return runAtSocketContextWithToken(ctx, args, stdout, stderr, socket, "")
}

func runAtSocketContextWithToken(ctx context.Context, args []string, stdout, stderr io.Writer, socket, token string) int {
	_ = stderr
	request, parseErr := buildRequestWithAuth(args, token != "")
	if parseErr != nil {
		return writeCLIError(stdout, parseErr.op, parseErr.requestID, parseErr.code)
	}
	request.AuthToken = token
	result, _ := lease.ExchangeContext(ctx, socket, request)
	return writeResponse(stdout, result)
}

func runServe(stderr io.Writer) int {
	return runServeConfig(stderr, lease.Config{})
}

func runServeConfig(stderr io.Writer, config lease.Config) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server, err := lease.Start(config)
	if err != nil {
		writeServiceLog(stderr, "error", "", lease.ErrorCode(err))
		return 69
	}
	writeServiceLog(stderr, "info", "service_started", "")
	err = server.Serve(ctx)
	closeErr := server.Close()
	if err != nil {
		writeServiceLog(stderr, "error", "", lease.ErrorCode(err))
		return 69
	}
	if closeErr != nil {
		writeServiceLog(stderr, "error", "", lease.ErrorCode(closeErr))
		return 69
	}
	writeServiceLog(stderr, "info", "service_stopped", "")
	return 0
}

func parseServeConfig(args []string) (lease.Config, error) {
	config := lease.Config{
		Callbacks:         map[string][]string{},
		AuthProvider:      firstNonEmptyEnv("HALIGWARD_LEASE_AUTH_PROVIDER"),
		SealLinkServiceID: firstNonEmptyEnv("HALIGWARD_LEASE_SEALLINK_SERVICE_ID"),
		SealLinkRegistry:  firstNonEmptyEnv("HALIGWARD_LEASE_SEALLINK_REGISTRY"),
		SealLinkNetwork:   firstNonEmptyEnv("HALIGWARD_LEASE_SEALLINK_NETWORK"),
		SealLinkGenesis:   firstNonEmptyEnv("HALIGWARD_LEASE_SEALLINK_GENESIS"),
		SealLinkStateFile: firstNonEmptyEnv("HALIGWARD_LEASE_SEALLINK_STATE_FILE"),
	}
	if raw := firstNonEmptyEnv("HALIGWARD_LEASE_SUPERADMIN_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Second {
			return lease.Config{}, errors.New("invalid superadmin ttl")
		}
		config.SuperadminTTL = d
	}
	if raw := firstNonEmptyEnv("HALIGWARD_LEASE_SESSION_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Second {
			return lease.Config{}, errors.New("invalid session ttl")
		}
		config.SessionTTL = d
	}
	seen := map[string]bool{}
	var hmacSecretFile string
	var ed25519Pubs []string
	var issuers []string
	var bootstrapAdmins []string
	var bootstrapSuperadmins []string
	if envAdmins := firstNonEmptyEnv("HALIGWARD_LEASE_BOOTSTRAP_ADMIN", "ARCHON_LEASE_BOOTSTRAP_ADMIN", "SWARMA_LEASE_BOOTSTRAP_ADMIN"); envAdmins != "" {
		bootstrapAdmins = append(bootstrapAdmins, envAdmins)
	}
	if envSuper := firstNonEmptyEnv("HALIGWARD_LEASE_SEALLINK_BOOTSTRAP_SUPERADMIN"); envSuper != "" {
		bootstrapSuperadmins = append(bootstrapSuperadmins, envSuper)
	}
	for i := 0; i < len(args); i++ {
		name, inline, hasInline := strings.Cut(args[i], "=")
		if name == "--rbac-enforce" {
			if hasInline || seen[name] {
				return lease.Config{}, errors.New("invalid rbac-enforce flag")
			}
			seen[name] = true
			config.RBACEnforce = true
			continue
		}
		if name != "--callback" && name != "--listen" && name != "--state-dir" && name != "--socket" && name != "--tls-cert" && name != "--tls-key" && name != "--tls-client-ca" && name != "--webhook-secret-file" && name != "--sanctuary-bin" && name != "--hmac-secret-file" && name != "--ed25519-pub" && name != "--issuer" && name != "--bootstrap-admin" && name != "--auth-provider" && name != "--seallink-service-id" && name != "--seallink-registry" && name != "--seallink-network" && name != "--seallink-genesis" && name != "--seallink-bootstrap-superadmin" && name != "--seallink-state-file" && name != "--superadmin-ttl" && name != "--session-ttl" {
			return lease.Config{}, errors.New("unknown serve flag")
		}
		value := inline
		if !hasInline {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return lease.Config{}, errors.New("missing serve flag value")
			}
			i++
			value = args[i]
		}
		if value == "" {
			return lease.Config{}, errors.New("empty serve flag value")
		}
		repeatable := name == "--callback" || name == "--ed25519-pub" || name == "--issuer" || name == "--bootstrap-admin" || name == "--seallink-bootstrap-superadmin"
		if !repeatable && seen[name] {
			return lease.Config{}, errors.New("duplicate serve flag")
		}
		seen[name] = true
		switch name {
		case "--listen":
			config.HTTPListenAddr = value
		case "--state-dir":
			config.StateDir = value
		case "--socket":
			config.SocketPath = value
		case "--tls-cert":
			config.TLSCertFile = value
		case "--tls-key":
			config.TLSKeyFile = value
		case "--tls-client-ca":
			config.TLSClientCAFile = value
		case "--sanctuary-bin":
			config.SanctuaryBin = value
		case "--webhook-secret-file":
			secret, err := os.ReadFile(value)
			if err != nil {
				return lease.Config{}, errors.New("invalid secret file")
			}
			config.WebhookSecret = bytes.TrimRight(secret, "\r\n")
		case "--hmac-secret-file":
			hmacSecretFile = value
		case "--ed25519-pub":
			ed25519Pubs = append(ed25519Pubs, value)
		case "--issuer":
			issuers = append(issuers, value)
		case "--bootstrap-admin":
			bootstrapAdmins = append(bootstrapAdmins, value)
		case "--auth-provider":
			config.AuthProvider = value
		case "--seallink-service-id":
			config.SealLinkServiceID = value
		case "--seallink-registry":
			config.SealLinkRegistry = value
		case "--seallink-network":
			config.SealLinkNetwork = value
		case "--seallink-genesis":
			config.SealLinkGenesis = value
		case "--seallink-bootstrap-superadmin":
			bootstrapSuperadmins = append(bootstrapSuperadmins, value)
		case "--seallink-state-file":
			config.SealLinkStateFile = value
		case "--superadmin-ttl":
			d, err := time.ParseDuration(value)
			if err != nil || d < time.Second {
				return lease.Config{}, errors.New("invalid superadmin ttl")
			}
			config.SuperadminTTL = d
		case "--session-ttl":
			d, err := time.ParseDuration(value)
			if err != nil || d < time.Second {
				return lease.Config{}, errors.New("invalid session ttl")
			}
			config.SessionTTL = d
		case "--callback":
			key, path, ok := strings.Cut(value, "=")
			if !ok || !validTagID(key) || !filepath.IsAbs(path) {
				return lease.Config{}, errors.New("invalid callback")
			}
			if _, exists := config.Callbacks[key]; exists {
				return lease.Config{}, errors.New("duplicate callback")
			}
			config.Callbacks[key] = []string{path}
		}
	}
	if len(config.Callbacks) == 0 {
		config.Callbacks = nil
	}
	if hmacSecretFile != "" || len(ed25519Pubs) > 0 {
		verifier, err := buildIdentityVerifier(hmacSecretFile, ed25519Pubs, issuers)
		if err != nil {
			return lease.Config{}, err
		}
		config.IdentityVerifier = verifier
	}
	if len(bootstrapAdmins) > 0 {
		config.BootstrapAdmins = bootstrapAdmins
	}
	if len(bootstrapSuperadmins) > 0 {
		config.SealLinkBootstrapSuperadmins = bootstrapSuperadmins
	}
	return config, nil
}

func writeServiceLog(stderr io.Writer, severity, event, code string) {
	if code != "" {
		_, _ = fmt.Fprintf(stderr, "timestamp=%s severity=%s code=%s\n", time.Now().UTC().Format(time.RFC3339Nano), severity, code)
		return
	}
	_, _ = fmt.Fprintf(stderr, "timestamp=%s severity=%s event=%s\n", time.Now().UTC().Format(time.RFC3339Nano), severity, event)
}

func buildRequest(args []string) (lease.WireRequest, *commandError) {
	return buildRequestWithAuth(args, false)
}

func buildRequestWithAuth(args []string, hasToken bool) (lease.WireRequest, *commandError) {
	if len(args) < 2 {
		return lease.WireRequest{}, &commandError{op: "cli", code: "invalid_request"}
	}
	request := lease.WireRequest{Version: 1, Type: "request", Data: map[string]any{}}
	var valueFlags, boolFlags []string
	var mode string
	switch {
	case args[0] == "resource" && args[1] == "add":
		request.Op, mode = "resource.add", "resource-add"
		valueFlags, boolFlags = []string{"--tag", "--id", "--mode", "--requester-id", "--class"}, []string{"--json"}
	case args[0] == "resource" && (args[1] == "disable" || args[1] == "enable"):
		request.Op, mode = "resource."+args[1], "resource-one"
		valueFlags, boolFlags = []string{"--id", "--requester-id"}, []string{"--json"}
	case args[0] == "resource" && args[1] == "recover":
		request.Op, mode = "resource.recover", "resource-recover"
		valueFlags, boolFlags = []string{"--id", "--requester-id"}, []string{"--confirm-stopped", "--json"}
	case args[0] == "lease" && args[1] == "request":
		request.Op, mode = "lease.acquire", "lease-request"
		valueFlags, boolFlags = []string{"--tag", "--duration", "--wait-timeout", "--request-id", "--requester-id", "--notify-webhook", "--notify-sanctuary-holder", "--notify-sanctuary-supervisor", "--notify-callback"}, []string{"--wait", "--no-wait", "--json"}
	case args[0] == "lease" && (args[1] == "wait" || args[1] == "cancel"):
		request.Op, mode = "lease."+args[1], "lease-key"
		valueFlags, boolFlags = []string{"--request-id"}, []string{"--json"}
	case args[0] == "lease" && args[1] == "release":
		request.Op, mode = "lease.release", "lease-release"
		valueFlags, boolFlags = []string{"--id"}, []string{"--json"}
	case args[0] == "lease" && args[1] == "renew":
		request.Op, mode = "lease.renew", "lease-renew"
		valueFlags, boolFlags = []string{"--id", "--duration", "--requester-id"}, []string{"--json"}
	case args[0] == "lease" && args[1] == "evict":
		request.Op, mode = "lease.evict", "lease-evict"
		valueFlags, boolFlags = []string{"--id", "--requester-id", "--reason"}, []string{"--json"}
	case args[0] == "pool" && args[1] == "configure":
		request.Op, mode = "pool.configure", "pool-configure"
		valueFlags, boolFlags = []string{"--tag", "--requester-id", "--max-lease", "--max-total-lease", "--max-wait", "--priority", "--max-active", "--default-webhook", "--default-supervisor", "--default-callback"}, []string{"--json"}
	case args[0] == "eviction" && args[1] == "list":
		request.Op, mode = "eviction.list", "eviction-list"
		valueFlags, boolFlags = []string{"--lease-id", "--limit"}, []string{"--json"}
	case args[0] == "rbac" && (args[1] == "grant" || args[1] == "revoke"):
		request.Op, mode = "rbac."+args[1], "rbac-mutate"
		valueFlags, boolFlags = []string{"--subject", "--role", "--scope", "--requester-id"}, []string{"--json"}
	case args[0] == "rbac" && args[1] == "list":
		request.Op, mode = "rbac.list", "rbac-list"
		valueFlags, boolFlags = []string{"--subject", "--scope"}, []string{"--json"}
	case args[0] == "lease" && args[1] == "status":
		request.Op, mode = "lease.status", "lease-status"
		valueFlags, boolFlags = []string{"--request-id", "--id"}, []string{"--json"}
	case args[0] == "service" && args[1] == "status":
		request.Op, mode = "service.status", "no-fields"
		boolFlags = []string{"--json"}
	case args[0] == "queue" && args[1] == "status":
		request.Op, mode = "queue.status", "queue-status"
		valueFlags, boolFlags = []string{"--tag", "--class"}, []string{"--json"}
	case args[0] == "history":
		request.Op, mode = "audit.list", "history"
		valueFlags, boolFlags = []string{"--limit", "--before-sequence"}, []string{"--json"}
	default:
		return lease.WireRequest{}, &commandError{op: "cli", code: "invalid_request"}
	}
	flagArgs := args[2:]
	if mode == "history" {
		flagArgs = args[1:]
	}
	flags, err := parseFlags(flagArgs, valueFlags, boolFlags)
	safeRequestID := knownRequestID(mode, flags)
	if err != nil && requestsCallerID(mode) && flags.hasValue("--requester-id") && flags.values["--requester-id"] == "" {
		return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_requester_id"}
	}
	if err != nil || !flags.bools["--json"] {
		return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_request"}
	}
	data := make(map[string]any)
	switch mode {
	case "resource-add":
		requesterID, hasRequester, commandErr := resolveRequesterID(flags, request.Op, safeRequestID, hasToken)
		if commandErr != nil {
			return lease.WireRequest{}, commandErr
		}
		tag := flags.values["--tag"]
		id := flags.values["--id"]
		poolMode := flags.values["--mode"]
		if !validName(tag) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_tag"}
		}
		if !validName(id) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_resource_id"}
		}
		if poolMode != "manual" && poolMode != "command" {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_pool_mode"}
		}
		data["tag"], data["resource_id"], data["mode"] = tag, id, poolMode
		if hasRequester {
			data["requester_id"] = requesterID
		}
		if class, present := flags.values["--class"]; present {
			if !lease.ValidLeaseClass(class) || poolMode != "manual" {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			data["class"] = class
		}
	case "resource-one":
		requesterID, hasRequester, commandErr := resolveRequesterID(flags, request.Op, safeRequestID, hasToken)
		if commandErr != nil {
			return lease.WireRequest{}, commandErr
		}
		id := flags.values["--id"]
		if !validName(id) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_resource_id"}
		}
		data["resource_id"] = id
		if hasRequester {
			data["requester_id"] = requesterID
		}
	case "resource-recover":
		requesterID, hasRequester, commandErr := resolveRequesterID(flags, request.Op, safeRequestID, hasToken)
		if commandErr != nil {
			return lease.WireRequest{}, commandErr
		}
		id := flags.values["--id"]
		if !validName(id) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_resource_id"}
		}
		if !flags.bools["--confirm-stopped"] {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
		}
		data["resource_id"], data["confirm_stopped"] = id, true
		if hasRequester {
			data["requester_id"] = requesterID
		}
	case "lease-request":
		tag := flags.values["--tag"]
		if !validName(tag) {
			return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_tag"}
		}
		duration, err := ParseDuration(flags.values["--duration"])
		if err != nil {
			return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_duration"}
		}
		if flags.bools["--wait"] == flags.bools["--no-wait"] {
			return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_wait_mode"}
		}
		waitMode := "no_wait"
		if flags.bools["--wait"] {
			waitMode = "wait"
		}
		var waitTimeout *int64
		if waitMode == "wait" {
			value, parseErr := ParseDuration(flags.values["--wait-timeout"])
			if parseErr != nil {
				return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_wait_timeout"}
			}
			waitTimeout = &value
		} else if _, present := flags.values["--wait-timeout"]; present {
			return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_wait_timeout"}
		}
		requestID := flags.values["--request-id"]
		if requestID == "" {
			requestID, err = newRequestID()
			if err != nil {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "storage_unavailable"}
			}
		} else if !validRequestID(requestID) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request_id"}
		}
		request.RequestID = requestID
		requesterID, hasRequester, commandErr := resolveRequesterID(flags, request.Op, safeRequestID, hasToken)
		if commandErr != nil {
			return lease.WireRequest{}, commandErr
		}
		data["tag"], data["duration_ns"], data["wait_mode"] = tag, duration, waitMode
		if hasRequester {
			data["requester_id"] = requesterID
		}
		if waitTimeout != nil {
			data["wait_timeout_ns"] = *waitTimeout
		}
		for flag, key := range map[string]string{"--notify-webhook": "notify_webhook", "--notify-sanctuary-holder": "notify_sanctuary_holder", "--notify-sanctuary-supervisor": "notify_sanctuary_supervisor", "--notify-callback": "notify_callback"} {
			if value, present := flags.values[flag]; present {
				if value == "" {
					return lease.WireRequest{}, &commandError{op: request.Op, requestID: safeRequestID, code: "invalid_request"}
				}
				data[key] = value
			}
		}
	case "lease-key":
		requestID := flags.values["--request-id"]
		if !validRequestID(requestID) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request_id"}
		}
		request.RequestID = requestID
	case "lease-release":
		id := flags.values["--id"]
		if !validLeaseID(id) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_lease_id"}
		}
		data["lease_id"] = id
	case "lease-renew":
		id := flags.values["--id"]
		if !validLeaseID(id) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_lease_id"}
		}
		duration, err := ParseDuration(flags.values["--duration"])
		if err != nil {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_duration"}
		}
		data["lease_id"], data["duration_ns"] = id, duration
		if requester, ok := flags.values["--requester-id"]; ok {
			if !lease.ValidRequesterID(requester) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_requester_id"}
			}
			data["requester_id"] = requester
		}
	case "lease-evict":
		id := flags.values["--id"]
		if !validLeaseID(id) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_lease_id"}
		}
		requester, hasRequester, commandErr := resolveRequesterID(flags, request.Op, "", hasToken)
		if commandErr != nil {
			return lease.WireRequest{}, commandErr
		}
		data["lease_id"] = id
		if hasRequester {
			data["requester_id"] = requester
		}
		if reason, ok := flags.values["--reason"]; ok {
			if len(reason) < 1 || len(reason) > 128 {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			data["reason"] = reason
		}
	case "pool-configure":
		tag := flags.values["--tag"]
		if !validName(tag) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_tag"}
		}
		requester, hasRequester, commandErr := resolveRequesterID(flags, request.Op, "", hasToken)
		if commandErr != nil {
			return lease.WireRequest{}, commandErr
		}
		data["tag"] = tag
		if hasRequester {
			data["requester_id"] = requester
		}
		for flag, key := range map[string]string{"--max-lease": "max_lease_ns", "--max-total-lease": "max_total_lease_ns", "--max-wait": "max_wait_ns"} {
			if raw, ok := flags.values[flag]; ok {
				duration, err := ParseDuration(raw)
				if err != nil {
					return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
				}
				data[key] = duration
			}
		}
		for flag, key := range map[string]string{"--priority": "priority", "--max-active": "max_active"} {
			if raw, ok := flags.values[flag]; ok {
				value, err := strconv.ParseInt(raw, 10, 64)
				if err != nil || value < 0 || key == "max_active" && value < 1 {
					return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
				}
				data[key] = value
			}
		}
		for flag, key := range map[string]string{"--default-webhook": "default_webhook_url", "--default-supervisor": "default_sanctuary_supervisor", "--default-callback": "default_callback_name"} {
			if value, ok := flags.values[flag]; ok {
				data[key] = value
			}
		}
	case "eviction-list":
		limit := int64(20)
		if raw, ok := flags.values["--limit"]; ok {
			value, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || value < 1 || value > 100 {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			limit = value
		}
		data["limit"] = limit
		if id, ok := flags.values["--lease-id"]; ok {
			if !validLeaseID(id) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_lease_id"}
			}
			data["lease_id"] = id
		}
	case "rbac-mutate":
		requester, hasRequester, commandErr := resolveRequesterID(flags, request.Op, "", hasToken)
		if commandErr != nil {
			return lease.WireRequest{}, commandErr
		}
		subject := flags.values["--subject"]
		role := flags.values["--role"]
		scope := flags.values["--scope"]
		if !authstub.ValidateSubjectPattern(subject) || !authstub.ValidateRole(authstub.Role(role)) || !authstub.ValidateScope(scope) {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
		}
		data["subject"], data["role"], data["scope"] = subject, role, scope
		if hasRequester {
			data["requester_id"] = requester
		}
	case "rbac-list":
		if subject, ok := flags.values["--subject"]; ok {
			if !authstub.ValidateSubjectPattern(subject) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			data["subject"] = subject
		}
		if scope, ok := flags.values["--scope"]; ok {
			if !authstub.ValidateScope(scope) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			data["scope"] = scope
		}
	case "lease-status":
		requestID, hasRequestID := flags.values["--request-id"]
		leaseID, hasLeaseID := flags.values["--id"]
		if hasRequestID == hasLeaseID {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
		}
		if hasRequestID {
			if !validRequestID(requestID) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request_id"}
			}
			data["request_id"] = requestID
		} else {
			if !validLeaseID(leaseID) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_lease_id"}
			}
			data["lease_id"] = leaseID
		}
	case "no-fields":
	case "history":
		limit := int64(20)
		if raw, present := flags.values["--limit"]; present {
			parsed, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || parsed < 1 || parsed > 100 {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			limit = parsed
		}
		data["limit"] = limit
		if raw, present := flags.values["--before-sequence"]; present {
			parsed, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || parsed <= 0 {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			data["before_sequence"] = parsed
		}
	case "queue-status":
		tag, hasTag := flags.values["--tag"]
		class, hasClass := flags.values["--class"]
		if hasTag == hasClass {
			return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
		}
		if hasClass {
			if !lease.ValidLeaseClass(class) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			data["class"] = class
		} else {
			if !validName(tag) {
				return lease.WireRequest{}, &commandError{op: request.Op, code: "invalid_request"}
			}
			data["tag"] = tag
		}
	}
	request.Data = data
	return request, nil
}

func requestsCallerID(mode string) bool {
	switch mode {
	case "lease-request", "resource-add", "resource-one", "resource-recover", "pool-configure", "lease-evict", "rbac-mutate":
		return true
	default:
		return false
	}
}

func resolveRequesterID(flags parsedFlags, op, requestID string, hasToken bool) (string, bool, *commandError) {
	requesterID, ok := flags.values["--requester-id"]
	if !ok {
		if hasToken {
			return "", false, nil
		}
		return "", false, &commandError{op: op, requestID: requestID, code: "invalid_requester_id"}
	}
	if !lease.ValidRequesterID(requesterID) {
		return "", false, &commandError{op: op, requestID: requestID, code: "invalid_requester_id"}
	}
	return requesterID, true, nil
}

func parseFlags(args, valueNames, boolNames []string) (parsedFlags, error) {
	valuesAllowed := make(map[string]bool, len(valueNames))
	boolAllowed := make(map[string]bool, len(boolNames))
	for _, name := range valueNames {
		valuesAllowed[name] = true
	}
	for _, name := range boolNames {
		boolAllowed[name] = true
	}
	result := parsedFlags{values: make(map[string]string), bools: make(map[string]bool), ambiguous: make(map[string]bool)}
	invalid := false
	unknownMayConsumeNext := false
	for i := 0; i < len(args); i++ {
		name, inline, hasInline := strings.Cut(args[i], "=")
		if boolAllowed[name] {
			if hasInline || result.bools[name] {
				invalid = true
				continue
			}
			result.bools[name] = true
			continue
		}
		if !valuesAllowed[name] {
			invalid = true
			if !hasInline {
				unknownMayConsumeNext = true
			}
			continue
		}
		if result.hasValue(name) {
			result.ambiguous[name] = true
			invalid = true
			if !hasInline && i+1 < len(args) {
				i++
			}
			continue
		}
		value := inline
		if !hasInline {
			if i+1 >= len(args) {
				invalid = true
				result.values[name] = ""
				continue
			}
			nextName, _, _ := strings.Cut(args[i+1], "=")
			if valuesAllowed[nextName] || boolAllowed[nextName] {
				invalid = true
				result.values[name] = ""
				continue
			}
			i++
			value = args[i]
		}
		if value == "" {
			result.values[name] = value
			invalid = true
			continue
		}
		result.values[name] = value
		if name == "--request-id" && unknownMayConsumeNext {
			result.ambiguous[name] = true
		}
	}
	if invalid {
		return result, errors.New("invalid flags")
	}
	return result, nil
}

func knownRequestID(mode string, flags parsedFlags) string {
	switch mode {
	case "lease-request", "lease-key":
	case "lease-status":
		if flags.hasValue("--id") {
			return ""
		}
	default:
		return ""
	}
	if flags.ambiguous["--request-id"] {
		return ""
	}
	candidate := flags.values["--request-id"]
	if !validRequestID(candidate) {
		return ""
	}
	return candidate
}

func (f parsedFlags) hasValue(name string) bool {
	_, exists := f.values[name]
	return exists
}

func ParseDuration(input string) (int64, error) {
	if input == "" {
		return 0, errors.New("invalid duration")
	}
	unit := ""
	for _, suffix := range []string{"ns", "us", "ms", "s", "m", "h"} {
		if strings.HasSuffix(input, suffix) {
			unit = suffix
			break
		}
	}
	if unit == "" {
		return 0, errors.New("invalid duration")
	}
	digits := strings.TrimSuffix(input, unit)
	if digits == "" {
		return 0, errors.New("invalid duration")
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return 0, errors.New("invalid duration")
		}
	}
	amount, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || amount <= 0 {
		return 0, errors.New("invalid duration")
	}
	unitNS := map[string]int64{"ns": 1, "us": 1_000, "ms": 1_000_000, "s": 1_000_000_000, "m": 60_000_000_000, "h": 3_600_000_000_000}[unit]
	if amount > math.MaxInt64/unitNS {
		return 0, errors.New("invalid duration")
	}
	return amount * unitNS, nil
}

func newRequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func validName(value string) bool { return validTagID(value) }

func validRequestID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	first := value[0]
	if !((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := range value {
		c := value[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

func validLeaseID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for i := range value {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validTagID(value string) bool {
	if value == "" {
		return false
	}
	previousSeparator := true
	for i := range value {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			previousSeparator = false
			continue
		}
		if (c == '.' || c == '_' || c == '-') && !previousSeparator && i < len(value)-1 {
			previousSeparator = true
			continue
		}
		return false
	}
	return !previousSeparator
}

func writeCLIError(stdout io.Writer, op, requestID, code string) int {
	return writeResponse(stdout, lease.Response{Version: 1, Type: "response", Op: op, RequestID: requestID, State: "error", Data: map[string]any{}, Code: code})
}

func writeResponse(stdout io.Writer, response lease.Response) int {
	encoded, err := json.Marshal(response)
	if err != nil {
		return 69
	}
	encoded = append(encoded, '\n')
	if _, err := stdout.Write(encoded); err != nil {
		return 69
	}
	return exitStatus(response.Code)
}

func exitStatus(code string) int {
	switch code {
	case "":
		return 0
	case "invalid_json", "frame_too_large", "unsupported_version", "unknown_operation", "invalid_request", "invalid_tag", "invalid_resource_id", "invalid_lease_id", "invalid_request_id", "invalid_requester_id", "invalid_duration", "invalid_wait_mode", "invalid_wait_timeout", "invalid_pool_mode":
		return 2
	case "unknown_tag", "unknown_resource", "unknown_lease", "unknown_request":
		return 3
	case "request_timed_out", "request_cancelled", "lease_released", "lease_expired", "lease_evicted":
		return 4
	case "duration_exceeds_max", "wait_exceeds_max", "adapter_required", "pool_disabled", "queue_sequence_exhausted", "request_id_conflict", "duplicate_resource_id", "pool_mode_mismatch", "invalid_transition", "request_not_cancellable":
		return 5
	case "no_wait_busy":
		return 75
	case "unauthenticated", "forbidden":
		return 6
	case "client_interrupted":
		return 130
	case "socket_path_too_long":
		return 69
	default:
		return 69
	}
}
