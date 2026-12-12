package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type leaseServiceDeps struct {
	goos        string
	uid         int
	userHome    func() (string, error)
	isTempPath  func(string) bool
	runLaunchct func(ctx context.Context, args ...string) ([]byte, error)
	syncPlist   func(*os.File) error
	renamePlist func(string, string) error
	httpClient  *http.Client
	probeWait   time.Duration
	probeStep   time.Duration
}

func defaultLeaseServiceDeps() leaseServiceDeps {
	return leaseServiceDeps{
		goos:       runtime.GOOS,
		uid:        os.Getuid(),
		userHome:   os.UserHomeDir,
		isTempPath: isTempPath,
		runLaunchct: func(ctx context.Context, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, "/bin/launchctl", args...)
			cmd.Env = append(cmd.Environ(), "LC_ALL=C")
			return cmd.CombinedOutput()
		},
		httpClient: &http.Client{Timeout: 2 * time.Second},
		probeWait:  5 * time.Second,
		probeStep:  200 * time.Millisecond,
	}
}

type bootoutOutcome uint8

const (
	bootoutIndeterminate bootoutOutcome = iota
	bootoutUnloaded
	bootoutNotLoaded
)

func launchctlBootout(ctx context.Context, deps leaseServiceDeps, target string) (bootoutOutcome, error) {
	output, err := deps.runLaunchct(ctx, "bootout", target)
	if err == nil {
		return bootoutUnloaded, nil
	}
	var exit interface{ ExitCode() int }
	if errors.As(err, &exit) {
		var absent string
		switch exit.ExitCode() {
		case 3:
			absent = "Boot-out failed: 3: No such process"
		case 113:
			absent = "Boot-out failed: 113: Could not find specified service"
		}
		for _, line := range strings.Split(string(output), "\n") {
			if absent != "" && strings.TrimSpace(line) == absent {
				return bootoutNotLoaded, nil
			}
		}
	}
	return bootoutIndeterminate, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
}

func renderLeaseLaunchAgentPlist(spec leaseServiceSpec) (string, error) {
	args := []string{
		spec.BinaryPath, "serve",
		"--listen", spec.ListenAddr,
		"--state-dir", spec.StateDir,
	}
	if spec.AuthProvider != "" {
		args = append(args, "--auth-provider", spec.AuthProvider)
	}
	if spec.ServiceID != "" {
		args = append(args, "--seallink-service-id", spec.ServiceID)
	}
	if spec.RegistryURL != "" {
		args = append(args, "--seallink-registry", spec.RegistryURL)
	}
	if spec.Network != "" {
		args = append(args, "--seallink-network", spec.Network)
	}
	if spec.Genesis != "" {
		args = append(args, "--seallink-genesis", spec.Genesis)
	}
	for _, admin := range spec.BootstrapSuperadmin {
		args = append(args, "--seallink-bootstrap-superadmin", admin)
	}
	if spec.SuperadminTTL != "" {
		args = append(args, "--superadmin-ttl", spec.SuperadminTTL)
	}
	if spec.SessionTTL != "" {
		args = append(args, "--session-ttl", spec.SessionTTL)
	}

	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	writeKV := func(k, v string) error {
		ek, err := escapeXMLText(k)
		if err != nil {
			return err
		}
		ev, err := escapeXMLText(v)
		if err != nil {
			return err
		}
		b.WriteString("\t<key>" + ek + "</key>\n\t<string>" + ev + "</string>\n")
		return nil
	}
	if err := writeKV("Label", spec.Label); err != nil {
		return "", err
	}
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range args {
		ea, err := escapeXMLText(a)
		if err != nil {
			return "", err
		}
		b.WriteString("\t\t<string>" + ea + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	if err := writeKV("LimitLoadToSessionType", "Aqua"); err != nil {
		return "", err
	}
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	b.WriteString("\t<key>ThrottleInterval</key>\n\t<integer>5</integer>\n")
	b.WriteString("\t<key>Umask</key>\n\t<integer>63</integer>\n")
	b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
	ehome, err := escapeXMLText(spec.HomeDir)
	if err != nil {
		return "", err
	}
	epath, err := escapeXMLText(spec.PathEnv)
	if err != nil {
		return "", err
	}
	b.WriteString("\t\t<key>HOME</key>\n\t\t<string>" + ehome + "</string>\n")
	b.WriteString("\t\t<key>PATH</key>\n\t\t<string>" + epath + "</string>\n")
	b.WriteString("\t</dict>\n")
	if err := writeKV("StandardOutPath", spec.LogPath); err != nil {
		return "", err
	}
	if err := writeKV("StandardErrorPath", spec.LogPath); err != nil {
		return "", err
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String(), nil
}

type stagedPlist struct {
	dir      *os.File
	path     string
	temp     string
	backup   string
	original os.FileInfo
}

func (p *stagedPlist) cleanup() {
	if p.temp != "" {
		_ = os.Remove(p.temp)
	}
	if p.backup != "" {
		_ = os.Remove(p.backup)
	}
	_ = p.dir.Close()
}

func (p *stagedPlist) originalInPlace() bool {
	if p.original == nil {
		return false
	}
	current, err := os.Lstat(p.path)
	return err == nil && os.SameFile(p.original, current)
}

func stagePlist(path string, content []byte, syncFile func(*os.File) error) (*stagedPlist, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create LaunchAgents directory %s: %w", dir, err)
	}
	original, err := os.Lstat(path)
	if err == nil && !original.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular plist path %s", path)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	p := &stagedPlist{dir: parent, path: path, original: original}
	ready := false
	defer func() {
		if !ready {
			p.cleanup()
		}
	}()
	tmp, err := os.CreateTemp(dir, ".haligward-lease-*.plist.tmp")
	if err != nil {
		return nil, err
	}
	p.temp = tmp.Name()
	if _, err = tmp.Write(content); err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = syncFile(tmp)
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return nil, err
	}
	// Retain the original inode until the directory sync commits the rename.
	if original != nil {
		backup := p.temp + ".previous"
		if err := os.Link(path, backup); err != nil {
			return nil, err
		}
		p.backup = backup
	}
	ready = true
	return p, nil
}

func (p *stagedPlist) publish(deps leaseServiceDeps) error {
	if err := deps.renamePlist(p.temp, p.path); err != nil {
		return err
	}
	p.temp = ""
	if err := deps.syncPlist(p.dir); err != nil {
		var restoreErr error
		if p.backup != "" {
			restoreErr = os.Rename(p.backup, p.path)
			p.backup = "" // Retain the backup for recovery if the restore failed.
		} else {
			restoreErr = os.Remove(p.path)
		}
		if restoreErr != nil {
			return fmt.Errorf("%w; restore plist failed: %w", err, restoreErr)
		}
		_ = p.dir.Sync()
		return err
	}
	return nil
}

func parseLaunchctlPrint(out string, err error) map[string]any {
	if err != nil {
		return map[string]any{"loaded": false, "running": false, "state": "not_loaded"}
	}
	state := "loaded"
	var pid int
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(t, "state = "); ok {
			state = strings.TrimSpace(rest)
		} else if rest, ok := strings.CutPrefix(t, "pid = "); ok {
			if n, perr := strconv.Atoi(strings.TrimSpace(rest)); perr == nil && n > 0 {
				pid = n
			}
		}
	}
	res := map[string]any{"loaded": true, "running": state == "running" || pid > 0, "state": state}
	if pid > 0 {
		res["pid"] = pid
	}
	return res
}

func probeLeaseHealth(ctx context.Context, hc *http.Client, listenAddr string) (map[string]any, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listenAddr+"/healthz", nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("invalid healthz JSON: %w", err)
	}
	if s, _ := out["status"].(string); s != "ok" {
		return nil, errors.New("healthz did not report status=ok")
	}
	return out, nil
}

func probeLeaseHealthRetry(ctx context.Context, deps leaseServiceDeps, listenAddr string) (map[string]any, error) {
	deadline := time.Now().Add(deps.probeWait)
	step := deps.probeStep
	if step <= 0 {
		step = 100 * time.Millisecond
	}
	var lastErr error
	for {
		h, err := probeLeaseHealth(ctx, deps.httpClient, listenAddr)
		if err == nil {
			return h, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(step):
		}
	}
}

func isServiceLifecycleInvocation(args []string) bool {
	if len(args) < 2 || args[0] != "service" {
		return false
	}
	switch args[1] {
	case "install", "uninstall":
		return true
	case "status":
		// Keep `service status --json` routed to the v3/v4 RPC handler unless
		// explicit LaunchAgent flags (--launchd, --plist, --listen) are passed.
		hasJSON := false
		for _, a := range args[2:] {
			name, _, _ := strings.Cut(a, "=")
			if name == "--launchd" || name == "--plist" || name == "--listen" || name == "--session-file" {
				return true
			}
			if name == "--json" {
				hasJSON = true
			}
		}
		return !hasJSON
	default:
		return false
	}
}

func runServiceCommand(args []string, baseURL, explicitToken string, stdout, stderr io.Writer, deps leaseServiceDeps) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: haligward-lease service <install|uninstall|status> [flags]")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch args[0] {
	case "install":
		return runServiceInstall(ctx, args[1:], stdout, stderr, deps)
	case "uninstall":
		return runServiceUninstall(ctx, args[1:], stdout, stderr, deps)
	case "status":
		return runServiceLifecycleStatus(ctx, args[1:], baseURL, explicitToken, stdout, stderr, deps)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown service subcommand %q\n", args[0])
		return 2
	}
}

func parseServiceInstallFlags(args []string, deps leaseServiceDeps) (leaseServiceSpec, bool, bool, error) {
	homeDir, err := deps.userHome()
	if err != nil {
		return leaseServiceSpec{}, false, false, fmt.Errorf("resolve user home: %w", err)
	}
	homeDir, err = filepath.Abs(homeDir)
	if err != nil {
		return leaseServiceSpec{}, false, false, err
	}
	spec := leaseServiceSpec{
		Label:         launchAgentLabel,
		ListenAddr:    defaultServiceListen,
		AuthProvider:  "seallink",
		ServiceID:     defaultServiceID,
		RegistryURL:   defaultSealLinkRegistry,
		Network:       "regtest",
		SuperadminTTL: "20m",
		SessionTTL:    "8h",
		HomeDir:       homeDir,
		PathEnv: strings.Join([]string{
			filepath.Join(homeDir, ".local", "bin"),
			"/opt/homebrew/bin",
			"/usr/local/bin",
			"/usr/bin",
			"/bin",
		}, ":"),
	}
	var binPath, stateDir, plistPath, logPath string
	var allowDevPath, dryRun, jsonOut bool
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		name, inline, hasInline := strings.Cut(args[i], "=")
		switch name {
		case "--allow-dev-path", "--dry-run", "--json":
			if hasInline || seen[name] {
				return leaseServiceSpec{}, false, false, fmt.Errorf("invalid flag %s", name)
			}
			seen[name] = true
			switch name {
			case "--allow-dev-path":
				allowDevPath = true
			case "--dry-run":
				dryRun = true
			case "--json":
				jsonOut = true
			}
			continue
		case "--listen", "--auth-provider", "--service-id", "--seallink-service-id", "--registry", "--seallink-registry", "--network", "--seallink-network", "--genesis", "--seallink-genesis", "--bootstrap-superadmin", "--seallink-bootstrap-superadmin", "--superadmin-ttl", "--session-ttl", "--state-dir", "--bin", "--plist", "--log":
		default:
			return leaseServiceSpec{}, false, false, fmt.Errorf("unknown flag %s", name)
		}
		val := inline
		if !hasInline {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return leaseServiceSpec{}, false, false, fmt.Errorf("missing value for %s", name)
			}
			i++
			val = args[i]
		}
		val = strings.TrimSpace(val)
		if val == "" {
			return leaseServiceSpec{}, false, false, fmt.Errorf("empty value for %s", name)
		}
		repeatable := name == "--bootstrap-superadmin" || name == "--seallink-bootstrap-superadmin"
		if !repeatable && seen[name] {
			return leaseServiceSpec{}, false, false, fmt.Errorf("duplicate flag %s", name)
		}
		seen[name] = true
		switch name {
		case "--listen":
			spec.ListenAddr = val
		case "--auth-provider":
			spec.AuthProvider = val
		case "--service-id", "--seallink-service-id":
			spec.ServiceID = val
		case "--registry", "--seallink-registry":
			spec.RegistryURL = val
		case "--network", "--seallink-network":
			spec.Network = val
		case "--genesis", "--seallink-genesis":
			spec.Genesis = val
		case "--bootstrap-superadmin", "--seallink-bootstrap-superadmin":
			for _, p := range strings.Split(val, ",") {
				if t := strings.TrimSpace(p); t != "" {
					spec.BootstrapSuperadmin = append(spec.BootstrapSuperadmin, t)
				}
			}
		case "--superadmin-ttl":
			if _, err := time.ParseDuration(val); err != nil {
				return leaseServiceSpec{}, false, false, fmt.Errorf("invalid --superadmin-ttl: %w", err)
			}
			spec.SuperadminTTL = val
		case "--session-ttl":
			if _, err := time.ParseDuration(val); err != nil {
				return leaseServiceSpec{}, false, false, fmt.Errorf("invalid --session-ttl: %w", err)
			}
			spec.SessionTTL = val
		case "--state-dir":
			stateDir = val
		case "--bin":
			binPath = val
		case "--plist":
			plistPath = val
		case "--log":
			logPath = val
		}
	}
	listenAddr, err := validateLoopbackListen(spec.ListenAddr)
	if err != nil {
		return leaseServiceSpec{}, false, false, err
	}
	spec.ListenAddr = listenAddr
	if binPath == "" {
		binPath = filepath.Join(homeDir, ".local", "bin", "haligward-lease")
	}
	tempFn := deps.isTempPath
	if tempFn == nil {
		tempFn = isTempPath
	}
	resolvedBin, err := validateInstalledBinary(binPath, allowDevPath, tempFn)
	if err != nil {
		return leaseServiceSpec{}, false, false, err
	}
	spec.BinaryPath = resolvedBin
	if stateDir == "" {
		stateDir = filepath.Join(homeDir, ".haligward-lease")
	}
	spec.StateDir, err = filepath.Abs(stateDir)
	if err != nil {
		return leaseServiceSpec{}, false, false, err
	}
	if plistPath == "" {
		plistPath = filepath.Join(homeDir, "Library", "LaunchAgents", servicePlistName)
	}
	spec.PlistPath, err = filepath.Abs(plistPath)
	if err != nil {
		return leaseServiceSpec{}, false, false, err
	}
	if logPath == "" {
		logPath = filepath.Join(spec.StateDir, "service.log")
	}
	spec.LogPath, err = filepath.Abs(logPath)
	if err != nil {
		return leaseServiceSpec{}, false, false, err
	}
	if spec.AuthProvider != "seallink" && spec.AuthProvider != "dual" && spec.AuthProvider != "stub" {
		return leaseServiceSpec{}, false, false, fmt.Errorf("invalid --auth-provider %q (want seallink|dual|stub)", spec.AuthProvider)
	}
	if (spec.AuthProvider == "seallink" || spec.AuthProvider == "dual") && spec.ServiceID == "" {
		return leaseServiceSpec{}, false, false, errors.New("--service-id is required for seallink/dual auth provider")
	}
	return spec, dryRun, jsonOut, nil
}

func runServiceInstall(ctx context.Context, args []string, stdout, stderr io.Writer, deps leaseServiceDeps) int {
	spec, dryRun, jsonOut, err := parseServiceInstallFlags(args, deps)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "service install: %v\n", err)
		return 2
	}
	plistXML, err := renderLeaseLaunchAgentPlist(spec)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "service install: render plist: %v\n", err)
		return 1
	}
	if dryRun {
		res := map[string]any{
			"ok": true, "dry_run": true, "label": spec.Label, "plist_path": spec.PlistPath,
			"binary": spec.BinaryPath, "state_dir": spec.StateDir, "listen": spec.ListenAddr,
			"service_id": spec.ServiceID, "log_path": spec.LogPath, "plist": plistXML,
		}
		if jsonOut {
			_ = json.NewEncoder(stdout).Encode(res)
		} else {
			_, _ = fmt.Fprint(stdout, plistXML)
		}
		return 0
	}
	if deps.goos != "darwin" {
		_, _ = fmt.Fprintf(stderr, "service install requires macOS LaunchAgents (current OS: %s)\n", deps.goos)
		return 1
	}
	if err := os.MkdirAll(spec.StateDir, 0o700); err != nil {
		_, _ = fmt.Fprintf(stderr, "service install: create state dir: %v\n", err)
		return 1
	}
	if deps.syncPlist == nil {
		deps.syncPlist = (*os.File).Sync
	}
	if deps.renamePlist == nil {
		deps.renamePlist = os.Rename
	}
	staged, err := stagePlist(spec.PlistPath, []byte(plistXML), deps.syncPlist)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "service install: stage plist: %v\n", err)
		return 1
	}
	domain := fmt.Sprintf("gui/%d", deps.uid)
	target := domain + "/" + spec.Label
	bootout, bootoutErr := launchctlBootout(ctx, deps, target)
	if bootout == bootoutIndeterminate {
		staged.cleanup()
		_, _ = fmt.Fprintf(stderr, "service install: launchctl bootout %s failed: %v\n", target, bootoutErr)
		return 1
	}
	// launchd can take a moment to release the label after a successful bootout.
	bootstrap := func() ([]byte, error) {
		out, err := deps.runLaunchct(ctx, "bootstrap", domain, spec.PlistPath)
		if err != nil && bootout == bootoutUnloaded {
			time.Sleep(150 * time.Millisecond)
			return deps.runLaunchct(ctx, "bootstrap", domain, spec.PlistPath)
		}
		return out, err
	}
	err = staged.publish(deps)
	staged.cleanup()
	if err != nil {
		if bootout == bootoutUnloaded && staged.originalInPlace() {
			if _, rollbackErr := bootstrap(); rollbackErr != nil {
				err = fmt.Errorf("%w. Rollback bootstrap failed: %w", err, rollbackErr)
			}
		}
		_, _ = fmt.Fprintf(stderr, "service install: publish plist: %v\n", err)
		return 1
	}
	out, err := bootstrap()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "service install: launchctl bootstrap %s %s failed (%v: %s)\n", domain, spec.PlistPath, err, strings.TrimSpace(string(out)))
		return 1
	}
	if out, err := deps.runLaunchct(ctx, "kickstart", "-k", target); err != nil {
		_, _ = fmt.Fprintf(stderr, "service install: launchctl kickstart -k %s failed (%v: %s)\n", target, err, strings.TrimSpace(string(out)))
		return 1
	}
	health, healthErr := probeLeaseHealthRetry(ctx, deps, spec.ListenAddr)
	lctlOut, lctlErr := deps.runLaunchct(ctx, "print", target)
	lcStatus := parseLaunchctlPrint(string(lctlOut), lctlErr)
	res := map[string]any{
		"ok": healthErr == nil, "label": spec.Label, "plist_path": spec.PlistPath,
		"binary": spec.BinaryPath, "state_dir": spec.StateDir, "listen": spec.ListenAddr,
		"service_id": spec.ServiceID, "log_path": spec.LogPath, "launchctl": lcStatus,
		"healthy": healthErr == nil,
	}
	if health != nil {
		res["health"] = health
	}
	if healthErr != nil {
		res["health_error"] = healthErr.Error()
		if jsonOut {
			_ = json.NewEncoder(stdout).Encode(res)
		}
		_, _ = fmt.Fprintf(stderr, "service install: loaded %s but health probe http://%s/healthz failed: %v\n", target, spec.ListenAddr, healthErr)
		return 1
	}
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "installed & running %s on http://%s (service_id=%s, plist=%s)\n", spec.Label, spec.ListenAddr, spec.ServiceID, spec.PlistPath)
	return 0
}

func runServiceUninstall(ctx context.Context, args []string, stdout, stderr io.Writer, deps leaseServiceDeps) int {
	flags, err := parseFlags(args, []string{"--plist"}, []string{"--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "service uninstall: %v\n", err)
		return 2
	}
	if deps.goos != "darwin" {
		_, _ = fmt.Fprintf(stderr, "service uninstall requires macOS LaunchAgents (current OS: %s)\n", deps.goos)
		return 1
	}
	plistPath := flags.values["--plist"]
	if plistPath == "" {
		homeDir, herr := deps.userHome()
		if herr != nil {
			_, _ = fmt.Fprintf(stderr, "service uninstall: %v\n", herr)
			return 1
		}
		plistPath = filepath.Join(homeDir, "Library", "LaunchAgents", servicePlistName)
	}
	plistPath, _ = filepath.Abs(plistPath)
	target := fmt.Sprintf("gui/%d/%s", deps.uid, launchAgentLabel)
	bootout, bootoutErr := launchctlBootout(ctx, deps, target)
	if bootout == bootoutIndeterminate {
		_, _ = fmt.Fprintf(stderr, "service uninstall: launchctl bootout %s failed: %v\n", target, bootoutErr)
		return 1
	}
	unloaded := bootout == bootoutUnloaded
	removed := false
	if st, serr := os.Lstat(plistPath); serr == nil {
		if !st.Mode().IsRegular() {
			_, _ = fmt.Fprintf(stderr, "service uninstall: refusing non-regular plist path %s\n", plistPath)
			return 1
		}
		if rerr := os.Remove(plistPath); rerr != nil {
			_, _ = fmt.Fprintf(stderr, "service uninstall: remove plist: %v\n", rerr)
			return 1
		}
		removed = true
	} else if !errors.Is(serr, os.ErrNotExist) {
		_, _ = fmt.Fprintf(stderr, "service uninstall: %v\n", serr)
		return 1
	}
	if flags.bools["--json"] {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"ok": true, "label": launchAgentLabel, "plist_path": plistPath,
			"unloaded": unloaded, "removed": removed,
		})
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "uninstalled %s (unloaded=%t, removed=%t)\n", launchAgentLabel, unloaded, removed)
	return 0
}

func runServiceLifecycleStatus(ctx context.Context, args []string, baseURL, explicitToken string, stdout, stderr io.Writer, deps leaseServiceDeps) int {
	flags, err := parseFlags(args, []string{"--plist", "--listen", "--url", "--session-file"}, []string{"--launchd", "--json"})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "service status: %v\n", err)
		return 2
	}
	plistPath := flags.values["--plist"]
	if plistPath == "" {
		if homeDir, herr := deps.userHome(); herr == nil {
			plistPath = filepath.Join(homeDir, "Library", "LaunchAgents", servicePlistName)
		}
	}
	if plistPath != "" {
		plistPath, _ = filepath.Abs(plistPath)
	}
	installed := false
	if plistPath != "" {
		if st, serr := os.Lstat(plistPath); serr == nil && st.Mode().IsRegular() {
			installed = true
		}
	}
	listen := defaultServiceListen
	if v := flags.values["--listen"]; v != "" {
		norm, verr := validateLoopbackListen(v)
		if verr != nil {
			_, _ = fmt.Fprintf(stderr, "service status: %v\n", verr)
			return 2
		}
		listen = norm
	}
	urlStr := baseURL
	if v := flags.values["--url"]; v != "" {
		urlStr = v
	}
	if urlStr == "" {
		urlStr = "http://" + listen
	}
	urlStr = resolveSSOURL(urlStr)

	var lcStatus map[string]any
	if deps.goos == "darwin" {
		target := fmt.Sprintf("gui/%d/%s", deps.uid, launchAgentLabel)
		out, lerr := deps.runLaunchct(ctx, "print", target)
		lcStatus = parseLaunchctlPrint(string(out), lerr)
	} else {
		lcStatus = map[string]any{"loaded": false, "running": false, "state": "unsupported_os"}
	}

	probeAddr := strings.TrimPrefix(strings.TrimPrefix(urlStr, "http://"), "https://")
	health, healthErr := probeLeaseHealth(ctx, deps.httpClient, probeAddr)

	res := map[string]any{
		"ok": healthErr == nil, "label": launchAgentLabel, "plist_path": plistPath,
		"installed": installed, "url": urlStr, "launchctl": lcStatus, "healthy": healthErr == nil,
	}
	if health != nil {
		res["health"] = health
	}
	if healthErr != nil {
		res["health_error"] = healthErr.Error()
	}

	// Best-effort authenticated status check using cached/explicit bearer (also emits break-glass warning).
	var authMe map[string]any
	var leaseStatus map[string]any
	if tok, _, terr := resolveActiveBearer(urlStr, explicitToken, flags.values["--session-file"], stderr); terr == nil && tok != "" && healthErr == nil {
		hc := newSSOHTTPClient(urlStr, tok)
		if st, raw, merr := hc.doJSON(ctx, http.MethodGet, "/auth/me", nil); merr == nil && st == http.StatusOK {
			_ = json.Unmarshal(raw, &authMe)
			res["auth_me"] = authMe
		}
		if st, raw, serr := hc.doJSON(ctx, http.MethodGet, "/v1/status", nil); serr == nil && st == http.StatusOK {
			_ = json.Unmarshal(raw, &leaseStatus)
			res["service_status"] = leaseStatus
		}
	}

	if flags.bools["--json"] {
		_ = json.NewEncoder(stdout).Encode(res)
		if healthErr != nil {
			return 69
		}
		return 0
	}
	stateStr, _ := lcStatus["state"].(string)
	_, _ = fmt.Fprintf(stdout, "service: %s (installed=%t, launchd=%s, url=%s, healthy=%t)\n", launchAgentLabel, installed, stateStr, urlStr, healthErr == nil)
	if authMap, ok := health["auth"].(map[string]any); ok {
		_, _ = fmt.Fprintf(stdout, "auth: provider=%v seallink=%v service_id=%v\n", authMap["provider"], authMap["seallink_enabled"], authMap["service_id"])
	}
	if authMe != nil {
		_, _ = fmt.Fprintf(stdout, "caller: %v (role=%v)\n", authMe["name"], authMe["role"])
	}
	if leaseStatus != nil {
		if dataMap, ok := leaseStatus["data"].(map[string]any); ok {
			if counts, ok := dataMap["counts"].(map[string]any); ok {
				_, _ = fmt.Fprintf(stdout, "leases: active=%v queued=%v audit_rows=%v\n", counts["active_leases"], counts["queued_requests"], counts["audit_rows"])
			}
		}
	}
	if healthErr != nil {
		_, _ = fmt.Fprintf(stderr, "health probe failed: %v\n", healthErr)
		return 69
	}
	return 0
}
