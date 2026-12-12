package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type launchctlTestExitCode int

func (e launchctlTestExitCode) ExitCode() int { return int(e) }
func (e launchctlTestExitCode) Error() string { return fmt.Sprintf("exit status %d", e) }

func TestServiceInstallReplacementFailures(t *testing.T) {
	for _, tc := range []struct {
		name          string
		failure       string
		notLoaded     bool
		rollback      bool
		failBootstrap bool
	}{
		{name: "stage sync leaves running agent untouched", failure: "file sync"},
		{name: "indeterminate bootout", failure: "launchctl bootout"},
		{name: "rename restores running agent", failure: "rename", rollback: true},
		{name: "directory sync restores running agent", failure: "directory sync", rollback: true},
		{name: "reports rename and rollback failures", failure: "rename", rollback: true, failBootstrap: true},
		{name: "rename leaves absent agent stopped", failure: "rename", notLoaded: true},
		{name: "directory sync leaves absent agent stopped", failure: "directory sync", notLoaded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			bin := filepath.Join(home, "lease")
			if err := os.WriteFile(bin, []byte("fixture executable"), 0o755); err != nil {
				t.Fatal(err)
			}
			agents := filepath.Join(home, "Library", "LaunchAgents")
			if err := os.MkdirAll(agents, 0o755); err != nil {
				t.Fatal(err)
			}
			plist := filepath.Join(agents, servicePlistName)
			original := []byte("existing plist\n")
			if err := os.WriteFile(plist, original, 0o644); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(plist)
			if err != nil {
				t.Fatal(err)
			}
			checkOriginal := func() {
				t.Helper()
				if current, err := os.Lstat(plist); err != nil || !os.SameFile(before, current) {
					t.Fatalf("original plist replaced: %v", err)
				}
				if contents, err := os.ReadFile(plist); err != nil || !bytes.Equal(contents, original) {
					t.Fatalf("plist changed: %q, %v", contents, err)
				}
			}
			var calls []string
			var synced bool
			bootout := "bootout gui/501/" + launchAgentLabel
			deps := leaseServiceDeps{
				goos:       "darwin",
				uid:        501,
				userHome:   func() (string, error) { return home, nil },
				isTempPath: func(string) bool { return false },
				syncPlist: func(file *os.File) error {
					st, err := file.Stat()
					if err != nil {
						t.Fatal(err)
					}
					if st.IsDir() {
						if tc.failure == "directory sync" {
							return errors.New("injected directory sync failure")
						}
						return file.Sync()
					}
					if len(calls) != 0 || filepath.Dir(file.Name()) != agents || st.Mode().Perm() != 0o644 || st.Size() == 0 {
						t.Fatalf("invalid staging before bootout: %v, calls=%v", st, calls)
					}
					if tc.failure == "file sync" {
						return errors.New("injected file sync failure")
					}
					err = file.Sync()
					synced = err == nil
					return err
				},
				renamePlist: func(from, to string) error {
					if !slices.Equal(calls, []string{bootout}) {
						t.Fatalf("unexpected calls before rename: %v", calls)
					}
					if tc.failure == "rename" {
						return errors.New("injected rename failure")
					}
					return os.Rename(from, to)
				},
				runLaunchct: func(_ context.Context, args ...string) ([]byte, error) {
					if !synced {
						t.Fatal("launchctl before successful staging")
					}
					checkOriginal()
					calls = append(calls, strings.Join(args, " "))
					if args[0] == "bootstrap" && tc.failBootstrap {
						return nil, errors.New("injected bootstrap failure")
					}
					if args[0] == "bootout" {
						if tc.failure == "launchctl bootout" {
							return []byte("Boot-out failed: 5: Input/output error\n"), launchctlTestExitCode(5)
						}
						if tc.notLoaded {
							return []byte("Boot-out failed: 3: No such process\n"), launchctlTestExitCode(3)
						}
					}
					return nil, nil
				},
			}
			var out, stderr bytes.Buffer
			code := runServiceInstall(context.Background(), []string{"--bin", bin}, &out, &stderr, deps)
			if code != 1 || !strings.Contains(stderr.String(), tc.failure) {
				t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
			}
			var want []string
			if tc.failure != "file sync" {
				want = append(want, bootout)
			}
			if tc.rollback {
				want = append(want, "bootstrap gui/501 "+plist)
			}
			if tc.failBootstrap {
				want = append(want, "bootstrap gui/501 "+plist)
				if !strings.Contains(stderr.String(), "Rollback bootstrap failed") {
					t.Fatalf("missing rollback failure: %q", stderr.String())
				}
			}
			if !slices.Equal(calls, want) {
				t.Fatalf("launchctl calls = %v, want %v", calls, want)
			}
			checkOriginal()
			if files, err := os.ReadDir(agents); err != nil || len(files) != 1 {
				t.Fatalf("unexpected LaunchAgents entries: %v, %v", files, err)
			}
		})
	}
}

func TestServiceUninstallBootoutOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		output    string
		err       error
		confirmed bool
	}{
		{name: "confirmed absent", output: "Boot-out failed: 3: No such process\n", err: launchctlTestExitCode(3), confirmed: true},
		{name: "indeterminate I/O", output: "Boot-out failed: 5: Input/output error\n", err: launchctlTestExitCode(5)},
		{name: "unexpected exit 3", output: "unexpected failure\n", err: launchctlTestExitCode(3)},
		{name: "spawn failure", err: errors.New("launchctl spawn failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plist := filepath.Join(t.TempDir(), servicePlistName)
			if err := os.WriteFile(plist, []byte("fixture plist"), 0o644); err != nil {
				t.Fatal(err)
			}
			deps := leaseServiceDeps{
				goos: "darwin",
				uid:  501,
				runLaunchct: func(_ context.Context, args ...string) ([]byte, error) {
					if command := strings.Join(args, " "); command != "bootout gui/501/"+launchAgentLabel {
						t.Fatalf("unexpected launchctl command %q", command)
					}
					return []byte(tc.output), tc.err
				},
			}
			args := []string{"--plist", plist, "--json"}
			var out, stderr bytes.Buffer
			if tc.confirmed {
				for _, removed := range []bool{true, false} {
					out.Reset()
					if code := runServiceUninstall(context.Background(), args, &out, &stderr, deps); code != 0 {
						t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
					}
					var result struct {
						Unloaded bool `json:"unloaded"`
						Removed  bool `json:"removed"`
					}
					if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Unloaded || result.Removed != removed {
						t.Fatalf("unexpected uninstall result %q: %v", out.String(), err)
					}
					if _, err := os.Stat(plist); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("plist remains after uninstall: %v", err)
					}
				}
				return
			}
			if code := runServiceUninstall(context.Background(), args, &out, &stderr, deps); code != 1 || !strings.Contains(stderr.String(), "launchctl bootout") {
				t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
			}
			if contents, err := os.ReadFile(plist); err != nil || string(contents) != "fixture plist" {
				t.Fatalf("plist changed: %q, %v", contents, err)
			}
		})
	}
}
