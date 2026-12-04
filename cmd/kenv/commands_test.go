package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tk-425/kenv/internal/vault"
)

func TestRunInitCreatesEncryptedVault(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	var stdoutBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:                &stdoutBuf,
		promptPassphraseTwice: func(string, string) (string, error) { return "correct horse battery staple", nil },
	})
	defer reset()

	if got := runInit(nil); got != 0 {
		t.Fatalf("runInit() = %d, want 0", got)
	}
	if got := stdoutBuf.String(); got != "vault initialized\n" {
		t.Fatalf("stdout = %q, want vault initialized", got)
	}
}

func TestRunAddStoresScopedCredentialAndPrintsPlaceholder(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", nil)

	var stdoutBuf bytes.Buffer
	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:           &stdoutBuf,
		stderr:           &stderrBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		promptSecret:     func(string) (string, error) { return "sk-live-secret", nil },
		confirmScope:     func(vault.Scope) (bool, error) { return true, nil },
		currentWorkingDir: func() (string, error) {
			return "/tmp/kenv", nil
		},
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "github.com/tk-425/kenv", Label: "kenv", Path: "/tmp/kenv", GitBacked: true}, nil
		},
		now: func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})
	defer reset()

	if got := runAdd([]string{"OPENAI_API_KEY"}); got != 0 {
		t.Fatalf("runAdd() = %d, want 0", got)
	}

	decrypted := decryptTestVault(t, "vault-passphrase")
	if len(decrypted.Credentials) != 1 {
		t.Fatalf("len(credentials) = %d, want 1", len(decrypted.Credentials))
	}
	credential := decrypted.Credentials[0]
	if credential.ScopeID != "github.com/tk-425/kenv" || credential.EnvKey != "OPENAI_API_KEY" {
		t.Fatalf("credential = %#v, want scoped OPENAI_API_KEY record", credential)
	}
	if got, want := stdoutBuf.String(), "OPENAI_API_KEY="+credential.Placeholder+"\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got, want := stderrBuf.String(), "Secret saved.\nkenv stores the secret securely and will not display it back to you later.\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestRunAddPrintsNormalizedEnvAssignment(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", nil)

	var stdoutBuf bytes.Buffer
	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:           &stdoutBuf,
		stderr:           &stderrBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		promptSecret:     func(string) (string, error) { return "sk-live-secret", nil },
		confirmScope:     func(vault.Scope) (bool, error) { return true, nil },
		currentWorkingDir: func() (string, error) {
			return "/tmp/kenv", nil
		},
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "github.com/tk-425/kenv", Label: "kenv", Path: "/tmp/kenv", GitBacked: true}, nil
		},
		now: func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})
	defer reset()

	if got := runAdd([]string{" OPENAI_API_KEY "}); got != 0 {
		t.Fatalf("runAdd() = %d, want 0", got)
	}

	decrypted := decryptTestVault(t, "vault-passphrase")
	if len(decrypted.Credentials) != 1 {
		t.Fatalf("len(credentials) = %d, want 1", len(decrypted.Credentials))
	}
	credential := decrypted.Credentials[0]
	if got, want := stdoutBuf.String(), "OPENAI_API_KEY="+credential.Placeholder+"\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got, want := stderrBuf.String(), "Secret saved.\nkenv stores the secret securely and will not display it back to you later.\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestRunAddRejectsInvalidEnvKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", nil)

	var stdoutBuf, stderrBuf bytes.Buffer
	defer stubCLIEnv(t, cliStubOptions{
		stdout:           &stdoutBuf,
		stderr:           &stderrBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		promptSecret:     func(string) (string, error) { return "fixture-value", nil },
		confirmScope:     func(vault.Scope) (bool, error) { return true, nil },
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "local:fixture", Label: "fixture", Path: "/tmp/fixture"}, nil
		},
	})()

	for _, key := range []string{"BAD-KEY", "1KEY", "KEY SPACE", "ÉKEY", "KEY=VALUE"} {
		t.Run(key, func(t *testing.T) {
			stdoutBuf.Reset()
			stderrBuf.Reset()
			if got := runAdd([]string{key}); got != 1 {
				t.Fatalf("runAdd() = %d, want 1", got)
			}
			if stdoutBuf.Len() != 0 || stderrBuf.String() != vault.ErrInvalidCredentialName.Error()+"\n" {
				t.Fatalf("stdout=%q stderr=%q, want only invalid credential name on stderr", stdoutBuf.String(), stderrBuf.String())
			}
		})
	}
	if got := len(decryptTestVault(t, "vault-passphrase").Credentials); got != 0 {
		t.Fatalf("vault has %d credentials, want none", got)
	}
}

func TestRunAddFailsWhenMigrationIsPending(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", []vault.Credential{
		testCredential("local:abc", "kenv", "/tmp/kenv", "OPENAI_API_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "sk-secret"),
	})

	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stderr:           &stderrBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		currentWorkingDir: func() (string, error) {
			return "/tmp/kenv", nil
		},
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "github.com/tk-425/kenv", Label: "kenv", Path: "/tmp/kenv", GitBacked: true}, nil
		},
	})
	defer reset()

	if got := runAdd([]string{"OPENAI_API_KEY"}); got != 1 {
		t.Fatalf("runAdd() = %d, want 1", got)
	}
	if !strings.Contains(stderrBuf.String(), "kenv scope migrate") {
		t.Fatalf("stderr = %q, want migration recommendation", stderrBuf.String())
	}
	if strings.Contains(stderrBuf.String(), "Secret saved.") {
		t.Fatalf("stderr = %q, want no add success reminder", stderrBuf.String())
	}
}

func TestRunSetStopsBeforeRequestingNewValue(t *testing.T) {
	for _, tc := range []struct {
		name, scopeID, scopePath, key, wantOut, wantErr string
		wantConfirmation                                bool
	}{
		{name: "typo", scopeID: "local:current", scopePath: "/current", key: "TYPO", wantErr: "credential not found\n"},
		{name: "other scope", scopeID: "local:other", scopePath: "/other", key: "FIXTURE_KEY", wantErr: "credential not found\n"},
		{name: "migration pending", scopeID: "git.example/current", scopePath: "/current", key: "FIXTURE_KEY", wantErr: "run `kenv scope migrate` first\n"},
		{name: "canceled", scopeID: "local:current", scopePath: "/current", key: "FIXTURE_KEY", wantOut: "set canceled\n", wantConfirmation: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			credential := testCredential("local:current", "current", "/current", "FIXTURE_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "fixture-original")
			createTestVault(t, "fixture-passphrase", []vault.Credential{credential})
			before, err := vault.ObserveRevision()
			if err != nil {
				t.Fatal(err)
			}
			var out, diagnostic bytes.Buffer
			confirmed := false
			defer stubCLIEnv(t, cliStubOptions{
				stdout:           &out,
				stderr:           &diagnostic,
				promptPassphrase: func(string) (string, error) { return "fixture-passphrase", nil },
				detectScope: func(string) (vault.Scope, error) {
					return vault.Scope{ID: tc.scopeID, Label: "fixture", Path: tc.scopePath, GitBacked: !strings.HasPrefix(tc.scopeID, "local:")}, nil
				},
				confirmScope: func(vault.Scope) (bool, error) { confirmed = true; return false, nil },
				promptSecret: func(string) (string, error) {
					t.Fatal("set requested a replacement value")
					return "", nil
				},
			})()
			code := run([]string{"set", tc.key})
			if code != 1 || confirmed != tc.wantConfirmation || out.String() != tc.wantOut ||
				(tc.wantErr == "" && diagnostic.Len() != 0) || !strings.HasSuffix(diagnostic.String(), tc.wantErr) {
				t.Fatalf("exit=%d confirmed=%t stdout=%q stderr=%q", code, confirmed, &out, &diagnostic)
			}
			if after, err := vault.ObserveRevision(); err != nil || after != before {
				t.Fatalf("set changed the live revision: %v", err)
			}
		})
	}
}

func TestRunListShowsCurrentScopeMetadata(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", []vault.Credential{
		testCredential("github.com/tk-425/kenv", "kenv", "/tmp/kenv", "OPENAI_API_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "sk-openai-secret"),
		testCredential("github.com/tk-425/other", "other", "/tmp/other", "OPENAI_API_KEY", "kvn_bbbbbbbbbbbbbbbbbbbb", "sk-other-secret"),
	})

	var stdoutBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:           &stdoutBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		currentWorkingDir: func() (string, error) {
			return "/tmp/kenv", nil
		},
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "github.com/tk-425/kenv", Label: "kenv", Path: "/tmp/kenv", GitBacked: true}, nil
		},
	})
	defer reset()

	if got := runList(nil); got != 0 {
		t.Fatalf("runList() = %d, want 0", got)
	}
	if got := stdoutBuf.String(); !strings.Contains(got, "kenv\tOPENAI_API_KEY\tkvn_aaaaaaaaaaaaaaaaaaaa\n") {
		t.Fatalf("stdout = %q, want current-scope metadata", got)
	}
}

func TestRunShowPrintsPlaceholderOnly(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", []vault.Credential{
		testCredential("github.com/tk-425/kenv", "kenv", "/tmp/kenv", "OPENAI_API_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "sk-secret"),
	})

	var stdoutBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:           &stdoutBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		currentWorkingDir: func() (string, error) {
			return "/tmp/kenv", nil
		},
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "github.com/tk-425/kenv", Label: "kenv", Path: "/tmp/kenv", GitBacked: true}, nil
		},
	})
	defer reset()

	if got := runShow([]string{"OPENAI_API_KEY"}); got != 0 {
		t.Fatalf("runShow() = %d, want 0", got)
	}
	if got := stdoutBuf.String(); got != "kvn_aaaaaaaaaaaaaaaaaaaa\n" {
		t.Fatalf("stdout = %q, want placeholder", got)
	}
}

func TestRunRemoveDeletesScopedCredential(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", []vault.Credential{
		testCredential("github.com/tk-425/kenv", "kenv", "/tmp/kenv", "OPENAI_API_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "sk-openai-secret"),
		testCredential("github.com/tk-425/other", "other", "/tmp/other", "OPENAI_API_KEY", "kvn_bbbbbbbbbbbbbbbbbbbb", "sk-other-secret"),
	})

	var stdoutBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:           &stdoutBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		confirmScope:     func(vault.Scope) (bool, error) { return true, nil },
		currentWorkingDir: func() (string, error) {
			return "/tmp/kenv", nil
		},
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "github.com/tk-425/kenv", Label: "kenv", Path: "/tmp/kenv", GitBacked: true}, nil
		},
	})
	defer reset()

	if got := runRemove([]string{"OPENAI_API_KEY"}); got != 0 {
		t.Fatalf("runRemove() = %d, want 0", got)
	}
	if got := stdoutBuf.String(); got != "removed OPENAI_API_KEY\n" {
		t.Fatalf("stdout = %q, want removal output", got)
	}
	decrypted := decryptTestVault(t, "vault-passphrase")
	if len(decrypted.Credentials) != 1 || decrypted.Credentials[0].ScopeID != "github.com/tk-425/other" {
		t.Fatalf("remaining credentials = %#v, want only other scope", decrypted.Credentials)
	}
}

func TestRunScopeMigrateMigratesMatchingLocalScope(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", []vault.Credential{
		testCredential("local:abc", "kenv", "/tmp/kenv", "OPENAI_API_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "sk-openai-secret"),
	})

	var stdoutBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:           &stdoutBuf,
		promptPassphrase: func(string) (string, error) { return "vault-passphrase", nil },
		confirmMigration: func(vault.Scope, []vault.Credential) (bool, error) { return true, nil },
		currentWorkingDir: func() (string, error) {
			return "/tmp/kenv", nil
		},
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "github.com/tk-425/kenv", Label: "kenv", Path: "/tmp/kenv", GitBacked: true}, nil
		},
	})
	defer reset()

	if got := runScopeMigrate(nil); got != 0 {
		t.Fatalf("runScopeMigrate() = %d, want 0", got)
	}
	decrypted := decryptTestVault(t, "vault-passphrase")
	if decrypted.Credentials[0].ScopeID != "github.com/tk-425/kenv" {
		t.Fatalf("ScopeID = %q, want migrated git scope", decrypted.Credentials[0].ScopeID)
	}
}

func TestRunBackupRestoreRestoresSelectedSnapshot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	firstCiphertext, err := vault.EncryptVault(vault.Vault{Version: vault.CurrentVersion, Credentials: []vault.Credential{}}, "vault-passphrase")
	if err != nil {
		t.Fatalf("EncryptVault(first) error = %v", err)
	}
	secondCiphertext, err := vault.EncryptVault(vault.Vault{
		Version: vault.CurrentVersion,
		Credentials: []vault.Credential{
			testCredential("github.com/tk-425/kenv", "kenv", "/tmp/kenv", "OPENAI_API_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "sk-secret"),
		},
	}, "vault-passphrase")
	if err != nil {
		t.Fatalf("EncryptVault(second) error = %v", err)
	}
	saveTestCiphertext(t, firstCiphertext)
	saveTestCiphertext(t, secondCiphertext)
	snapshots, err := vault.ListBackupSnapshots()
	if err != nil {
		t.Fatalf("ListBackupSnapshots() error = %v", err)
	}
	var target vault.BackupSnapshot
	for _, snapshot := range snapshots {
		if snapshot.Kind == "post" && !snapshot.Recommended {
			target = snapshot
			break
		}
	}
	if target.Name == "" {
		t.Fatal("expected older post snapshot")
	}

	callOrder := []string{}
	var stdoutBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout: &stdoutBuf,
		listBackupSnapshots: func() ([]vault.BackupSnapshot, error) {
			callOrder = append(callOrder, "list")
			return snapshots, nil
		},
		promptPassphrase: func(string) (string, error) {
			callOrder = append(callOrder, "passphrase")
			return "vault-passphrase", nil
		},
		promptBackupSelection: func([]vault.BackupSnapshot) (vault.BackupSnapshot, error) {
			callOrder = append(callOrder, "selection")
			return target, nil
		},
	})
	defer reset()

	if got := runBackupRestore(nil); got != 0 {
		t.Fatalf("runBackupRestore() = %d, want 0", got)
	}
	if got := stdoutBuf.String(); got != "restored "+target.Name+"\n" {
		t.Fatalf("stdout = %q, want restore output", got)
	}
	decrypted := decryptTestVault(t, "vault-passphrase")
	if len(decrypted.Credentials) != 0 {
		t.Fatalf("len(credentials) = %d, want 0", len(decrypted.Credentials))
	}
	if got, want := strings.Join(callOrder, ","), "list,passphrase,selection"; got != want {
		t.Fatalf("call order = %q, want %q", got, want)
	}
}

func TestRunBackupRestoreStopsBeforeSelectionWhenPassphraseFails(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	ciphertext, err := vault.EncryptVault(vault.Vault{Version: vault.CurrentVersion, Credentials: []vault.Credential{}}, "vault-passphrase")
	if err != nil {
		t.Fatalf("EncryptVault() error = %v", err)
	}
	saveTestCiphertext(t, ciphertext)

	callOrder := []string{}
	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		listBackupSnapshots: func() ([]vault.BackupSnapshot, error) {
			callOrder = append(callOrder, "list")
			return []vault.BackupSnapshot{{Name: "vault-test-post.age", Kind: "post"}}, nil
		},
		stderr: &stderrBuf,
		promptPassphrase: func(string) (string, error) {
			callOrder = append(callOrder, "passphrase")
			return "", vault.ErrPromptRequiresTTY
		},
		promptBackupSelection: func([]vault.BackupSnapshot) (vault.BackupSnapshot, error) {
			callOrder = append(callOrder, "selection")
			return vault.BackupSnapshot{}, nil
		},
	})
	defer reset()

	if got := runBackupRestore(nil); got != 1 {
		t.Fatalf("runBackupRestore() = %d, want 1", got)
	}
	if got, want := strings.Join(callOrder, ","), "list,passphrase"; got != want {
		t.Fatalf("call order = %q, want %q", got, want)
	}
	if !strings.Contains(stderrBuf.String(), vault.ErrPromptRequiresTTY.Error()) {
		t.Fatalf("stderr = %q, want passphrase prompt error", stderrBuf.String())
	}
}

func TestRunBackupUsageRouting(t *testing.T) {
	testCases := []struct {
		name string
		args []string
		want int
	}{
		{name: "no args", args: nil, want: 2},
		{name: "long help", args: []string{"--help"}, want: 0},
		{name: "short help", args: []string{"-h"}, want: 0},
		{name: "unknown subcommand", args: []string{"wat"}, want: 2},
		{name: "restore help delegated", args: []string{"restore", "--help"}, want: 0},
		{name: "restore short help delegated", args: []string{"restore", "-h"}, want: 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var stderrBuf bytes.Buffer
			reset := stubCLIEnv(t, cliStubOptions{stderr: &stderrBuf})
			defer reset()

			if got := runBackup(tc.args); got != tc.want {
				t.Fatalf("runBackup(%v) = %d, want %d", tc.args, got, tc.want)
			}

			output := stderrBuf.String()
			switch tc.name {
			case "restore help delegated", "restore short help delegated":
				if !strings.Contains(output, "kenv backup restore") {
					t.Fatalf("stderr = %q, want restore usage", output)
				}
				if strings.Contains(output, "kenv backup <subcommand>") {
					t.Fatalf("stderr = %q, want restore usage only", output)
				}
			default:
				if !strings.Contains(output, "kenv backup <subcommand>") {
					t.Fatalf("stderr = %q, want backup usage", output)
				}
			}
		})
	}
}

func TestRunBackupRestoreFailsWhenNoBackupsExist(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stderr: &stderrBuf,
	})
	defer reset()

	if got := runBackupRestore(nil); got != 1 {
		t.Fatalf("runBackupRestore() = %d, want 1", got)
	}
	if !strings.Contains(stderrBuf.String(), "no backups available") {
		t.Fatalf("stderr = %q, want no-backups error", stderrBuf.String())
	}
}

func TestVaultMutationsRejectStaleRevision(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func([]string) int
	}{
		{"init", runInit},
		{"passwd", runPassphrase},
		{"restore", runBackupRestore},
		{"set", func(_ []string) int { return run([]string{"set", "FIXTURE_KEY"}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			switch tc.name {
			case "init":
			case "set":
				createTestVault(t, "fixture-passphrase", []vault.Credential{
					testCredential("local:fixture", "fixture", "/fixture", "FIXTURE_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "fixture-original"),
				})
			default:
				createTestVault(t, "fixture-passphrase", nil)
			}
			var winner []byte
			commitWhilePrompting := func() {
				createTestVault(t, "fixture-passphrase", nil)
				var err error
				winner, err = vault.LoadCiphertext()
				if err != nil {
					t.Fatal(err)
				}
			}
			var out, diagnostic bytes.Buffer
			defer stubCLIEnv(t, cliStubOptions{
				stdout:           &out,
				stderr:           &diagnostic,
				promptPassphrase: func(string) (string, error) { return "fixture-passphrase", nil },
				promptPassphraseTwice: func(string, string) (string, error) {
					commitWhilePrompting()
					return "replacement-passphrase", nil
				},
				promptBackupSelection: func(snapshots []vault.BackupSnapshot) (vault.BackupSnapshot, error) {
					commitWhilePrompting()
					return snapshots[0], nil
				},
				detectScope: func(string) (vault.Scope, error) {
					return vault.Scope{ID: "local:fixture", Label: "fixture", Path: "/fixture"}, nil
				},
				confirmScope: func(vault.Scope) (bool, error) { return true, nil },
				promptSecret: func(string) (string, error) {
					commitWhilePrompting()
					return "fixture-replacement", nil
				},
			})()

			if code := tc.run(nil); code != 1 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "nothing was saved; retry the command") {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want stale vault rejection", code, &out, &diagnostic)
			}
			live, err := vault.LoadCiphertext()
			if err != nil || len(winner) == 0 || !bytes.Equal(live, winner) {
				t.Fatalf("competing commit was not preserved: %v", err)
			}
		})
	}
}

func TestRunAddReturnsPlaceholderAfterBackupFailure(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "fixture-passphrase", nil)
	blockLatestBackupMarker(t)

	var out, diagnostic bytes.Buffer
	defer stubCLIEnv(t, cliStubOptions{
		stdout:           &out,
		stderr:           &diagnostic,
		promptPassphrase: func(string) (string, error) { return "fixture-passphrase", nil },
		promptSecret:     func(string) (string, error) { return "fixture-value", nil },
		confirmScope:     func(vault.Scope) (bool, error) { return true, nil },
		detectScope: func(string) (vault.Scope, error) {
			return vault.Scope{ID: "local:fixture", Label: "fixture", Path: "/fixture"}, nil
		},
	})()

	if code := runAdd([]string{"FIXTURE_KEY"}); code != 0 || !strings.Contains(diagnostic.String(), "warning: vault saved, but backup maintenance failed") {
		t.Fatalf("exit=%d stderr=%q, want successful add with warning", code, &diagnostic)
	}
	live := decryptTestVault(t, "fixture-passphrase")
	if len(live.Credentials) != 1 || live.Credentials[0].EnvKey != "FIXTURE_KEY" || out.String() != "FIXTURE_KEY="+live.Credentials[0].Placeholder+"\n" {
		t.Fatalf("stdout = %q, want the saved credential's placeholder", &out)
	}
}

func TestRunSetReportsCommitOutcome(t *testing.T) {
	for _, tc := range []struct {
		name             string
		afterReplacement bool
		wantSecret       string
	}{
		{"before replacement", false, "fixture-original"},
		{"after replacement", true, "fixture-replacement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			original := testCredential("local:fixture", "fixture", "/fixture", "FIXTURE_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "fixture-original")
			createTestVault(t, "fixture-passphrase", []vault.Credential{original})
			blockBackupMaintenance(t, tc.afterReplacement)

			var out, diagnostic bytes.Buffer
			defer stubCLIEnv(t, cliStubOptions{
				stdout:           &out,
				stderr:           &diagnostic,
				promptPassphrase: func(string) (string, error) { return "fixture-passphrase", nil },
				promptSecret:     func(string) (string, error) { return "fixture-replacement", nil },
				confirmScope:     func(vault.Scope) (bool, error) { return true, nil },
				detectScope: func(string) (vault.Scope, error) {
					return vault.Scope{ID: original.ScopeID, Label: original.ScopeLabel, Path: original.ScopePath}, nil
				},
			})()
			code := run([]string{"set", original.EnvKey})
			checkCommitOutcome(t, tc.afterReplacement, code, out.String(), diagnostic.String(), "updated FIXTURE_KEY\n")
			original.Secret = tc.wantSecret
			live := decryptTestVault(t, "fixture-passphrase")
			if len(live.Credentials) != 1 || live.Credentials[0] != original {
				t.Fatal("live credential does not match the commit outcome")
			}
		})
	}
}

func TestRunPassphraseReportsCommitOutcome(t *testing.T) {
	for _, afterReplacement := range []bool{false, true} {
		name := "before replacement"
		if afterReplacement {
			name = "after replacement"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			createTestVault(t, "old-fixture-passphrase", nil)
			blockBackupMaintenance(t, afterReplacement)

			var out, diagnostic bytes.Buffer
			defer stubCLIEnv(t, cliStubOptions{
				stdout:                &out,
				stderr:                &diagnostic,
				promptPassphrase:      func(string) (string, error) { return "old-fixture-passphrase", nil },
				promptPassphraseTwice: func(string, string) (string, error) { return "new-fixture-passphrase", nil },
			})()

			code := runPassphrase(nil)
			checkCommitOutcome(t, afterReplacement, code, out.String(), diagnostic.String(), "passphrase updated\n")
			valid, invalid := "old-fixture-passphrase", "new-fixture-passphrase"
			if afterReplacement {
				valid, invalid = invalid, valid
			}
			decryptTestVault(t, valid)
			ciphertext, err := vault.LoadCiphertext()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vault.DecryptVault(ciphertext, invalid); err == nil {
				t.Fatal("vault accepted the wrong passphrase for the commit outcome")
			}
		})
	}
}

func TestRunBackupRestoreReportsCommitOutcome(t *testing.T) {
	for _, afterReplacement := range []bool{false, true} {
		name := "before replacement"
		if afterReplacement {
			name = "after replacement"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			createTestVault(t, "fixture-passphrase", nil)
			snapshots, err := vault.ListBackupSnapshots()
			if err != nil || len(snapshots) != 1 {
				t.Fatalf("ListBackupSnapshots() = %d snapshots, %v; want one backup", len(snapshots), err)
			}
			target := snapshots[0]
			createTestVault(t, "fixture-passphrase", []vault.Credential{
				testCredential("local:fixture", "fixture", "/fixture", "FIXTURE_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "fixture-value"),
			})

			var out, diagnostic bytes.Buffer
			defer stubCLIEnv(t, cliStubOptions{
				stdout:           &out,
				stderr:           &diagnostic,
				promptPassphrase: func(string) (string, error) { return "fixture-passphrase", nil },
				promptBackupSelection: func([]vault.BackupSnapshot) (vault.BackupSnapshot, error) {
					blockBackupMaintenance(t, afterReplacement)
					return target, nil
				},
			})()

			code := runBackupRestore(nil)
			checkCommitOutcome(t, afterReplacement, code, out.String(), diagnostic.String(), "restored "+target.Name+"\n")
			want := 1
			if afterReplacement {
				want = 0
			}
			live := decryptTestVault(t, "fixture-passphrase")
			if len(live.Credentials) != want {
				t.Fatalf("live vault has %d credentials, want %d", len(live.Credentials), want)
			}
		})
	}
}

func blockBackupMaintenance(t *testing.T, afterReplacement bool) {
	t.Helper()
	if afterReplacement {
		blockLatestBackupMarker(t)
		return
	}
	dir, err := vault.BackupDirPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func blockLatestBackupMarker(t *testing.T) {
	t.Helper()
	marker, err := vault.LatestBackupMarkerPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(marker, marker+"-fixture"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
}

func checkCommitOutcome(t *testing.T, afterReplacement bool, code int, out, diagnostic, success string) {
	t.Helper()
	wantCode, wantOut, wantDiagnostic := 1, "", "vault not saved:"
	if afterReplacement {
		wantCode, wantOut, wantDiagnostic = 0, success, "warning: vault saved, but backup maintenance failed"
	}
	if code != wantCode || out != wantOut || !strings.Contains(diagnostic, wantDiagnostic) {
		t.Fatalf("exit=%d stdout=%q stderr=%q; want exit=%d stdout=%q stderr containing %q", code, out, diagnostic, wantCode, wantOut, wantDiagnostic)
	}
}

type cliStubOptions struct {
	stdout                *bytes.Buffer
	stderr                *bytes.Buffer
	promptPassphrase      func(string) (string, error)
	promptPassphraseTwice func(string, string) (string, error)
	promptSecret          func(string) (string, error)
	listBackupSnapshots   func() ([]vault.BackupSnapshot, error)
	parentEnviron         func() []string
	runChildProcess       func([]string, []string) (int, error)
	currentWorkingDir     func() (string, error)
	detectScope           func(string) (vault.Scope, error)
	confirmScope          func(vault.Scope) (bool, error)
	confirmMigration      func(vault.Scope, []vault.Credential) (bool, error)
	promptBackupSelection func([]vault.BackupSnapshot) (vault.BackupSnapshot, error)
	now                   func() time.Time
}

func stubCLIEnv(t *testing.T, opts cliStubOptions) func() {
	t.Helper()

	originalStdout := stdout
	originalStderr := stderr
	originalPromptPassphrase := promptPassphrase
	originalPromptPassphraseTwice := promptPassphraseTwice
	originalPromptSecret := promptSecretValue
	originalListBackupSnapshots := listBackupSnapshots
	originalParentEnviron := parentEnviron
	originalRunChildProcess := runChildProcess
	originalCurrentWorkingDir := currentWorkingDir
	originalDetectScope := detectScope
	originalConfirmScope := confirmScopeFunc
	originalConfirmMigration := confirmScopeMigrationFunc
	originalPromptBackupSelection := promptBackupSelectionFunc
	originalNow := now

	stdout = bytes.NewBuffer(nil)
	if opts.stdout != nil {
		stdout = opts.stdout
	}
	stderr = bytes.NewBuffer(nil)
	if opts.stderr != nil {
		stderr = opts.stderr
	}
	if opts.promptPassphrase != nil {
		promptPassphrase = opts.promptPassphrase
	}
	if opts.promptPassphraseTwice != nil {
		promptPassphraseTwice = opts.promptPassphraseTwice
	}
	if opts.promptSecret != nil {
		promptSecretValue = opts.promptSecret
	}
	if opts.listBackupSnapshots != nil {
		listBackupSnapshots = opts.listBackupSnapshots
	}
	if opts.parentEnviron != nil {
		parentEnviron = opts.parentEnviron
	}
	if opts.runChildProcess != nil {
		runChildProcess = opts.runChildProcess
	}
	if opts.currentWorkingDir != nil {
		currentWorkingDir = opts.currentWorkingDir
	}
	if opts.detectScope != nil {
		detectScope = opts.detectScope
	}
	if opts.confirmScope != nil {
		confirmScopeFunc = opts.confirmScope
	}
	if opts.confirmMigration != nil {
		confirmScopeMigrationFunc = opts.confirmMigration
	}
	if opts.promptBackupSelection != nil {
		promptBackupSelectionFunc = opts.promptBackupSelection
	}
	if opts.now != nil {
		now = opts.now
	}

	return func() {
		stdout = originalStdout
		stderr = originalStderr
		promptPassphrase = originalPromptPassphrase
		promptPassphraseTwice = originalPromptPassphraseTwice
		promptSecretValue = originalPromptSecret
		listBackupSnapshots = originalListBackupSnapshots
		parentEnviron = originalParentEnviron
		runChildProcess = originalRunChildProcess
		currentWorkingDir = originalCurrentWorkingDir
		detectScope = originalDetectScope
		confirmScopeFunc = originalConfirmScope
		confirmScopeMigrationFunc = originalConfirmMigration
		promptBackupSelectionFunc = originalPromptBackupSelection
		now = originalNow
	}
}

func createTestVault(t *testing.T, passphrase string, credentials []vault.Credential) {
	t.Helper()

	encrypted, err := vault.EncryptVault(vault.Vault{
		Version:     vault.CurrentVersion,
		Credentials: credentials,
	}, passphrase)
	if err != nil {
		t.Fatalf("EncryptVault() error = %v", err)
	}
	saveTestCiphertext(t, encrypted)
}

func saveTestCiphertext(t *testing.T, ciphertext []byte) {
	t.Helper()
	revision, err := vault.ObserveRevision()
	if err != nil {
		t.Fatalf("ObserveRevision() error = %v", err)
	}
	result, err := vault.SaveCiphertext(ciphertext, revision)
	if err != nil || result.Warning != nil {
		t.Fatalf("SaveCiphertext() error = %v, warning = %v", err, result.Warning)
	}
}

func decryptTestVault(t *testing.T, passphrase string) vault.Vault {
	t.Helper()

	ciphertext, err := vault.LoadCiphertext()
	if err != nil {
		t.Fatalf("LoadCiphertext() error = %v", err)
	}
	decrypted, err := vault.DecryptVault(ciphertext, passphrase)
	if err != nil {
		t.Fatalf("DecryptVault() error = %v", err)
	}
	return decrypted
}

func writeTestEnvFile(t *testing.T, contents string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return path
}

func testCredential(scopeID, scopeLabel, scopePath, envKey, placeholder, secret string) vault.Credential {
	return vault.Credential{
		ScopeID:     scopeID,
		ScopeLabel:  scopeLabel,
		ScopePath:   scopePath,
		EnvKey:      envKey,
		Placeholder: placeholder,
		Secret:      secret,
		CreatedAt:   time.Unix(1700000000, 0).UTC(),
	}
}

func TestRunPassphraseChangesPassphrase(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "old-passphrase", []vault.Credential{
		testCredential("github.com/tk-425/kenv", "kenv", "/tmp/kenv", "OPENAI_API_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "sk-secret"),
	})

	var stdoutBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stdout:                &stdoutBuf,
		promptPassphrase:      func(string) (string, error) { return "old-passphrase", nil },
		promptPassphraseTwice: func(string, string) (string, error) { return "new-passphrase", nil },
	})
	defer reset()

	if got := runPassphrase(nil); got != 0 {
		t.Fatalf("runPassphrase() = %d, want 0", got)
	}
	if got, want := stdoutBuf.String(), "passphrase updated\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}

	decrypted := decryptTestVault(t, "new-passphrase")
	if len(decrypted.Credentials) != 1 {
		t.Fatalf("len(credentials) = %d, want 1", len(decrypted.Credentials))
	}

	ciphertext, err := vault.LoadCiphertext()
	if err != nil {
		t.Fatalf("LoadCiphertext() error = %v", err)
	}
	_, err = vault.DecryptVault(ciphertext, "old-passphrase")
	if err == nil {
		t.Fatal("vault should not decrypt with old passphrase")
	}
}

func TestRestorePrePassphraseSnapshotUsesOriginalPassphrase(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	credential := testCredential("local:fixture", "fixture", "/fixture", "FIXTURE_KEY", "kvn_aaaaaaaaaaaaaaaaaaaa", "fixture-original")
	const oldPassphrase, newPassphrase = "old-fixture-passphrase", "new-fixture-passphrase"
	createTestVault(t, oldPassphrase, []vault.Credential{credential})

	var out, diagnostic bytes.Buffer
	passphrase := oldPassphrase
	defer stubCLIEnv(t, cliStubOptions{
		stdout:                &out,
		stderr:                &diagnostic,
		promptPassphrase:      func(string) (string, error) { return passphrase, nil },
		promptPassphraseTwice: func(string, string) (string, error) { return newPassphrase, nil },
		promptBackupSelection: func(snapshots []vault.BackupSnapshot) (vault.BackupSnapshot, error) {
			for _, snapshot := range snapshots {
				if snapshot.Kind == "pre" {
					return snapshot, nil
				}
			}
			t.Fatal("backup restore did not offer the pre-change snapshot")
			return vault.BackupSnapshot{}, nil
		},
	})()
	if code := run([]string{"passwd"}); code != 0 || out.String() != "passphrase updated\n" {
		t.Fatalf("passwd: exit=%d stdout=%q stderr=%q", code, &out, &diagnostic)
	}
	before, err := vault.ObserveRevision()
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diagnostic.Reset()
	passphrase = newPassphrase
	if code := run([]string{"backup", "restore"}); code != 1 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "vault unlock failed") {
		t.Fatalf("restore with new passphrase: exit=%d stdout=%q stderr=%q", code, &out, &diagnostic)
	}
	if after, err := vault.ObserveRevision(); err != nil || after != before {
		t.Fatalf("failed restore changed the live revision: %v", err)
	}

	out.Reset()
	diagnostic.Reset()
	passphrase = oldPassphrase
	if code := run([]string{"backup", "restore"}); code != 0 || !strings.HasPrefix(out.String(), "restored ") || diagnostic.Len() != 0 {
		t.Fatalf("restore with original passphrase: exit=%d stdout=%q stderr=%q", code, &out, &diagnostic)
	}
	live := decryptTestVault(t, oldPassphrase)
	if len(live.Credentials) != 1 || live.Credentials[0] != credential {
		t.Fatal("restored snapshot did not preserve the original credential")
	}
}

func TestRunPassphraseFailsWrongOldPassphrase(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "correct-passphrase", nil)

	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stderr:           &stderrBuf,
		promptPassphrase: func(string) (string, error) { return "wrong-passphrase", nil },
	})
	defer reset()

	if got := runPassphrase(nil); got != 1 {
		t.Fatalf("runPassphrase() = %d, want 1", got)
	}
	if !strings.Contains(stderrBuf.String(), "vault unlock failed") {
		t.Fatalf("stderr = %q, want unlock error", stderrBuf.String())
	}
}

func TestRunPassphraseFailsMismatch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	createTestVault(t, "vault-passphrase", nil)

	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stderr:                &stderrBuf,
		promptPassphrase:      func(string) (string, error) { return "vault-passphrase", nil },
		promptPassphraseTwice: func(string, string) (string, error) { return "", vault.ErrPassphraseMismatch },
	})
	defer reset()

	if got := runPassphrase(nil); got != 1 {
		t.Fatalf("runPassphrase() = %d, want 1", got)
	}
	if !strings.Contains(stderrBuf.String(), "passphrase confirmation does not match") {
		t.Fatalf("stderr = %q, want mismatch error", stderrBuf.String())
	}
}

func TestRunPassphraseFailsNoVault(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	var stderrBuf bytes.Buffer
	reset := stubCLIEnv(t, cliStubOptions{
		stderr: &stderrBuf,
	})
	defer reset()

	if got := runPassphrase(nil); got != 1 {
		t.Fatalf("runPassphrase() = %d, want 1", got)
	}
	if !strings.Contains(stderrBuf.String(), "vault does not exist") {
		t.Fatalf("stderr = %q, want no-vault error", stderrBuf.String())
	}
}
