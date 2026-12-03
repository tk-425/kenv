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
	if err := vault.SaveCiphertext(firstCiphertext); err != nil {
		t.Fatalf("SaveCiphertext(first) error = %v", err)
	}
	if err := vault.SaveCiphertext(secondCiphertext); err != nil {
		t.Fatalf("SaveCiphertext(second) error = %v", err)
	}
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
	if err := vault.SaveCiphertext(ciphertext); err != nil {
		t.Fatalf("SaveCiphertext() error = %v", err)
	}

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
	if err := vault.SaveCiphertext(encrypted); err != nil {
		t.Fatalf("SaveCiphertext() error = %v", err)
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
