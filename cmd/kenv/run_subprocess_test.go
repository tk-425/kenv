package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tk-425/kenv/internal/vault"
)

func TestRunSubprocess(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	project := t.TempDir()
	t.Setenv("HOME", home)
	otherProject := t.TempDir()
	scope, err := vault.DetectScope(project)
	if err != nil {
		t.Fatal(err)
	}
	otherScope, err := vault.DetectScope(otherProject)
	if err != nil {
		t.Fatal(err)
	}
	const placeholder = "kvn_aaaaaaaaaaaaaaaaaaaa"
	const foreignOne = "kvn_bbbbbbbbbbbbbbbbbbbb"
	const foreignTwo = "kvn_cccccccccccccccccccc"
	const missing = "kvn_dddddddddddddddddddd"
	createTestVault(t, "fixture-passphrase", []vault.Credential{
		testCredential(scope.ID, scope.Label, scope.Path, "RESOLVED", placeholder, "from-vault"),
		testCredential(otherScope.ID, otherScope.Label, otherScope.Path, "OVERLAY", foreignOne, "foreign-overlay"),
		testCredential(otherScope.ID, otherScope.Label, otherScope.Path, "RESOLVED", foreignTwo, "foreign-resolved"),
	})
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("OVERLAY=from-file\nRESOLVED="+placeholder+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "empty.env"), nil, 0600); err != nil {
		t.Fatal(err)
	}

	foreignEnv := filepath.Join(otherProject, ".env")
	if err := os.WriteFile(foreignEnv, []byte("OVERLAY="+foreignOne+"\nRESOLVED="+foreignTwo+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	missingEnv := filepath.Join(project, "missing.env")
	if err := os.WriteFile(missingEnv, []byte("OVERLAY="+foreignOne+"\nRESOLVED="+missing+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	unknownScopeDir := t.TempDir()
	// A symlink loop makes .git stat fail rather than fall back to a local scope.
	if err := os.Symlink(".git", filepath.Join(unknownScopeDir, ".git")); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.DetectScope(unknownScopeDir); !errors.Is(err, vault.ErrScopeDetectionFailed) {
		t.Fatalf("scope detection error = %v, want ErrScopeDetectionFailed", err)
	}

	child := []string{executable, "-test.run=^TestRunSubprocessHelper$", "--", "child"}
	const foreignOutput = "PARENT_ONLY=\"\" (false)\nOVERLAY=\"foreign-overlay\" (true)\nRESOLVED=\"foreign-resolved\" (true)\n"
	childArgs := []string{"--help", "-h", "--env", "two words", "", "--"}
	cases := []struct {
		name       string
		dir        string
		launcher   []string
		childArgs  []string
		wantStdout string
		wantStderr string
		wantExit   int
	}{
		{
			name: "argument forwarding", launcher: []string{"--env", "empty.env", "--"},
			childArgs: append([]string{"args"}, childArgs...), wantStdout: fmt.Sprintf("%q\n", childArgs),
		},
		{
			name: "separator cannot be env path", launcher: []string{"--env", "--", "--"}, childArgs: []string{"args"},
			wantStderr: "Usage:\n  kenv run [--inherit-env] [--env <file>] -- <command...>\n", wantExit: 2,
		},
		{
			name: "default environment", launcher: []string{"--"}, childArgs: []string{"env"},
			wantStdout: "PARENT_ONLY=\"\" (false)\nOVERLAY=\"from-file\" (true)\nRESOLVED=\"from-vault\" (true)\n",
		},
		{
			name: "inherited environment", launcher: []string{"--inherit-env", "--"}, childArgs: []string{"env"},
			wantStdout: "PARENT_ONLY=\"from-parent\" (true)\nOVERLAY=\"from-file\" (true)\nRESOLVED=\"from-vault\" (true)\n",
		},
		{
			name: "foreign env file warns once and launches", launcher: []string{"--env", foreignEnv, "--"}, childArgs: []string{"env"},
			wantStdout: foreignOutput, wantStderr: "warning: using credentials from another project scope\n",
		},
		{
			name: "same env file is silent in its own scope", dir: otherProject, launcher: []string{"--env", foreignEnv, "--"}, childArgs: []string{"env"},
			wantStdout: foreignOutput,
		},
		{
			name: "scope detection failure still launches", dir: unknownScopeDir, launcher: []string{"--env", foreignEnv, "--"}, childArgs: []string{"env"},
			wantStdout: foreignOutput,
		},
		{
			name: "unknown placeholder prevents launch", launcher: []string{"--env", missingEnv, "--"}, childArgs: []string{"env"},
			wantStderr: "unknown placeholder(s): " + missing + "\n", wantExit: 1,
		},
		{
			name: "exit status", launcher: []string{"--env", "empty.env", "--"}, childArgs: []string{"exit"},
			wantStderr: "child stderr\n", wantExit: 23,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			args := []string{"-test.run=^TestRunSubprocessHelper$", "--", "launcher", "run"}
			args = append(args, tc.launcher...)
			args = append(args, child...)
			args = append(args, tc.childArgs...)
			cmd := exec.CommandContext(ctx, executable, args...)
			cmd.Dir = tc.dir
			if cmd.Dir == "" {
				cmd.Dir = project
			}
			cmd.Env = append(os.Environ(), "PARENT_ONLY=from-parent", "OVERLAY=from-parent", "RESOLVED=from-parent")
			var gotStdout, gotStderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &gotStdout, &gotStderr
			code := 0
			if err := cmd.Run(); err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || ctx.Err() != nil {
					t.Fatalf("run launcher: %v (context: %v); stderr = %q", err, ctx.Err(), gotStderr.String())
				}
				code = exitErr.ExitCode()
			}
			if code != tc.wantExit || gotStdout.String() != tc.wantStdout || gotStderr.String() != tc.wantStderr {
				t.Fatalf("exit=%d stdout=%q stderr=%q; want exit=%d stdout=%q stderr=%q", code, gotStdout.String(), gotStderr.String(), tc.wantExit, tc.wantStdout, tc.wantStderr)
			}
		})
	}
}

func TestSetPreservesPlaceholderForNextLaunch(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	project := t.TempDir()
	scope, err := vault.DetectScope(project)
	if err != nil {
		t.Fatal(err)
	}
	original := testCredential(scope.ID, scope.Label, scope.Path, "RESOLVED", "kvn_aaaaaaaaaaaaaaaaaaaa", "fixture-original")
	other := testCredential("local:other", "other", "/other", original.EnvKey, "kvn_bbbbbbbbbbbbbbbbbbbb", "fixture-other")
	createTestVault(t, "fixture-passphrase", []vault.Credential{other, original})
	envPath := filepath.Join(project, ".env")
	assignment := original.EnvKey + "=" + original.Placeholder + "\n"
	if err := os.WriteFile(envPath, []byte(assignment), 0600); err != nil {
		t.Fatal(err)
	}

	invoke := func(args []string, wantStdout string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable, append([]string{"-test.run=^TestRunSubprocessHelper$", "--"}, args...)...)
		cmd.Dir = project
		var out, diagnostic bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diagnostic
		if err := cmd.Run(); err != nil || out.String() != wantStdout || diagnostic.Len() != 0 {
			t.Fatalf("CLI: %v, stdout=%q, stderr=%q; want stdout=%q and no diagnostic", err, &out, &diagnostic, wantStdout)
		}
	}

	invoke([]string{"set", " RESOLVED "}, "updated RESOLVED\n")
	invoke([]string{"launcher", "show", "RESOLVED"}, original.Placeholder+"\n")
	invoke([]string{"launcher", "run", "--", executable, "-test.run=^TestRunSubprocessHelper$", "--", "child", "env"},
		"PARENT_ONLY=\"\" (false)\nOVERLAY=\"\" (false)\nRESOLVED=\"fixture-replacement\" (true)\n")

	live := decryptTestVault(t, "fixture-passphrase")
	if len(live.Credentials) != 2 {
		t.Fatal("set changed the number of credentials")
	}
	original.Secret = "fixture-replacement"
	if live.Credentials[0] != other || live.Credentials[1] != original {
		t.Fatal("set changed something other than the targeted secret")
	}
	if data, err := os.ReadFile(envPath); err != nil || string(data) != assignment {
		t.Fatalf(".env was not preserved: %v", err)
	}
}

func TestOverlappingVaultWriters(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	project := t.TempDir()
	createTestVault(t, "fixture-passphrase", nil)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	startWriter := func(key string) func() (int, string, string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestRunSubprocessHelper$", "--", "add-writer", key)
		cmd.Dir = project
		var out bytes.Buffer
		cmd.Stdout = &out
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		reader := bufio.NewReader(output)
		line, err := reader.ReadString('\n')
		if err != nil || line != "ready to add\n" {
			t.Fatalf("writer %s did not reach its prompt: %q (%v)", key, line, err)
		}
		return func() (int, string, string) {
			t.Helper()
			if err := input.Close(); err != nil {
				t.Fatal(err)
			}
			diagnostic, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			if err == nil {
				return 0, out.String(), string(diagnostic)
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || ctx.Err() != nil {
				t.Fatalf("writer %s: %v (context: %v); stderr = %q", key, err, ctx.Err(), diagnostic)
			}
			return exitErr.ExitCode(), out.String(), string(diagnostic)
		}
	}

	finishWinner := startWriter("FIRST_KEY")
	finishStale := startWriter("SECOND_KEY")
	if code, out, diagnostic := finishWinner(); code != 0 || !strings.HasPrefix(out, "FIRST_KEY=kvn_") || !strings.Contains(diagnostic, "Secret saved.") {
		t.Fatalf("first writer: exit=%d stdout=%q stderr=%q", code, out, diagnostic)
	}
	if code, out, diagnostic := finishStale(); code != 1 || out != "" || !strings.Contains(diagnostic, "nothing was saved; retry the command") {
		t.Fatalf("stale writer: exit=%d stdout=%q stderr=%q", code, out, diagnostic)
	}
	live := decryptTestVault(t, "fixture-passphrase")
	if len(live.Credentials) != 1 || live.Credentials[0].EnvKey != "FIRST_KEY" {
		t.Fatal("live vault does not contain exactly the winning credential")
	}
}

// The test binary can act as either kenv or the child, with no shell in between.
func TestRunSubprocessHelper(t *testing.T) {
	separator := slices.Index(os.Args, "--")
	if separator < 0 {
		return
	}
	args := os.Args[separator+1:]
	switch {
	case len(args) >= 1 && args[0] == "launcher":
		// Stub only the terminal prompt; exercise real vault reads and decryption.
		promptPassphrase = func(string) (string, error) { return "fixture-passphrase", nil }
		os.Args = append(os.Args[:1], args[1:]...)
		main()
	case len(args) == 2 && args[0] == "set":
		promptPassphrase = func(string) (string, error) { return "fixture-passphrase", nil }
		confirmScopeFunc = func(vault.Scope) (bool, error) { return true, nil }
		promptSecretValue = func(string) (string, error) { return "fixture-replacement", nil }
		os.Args = append(os.Args[:1], args...)
		main()
	case len(args) == 2 && args[0] == "add-writer":
		promptPassphrase = func(string) (string, error) { return "fixture-passphrase", nil }
		confirmScopeFunc = func(vault.Scope) (bool, error) { return true, nil }
		promptSecretValue = func(string) (string, error) {
			fmt.Fprintln(os.Stderr, "ready to add")
			_, err := io.Copy(io.Discard, os.Stdin)
			return "fixture-value", err
		}
		os.Args = append(os.Args[:1], "add", args[1])
		main()
	case len(args) >= 2 && args[0] == "child":
		switch args[1] {
		case "args":
			fmt.Printf("%q\n", args[2:])
			os.Exit(0)
		case "env":
			for _, key := range []string{"PARENT_ONLY", "OVERLAY", "RESOLVED"} {
				value, exists := os.LookupEnv(key)
				fmt.Printf("%s=%q (%t)\n", key, value, exists)
			}
			os.Exit(0)
		case "exit":
			fmt.Fprintln(os.Stderr, "child stderr")
			os.Exit(23)
		}
	}
	t.Fatalf("unknown subprocess arguments: %q", args)
}
