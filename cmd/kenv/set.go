package main

import (
	"fmt"

	"github.com/tk-425/kenv/internal/vault"
)

func runSet(args []string) int {
	if wantsHelp(args) {
		printSetUsage()
		return 0
	}
	if len(args) != 1 {
		printSetUsage()
		return 2
	}

	v, passphrase, revision, err := loadUnlockedVault()
	if err != nil {
		printCommandError(err)
		return 1
	}

	scope, err := detectCurrentScope()
	if err != nil {
		printCommandError(err)
		return 1
	}
	if err := ensureNoPendingScopeMigration(v, scope); err != nil {
		printCommandError(err)
		return 1
	}
	credential, err := vault.GetCredentialByScopeAndEnvKey(v, scope.ID, args[0])
	if err != nil {
		printCommandError(err)
		return 1
	}
	confirmed, err := confirmScope(scope)
	if err != nil {
		printCommandError(err)
		return 1
	}
	if !confirmed {
		fmt.Fprintln(stdout, "set canceled")
		return 1
	}

	secret, err := promptSecretValue("New secret value: ")
	if err != nil {
		printCommandError(err)
		return 1
	}
	if err := vault.SetCredentialSecret(&v, scope.ID, credential.EnvKey, secret); err != nil {
		printCommandError(err)
		return 1
	}
	if !reportVaultCommit(saveVault(v, passphrase, revision)) {
		return 1
	}

	fmt.Fprintf(stdout, "updated %s\n", credential.EnvKey)
	return 0
}

func printSetUsage() {
	fmt.Fprintln(stderr, `Usage:
  kenv set <env-key>

Replace the value of an existing key in the current scope without changing its placeholder.
Use kenv add to create a key.`)
}
