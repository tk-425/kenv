package main

import "fmt"

func runPassphrase(args []string) int {
	if wantsHelp(args) {
		printPassphraseUsage()
		return 0
	}
	if len(args) != 0 {
		printPassphraseUsage()
		return 2
	}

	v, _, revision, err := loadUnlockedVault()
	if err != nil {
		printCommandError(err)
		return 1
	}

	newPassphrase, err := promptPassphraseTwice("New passphrase: ", "Confirm new passphrase: ")
	if err != nil {
		printCommandError(err)
		return 1
	}

	if !reportVaultCommit(saveVault(v, newPassphrase, revision)) {
		return 1
	}

	fmt.Fprintln(stdout, "passphrase updated")
	return 0
}

func printPassphraseUsage() {
	fmt.Fprintln(stderr, `Usage:
  kenv passwd

Older snapshots may still require the old passphrase. Changing the vault
passphrase does not revoke existing snapshots or rotate API keys.`)
}
