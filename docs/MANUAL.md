# kenv Manual

## Introduction

`kenv` is a local CLI for storing secrets in one encrypted home-directory vault while keeping application-facing config files free of raw secret values.

The intended workflow is:

1. Store a secret in the vault with `kenv add`
2. Put the returned `ENV_KEY=placeholder` line in your `.env` file
3. Start your app through `kenv run`
4. Let `kenv` replace placeholders with real secret values only at process launch time

This keeps `.env` files portable across machines and projects while reducing the chance of committing or copying raw secrets.

## Mental Model

### One vault, many project scopes

`kenv` stores secrets in a single local encrypted vault in your home directory. Secrets are scoped by project, so the same env key can exist in multiple projects with different values.

Each stored credential has:

- `scope_id` — the internal identity of the project scope
- `scope_label` — a human-readable project label
- `scope_path` — the canonical project root path
- `env_key` — the environment variable name, such as `OPENAI_API_KEY`
- `placeholder` — the token you place in your `.env` file

### Project scope behavior

When you run `kenv` inside a Git repository, it tries to detect a Git-backed scope from the repository root and canonicalized `origin` remote.

When no usable Git identity exists, `kenv` falls back to a deterministic local scope for that project directory.

This means:

- `OPENAI_API_KEY` in project A can differ from `OPENAI_API_KEY` in project B
- `kenv set`, `kenv show`, and `kenv rm` stay inside the current project scope
- `kenv run` still resolves by placeholder token, not by `scope_id` plus `env_key`

### Placeholders, not raw secrets

The placeholder is the value you commit or share in `.env` files. It looks like:

```text
kvn_1234567890abcdefghij
```

Your application never sees that token if you launch it through `kenv run`. `kenv` swaps the placeholder with the real secret before spawning the child process.

## Quick Start

### 1. Initialize the vault

```bash
kenv init
```

You will be prompted for a vault passphrase twice.

### 2. Add a secret

Inside your project:

```bash
kenv add <env-key>
```

`kenv` will:

- unlock the vault
- detect the current project scope
- ask you to confirm the detected scope
- prompt for the secret value (input is hidden)
- print an `.env`-ready assignment line to stdout
- print a reminder to stderr that the raw secret will not be displayed later

You'll see:

```text
Secret value: ••••••••
<env-key>=kvn_1234567890abcdefghij
Secret saved.
```

### 3. Put the placeholder in `.env`

```dotenv
<env-key>=kvn_1234567890abcdefghij
```

### 4. Run your app through `kenv`

```bash
kenv run -- node server.js
```

At runtime, `kenv` resolves the placeholder and starts the command with the real secret in the process environment.

## Installation and Setup

### Build from source

Development build:

```bash
make build-dev
```

Release-style build with injected version:

```bash
make build-release VERSION=0.1.1
```

Default local build:

```bash
make build
```

### Local installation

The project rule for this repo is to keep the source version as `dev` and inject the release version at build time. A typical local install flow is:

```bash
make build-release VERSION=0.1.1
cp ./bin/kenv /usr/local/bin/kenv
```

If `/usr/local/bin` is not writable, run the copy step manually with `sudo`.

### Vault location

`kenv` stores encrypted vault data under your home directory in a local vault path managed by the CLI. You do not need to manually edit vault files.

### Passphrase expectations

- `kenv init` asks for the passphrase twice
- commands that unlock the vault ask for the passphrase once
- `kenv passwd` changes the vault passphrase (prompts for old passphrase, then new passphrase twice)
- the passphrase is required to decrypt the vault contents

## Command Reference

### `kenv init`

Initialize the local encrypted vault.

Usage:

```bash
kenv init
```

Behavior:

- fails if the vault already exists
- prompts for a passphrase and confirmation
- creates an empty encrypted vault
- verifies it can decrypt the new vault

Success output:

```text
vault initialized
```

Common errors:

- `vault already exists`
- TTY-related prompt errors
- passphrase mismatch

### `kenv add`

Add a scoped secret and return its placeholder token.

Usage:

```bash
kenv add <env-key>
```

Example:

```bash
kenv add OPENAI_API_KEY
```

You'll be prompted for the secret value (input is hidden):

```text
Secret value: ••••••••
OPENAI_API_KEY=kvn_1234567890abcdefghij
Secret saved.
```

Behavior:

- unlocks the vault
- detects the current scope from the working directory
- blocks if a matching local-to-git migration is pending
- asks for scope confirmation
- prompts for the secret value
- stores the secret under the current scope and env key
- prints `ENV_KEY=placeholder` to stdout
- prints the add success reminder to stderr

Notes:

- the same env key may exist in multiple project scopes
- the same env key may not be added twice in the same scope
- `kenv add OPENAI_API_KEY >> .env` appends only the assignment line to `.env`; the reminder still appears in the terminal because it is written to stderr

Common errors:

- `credential already exists`
- `this project has pending local-to-git scope migration; run \`kenv scope migrate\` first`
- scope detection errors

### `kenv set`

Replace the value of an existing secret in the current project scope:

```bash
kenv set OPENAI_API_KEY
```

Unlock the vault, confirm the detected scope, and enter the replacement value at the hidden prompt. On success, `kenv` prints `updated OPENAI_API_KEY`. The placeholder stays the same, so existing `.env` files need no edits. The new value is available on the next `kenv run`.

If the key is missing from the current scope, `set` fails without creating it. Use `kenv add` to create a new credential. If scope migration is pending, run `kenv scope migrate` first.

### `kenv list`

List placeholders for the current project scope.

Usage:

```bash
kenv list
```

Output format:

```text
<scope_label>\t<env_key>\t<placeholder>
```

Example:

```text
kenv	OPENAI_API_KEY	kvn_1234567890abcdefghij
kenv	ANTHROPIC_API_KEY	kvn_abcdefghij1234567890
```

Behavior:

- unlocks the vault
- detects the current scope
- blocks if migration is required for the current path
- lists only credentials in the current scope

### `kenv show`

Show the placeholder for a scoped secret in the current project.

Usage:

```bash
kenv show <env-key>
```

Example:

```bash
kenv show OPENAI_API_KEY
```

Output:

```text
kvn_1234567890abcdefghij
```

Behavior:

- unlocks the vault
- detects the current scope
- blocks if migration is required
- returns only the current scope’s record

If another project has the same env key, `kenv show` does not cross scope boundaries to return it.

### `kenv rm`

Remove a scoped secret from the current project scope.

Usage:

```bash
kenv rm <env-key>
```

Example:

```bash
kenv rm OPENAI_API_KEY
```

Behavior:

- unlocks the vault
- detects the current scope
- blocks if migration is required
- asks for scope confirmation
- removes the secret only from the current scope
- saves the vault

Success output:

```text
removed OPENAI_API_KEY
```

If you decline the scope confirmation prompt, the command exits with:

```text
remove canceled
```

### `kenv run`

Resolve placeholders from an env file and start a command.

Usage:

```bash
kenv run [--inherit-env] [--env <file>] -- <command...>
```

Examples:

```bash
kenv run -- node server.js
kenv run --env .env.local -- python app.py
kenv run --inherit-env -- npm run dev
```

Behavior:

- reads the env file
- identifies placeholder candidates
- unlocks the vault only if placeholders are present
- resolves placeholders by placeholder token
- builds a child environment
- spawns the requested command

By default, `kenv run` starts from a minimal baseline environment. This is intentional. It reduces accidental leakage of unrelated shell variables, machine-specific config, and other secrets into the child process.

Some commands depend on values that are already present in your shell session, such as variables loaded from `~/.zshrc`, `direnv`, or manual `export` commands. In those cases, use `--inherit-env`.

`--inherit-env` loads the current shell environment first, then overlays values from the env file and resolved secrets.

This means:

- plain `kenv run -- ...` favors isolation
- `kenv run --inherit-env -- ...` favors compatibility with tools that expect existing shell variables

Use `--inherit-env` only when the child command actually needs values from the current shell environment.

Important:

- `kenv run` resolves by placeholder token, not by env key or project scope. Unknown placeholders stop the launch.
- If any resolved credential belongs to a different project scope, `kenv run` prints one warning to stderr and launches normally. The warning contains no credential details and is not an access-control check. Credential management commands remain scoped.
- The warning compares against the scope of the directory you launch from. `--env` selects the env file but does not change that scope. If the launch scope cannot be determined, `kenv run` skips the scope warning.

### `kenv scope migrate`

Upgrade local-scope credentials to the current Git-backed scope when a project becomes Git-backed later.

Usage:

```bash
kenv scope migrate
```

Behavior:

- unlocks the vault
- detects the current scope
- requires the current scope to be Git-backed
- finds local-scope credentials whose `scope_path` exactly matches the current canonical project root
- saves the migrated vault
- prints `nothing to migrate` if none are found
- prompts for migration confirmation
- fails on conflicting env keys already present in the Git-backed scope
- rewrites matching local-scope records into the Git-backed scope

Success output:

```text
migrated 2 credential(s) into github.com/tk-425/kenv
```

No-op output:

```text
nothing to migrate
```

If the project is not Git-backed:

```text
`kenv scope migrate` requires a git-backed project scope
```

### `kenv backup restore`

Restore the live vault from an automatically created encrypted backup snapshot.

Usage:

```bash
kenv backup restore
```

Behavior:

- reads automatic encrypted snapshots from `~/.kenv/backups`
- shows available snapshots in reverse chronological order
- marks the latest complete post-save snapshot as recommended
- still allows selecting older pre-save snapshots for rollback
- prompts for the passphrase used to encrypt the snapshot you plan to restore
- validates the selected snapshot before replacing the live vault with that snapshot
- works even if `~/.kenv/vault.age` is missing
- snapshots the current live vault before restore when one exists

Snapshots encrypted before `kenv passwd` may still require the old passphrase. After restoring one, unlock the live vault with the snapshot's passphrase. Restoring an older snapshot can also bring back older secret values; it cannot reactivate a key revoked at its provider.

Notes:

- backups are created automatically around mutating vault writes
- retention is fixed at 10 snapshots in the current version
- failures before replacement leave the live vault unchanged; backup maintenance failures after replacement are reported as warnings

### `kenv version`

Print the CLI version string.

Usage:

```bash
kenv version
```

Typical output:

```text
dev
```

Release builds should inject a concrete version string.

### `kenv passwd`

Change the vault passphrase.

Usage:

```bash
kenv passwd
```

Behavior:

- prompts for the current passphrase to unlock the vault
- prompts for a new passphrase twice with mismatch validation
- re-encrypts the vault with the new passphrase
- preserves all existing credentials
- creates automatic backup snapshots before and after the change

Changing the vault passphrase does not re-encrypt or revoke existing snapshots, and does not rotate or revoke the underlying API keys. See [`kenv backup restore`](#kenv-backup-restore) for which passphrase to use when restoring an older snapshot.

Success output:

```text
passphrase updated
```

Common errors:

- `vault does not exist; run 'kenv init' first`
- `vault unlock failed`
- `passphrase confirmation does not match`
- `interactive terminal required for passphrase prompt`

## Project Scope Behavior

### Git-backed scope

If `kenv` finds a `.git` marker while walking upward from the current working directory:

- that directory is treated as the project root
- `kenv` tries to read and canonicalize `remote.origin.url`
- if successful, the canonical remote becomes the scope identity
- the repo basename becomes the scope label
- the canonical root path becomes the scope path

### Local fallback scope

If no usable Git identity exists:

- the canonical project root path is used as scope metadata
- a deterministic local scope ID is derived from the canonical path
- the directory basename is used as the scope label

This lets non-Git projects work without extra configuration.

### Nested directories

Running `kenv` from a nested subdirectory inside a repository still uses the repository root scope.

### Migration behavior

If a project originally used a local scope and later becomes Git-backed, `kenv` does not migrate automatically. The explicit migration path is:

```bash
kenv scope migrate
```

## Typical Workflows

### New project in a Git repository

```bash
kenv init
kenv add OPENAI_API_KEY >> .env
kenv run -- npm run dev
```

### Existing non-Git local project

```bash
cd ~/scratch/my-script
kenv add API_TOKEN > .env
kenv run -- python script.py
```

### Project that later becomes a Git repo

Before Git identity:

```bash
kenv add OPENAI_API_KEY
```

After Git initialization and remote setup:

```bash
kenv scope migrate
```

### Rotating an API key

Create a replacement key with your provider, then update the saved value from your project:

```bash
kenv set OPENAI_API_KEY
```

Restart any apps that need the new value through `kenv run` and verify they work. Revoke the old key with the provider when it is safe to do so. You do not need to edit `.env`: the placeholder has not changed. If the old key may be exposed, follow your provider's incident guidance for revoking it promptly.

### Removing a secret

```bash
kenv rm OPENAI_API_KEY
```

Remember to remove or update any placeholder still present in your `.env` files.

## Language and Framework Examples

### Node.js

`.env`

```dotenv
OPENAI_API_KEY=kvn_1234567890abcdefghij
PORT=3000
```

Run:

```bash
kenv run -- node server.js
```

Minimal usage:

```js
console.log(process.env.OPENAI_API_KEY);
```

### Express

`.env`

```dotenv
OPENAI_API_KEY=kvn_1234567890abcdefghij
SESSION_SECRET=kvn_abcdefghij1234567890
```

Run:

```bash
kenv run -- node server.js
```

### Next.js

Use placeholders in `.env.local` for server-side secrets:

```dotenv
OPENAI_API_KEY=kvn_1234567890abcdefghij
```

Run local development:

```bash
kenv run --env .env.local -- npm run dev
```

Notes:

- server-side code sees the resolved secret at runtime
- do not treat `kenv` as a client-side secret delivery mechanism
- avoid placing sensitive secrets in `NEXT_PUBLIC_*` variables

### Python

`.env`

```dotenv
OPENAI_API_KEY=kvn_1234567890abcdefghij
```

Run a script:

```bash
kenv run -- python app.py
```

Minimal usage:

```python
import os

print(os.environ["OPENAI_API_KEY"])
```

### FastAPI

```bash
kenv run -- uvicorn app:app --reload
```

### Django

```bash
kenv run -- python manage.py runserver
```

### Ruby

`.env`

```dotenv
OPENAI_API_KEY=kvn_1234567890abcdefghij
```

Run:

```bash
kenv run -- ruby app.rb
```

### Rails

```bash
kenv run -- bin/rails server
```

### Go

`.env`

```dotenv
DATABASE_URL=kvn_1234567890abcdefghij
```

Run:

```bash
kenv run -- go run ./cmd/api
```

Your Go process reads the final value from `os.Getenv`.

### Shell scripts

`.env`

```dotenv
API_TOKEN=kvn_1234567890abcdefghij
```

Run:

```bash
kenv run -- bash deploy.sh
```

### Docker and local container workflows

For local workflows, use `kenv run` to launch Docker commands with resolved environment values:

```bash
kenv run -- docker compose up
```

This is useful when the Docker command or wrapper script reads environment variables at launch time.

What `kenv` does not do:

- it does not rewrite image layers
- it does not inject secrets into a Docker build context automatically
- it does not replace a dedicated production secret manager

## `.env` File Patterns

### Recommended pattern

Commit placeholders, not raw secrets:

```dotenv
OPENAI_API_KEY=kvn_1234567890abcdefghij
ANTHROPIC_API_KEY=kvn_abcdefghij1234567890
LOG_LEVEL=debug
```

### Recommended repo hygiene

- placeholders in `.env.example` or team-shared `.env` files are fine
- raw secrets should never be committed
- if your team shares placeholder-bearing files, each developer still needs matching secrets in their own local vault

### Important distinction

- placeholder token: safe to place in config files relative to raw secrets
- raw secret: should stay only in the encrypted vault and child process environment

## Migration Guide

### Local scope to Git-backed scope

If you used `kenv` before a project had a usable Git identity, and later the project becomes Git-backed, run:

```bash
kenv scope migrate
```

Migration rules:

- migration is explicit only
- matching is by exact canonical `scope_path`
- conflicting env keys are not auto-merged
- unrelated local scopes are not touched

### What migration-required errors mean

If `kenv add`, `kenv set`, `kenv list`, `kenv show`, or `kenv rm` tells you to run `kenv scope migrate`, it means:

- the current project is now Git-backed
- matching local-scope credentials still exist for this exact project path
- `kenv` wants you to upgrade them explicitly before continuing

## Troubleshooting

### `vault does not exist; run \`kenv init\` first`

Initialize the vault:

```bash
kenv init
```

### `vault unlock failed`

The passphrase was incorrect, or the vault could not be unlocked with the provided passphrase.

### `credential already exists`

That env key already exists in the current scope. Use `kenv set <env-key>` to replace its value without changing its placeholder, or inspect it with:

```bash
kenv list
kenv show <env-key>
```

### `credential not found`

The requested env key does not exist in the current project scope.

### `this project has pending local-to-git scope migration; run \`kenv scope migrate\` first`

Run:

```bash
kenv scope migrate
```

### `invalid placeholder`

The stored or parsed placeholder does not match the expected token format. Placeholders are strict and are not silently normalized.

### Unknown placeholder during `kenv run`

The env file contains a placeholder token that is not present in the unlocked vault.

### Scope confusion between projects

Check that you are running inside the intended project root or nested directory. Git-backed projects use repository scope; non-Git projects use local fallback scope.

## Security Notes

- `kenv` is a local CLI, not a cloud secret manager
- it helps keep raw secrets out of `.env` files and day-to-day command lines
- the encrypted vault is local to the user environment
- `set`, `show`, and `rm` only act on keys in the current project scope
- placeholders remain globally unique to avoid ambiguous runtime resolution
- placeholder validation is intentionally strict; padded placeholder strings are rejected rather than silently trimmed into validity

What `kenv` does not protect against:

- a compromised local machine
- a stolen vault passphrase
- unsafe application logging that prints secrets after process launch
- production secret distribution on its own

## FAQ

### Can I use the same env key in multiple projects?

Yes. That is the main purpose of project scoping.

### Why does `kenv` ask for scope confirmation?

To make mutating commands explicit about which project scope they are about to affect.

### Why does `kenv run` resolve by placeholder instead of env key?

Because placeholders are globally unique and avoid ambiguity across project scopes at runtime.

### What happens if I move a project directory?

Scope detection uses canonical path metadata and, when available, Git-backed identity. Moving a non-Git project can change how local fallback scope is derived.

### What if my Git repo has no usable remote?

`kenv` falls back to a deterministic local scope.

### Can I share the vault across machines?

Not automatically. `kenv` is built around a local encrypted vault model.

### Can I commit placeholder values?

That is the intended workflow. The placeholder is not the raw secret.

### Should I put secrets in `NEXT_PUBLIC_*` or other client-exposed variables?

No. `kenv` helps with server-side or local process environment injection, not safe client-side secret distribution.

## Command Cheat Sheet

Initialize vault:

```bash
kenv init
```

Add a secret:

```bash
kenv add OPENAI_API_KEY >> .env
```

Replace the value without changing its placeholder:

```bash
kenv set OPENAI_API_KEY
```

List current project secrets:

```bash
kenv list
```

Show a placeholder:

```bash
kenv show OPENAI_API_KEY
```

Remove a secret:

```bash
kenv rm OPENAI_API_KEY
```

Run an app with resolved secrets:

```bash
kenv run -- node server.js
```

Run with inherited shell environment:

```bash
kenv run --inherit-env -- npm run dev
```

Migrate local scope to Git-backed scope:

```bash
kenv scope migrate
```

Print version:

```bash
kenv version
```

Change passphrase:

```bash
kenv passwd
```

## Appendix

### Placeholder format

The current placeholder format is:

```text
kvn_[a-z0-9]{20}
```
