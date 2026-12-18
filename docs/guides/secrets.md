# Where secrets live

## The OS keychain

SSO sessions, the Cloudflare bootstrap token, stored tokens and cached credentials are kept in the OS keychain under the service `omnifob`. `OMNIFOB_KEYRING` forces a store; `fob status` shows which one is in use.

- **macOS**: Keychain.
- **Windows**: Credential Manager.
- **Linux**: the Secret Service. Where none runs (WSL, servers), the kernel keyring is used, straight away when there is no D-Bus session bus; it forgets everything on reboot.
- **WSL**: since the kernel keyring forgets on reboot, long-lived secrets are also written to `~/.local/state/omnifob/vault`, encrypted with Windows DPAPI for your Windows user, and restored after a reboot (`OMNIFOB_WSL_DPAPI=0` turns this off).
- **Kernel keyring quota**: the kernel lets each user keep only 20,000 bytes of keys by default (`kernel.keys.maxbytes`), and each profile's cached credentials take a couple of kilobytes. When the keyring is full, fob drops its expired cached credentials and tries again; credentials still valid stay, since fetching them again could ask for an MFA code or mint another Cloudflare token. If it is still full, a sign-in on WSL is kept in the DPAPI file only, which is slower to read; elsewhere the write fails with the fix: raise the limit with `sudo sysctl -w kernel.keys.maxbytes=200000 kernel.keys.maxkeys=2000` (add both to a file in `/etc/sysctl.d/` to keep them after a reboot), or use `OMNIFOB_KEYRING=encrypted-file`.

## The encrypted file vault

On a machine without a keychain that survives reboots (a headless Linux server, a container with a mounted state directory), `OMNIFOB_KEYRING=encrypted-file` keeps the secrets in files encrypted with a passphrase instead, in `~/.local/state/omnifob/encrypted` (or `encrypted-file:<absolute dir>`).

- The first command that stores a secret asks for a new passphrase (at least 12 characters).
- The passphrase is asked again only after a reboot: the key derived from it is kept in the kernel keyring until then (`OMNIFOB_VAULT_KEY_CACHE=0` asks every time). Run `fob vault lock` to clear the cached key without rebooting.
- Run `fob vault passwd` to re-key the vault with a new passphrase and the current iteration count without signing in again. It asks for the current passphrase (unless the key is cached), then the new one. Other fob commands wait while it writes, and notice the new key afterwards; one stopped part-way (a crash, a power cut) is finished or undone by the next command that opens the vault, which says which. If the vault's files are in a state no re-key leaves, it refuses instead and changes nothing. On Linux and macOS the vault's writes are synced to disk; on Windows, and on file systems that cannot sync a directory, a power loss can still lose the last change.
- Scripts and services pass it in `OMNIFOB_VAULT_PASSPHRASE`, which fob takes out of its environment as it starts: no command, credential helper, browser or clipboard tool it runs gets it. Only the renewal fob starts in the background, which is fob itself, is given it, as nobody can be asked there.
- Each secret is encrypted with AES-256-GCM under a key derived with PBKDF2-HMAC-SHA256 (600,000 iterations).
- The passphrase cannot be recovered: forgetting it means deleting the directory and signing in to every integration again.
- If `vault.json` goes missing while sealed files remain, fob refuses to start a new vault over them, since a new salt would make them never open again; restore the file, or move the sealed files away.

What this protects against, and what not, is in [docs/decisions.md](../decisions.md).

## State files

Discovered profiles, which contain no secrets, are kept in `~/.local/state/omnifob/profiles.json` (`$XDG_STATE_HOME/omnifob`).

- Without a home directory, set `XDG_STATE_HOME` and `OMNIFOB_CONFIG` (or `XDG_CONFIG_HOME`): omnifob then refuses to start rather than keep its files in the current directory.
- If `profiles.json` cannot be read, `fob sync` and `fob login` start over from no profiles and rewrite it, and `fob status` and `fob logout` carry on with a warning.
- On Linux and macOS the state directory and the vault are readable by you only (`0700`, files `0600`), and every file in them is replaced atomically, so a concurrent `fob` never reads half of one. The [audit log](agents.md#audit-log) is the exception: each entry is appended to it whole.

## Cached credentials

- Credentials are cached until five minutes before they expire, and renewed in the background when a command uses them once less than a quarter of their whole lifetime is left before those five minutes, so commands rarely wait for new ones: a one-hour credential renews in its last 20 minutes. For credentials that last 10 minutes or less, it starts halfway through the time they are handed out. Credentials that last five minutes or less are fetched for each use.
- Cached credentials are used only for what they were asked for. After a change in the config that decides what the provider issues (a role, its session name or duration, a Region, scopes, a template's permissions, a command's arguments), or after signing in again, the next command gets new ones, without a `fob sync`. Changes to labels, browsers and console URLs keep them.
- Credentials asked for with `--ttl` are not cached, so the next command gets the configured lifetime again.
- A renewal in the background is skipped for roles that need a code each session (chained and console sign-ins' roles with `mfa_serial`, an IAM user's `no_session` roles and session when the user has `mfa_serial`); the next command that needs one asks for it.
- `fob sync` deletes the cached credentials of profiles that went away.

## Revoking

- `fob revoke <profile>` deletes the Cloudflare tokens minted for a profile and clears its cache.
- `fob revoke --all` deletes every minted token and makes everything cached in the keychain unusable, also what another config or state directory cached there, whether or not `profiles.json` is intact. It ends the kept session of an IAM user too, so with `mfa_serial` the next command asks for a code. Sign-ins stay, and with them the credentials an `aws-login` sign-in holds itself and the access tokens of Google sign-ins; `fob logout` removes those. Each token is deleted in the account it was minted in, even when the sign-in no longer lists that account. It fails when tokens are left, which stay tracked so that running it again finishes the job, or when the cache could not be cleared. Cached entries the keychain fails to delete stay in it, unusable: fob says how many and still succeeds, since what makes them unusable is the cleared generation, not their deletion.
- Use one version of fob on everything that shares a keychain, including the `fob` that `credential_process` lines, scripts and long-running processes call. A sign-in or revocation by a release before 0.29 does not reach what newer ones have cached: run `fob revoke --all` with the newer one after mixing them.
- Use one state directory per keychain as well. Sign-ins, sign-outs, revocations and refreshed credentials reach every state directory that shares the keychain, but the locks that make two commands take turns renewing or replacing a sign-in are files in the state directory. Commands with different `XDG_STATE_HOME` values can therefore renew the same sign-in at once, and a provider that takes a refresh token only once then refuses one of them, which asks for `fob login`.
- Cloudflare tokens omnifob mints are named `omnifob <template>` (for example `omnifob workers`). omnifob remembers their IDs, deletes expired ones after each mint and on `fob sync`, and deletes all of them on `fob logout`. Tokens it did not mint are never touched.
