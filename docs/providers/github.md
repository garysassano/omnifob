# GitHub

First studied on 2026-10-09, when omnifob decided to leave GitHub accounts to git and Git Credential Manager; studied again on 2026-12-01, when it took them over (both in [decisions.md](../decisions.md)).

## How the official CLI signs in

`gh auth login` runs the OAuth device flow against gh's own OAuth app and asks for `repo`, `read:org` and `gist`, which gh treats as its minimum (`gh auth refresh --scopes` adds more). It stores tokens in the OS keyring and supports several accounts per host, one of them active (`gh auth switch`). `gh auth token --user <login>` prints any stored account's token. `GH_TOKEN` and `GITHUB_TOKEN` override the stored accounts.

gh can serve git as a credential helper (`gh auth git-credential`), but only with the active account: when git asks for a different username it answers nothing (`pkg/cmd/auth/gitcredential/helper.go`, gh 2.102.0). It ignores `store` and `erase`, so git cannot sign it out.

## Git Credential Manager

Git Credential Manager keeps one token per account and picks it by the username git sends, which `credential.<url>.username` sets, per directory through `includeIf`. With `user.name` and `user.email` in the same included file, one mapping sets both who commits and who pushes.

It signs in to GitHub with its own OAuth app and hardcoded scopes. Checked on 2026-10-09: its token carries `gist`, `repo` and `workflow`, without `read:org`, so gh commands that read organization data (team reviewers, some `gh pr` fields, organization projects) fail with it; the REST API still works. A setting that adds scopes is requested in [git-credential-manager#1882](https://github.com/git-ecosystem/git-credential-manager/issues/1882). Until then, `git-credential-manager github login --username <login>` and its Token option store a classic personal access token with `read:org` instead.

## Git Credential Manager's GitHub provider

Read in its source at 3.1.0 (`src/GitHub/`, November 2026), for what omnifob's helper should do alike or differently:

- **Accounts.** With a username from git it looks up that account's credential and signs in when there is none. Without one it lists the stored accounts for the host: one is used, several bring up a picker (with an "add account" choice), none starts a sign-in.
- **Enterprise Managed Users.** On github.com, a `WWW-Authenticate` challenge from git (git 2.41 and later pass it as `wwwauth[]`) can carry a domain hint; accounts are then filtered to those whose login ends in `_<shortcode>`, the form of managed users' logins, minus a list of ordinary logins that contain an underscore.
- **Sign-in.** Browser (authorisation code to a `http://127.0.0.1/` redirect, with a client secret shipped in the program), device code, personal access token, or username and password where the server allows it. OAuth asks for `repo`, `gist` and `workflow`; a personal access token is expected to carry `repo` and `gist`. A personal access token is stored before it is known to work, because one not yet authorised for an organisation's SAML single sign-on is refused with 403 and git then calls neither `store` nor `erase`.
- **`store` and `erase`.** `store` saves whatever git hands it, except an empty pair; `erase` deletes the account's credential, so the next `get` signs in again.
- **Hosts.** `gist.github.com` uses `github.com`'s credentials. GitHub Enterprise Server and GitHub Enterprise Cloud with data residency (`*.ghe.com`) are recognised, with fewer sign-in methods.

Its Azure Repos provider gets a Microsoft Entra ID token for the Azure DevOps resource `499b84ac-1321-427f-aa17-267ca6975798` with its own client ID, and finds the tenant in the `X-VSS-ResourceTenant` header of the organisation's unauthenticated response. Its GitLab provider uses an OAuth app registered on gitlab.com (authorisation code to `http://127.0.0.1/`), a personal access token, or a username and password; a self-hosted instance needs its own app's client ID in git config.

## Tokens

- Fine-grained personal access tokens cannot access several organizations at once, nor repositories where the user is an outside collaborator (GitHub docs, 2026-10-09). A token per account that spans organizations has to be classic or OAuth.
- OAuth app tokens do not expire. Revoking one through the API (`DELETE /applications/{client_id}/token`) needs the app's client secret.
- GitHub's only expiring user tokens are a GitHub App's user access tokens (8 hours, renewed with a refresh token). They act only within the app's installations, so the app has to be installed in every organization the user works in, often with an owner's approval. Installation tokens (1 hour) act as the app, not the user.

## Device flow

- `POST https://github.com/login/device/code` with `client_id` and `scope` returns `device_code`, `user_code`, `verification_uri`, `expires_in` and `interval`. An unknown `client_id` gets 404 (checked live).
- `POST https://github.com/login/oauth/access_token` with `client_id`, `device_code` and `grant_type=urn:ietf:params:oauth:grant-type:device_code` answers `authorization_pending`, `slow_down` (with a longer `interval`), `expired_token`, `access_denied` or `device_flow_disabled` until it returns `access_token` and the granted `scope`.
- Device flow must be enabled on the OAuth app; no client secret is needed.

## Git over HTTPS

GitHub ignores the username when the password is a token: `x-access-token`, the account's login and an empty URL username all authenticated a dry-run push with an OAuth token (checked live on 2026-10-09).
