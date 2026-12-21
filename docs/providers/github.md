# GitHub

First studied on 2026-10-09, when omnifob decided to leave GitHub accounts to git and Git Credential Manager; studied again on 2026-12-01, when it took them over (both in [decisions.md](../decisions.md)).

## How omnifob does it

- `type = "github"`, one integration per account; the [configuration guide](../guides/configuration.md#github-github) has the keys and the git setup.
- Sign-in (`sign_in = "oauth"`, the default): the device flow (below) through the OAuth app `oauth_app` names: GitHub CLI's (the default, client ID `178c6fc778ccc68e1d6a` from gh's `internal/authflow/flow.go`), Git Credential Manager's (`0120e057bd645470c1ed`, from its `src/GitHub/GitHubConstants.cs`), or one registered on the integration's own account (`oauth_app = "own"` with `client_id`). Both public apps answered `POST /login/device/code` with a device code on 2026-12-02, so their device flow is enabled; GitHub CLI's was tried live end to end the same day, on an account whose organisations restrict OAuth apps and had approved GitHub CLI but not the account's own app (the approval page showed Request for the own app and a check mark for GitHub CLI). It asks for gh's scopes and `workflow`, and polls at the interval GitHub gives and longer after `slow_down`. `--start` keeps the device code in the keychain for `--wait`, and forgets it once the sign-in ends either way. With `oauth_app = "own"` and no `client_id`, an interactive `fob login` opens `https://github.com/settings/applications/new` in the integration's browser with the name, homepage, redirect URI and Enable Device Flow filled in through `oauth_application[...]` query parameters, the name `omnifob` (GitHub shows the owner next to it), the account's own profile as homepage, and a redirect URI the device flow never uses but the form requires, reads the client ID (typed, or from the clipboard on an empty line), asks before taking one another integration already uses, and writes it into the integration's table with `toml_edit`, leaving the rest of the file as it is; without a terminal, or for an agent, it fails saying how to register the app.
- The OAuth app form's query parameters are undocumented (GitHub documents them only for GitHub Apps); tried on 2026-12-01, after GitHub replaced the callback URL with a list of redirect URIs on 2026-11-16. It takes `oauth_application[name]`, `[url]`, `[device_flow_enabled]=1` and the old `[callback_url]`, which fills the first redirect URI with Allow wildcard matching ticked. It ignores `[token_expiration]=0` (Expire user access tokens stays ticked) and the redirect URI's own field, `[application_callback_urls_attributes][0][url]`; `[application_callback_urls_attributes][0][matching_strategy]=strict` unticks wildcard matching, but then leaves the redirect URI empty, and the form refuses a blank one. So fob fills the redirect URI, and its walkthrough says to untick wildcard matching and token expiry.
- Sign-in (`sign_in = "token"`): a pasted token. `fob login` opens `https://github.com/settings/tokens/new` with `scopes` and a `description` naming the integration and account, or with `token = "fine-grained"` `https://github.com/settings/personal-access-tokens/new` with `name`, `description`, `target_name` (from `owner`), `expires_in` (30) and one parameter per permission, which GitHub's form fills in (documented on GitHub's page on managing personal access tokens; the repositories have no parameter). The classic page takes no expiry parameter.
- Every token, however it was obtained, is checked with `GET /user`, which gives the account's login and, for classic and OAuth tokens, the scopes in `X-OAuth-Scopes` (a fine-grained token sends none). A 403 there means a token that cannot read its own user, such as a GitHub App installation token, and is refused. The token's expiry comes from the `GitHub-Authentication-Token-Expiration` header.
- Sync: `GET /user/orgs` (100 a page) records the account's organisations in its profile, for choosing an account by a repository's owner.
- Credentials: the token as `GH_TOKEN` and `GITHUB_TOKEN`, read from the sign-in (and renewed in place when an expiring OAuth app issued a refresh token), carrying any recorded `expires_at` rather than cached separately.
- git: `fob git-credential get` answers for `github.com` and `gist.github.com` by the username git sends; see [decisions.md](../decisions.md) for why `store` and `erase` are ignored.
- gh: `fob gh` and the shim `fob shim gh` writes run the real gh with `GH_TOKEN` set, for the account the [configuration guide](../guides/configuration.md#gh) describes, after the checks a hand-written wrapper made (`gh auth` allowlist, `--show-token`, aliases, ambient tokens and git variables).

What expiring tokens cannot do yet (contribute to other people's repositories) is tracked in [#123](https://github.com/garysassano/omnifob/issues/123).

## Signing enrollment

GitHub CLI can [upload an SSH signing key](https://cli.github.com/manual/gh_ssh-key_add) using a grant that can also register other keys. For [signing setup](../guides/configuration.md#ssh-commit-signing), fob uses the integration's browser for the write. It compares decoded public keys across pages of the [unauthenticated signing key list](https://docs.github.com/en/rest/users/ssh-signing-keys#list-ssh-signing-keys-for-a-user). Titles and comments do not identify a key. The public lookup and local signature test are independent of GitHub's verification of a pushed commit.

## Default scopes and permissions

### fob's tokens next to gh's and Git Credential Manager's

From gh's source at 2.106.0 (`internal/authflow/flow.go`, `pkg/cmd/auth/shared/login_flow.go` and `git_credential.go`), Git Credential Manager's at 3.1.0 with its token checked live on 2026-10-09, and GitHub's pages on SAML single sign-on, OAuth app access restrictions and token expiration (December 2026).

|                                   | fob, `sign_in = "oauth"` (default)                                                                                            | fob, `sign_in = "token"` (classic)                                                | `gh auth login`                                                                 | Git Credential Manager                                                     |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Token                             | OAuth token (`gho_`) of GitHub CLI's app by default (or Git Credential Manager's, or the account's own), from the device flow | classic personal access token (`ghp_`), created by you on the page fob opens      | OAuth token (`gho_`) of the "GitHub CLI" OAuth app, from the device or web flow | OAuth token (`gho_`) of its own OAuth app, from the browser or device flow |
| `repo`                            | yes                                                                                                                           | yes                                                                               | yes                                                                             | yes                                                                        |
| `read:org`                        | yes                                                                                                                           | yes                                                                               | yes                                                                             | no                                                                         |
| `gist`                            | yes                                                                                                                           | yes                                                                               | yes                                                                             | yes                                                                        |
| `workflow`                        | yes                                                                                                                           | yes                                                                               | only with HTTPS git, when gh is or becomes git's credential helper              | yes                                                                        |
| Other scopes                      | those in `extra_scopes`                                                                                                       | those in `extra_scopes`                                                           | `admin:public_key` when it uploads an SSH key                                   | none                                                                       |
| Expiry                            | none by default (`expiring_tokens = true` asks for eight-hour tokens that renew)                                              | the one you pick on the page, "No expiration" included                            | eight hours, renewing by default since gh 2.108 (`--no-expiring` keeps none)    | none                                                                       |
| Revoked by GitHub                 | after a year unused, or once pushed to a public repository or gist                                                            | the same                                                                          | the same                                                                        | the same                                                                   |
| SAML single sign-on               | authorized while you approve the app, for organisations with an active SSO session in that browser                            | authorized per organisation after it is created (Configure SSO next to the token) | as fob's default                                                                | as fob's default                                                           |
| An organisation can block it with | OAuth app restrictions, unless it approves the app fob signs in through (GitHub CLI by default)                               | its policy for classic tokens                                                     | OAuth app restrictions, unless it approves GitHub CLI                           | OAuth app restrictions, unless it approves the app                         |
| Revoked all at once               | by revoking that app; for GitHub CLI's, that also signs out `gh auth login`                                                   | one token at a time                                                               | by revoking GitHub CLI                                                          | by revoking the app                                                        |

fob's scopes are gh's minimum plus `workflow`, which gh itself adds whenever it serves git: by default the very token gh would hold if it were your git credential helper, from the same app, kept in the OS keychain as gh keeps it where a keyring is available (without one, gh falls back to plaintext in `~/.config/gh/hosts.yml`). Through Git Credential Manager's app or an own app the scopes are the same, since the client asks for them, not the app; Git Credential Manager's own sign-in leaves out `read:org`.

GitHub issues at most ten tokens per user, application and scope combination, and revokes the oldest when an eleventh is created. fob asks for `workflow` and plain `gh auth login` does not, so their tokens through GitHub CLI's app count separately; a dozen machines signing one account in through fob with the same app would revoke the oldest sign-in.

### Why these scopes

| Scope      | Why                                                                                                                                                                                                                                                                                                                                       |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `repo`     | Clone, pull and push private repositories, and every gh command on them (pull requests, issues, releases, runs). gh and Git Credential Manager both require it.                                                                                                                                                                           |
| `read:org` | gh reads organisation data with it: `gh pr edit` fails without it, as do team reviewers and organisation projects. fob's sync lists the account's organisations with it (`GET /user/orgs`); without it GitHub returns only public memberships, and the gh shim, which picks the account by a repository's owner, misses the private ones. |
| `gist`     | `gh gist`, and git remotes on gist.github.com, which `fob git-credential` also answers. Part of gh's minimum.                                                                                                                                                                                                                             |
| `workflow` | GitHub refuses a push that adds or changes a file under `.github/workflows` without it, even with `repo`. fob always serves git, so it always asks.                                                                                                                                                                                       |

Left out unless `extra_scopes` names them (the device flow then asks for them too), or ticked on the page when needed: `admin:public_key` (uploading SSH keys; fob serves HTTPS), `project` (`gh project` and Projects fields), `read:packages` and `write:packages` (GitHub Packages and ghcr.io), `delete_repo`, `admin:org` and `codespace`. `fob login` shows the scopes the pasted token carries.

### Fine-grained token permissions

A fine-grained token (`sign_in = "token"` with `token = "fine-grained"`) has no counterpart in gh or Git Credential Manager. fob fills in the repository permissions gh and git use day to day:

| Permission      | Access | Why                                                                                |
| --------------- | ------ | ---------------------------------------------------------------------------------- |
| `contents`      | write  | clone, pull and push; releases and tags                                            |
| `pull_requests` | write  | `gh pr` create, edit, review, merge                                                |
| `issues`        | write  | `gh issue`, and labels and comments, which pull requests share with issues         |
| `metadata`      | read   | required of every fine-grained token                                               |
| `actions`       | read   | `gh run list`, `gh run view` and logs                                              |
| `checks`        | read   | `gh pr checks`                                                                     |
| `statuses`      | read   | commit statuses, which `gh pr checks` and `gh pr status` show alongside check runs |

`workflows` (write) is left out, as editing workflow files is rarer and lets a push change what CI runs with its secrets; tick it on the page when needed. The repositories are chosen on the page, since GitHub's form takes no parameter for them.

## Tried live

On 2026-12-01, with the real gh: `fob gh api user` in a repository acted as its account, `fob gh repo view <owner>/<repo>` from outside any repository chose the account by owner, `gh auth status` showed the account (gh masks the token), `gh auth token` was refused, and the shim ran `gh pr list` through fob.

Tried live on 2026-12-01 with Git Credential Manager's token for one account, in a scratch config and keyring: the sign-in read the login and the scopes `gist, repo, workflow`, the sync recorded the two organisations whose membership is public (the token has no `read:org`), `fob exec ... -- gh api user` acted as the account, and `git ls-remote` on a private repository authenticated through `fob git-credential`.

## How the official CLI signs in

`gh auth login` runs the OAuth device flow against gh's own OAuth app and asks for `repo`, `read:org` and `gist`, which gh treats as its minimum (`gh auth refresh --scopes` adds more). It stores tokens in the OS keyring and supports several accounts per host, one of them active (`gh auth switch`). `gh auth token --user <login>` prints any stored account's token. `GH_TOKEN` and `GITHUB_TOKEN` override the stored accounts.

gh can serve git as a credential helper (`gh auth git-credential`), but only with the active account: when git asks for a different username it answers nothing (`pkg/cmd/auth/gitcredential/helper.go`, gh 2.102.0). It ignores `store` and `erase`, so git cannot sign it out.

## Git Credential Manager

Git Credential Manager keeps one token per account and picks it by the username git sends, which `credential.<url>.username` sets, per directory through `includeIf`. With `user.name` and `user.email` in the same included file, one mapping sets both who commits and who pushes.

It signs in to GitHub with its own OAuth app and hardcoded scopes. Checked on 2026-10-09: its token carries `gist`, `repo` and `workflow`, without `read:org`, so gh commands that read organization data (team reviewers, some `gh pr` fields, organization projects) fail with it; the REST API still works. A setting that adds scopes is requested in [git-credential-manager#1882](https://github.com/git-ecosystem/git-credential-manager/issues/1882), and adding `read:org` to the default, as gh asks for it, is proposed in [git-credential-manager#2524](https://github.com/git-ecosystem/git-credential-manager/pull/2524) (2026-12-01). Until then, `git-credential-manager github login --username <login>` and its Token option store a classic personal access token with `read:org` instead.

## Git Credential Manager's GitHub provider

Read in its source at 3.1.0 (`src/GitHub/`, November 2026), for what omnifob's helper should do alike or differently:

- **Accounts.** With a username from git it looks up that account's credential and signs in when there is none. Without one it lists the stored accounts for the host: one is used, several bring up a picker (with an "add account" choice), none starts a sign-in.
- **Enterprise Managed Users.** On github.com, a `WWW-Authenticate` challenge from git (git 2.41 and later pass it as `wwwauth[]`) can carry a domain hint; accounts are then filtered to those whose login ends in `_<shortcode>`, the form of managed users' logins, minus a list of ordinary logins that contain an underscore.
- **Sign-in.** Browser (authorisation code to a `http://127.0.0.1/` redirect, with a client secret shipped in the program), device code, personal access token, or username and password where the server allows it. OAuth asks for `repo`, `gist` and `workflow` (`GitHubHostProvider.GitHubOAuthScopes`); a pasted personal access token is not checked for scopes, and `repo` and `gist` (`GitHubCredentialScopes`) are only what it asks for when it creates a token from a username and password. A personal access token is stored before it is known to work, because one not yet authorised for an organisation's SAML single sign-on is refused with 403 and git then calls neither `store` nor `erase`.
- **`store` and `erase`.** `store` saves whatever git hands it, except an empty pair; `erase` deletes the account's credential, so the next `get` signs in again.
- **Hosts.** `gist.github.com` uses `github.com`'s credentials. GitHub Enterprise Server and GitHub Enterprise Cloud with data residency (`*.ghe.com`) are recognised, with fewer sign-in methods.

Its Azure Repos provider gets a Microsoft Entra ID token for the Azure DevOps resource `499b84ac-1321-427f-aa17-267ca6975798` with its own client ID, and finds the tenant in the `X-VSS-ResourceTenant` header of the organisation's unauthenticated response. Its GitLab provider uses an OAuth app registered on gitlab.com (authorisation code to `http://127.0.0.1/`), a personal access token, or a username and password; a self-hosted instance needs its own app's client ID in git config.

## Tokens

- Fine-grained personal access tokens cannot access several organizations at once, nor repositories where the user is an outside collaborator (GitHub docs, 2026-10-09). A token per account that spans organizations has to be classic or OAuth.
- OAuth app tokens do not expire unless the app opts in: since August 2026 an OAuth app with "Expire user access tokens" ticked (the default for new apps), or a sign-in asking for `offline_access`, gets eight-hour tokens and six-month refresh tokens that rotate on each use, as a GitHub App does ([changelog](https://github.blog/changelog/2026-08-14-multiple-redirect-uris-and-token-refresh-for-oauth-apps/)). GitHub documents the refresh request's `client_secret` as required "unless the user access token was generated using the device flow", so fob renews a device-flow token with the client ID alone (not yet tried live against an OAuth app). Revoking one through the API (`DELETE /applications/{client_id}/token`) needs the app's client secret. GitHub CLI 2.108 (December 2026) asks for `offline_access` by default (`cli/oauth`'s `RequestRefreshToken`), on github.com and Enterprise Server 3.23 and later, and refreshes with its embedded client secret; `gh auth login --no-expiring` or `expiring_credentials: disabled` turns it off. fob asks for it with `expiring_tokens = true`.
- A GitHub App's user access tokens expire too (8 hours, renewed with a refresh token). They act only within the app's installations, so the app has to be installed in every organization the user works in, often with an owner's approval. Installation tokens (1 hour) act as the app, not the user.

## Device flow

- `POST https://github.com/login/device/code` with `client_id` and `scope` returns `device_code`, `user_code`, `verification_uri`, `expires_in` and `interval`. An unknown `client_id` gets 404 (checked live).
- `POST https://github.com/login/oauth/access_token` with `client_id`, `device_code` and `grant_type=urn:ietf:params:oauth:grant-type:device_code` answers `authorization_pending`, `slow_down` (with a longer `interval`), `expired_token`, `access_denied` or `device_flow_disabled` until it returns `access_token` and the granted `scope`.
- Device flow must be enabled on the OAuth app; no client secret is needed.

## Git over HTTPS

GitHub ignores the username when the password is a token: `x-access-token`, the account's login and an empty URL username all authenticated a dry-run push with an OAuth token (checked live on 2026-10-09).

### Account key grants under agents

The [SSH signing key endpoints](https://docs.github.com/en/rest/users/ssh-signing-keys) document the `read:ssh_signing_key`, `write:ssh_signing_key` and `admin:ssh_signing_key` scopes missing from the general scope table. The CLI's [key upload](https://cli.github.com/manual/gh_ssh-key_add) distinguishes signing from authentication. Neither kind of upload belongs in the credentials used for routine repository work. The same applies to GPG enrollment.

For agents, fob checks requested device grants, grants reported by GitHub at sign-in and the stored scopes before giving credentials to git, gh or other tools. Renewal updates scopes when the server reports them. Removing a request from configuration cannot narrow an existing token. Fine-grained token permissions cannot be inferred from OAuth scopes. Review those permissions on GitHub before granting an agent access.
