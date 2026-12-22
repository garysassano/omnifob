# Configuration

Everything fob needs is in one TOML file: `~/.config/omnifob/config.toml`, or `$OMNIFOB_CONFIG`, or `--config <path>` on any command (which has to name an existing file, except for `fob import aws --write` and `fob add`).

Most setups need only a few lines per sign-in: the [quick start](../../README.md#quick-start) shows the smallest working entry for each provider. This page is the full reference; every key beyond the first lines of each example is optional.

- [The file](#the-file): names, checks and the JSON Schema
- Integrations: [AWS IAM Identity Center](#aws-iam-identity-center-aws-sso), [IAM user](#aws-iam-user-aws-iam), [console sign-in](#aws-console-sign-in-aws-login), [Google Cloud](#google-cloud-gcp), [Azure](#azure-azure), [Cloudflare](#cloudflare), [GitHub](#github-github), [token-only providers](#token-only-providers-token), [any program](#any-program-command)
- [Default profiles per directory](#default-profiles-per-directory)
- [Environments and access levels](#environments-and-access-levels)
- Elsewhere: [`[browsers]`](browsers.md), [`[agent]` and `[audit]`](agents.md)

## The file

The config is a set of _integrations_, one per sign-in, each with a `type`:

```toml
[integrations.acme]   # the integration's name, the first part of its profile ids
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-central-1"
```

Integration names may contain only letters, digits, `.`, `_` and `-`, may not start with `-`, and are at most 64 characters long. A config with another name is refused: change the name in the file, then run `fob login <name>` again.

Every key is checked when the config loads, and an error names the key: Regions, account IDs, role ARNs and their partitions, session names and lengths, `https://` start URLs, service account emails, Cloudflare template names, IP ranges and lifetimes (more than five minutes, when omnifob would mint the token again), token presets and variable names, and configured roles whose labels would give two profiles one id.

The config has a JSON Schema, [schema/config.schema.json](../../schema/config.schema.json), for completion and checks in editors and [taplo](https://taplo.tamasfe.dev). Name it on the first line of the config, with the release of fob you run, so the keys the editor offers are the ones that fob reads (`main` follows unreleased changes):

```toml
#:schema https://raw.githubusercontent.com/garysassano/omnifob/vX.Y.Z/schema/config.schema.json
```

`fob add` writes that line, with its own version, into a config it creates, and `fob config check` suggests it when the line is missing or names another release; change the version when you upgrade fob. Then `taplo check ~/.config/omnifob/config.toml` checks the file, and editors with the Even Better TOML extension (which uses taplo) complete keys and show their descriptions. The schema knows the keys and their types; the checks above that need more than that (partitions, clashing ids) still run when omnifob loads the config.

Commands write most of it for you, keeping the rest of the file as it is:

- `fob add` adds an integration: it asks for the provider and the values it needs (`fob add aws` opens the AWS sign-in method picker directly), or takes a concrete type and options (`fob add aws-sso acme --start-url ... --sso-region ...`; `fob add --help` lists them). A new config starts with the schema line above. `--print` shows the TOML instead of writing it, and `--login` signs in straight away. Chained roles, templates and the other keys below are edited by hand.
- `fob remove` (alias `fob rm`) signs out of an integration and removes its `[integrations.<name>]` table, discovered profiles, usage history and cached credentials; pass `--yes` without a terminal. If remote revocation fails, the config and sign-in are kept so you can retry.
- `fob import aws --write` adds what `~/.aws/config` describes (see [Migrating](migrating.md#granted-aws-vault-and-the-aws-cli)).
- `fob discover aws --write` adds roles your sign-ins may assume ([below](#finding-roles-to-chain)).
- `fob cf add-template` adds Cloudflare templates.

## AWS IAM Identity Center (`aws-sso`)

```toml
[integrations.acme]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-central-1"      # where IAM Identity Center runs
region = "eu-central-1"          # optional: exported as AWS_REGION
session_name = "alice"           # optional: default RoleSessionName for assumed roles
console_duration = "4h"          # optional: `fob console` session length, 15m to 12h; must fit the
                                 # permission set's session duration, 1h unless an administrator raised it
```

`fob login acme` discovers every account and role the portal gives you. Profile ids are `acme/<account>/<permission set>`.

The keys match `~/.aws/config`: `sso_region` is the Region IAM Identity Center runs in, and `region` is what tools get as `AWS_REGION`. Every AWS integration type uses `region` that way.

### Chained roles

Roles assumed from an Identity Center role, as `role_arn` + `source_profile` do in `~/.aws/config`. AWS limits these sessions to one hour. Each rule adds a profile `acme/<account>/<role_name>` next to that account's Identity Center roles (or `acme/<account_id>/<role_name>` for a spoke account outside Identity Center), and accounts added later are covered too unless narrowed with `accounts` or `exclude_accounts`:

```toml
# Profile id: acme/<account>/admin-root, next to that account's Identity Center roles.
[integrations.acme.chained.root]
via_role = "PowerUserAccess"     # the permission set to start from
role_name = "admin-root"         # optional, the table's name by default (here "root"):
                                 # assumed as arn:<partition>:iam::<account>:role/admin-root
path = "/ops/"                   # optional IAM path, "/" by default
via_account_id = "111111111111"  # optional: hub account for cross-account hub-and-spoke rules
accounts = ["111111111111"]      # optional: only these accounts (use for a single-account role)
exclude_accounts = []            # optional: leave these out
session_name = "me"              # optional, like role_session_name
source_identity = "me"           # optional: STS SourceIdentity (requires sts:SetSourceIdentity)
external_id = "..."              # optional
region = "us-east-1"             # optional, defaults to the integration's
mfa_serial = "arn:aws:iam::111111111111:mfa/me"  # optional: asks for a code per session
duration = "30m"                 # optional, 15m to 1h
```

### Finding roles to chain

Roles that no file names and Identity Center does not list, such as an administrator role each account's power-user role may assume, can be found: `fob discover aws <integration> [--via <permission set>]`.

- It lists each account's IAM roles with that permission set's credentials, keeps those, in its account or another account of the integration, whose trust policy lets the account or the permission set's role assume them, and asks the IAM policy simulator whether the permission set may.
- It prints what is not configured yet as `chained` rules (grouping roles shared across accounts), and `--write` appends them; `--json` prints what was found, skipped and left out instead.
- CDK bootstrap roles, which the CDK CLI assumes for itself, are left out unless `--all` is given.
- It also searches an `aws-iam` integration's IAM user and an `aws-login` integration's console identity, in their own account, and writes what it finds as `roles` tables.
- It needs `iam:ListRoles` and `iam:SimulatePrincipalPolicy`. When the simulator is refused, as it is for `ReadOnlyAccess` and `SecurityAudit`, it reads the source's own policies instead and marks the result as an estimate; when those cannot be read either, `--trust-only` lists the roles whose trust policy lets the source in, unchecked and never written.

It assumes nothing (so no `AssumeRole` reaches CloudTrail), and is a guess: resource control policies, and trust-policy conditions other than those on the permission set's own ARN, account, type and (when `organizations:DescribeOrganization` is permitted) organization ID, are not checked, and it says which conditions a role needs (an external ID, MFA, a tag).

### Roles in another partition

A role in GovCloud, China or the European Sovereign Cloud, reached from an Identity Center role with a web identity token. The setup in both accounts is in [AWS roles in another partition](aws-cross-partition.md). The token request is tried live; the exchange in the other partition is not yet.

```toml
# Profile id: acme/gov-audit/Audit.
[integrations.acme.cross_partition.gov-audit]
via_account_id = "111111111111"      # the Identity Center role that requests the token
via_role = "AdministratorAccess"
role_arn = "arn:aws-us-gov:iam::222222222222:role/Audit"
audience = "omnifob"                 # a client ID of the destination's OIDC provider
region = "us-gov-west-1"             # destination STS Region, exported as AWS_REGION
source_region = "us-east-1"          # optional: defaults to the integration's region, then its sso_region
signing_algorithm = "ES384"          # optional: ES384 (default) or RS256
session_name = "me"                  # optional, defaults to "omnifob"
duration = "1h"                      # optional, 15m to the role's maximum (at most 12h)
```

### More Regions of one instance

An additional Region of a multi-Region Identity Center instance is a second integration with that Region's portal URL (no `/start`), signed in on its own, since CLI sign-ins are not replicated across Regions:

```toml
[integrations.acme-eu]
type = "aws-sso"
start_url = "https://ssoins-1111111111111111.eu-west-1.portal.amazonaws.com"
sso_region = "eu-west-1"
```

## AWS IAM user (`aws-iam`)

An IAM user's access key, kept in the keychain like aws-vault keeps it; `fob login legacy` asks for it. The key is never handed out: profiles get a session from STS GetSessionToken (one MFA code per session), and roles assumed with that session.

```toml
[integrations.legacy]
type = "aws-iam"
region = "eu-central-1"        # optional: STS region and AWS_REGION
mfa_serial = "arn:aws:iam::111111111111:mfa/me"  # optional
session_duration = "8h"        # optional, 15m to 36h (default 8h)

[integrations.legacy.roles.prod]   # profile id: legacy/prod/Admin
role_arn = "arn:aws:iam::222222222222:role/Admin"
duration = "45m"               # optional, 15m to 1h (default 1h)
console_duration = "8h"        # optional: `fob console` session length, 15m to 12h

[integrations.legacy.roles.batch]  # profile id: legacy/batch/Batch
role_arn = "arn:aws:iam::222222222222:role/Batch"
no_session = true              # assumed with the key itself, as aws-vault --no-session:
duration = "12h"               # up to 12h, with an MFA code for each new session
```

## AWS console sign-in (`aws-login`)

Console credentials, as `aws login` gets them: the browser picks a console session (an IAM user, root or a federated role), and no access key is stored. Profile id: `console/<account ID>/<user, root or role name>`.

```toml
[integrations.console]
type = "aws-login"
login_region = "eu-central-1"  # the Region signed in through; also AWS_REGION
region = "eu-west-1"           # optional: AWS_REGION instead of login_region

[integrations.console.roles.audit]  # profile id: console/audit/Audit, assumed with the
role_arn = "arn:aws:iam::333333333333:role/Audit"   # console credentials: role chaining,
duration = "1h"                # so 15m to 1h (default 1h)
```

## Google Cloud (`gcp`)

A Google account, signed in like `gcloud auth login` (with gcloud's OAuth client). Profile ids: `google/<project>/user`, and `google/<label>/<name>` per service account.

```toml
[integrations.google]
type = "gcp"
projects = ["my-proj"]         # optional: skip listing every project
quota_project = "billing-proj" # optional: GOOGLE_CLOUD_QUOTA_PROJECT / x-goog-user-project

[integrations.google.service_accounts.deploy]   # profile id: google/deploy/deploy
email = "deploy@my-proj.iam.gserviceaccount.com" # needs Service Account Token Creator for you
lifetime = "1h"                # optional, 15m to 12h (over 1h needs an org policy)
```

`client_id` and `client_secret` (both or neither) use an OAuth client of your own, a Desktop app client, instead of gcloud's.

## Azure (`azure`)

An Entra ID account, signed in like `az login`. Profile ids: `work/<subscription>/user`.

```toml
[integrations.work]
type = "azure"
cloud = "public"                     # optional: public (default), us-gov or china
tenant = "contoso.onmicrosoft.com"   # optional: by default every tenant you belong to
exclude_tenants = []                 # optional: tenant IDs to skip during multi-tenant discovery
subscriptions = ["..."]              # optional: by default every subscription you can see
```

## Cloudflare

One type, `cloudflare`, signs in two ways and works the same afterwards: `sign_in = "oauth"` (the default) signs in in the browser like `wrangler login`, and `sign_in = "token"` uses a bootstrap token you create once. Registering the OAuth client, and creating a bootstrap token instead, account-owned or user-owned, are explained in the [Cloudflare guide](cloudflare.md).

```toml
[integrations.cf]
type = "cloudflare"             # browser sign-in, like `wrangler login` (sign_in = "oauth")
client_id = "..."               # your OAuth client; see the Cloudflare guide
session = "12h"                 # optional: sign in again after this long
ttl = "1h"                      # optional: lifetime of minted tokens (default 1h)
accounts = ["0123456789abcdef0123456789abcdef"]  # optional: keep only these of the accounts discovered

[integrations.cf-token]
type = "cloudflare"
sign_in = "token"               # a bootstrap token instead of the browser
account_id = "0123456789abcdef0123456789abcdef"  # optional: account-owned bootstrap for this account; omit for user-owned (which can filter with accounts)
account_name = "personal"       # optional: the account's segment of profile ids (requires account_id)
ips = ["current"]               # optional: tokens only work from this machine's public addresses

# Templates name permissions as the dashboard does; never IDs.
# `fob cf add-template` writes them for you.
[integrations.cf-token.templates.pages]
permissions = ["Pages Write", "Account Settings Read"]
ttl = "30m"
```

If you know IAM Identity Center through granted, the Cloudflare integrations work the same way: the browser sign-in or bootstrap token plays the part of the sign-in, templates the part of permission sets, and each `account × template` profile the part of an `account × role`; `fob exec` mints a short-lived token the way granted fetches role credentials. Unlike permission sets, templates live in your config, not in Cloudflare; built-in ones (`workers`, `dns-read`, `dns-edit`, `read`) are there from the start. A browser sign-in can only mint the permissions you approved on the consent page; a bootstrap token can mint any permission, so treat it like an administrator credential.

## GitHub (`github`)

Each GitHub account is a `github` integration, named by its `username`, as git's `credential.https://github.com.username` names it. Its token goes to gh and other tools as `GH_TOKEN` and `GITHUB_TOKEN`, and to git through `fob git-credential`. A token for another account is refused, so a browser signed in to GitHub as someone else cannot slip one in; `fob add github` suggests the username git uses in the current directory.

gh still runs every command: fob holds a token per account, keeps it in the OS keychain, and hands each repository the account git names for it, so gh and git act as the right account, also when a coding agent drives them.

```toml
[integrations.me]
type = "github"
username = "octocat"           # the account; profile id me/octocat/github
                               # signs in through GitHub CLI's OAuth app, as `gh auth login` does
# expiring_tokens = true       # optional: eight-hour tokens that renew themselves

[integrations.client]
type = "github"
username = "jdoe-client"
sign_in = "token"              # a pasted personal access token instead
# token = "fine-grained"       # optional: a fine-grained token instead of a classic one
# owner = "acme"               # with token = "fine-grained": the organisation it is for
# extra_scopes = ["user"]      # optional: more OAuth scopes, here for star Lists
```

The ways to sign in:

| Config                                        | Token                                                         | To set up                           | An organisation that restricts OAuth apps               | Reaches                                                   | Expires         |
| --------------------------------------------- | ------------------------------------------------------------- | ----------------------------------- | ------------------------------------------------------- | --------------------------------------------------------- | --------------- |
| nothing (`oauth_app = "github-cli"`)          | OAuth token through GitHub CLI's app, as `gh auth login` gets | nothing                             | lets it in where it approved GitHub CLI, which many do  | every repository the account can, other people's included | never           |
| `oauth_app = "own"` (with `client_id`)        | OAuth token through an app registered on the account          | register the app once (walkthrough) | must approve your app first                             | the same                                                  | never           |
| `oauth_app = "git-credential-manager"`        | OAuth token through Git Credential Manager's app              | nothing                             | lets it in where it approved Git Credential Manager     | the same                                                  | never           |
| `sign_in = "token"`                           | classic personal access token you create and paste            | create it on GitHub                 | does not apply; its policy for classic tokens does      | the same                                                  | when you choose |
| `sign_in = "token"`, `token = "fine-grained"` | fine-grained token you create and paste                       | create it on GitHub                 | does not apply; its policy for fine-grained tokens does | one owner's chosen repositories                           | when you choose |

Every OAuth app gets the same token: fob asks for the scopes gh asks for (`repo`, `read:org`, `gist`) and `workflow`, whichever app it signs in through. `read:org` is what Git Credential Manager's own sign-in leaves out, so gh commands that read organisation data (team reviewers, some `gh pr` fields, organisation projects) work with fob's token through any of them.

`extra_scopes` adds OAuth scopes to those four, for work that needs more: `user` to manage star Lists, `project` for `gh project`, `delete_repo` for `gh repo delete`. With an OAuth sign-in, the device flow asks for them, and `fob login` does not keep a stored sign-in that lacks one, so adding a scope and running `fob login <name>` signs in again. With a classic token, they come ticked on the page `fob login` opens. A fine-grained token has permissions instead, so the key is refused with `token = "fine-grained"`, as is a name that is not one of GitHub's OAuth scopes. A scope that another granted scope includes counts as granted: `user` covers `read:user`, `repo` covers `public_repo`.

### The OAuth app (`sign_in = "oauth"`, the default)

`fob login <name>` shows a code, opens `https://github.com/login/device` (in the integration's `browser`, so each account can keep its own GitHub session), and stores the token GitHub issues once you approve. `--start` and `--wait` split it in two for agents and scripts. The device flow needs no callback, so you can approve it from any browser, on another machine or a phone. An organisation that signs in through SAML single sign-on (Okta, Entra ID) is authorized while you approve, when that browser has an active single sign-on session for it (open `https://github.com/orgs/<org>/sso` first).

`oauth_app` picks the app:

- `github-cli` (the default): GitHub CLI's app, the one `gh auth login` signs in through. There is nothing to register, and an organisation that restricts OAuth apps lets it in if it approved GitHub CLI, which many do because their developers use gh. GitHub shows the sign-in as GitHub CLI's, on the approval page, under Settings > Applications, and to the organisation's owners, and revoking GitHub CLI there also signs out every `gh auth login` of that account.
- `git-credential-manager`: Git Credential Manager's app, for an organisation that approved that one and not GitHub CLI. GitHub shows the sign-in as Git Credential Manager's.
- `own`: an app registered on the account itself, which GitHub shows by its own name. An organisation that restricts OAuth apps must approve it before its repositories answer.

`expiring_tokens = true` asks for a token that expires after eight hours and renews itself with a refresh token that rotates on each use and lasts six months, as `gh auth login` does by default since GitHub CLI 2.108 (the `offline_access` scope). It works with any of the three apps and takes effect at the next `fob login <name>`; a token already stored keeps not expiring until then. It reaches what a token that never expires reaches. GitHub documents renewing a device-flow token without the app's client secret, which is how fob renews it, but that has not been tried against GitHub yet, so it is not the default.

GitHub CLI's and Git Credential Manager's client IDs are public, written in each program's source, so fob signs in as those programs do; nobody's secret is involved, and gh still runs the commands. The token is kept in the OS keychain, as `gh auth login` keeps it where a keyring is available (where none is, on WSL or a server without one, gh writes it in plaintext to `~/.config/gh/hosts.yml`, which fob never does).

#### Your own app (`oauth_app = "own"`)

The first `fob login` of an integration with `oauth_app = "own"` and no `client_id` walks you through registering the app at `https://github.com/settings/applications/new`, opened in the integration's `browser`; sign in to GitHub as the account there first. It suggests a name that says what the program is and a homepage that is the account's own, since GitHub shows an app's name and owner ("omnifob by <username>") whenever someone approves it, and organisations list the apps their members use:

- Application name: `omnifob`
- Homepage URL: `https://github.com/<username>`
- Redirect URI: `http://127.0.0.1/` (the device flow never uses it, but the form requires one)
- Allow wildcard matching: unticked
- Enable Device Flow: ticked
- Expire user access tokens: unticked. Ticked works too: fob keeps the refresh token GitHub then gives the device flow and renews the eight-hour token without the client secret, but that has only been tried against a mock so far ([#127](https://github.com/garysassano/omnifob/issues/127))

Click Register application, copy its Client ID with the button next to it, and press Enter at fob's prompt to take it from the clipboard (or type it); no client secret is needed. fob saves it as the integration's `client_id`. A client ID another integration already uses is taken only after you confirm that the accounts may be tied together, since one app shared between accounts shows they belong together.

### A pasted token (`sign_in = "token"`)

`fob login <name>` opens GitHub's page for a new classic personal access token with `repo`, `read:org`, `gist`, `workflow` and any `extra_scopes` ticked and a note naming the integration and account. Pick its Expiration there ("No expiration" is offered; GitHub still revokes a token unused for a year), generate it, and paste it; `--from-clipboard` and `--token-stdin` take it without asking. For an organisation that signs in through SAML single sign-on (Okta, Entra ID), authorize the token for it once on GitHub (Settings > Personal access tokens > the token > Configure SSO), or its repositories answer 403.

With `token = "fine-grained"`, the page is a fine-grained token's instead, filled in: named after the integration, for `owner` (your own account by default), expiring in 30 days, with the permissions gh and git need day to day (`contents`, `pull_requests` and `issues` to write; `metadata`, `actions`, `checks` and `statuses` to read). Choose its repositories there and change anything else you like (tick `workflows` to edit workflow files). A fine-grained token covers one owner and cannot contribute to other people's repositories ([#123](https://github.com/garysassano/omnifob/issues/123)), so it suits a client account that works in one organisation.

[providers/github.md](../providers/github.md#default-scopes-and-permissions) sets fob's token next to gh's and Git Credential Manager's and says why each scope and permission is there.

### After signing in

omnifob asks GitHub which account the token belongs to, refuses it when it belongs to another account than `username`, and shows the token's scopes and expiry; `fob status` shows when it ends. Each sync records the account's organisations; without `read:org` GitHub lists only those whose membership is public.

`fob check` asks GitHub again and reports a revoked token as needing a new sign-in.

### git

`fob git-credential` is a git credential helper. In your git config, replace the helper you use for github.com:

```ini
[credential "https://github.com"]
	helper =
	helper = !fob git-credential
```

The empty `helper =` drops helpers set before, such as Git Credential Manager. To keep one for accounts fob does not hold yet, add it after fob's, so fob answers first:

```ini
[credential "https://github.com"]
	helper =
	helper = !fob git-credential
	helper = /mnt/c/Program\\ Files/Git/mingw64/bin/git-credential-manager.exe
```

git names the account in `credential.https://github.com.username`, which an `includeIf` section can set per directory, next to `user.name` and `user.email`:

```ini
[includeIf "gitdir:~/git-client/"]
	path = ~/git-client/.gitconfig     # credential.https://github.com.username = jdoe-client
```

- With a username, the integration that signs in as that account answers. One signed out is refused with `fob login <name>` as the fix, rather than leaving git to another helper.
- Without one, the GitHub profile `fob exec` or `fob use` named answers, as for gh; otherwise the only signed-in account. With several, git is refused and told to set the username.
- An account no integration signs in as, and other hosts, are left to the next helper. `gist.github.com` uses the github.com accounts.
- `store` and `erase` change nothing: tokens come only from `fob login`.
- Under a coding agent, an account `[agent] profiles` leaves out — including one fob does not hold — is refused instead of passed to another helper.

### SSH commit signing

In a trusted terminal, run setup once per GitHub account and machine. Use a separate directory tree for each identity. Git transport can stay on HTTPS. No GitHub token or extra scope is needed.

```sh
fob github signing setup me --dir ~/git
fob github signing setup client --dir ~/git-client --public-key ~/.ssh/client-signing.pub
fob github signing check
fob github signing check client
```

1. Supply a verified committer email for the intended GitHub account. Use a dedicated public key whose private key is available to your SSH agent, ideally a hardware-backed or approval-gated key. Setup can also run OpenSSH to create an Ed25519 key. Enter a nonempty passphrase directly into OpenSSH, then load it into the agent from a separate terminal. Where supported, `ssh-add -c -t 1h <private-key-path>` requires confirmation for each use and limits how long the key stays loaded. On Windows, check that Git's SSH signing tool can reach the same agent.
2. Review the tree, account, email and SHA-256 fingerprint. Approve a disposable local commit and signature check. It uses a temporary repository and trust file, leaving your branches, hooks and global trust settings alone.
3. If the key is missing on GitHub, fob opens [SSH and GPG keys](https://github.com/settings/keys) in the integration's browser. Confirm the account, choose **New SSH key → Signing Key**, paste only the public key and approve. Use a neutral title. Check the fingerprint against the one in your terminal. If you picked the wrong account, remove the key there. A timeout or interrupted setup can be retried with the same public key.
4. After confirming registration, fob asks before writing a global Git `includeIf` rule and a managed file at `~/.config/git/omnifob-<username>.inc`. The file sets the HTTPS username, committer email, SSH format, pinned public signing key and automatic commit signing for that directory tree. Keep it outside repositories. Review existing conditional includes because later settings can override earlier ones.
5. Run `check` inside a repository to check its effective settings too. Outside the tree the command checks only the managed settings, directory rule and public registration. It exits unsuccessfully on a missing or mismatched setup or an unavailable API. It never prompts for a signature. Check GitHub's verification of the next real pushed commit separately.

To rotate, rerun setup with the replacement public key. After verifying the new key, remove the old registration in GitHub Settings and retire the old private key. Remove a compromised key immediately. Signing configuration and registration survive `fob logout` and `fob remove`. To stop automatic signing, remove the matching include from `git config --global --edit` and retire its managed file.

A coding agent running as you may be able to copy private files or ask an unlocked SSH agent to sign. Keep human keys, trusted Git configuration, signing sockets and browser sessions outside its sandbox. Use a separate automation identity for unattended signing or review and sign the final commit yourself.

### gh

`fob gh <args>` runs gh with the token of the account for the repository the command acts on, and `fob shim gh` writes a `gh` into `~/.local/bin` (or `--dir`) that runs `fob gh`, so plain `gh` does it, for coding agents and scripts too. Put that directory before gh's own on `PATH`; an existing `gh` there that fob did not write is kept unless `--force`. fob runs the first `gh` on `PATH` that is not its shim. On Windows it writes `gh.cmd` too, for PowerShell and cmd, while Git Bash runs `gh`; Windows searches the system `PATH` before the user one, so when gh is installed for all users the directory belongs in the system `PATH`, before `C:\Program Files\GitHub CLI`.

The account comes from, in order:

1. A GitHub profile `fob exec` or `fob use` named.
2. The owner of a repository or account the command names: a github.com URL of a repository, issue or pull request, `-R`/`--repo`, `--resource` (for `gh event listen` and `gh event subscription create`), `--owner` / `--org` / `--target-owner` (and `-o` on commands where it means organisation or owner, such as `secret`, `variable`, `ruleset`, `attestation`, `codespace` and `status`), `gh repo list <owner>`, `gh repo create|clone|view|fork|... <owner>/<repo>`, `gh extension install` and `gh skill install`, or `repos/OWNER/...`, `orgs/OWNER/...` and `users/OWNER/...` in `gh api` (including `https://api.github.com/...`); then `GH_REPO`, which gh itself reads only where a command names no repository. The account whose login it is, or that belongs to that organisation, is used, so `gh pr list -R client-org/web` or `gh repo list client-org` uses the client's account from any directory. When several accounts match, the current repository's account is used if it is one of them.
3. The account git would use here for `git push`: the username `credential.https://github.com.username` gives, from your global git config and its `includeIf` sections (never a repository's own). Inside a tree an `includeIf` section names its account; anywhere else the global value applies, usually your own account. Without one, the only signed-in account.

An account chosen this way that is signed out, or whose sign-in cannot be read, is an error that names it; gh never runs as another one instead. Anything else is refused with what to do, such as running gh in the repository it acts on, passing `-R`, adding the account with `fob add github`, or running `gh` without the shim.

gh signs in or prints a token only through fob: `gh auth` runs for `status` and help only, never with `--show-token` (`-t`), and gh aliases, also those that stand for another alias, are expanded before that check (shell aliases, `!...`, are not). `GH_TOKEN` and `GITHUB_TOKEN` from the environment are ignored, and so are git variables such as `GIT_DIR` that would make another directory look like the repository. Under a coding agent, an account `[agent] profiles` leaves out is refused. None of this is a security boundary: the real gh is one path away.

## Token-only providers (`token`)

Providers that only have long-lived tokens use `type = "token"`, usually with a preset. Presets: `hetzner`, `digitalocean`, `vultr`, `linode` (Akamai Cloud), `upstash`, `akamai-edgegrid`, `scaleway`, `modal`, `unikraft`, `vercel`, `netlify`, `fly`, `neon`, `supabase`, `gitlab`, `hcp-terraform`, `vault`, `pulumi`, `datadog`, `sentry`, `tailscale`, `render`, `railway`, `fastly`, `turso`, `doppler`, `crates-io`; [docs/providers](../providers/README.md) lists the variables each sets.

```toml
[integrations.hetzner-prod]
type = "token"
preset = "hetzner"          # HCLOUD_TOKEN, checked against the Hetzner API at login
account = "prod"            # optional: profile id hetzner-prod/prod/hetzner

[integrations.upstash]
type = "token"
preset = "upstash"
vars = { UPSTASH_EMAIL = "me@example.com" }   # non-secret variables

[integrations.unikraft]
type = "token"
preset = "unikraft"         # UKC_TOKEN for `unikraft` and `kraft cloud`
vars = { UKC_METRO = "fra" }

[integrations.internal]
type = "token"
secrets = { token = ["INTERNAL_TOKEN"] }      # any provider: secret name → variables
verify_url = "https://api.example.com/me"     # optional: must answer 2xx for the token
verify_header = "X-Api-Key"                   # optional: send the token in this header, not as a bearer token
verify_forbidden_is_valid = true              # optional: a 403 from verify_url still proves the token
console = "https://console.example.com"

[integrations.hetzner-offline]
type = "token"
preset = "hetzner"
verify = false              # store the token without checking it
```

A `secrets` table replaces the preset's secrets and the fixed variables that come with them (`UNIKRAFT_PROFILE_ENV` for unikraft), so set those under `vars` if you still want them.

`fob login <name>` asks for each secret. An integration with a single secret also takes it from the clipboard (`--from-clipboard`, which refuses an empty clipboard, text with whitespace and URLs) or from stdin (`--token-stdin`).

`fob login` and `fob check` check the token with the provider where it has a call for that: a bearer token for most presets, Scaleway's secret key in `X-Auth-Token` (looking up its own access key, as `scw init` does), Fastly's token in `Fastly-Key`, Pulumi's as `Authorization: token`, and Upstash's API key with `UPSTASH_EMAIL` as HTTP Basic credentials.

- A token the provider refuses (401, or 403 where any valid token may make the call) is reported as rejected.
- For Scaleway, Neon, DigitalOcean, GitLab and HCP Terraform a 403 still proves the token, since their narrowly scoped tokens (a Neon organization key, a DigitalOcean token without `account:read`, a GitLab token without `read_user`, `read_api` or `api`) may not read the URL checked.
- A provider that cannot be reached or answers 5xx is reported as not checked, so try again later.
- Fly.io tokens are not checked, since Fly.io has no call that every token, app-scoped deploy tokens included, may make. Nor are crates.io's (`/api/v1/me` requires a browser cookie and returns 403 for valid and invalid API tokens alike), Modal's (gRPC only), Akamai EdgeGrid's (signed requests), Railway's (GraphQL over POST only), Vault's and Datadog's, whose API hosts depend on `VAULT_ADDR` and `DD_SITE`.
- The GitLab and Sentry checks call gitlab.com and sentry.io; a self-managed GitLab or self-hosted Sentry sets its own `verify_url`, such as `https://gitlab.example.com/api/v4/user`.

`verify_url` replaces the preset's check with a `GET` of that URL, which must be `https://` (or on this machine) and needs an integration with exactly one secret. The token goes as `Authorization: Bearer <token>`, or as it is in the header `verify_header` names. `verify_forbidden_is_valid = true` accepts a 403 there too, for tokens scoped too narrowly to read the URL. `verify = false` turns every check off, the preset's included, for example when the provider's API is reachable only from another network; it cannot be combined with the other `verify_` keys.

## Any program (`command`)

Any program that prints credentials becomes a profile with `type = "command"`: saml2aws, gimme-aws-creds, okta-aws-cli, IAM Roles Anywhere's `credential_process` helper or an in-house script.

```toml
[integrations.okta]
type = "command"
command = ["okta-aws-cli", "web", "--format", "process-credentials", "--session-duration", "{ttl_seconds}"]
format = "credential-process"   # the AWS credential_process JSON; default "omnifob"
ttl = "1h"                      # optional: what {ttl_seconds} and OMNIFOB_TTL_SECONDS ask for
region = "eu-west-1"            # optional, with credential-process: AWS_REGION
timeout = "5m"                  # optional, 1s to 10m (default 2m)
account = "prod"                # optional: profile id okta/prod/okta-aws-cli
```

- The program runs without a shell, so arguments need no quoting and nothing in them is expanded; it is a name on `PATH`, an absolute path or one under `~/`.
- It keeps the terminal's stdin and stderr, so it can prompt and report. When fob's stdin is not a terminal, the program gets none: under the Cargo credential provider it carries Cargo's requests, and under `fob exec` the input meant for the command. It gets `OMNIFOB_PROFILE` (but not `OMNIFOB_VAULT_PASSPHRASE`), and is stopped after `timeout`, or as soon as it prints more than 1 MiB.
- Its stdout is read as omnifob's JSON (`{"env": {"NAME": "value"}, "expires_at": "<RFC 3339>"}`, as `fob creds` prints it; `expires_at` is optional) or, with `format = "credential-process"`, the AWS format, which makes an AWS profile.
- Credentials with an expiry are cached until five minutes before it; credentials without one are fetched for every use. A change of `command`, `format`, `ttl` or `region` runs the program again. fob cannot see what else the program goes by (its own config and sign-in, the environment, which file `PATH` finds), so use `fob exec --no-cache` after changing that: what the program prints then replaces the cached credentials, with or without an expiry. omnifob never prints the program's output, not even when it cannot read it.
- Without `ttl`, the program chooses the lifetime and `--ttl` is refused; with it, `--ttl` and `[agent] max_ttl` change what is asked for.
- `fob login` has nothing to do for these integrations, and `fob check` runs the program once.

## Default profiles per directory

`[directories]` maps a directory to the profile `fob exec`, `fob use` and `fob console` pick in it, and below it, when you name none. The longest matching directory wins, and a named profile always beats it. The mapping lives in your own config, so repositories carry no integration names:

```toml
[directories]
"~/git/acme" = "acme/dev/ReadOnly"
"~/git/acme/billing" = "acme/prod-billing/ReadOnly"
"/srv/deploy" = "acme/prod/Deploy"
```

`fob exec -- terraform plan` in `~/git/acme/billing/infra` then runs with `acme/prod-billing/ReadOnly`. Commands run by a coding agent still name the profile in full (the error says which one the directory would pick), so what they use stays in the command.

## Environments and access levels

`fob list` shows each profile's environment and access level, in red for production, so you and your agents can tell a production admin role from a development read-only one. fob guesses them from the words of the id (`prd`, `staging`, `uat`, `dev`; `AdministratorAccess`, `PowerUserAccess`, `ReadOnly`, `Contributor`, `Reader`, and `root` when no other word says otherwise) and reads a Cloudflare template's permissions; a `?` marks a guess. An id with several environment words is guessed `prod` when one of them says so (`shop-sandbox-prd`), and gets no guess otherwise. `[[labels]]` states them, the first entry that matches and sets a label winning (`*` matches within one segment of the id):

```toml
[[labels]]
profiles = ["acme/*-prd/*", "acme/prod/*"]
env = "prod"

[[labels]]
profiles = ["acme/*/acme-pe"]
access = "write"
```

`fob list --json` gives `env`, `access` and where each came from (`env_source` and `access_source`: `config`, `permissions` or `name`); [Using fob](usage.md#listing-profiles) has the rest of its fields.
