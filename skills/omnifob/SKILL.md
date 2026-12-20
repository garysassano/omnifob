---
name: omnifob
description: Get cloud credentials through fob (omnifob) when the user has it set up — run AWS, Google Cloud, Azure, Cloudflare and token-based CLIs with `fob exec`, find profiles, and handle sign-in errors. Use whenever a command needs cloud credentials and `fob` is installed, and on errors such as no credentials, expired token, ExpiredToken, "not signed in" or "run `fob login`".
metadata:
  fob-version: "0.31.0"
---

# Cloud credentials with fob

fob keeps the user's sign-ins and hands out short-lived credentials per profile. Everything you print lands in your context and the session transcript, so credentials only ever go into the environment of the command that needs them.

## Running commands

1. Find the profile: `fob list` (optionally `fob list <words>`). Ids look like `<integration>/<account>/<role or template>`, e.g. `acme/prod/ReadOnly`. Profiles marked `(not open to agents)` are ones the user keeps from you; don't try them.
2. Run the command with it, naming the profile by its full id:

   ```sh
   fob exec acme/dev/ReadOnly -- aws s3 ls
   fob exec cf/personal/workers -- wrangler deploy
   fob exec cf/personal/workers --revoke -- wrangler deploy   # Cloudflare token for this command only
   ```

   Each of your commands starts in a new shell, so put `fob exec` on every command that needs credentials. When the user gives an account and a role instead of a profile (from a runbook, say), `fob exec --account-id 123456789012 --role ReadOnly -- <command>` picks the one profile they name.

   Azure and Google profiles also give the command a local endpoint their SDKs use (`DefaultAzureCredential`, Google's Application Default Credentials), so code that uses those SDKs works under `fob exec` without `az login` or `gcloud auth application-default login`. For a long-running AWS command (a dev server), `fob exec <profile> --server -- <command>` serves renewed credentials to the SDKs.

3. Pick the least-privileged profile that does the job (a read-only role to look, a deploy role to deploy). Ask before using an admin or production profile the user did not name. `fob list` shows each profile's environment and access level (`fob list --json`: `profiles[].env`, `profiles[].access`, plus `warnings`); a trailing `?` (`"env_source": "name"`) is fob's guess from the id, so treat an unlabelled or guessed profile with care rather than as safe. A profile noted `(signed out)` needs `fob login` first; one noted `(sign-in may have ended)` has an expired token that renews only while the portal session lasts, so run `fob check --integration <integration>` before relying on it.

For GitHub, run `gh` and `git` as usual when the user has set fob up for them (a `gh` from `fob shim gh`, git's `credential.helper` set to `fob git-credential`): each picks the account for the repository or owner it acts on, so run gh in that repository or name the target (`-R owner/repo`, `--owner`, `--org`, `--resource`, `gh repo list <owner>`, `gh api users/<owner>/...`). `gh auth` other than `status` is refused there; never work around it with `gh auth login` or a token of your own.

For AWS, profiles exported with `fob export aws-config` work without fob in the command: `aws s3 ls --profile fob-acme-dev-ReadOnly`, or `AWS_PROFILE` for tools and SDKs. Check `~/.aws/config` for `fob-` profiles before assuming they exist; do not run `fob export aws-config --write` unless asked.

Tools set up for the AWS CLI keep working under `fob exec`: the credentials fob passes take precedence over an `AWS_PROFILE` that a tool sets itself, such as a kubeconfig's `exec.env`, so `fob exec <profile> -- kubectl --context <context> ...` works with the repository's kubeconfig as it is. Change the tool's setup (drop that `AWS_PROFILE`, or write a kubeconfig with `aws eks update-kubeconfig`) only when the command fails, for example with "The config profile (...) could not be found".

`fob exec` exits with the command's own status; 125 means fob failed before running it, 127 that the command was not found. It never waits for a sign-in or a prompt: when one is needed it fails at once with 125 and a `login_required` error. A command that hangs under `fob exec` is waiting on the network (a VPN or proxy that is off, an endpoint that admits only some addresses), whether in fob's own calls to the provider or in the command; it is not waiting for a sign-in.

fob writes its errors and warnings to stderr, so leave `fob`'s stderr alone: no `2>/dev/null` or `>/dev/null 2>&1` on a `fob` command, or the `fob-error` line that says what to do is lost. To quiet the command itself, redirect inside it (`fob exec <profile> -- sh -c '<command> 2>/dev/null'`).

## Never

- Print credentials: no `fob creds` (except `--format credential-process`, `fnox`, `k8s-exec` or `gcp-executable` inside the config of a tool that reads it), `fob env`, `fob use`, `fob console --print` or (over SSH, where copying goes through the terminal) `fob console --copy`, and no `env`, `printenv` or `echo $AWS_SECRET_ACCESS_KEY` inside `fob exec`. Under an agent, fob refuses the first ones; that refusal is not something to work around.
- Change the user's setup unprompted: `fob login --force`, `fob logout`, `fob revoke`, `fob rename`, `fob remove`, `fob add`, `fob shim`, `fob import ... --write`, `fob discover ... --write`, `fob export ... --write`, `fob cf add-template`, or edits to `~/.config/omnifob/config.toml` (including its `[agent]` section).

## When fob says no

When fob fails, the last line of its stderr is `fob-error: ` followed by JSON: a `code`, the `message`, and the values that go with the code. Act on the code, not the wording:

- `login_required` (`integration`, `run`, `two_step`, and with `two_step` true `start` and `wait`): the sign-in lapsed. Either ask the user to run `fob login <integration>`, or sign in yourself:
  - `two_step` true (Identity Center `aws-sso`, Azure, and GitHub with `sign_in = "oauth"`, the default, unless it uses an OAuth app of its own not registered yet): run `start` (`fob login <integration> --start --json`). It opens the approval page on the user's screen, prints the URL and code (as JSON on stdout with `--json`), and returns at once. Tell the user both, and the browser its `opened` line names, then run `wait` (`fob login <integration> --wait`) with a 15-minute timeout; it returns once they approve. If it is cut short, run `wait` again: the code stays good until it expires. Run `start` again only when the error says to.
  - Google Cloud, Cloudflare OAuth and `aws-login` (`two_step` false, signed in through a browser): run `fob login <integration>` with a 15-minute timeout and tell the user to approve the sign-in in the browser window that opens on their screen, naming the browser when fob's `opened` line does. Where fob cannot open a browser (over SSH, in a container) it prints a URL instead; pass it to the user. For Cloudflare that works only if their browser reaches this machine's port 8977 as its own localhost; otherwise ask the user to run `fob login <integration>` in a terminal of their own and paste the address there. Never ask for that address, or a code, in chat: it completes the sign-in.
  - Tokens, IAM users' keys and Cloudflare bootstrap tokens (`token`, `aws-iam`, `cloudflare` with `sign_in = "token"`, `github` with `sign_in = "token"`, where `--start` says so; and a `github` integration with `oauth_app = "own"` and no `client_id` yet, whose first sign-in registers the app in the user's terminal) and `command` helpers: fob cannot complete these under an agent. Ask the user to run `fob login <integration>` themselves.

  Either returns at once, without opening anything, while the sign-in still works.
- `profile_ambiguous` (`candidates`, `matches`, `query`): name the profile by one of the full ids in `candidates`. With a single candidate from "this directory's default", the user mapped the working directory to that profile; name it in full.
- `profile_not_found` (`query`): no profile matches; look in `fob list`. When the query came from `[directories]`, the user's entry is stale; tell them.
- `not_open_to_agents` (`profile`, or `integration` from `fob discover aws`, or `account` from `fob gh`): the user limited agents to some profiles. Use an allowed one, or ask the user to run the command.
- `mfa_required` (`profile`, `run`): ask the user to run the `run` command (`fob exec <profile> -- true`) in their terminal, then retry.
- `vault_locked` (`vault`): the user keeps secrets in an encrypted vault that has not been unlocked since boot. Ask them to run any `fob` command (`fob status`) in their terminal to enter the passphrase, then retry; never ask for the passphrase or set `OMNIFOB_VAULT_PASSPHRASE` yourself.
- `use_exec` (`run`, `profile`): the command would print credentials or change a shell you do not keep; run what you need as `fob exec <profile> -- <command>`, or, for a console URL, what `run` says (`fob console <profile>`, which opens the user's browser).
- `config_invalid` (`path`): the message names the key and why (`chained.prod: duration must be...`). Tell the user; do not edit the config yourself.
- `integration_not_found` (`integration`, `configured`): use one of the configured names.
- Several integrations at once (`fob sync`): `failures` has a row for each with its own `code` and values; act on each row. The `code` beside it is the one they share, or `other`.
- `busy` (`integration`): another command was renewing or changing the sign-in and took too long. Run the command again; no sign-in is needed.
- `other`: read the message. Some it may be:
  - "would both be the profile" or "two profiles of '...' would both be": two accounts or configured roles would share a profile id. Report it; the user renames one.
  - "could not check the token ... try again later" or "could not reach": the provider is down or unreachable, and the token may be fine; retry later. "the token was rejected" means the token itself is refused and the user must replace it.
- `fob login` printing a URL and a code instead of opening a browser: this session looks remote, in a container or (on Linux) without a display. Pass both to the user to approve on any device; with `--start`, then run `--wait`.
- AWS `AccessDenied` right after the user was given access: Identity Center takes a minute to propagate; retry once, then report.
- AWS `AccessDenied` for an action the task needs, under a profile that otherwise works: `fob list --account <that profile>` lists the account's other roles, least access first and unlabelled ones last, including roles chained from an Identity Center role (marked `via`, which permission-set listings never show). Use the next one up that allows the action, and ask first when it is admin or production and the user did not name it. When no listed role fits, `fob discover aws <integration> --via <permission set>` prints roles that permission set (or, for `aws-iam` and `aws-login` integrations, without `--via`, the identity) may assume and fob does not list yet (`--json` for a structured answer; a refused simulator gives `estimated` roles, and `--trust-only` lists unchecked ones); show them to the user, who decides whether to add them.
- `fob check` (exit status 3 when a sign-in must be redone with `fob login`, 1 on other failures; `--integration <name>` for one, `--json` for structured output) and `fob check <profile>` (what the credentials act as) diagnose without printing secrets. `fob status` shows all stored sign-ins and `fob status <integration>` shows one offline. In both formats, signed-out rows include why (`reason` in `--json`, a stable code: `never_signed_in`, `signed_out` when it was signed in before, `older_release`, or `session_expired` when the session expired or the provider ended it) and the `run` command (`fob login <integration>`) in both the table and `--json`, and a sign-in whose token "renews on next use if the portal session is still open" (`"needs_check": true` in `--json`) may have ended, so check before telling the user it works.
- "the omnifob skill in ... describes fob ...": this skill is out of date or ahead of fob. Tell the user to update the skill (for example from their omnifob checkout or `harsync bundle update`) or update fob; meanwhile prefer what `fob <command> --help` says over this file.
