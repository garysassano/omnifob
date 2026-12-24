# Coding agents

fob is built to be used by coding agents as much as by people. Agents run each command in a new shell with no one at the terminal, and whatever a command prints lands in the agent's context and its saved transcripts. fob notices when an agent runs it and changes what it does, so an agent can get the credentials it needs without ever seeing them.

## Setup

1. Install the [omnifob skill](../../skills/omnifob/SKILL.md), which teaches agents what follows: `npx skills add garysassano/omnifob`, or your agent's own skill tooling.
2. Optionally, limit what agents may use, shorten what they get, and log it:

   ```toml
   [agent]
   profiles = ["acme/dev/*", "*/*/ReadOnly"]   # only these; `*` matches within one segment
   exclude_profiles = ["*/*/admin-root"]       # never these, even when `profiles` allows them
   max_ttl = "15m"                             # at most this long (not cached)
   auto_revoke = true                          # `fob exec` on a Cloudflare profile acts as `--revoke`

   # Optional AWS scope-down policies (first match wins; put profiles = ["*/*/*"] last for a default):
   # [[agent.aws_policies]]
   # profiles = ["acme/prod/*"]
   # policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":["iam:*","organizations:*"],"Resource":"*"}]}'
   #
   # [[agent.aws_policies]]
   # profiles = ["*/*/*"]
   # policy_file = "~/.config/omnifob/agent-readonly.json"

   [audit]
   enabled = true                              # one JSON line per handout, launch and revocation
   ```

   A pattern has the three segments of a profile id, with the account as `fob list` writes it. The config does not load with one that could match no profile, such as `"acme/dev"` or `"acme/Dev/*"`, since that rule would protect nothing. The last segment is case-sensitive, and only `fob list` can tell whether it names a real role: it marks what your rules keep from agents. `policy_file` is an absolute path or one under `~/`. `fob config check` also reports a rule for an integration that is not configured.

3. Let the agent run `fob exec <profile id> -- <command>` per command, rather than starting the agent itself inside `fob exec`, which would put the credentials in the environment of every command it runs.

The skill names the fob release it describes (`metadata.fob-version`). `fob status` and, under an agent, `fob list` report the path of any copy that describes a different release. Update an older copy through the tool that installed it or the checkout it links to. If the skill is newer, upgrade fob.

## What changes under an agent

GitHub credentials with SSH authentication, SSH signing or GPG key write or admin scopes are refused, even after removing those scopes from `extra_scopes`. Replace the credential in a trusted terminal. Tokens without reported scopes are refused too, except for an explicitly configured fine-grained personal access token. Review its account permissions on GitHub and leave key management disabled. GitHub does not report those permissions in its scope header.

fob recognises agents by the variables they set: `AI_AGENT`, which several agents set, and `CLAUDECODE`, `CODEX_SANDBOX`, `CODEX_THREAD_ID`, `GEMINI_CLI`, `CURSOR_AGENT`, `COPILOT_AGENT_SESSION_ID`, `COPILOT_CLI`, `OPENCODE`, `CRUSH`, `QWEN_CODE`, `CLINE_ACTIVE`, `GOOSE_TERMINAL`, `PI_CODING_AGENT`, `ANTIGRAVITY_AGENT`. Set `OMNIFOB_AGENT=1` for another agent, such as Aider or Windsurf, which set none, or `OMNIFOB_AGENT=0` to turn this off. Under an agent, fob:

- **Does not print credentials**: `fob creds` (JSON), `fob env` and `fob console --print` refuse and point to `fob exec`. `--format credential-process`, `fnox`, `k8s-exec` and `gcp-executable` still work, because the AWS SDKs, fnox, kubectl and Google's libraries run them inside the agent's commands and read the output themselves.
- **Never prompts, and takes a profile only by its full id**, so a command does what it says and permission rules can match it. `fob list` shows the ids, marking those `[agent] profiles` keeps from agents with `(not open to agents)`, or `"open_to_agents": false` with `--json`.
- **Hands out only the profiles `[agent] profiles` allows**, when it is set, **and none that `[agent] exclude_profiles` names.** When a profile kept from agents is a chained role whose source profile is open to them with no scope-down policy, `fob list` warns: an agent with the source's credentials can assume the kept role itself ([below](#shorter-credentials)).
- **Optionally marks what agents get on the provider's side (`mark = true`, off by default)**: when opted in, AWS roles whose config names no `session_name` get the session name `omnifob-agent` (instead of `omnifob`), shortened AWS sessions are described as `fob exec (agent)`, minted Cloudflare tokens are named `omnifob-agent <template>`, and under GitHub Copilot's agent, Entra ID tokens carry its session (`COPILOT_AGENT_SESSION_ID`). By default (`mark = false`), fob discloses no more to cloud audit trails than the AWS CLI does. A marked agent never gets credentials cached for a person where the provider would show the mark, nor the other way round.
- **Optionally shortens and revokes what agents get**, with `max_ttl` and `auto_revoke` (below).
- **Fails with a code** agents can act on (below).

This guards against accidents, not against the agent, which runs as you; the harness's sandbox and permission rules are the boundary.

## Getting credentials

An agent gets credentials with `fob exec acme/dev/ReadOnly -- aws s3 ls`, or through AWS profiles from [`fob export aws-config`](other-tools.md#aws-profiles-in-awsconfig), which work without fob in the command.

When a sign-in lapses, the agent can ask you to run `fob login <integration>`, or run it itself: the browser opens on your screen for you to approve. Agents see a command's output only when it ends, so for Identity Center, Azure and GitHub (with an OAuth app) they run `fob login <integration> --start`, which opens the approval page, puts the code on your clipboard (as an interactive `fob login` does), prints the URL and code and returns, pass the code on to you, and then run `fob login <integration> --wait`. With `--json`, `--start` also prints the link, the code, its expiry and the command to finish as JSON on stdout. A sign-in started and never finished is forgotten when `--start` keeps a sign-in that still works, so `--wait` never waits on an old code.

A `--wait` that is stopped, or fails because the provider gave no usable answer, can be run again for the same code until it expires; while the provider is out of reach it goes on asking by itself. A new `--start` replaces the one before it, whatever becomes of a `--wait` still running for the old code. Once the person declined, the code expired or an approved sign-in could not be stored, only a new `--start` helps, and the error says so.

## Shorter credentials

`max_ttl` applies to Cloudflare tokens, chained, cross-partition, IAM users' and console sign-ins' roles, IAM user sessions and Google service accounts, except where each new session asks for an MFA code (IAM user sessions with `mfa_serial`, `no_session` roles of such a user, and chained and console sign-ins' roles with `mfa_serial`), whose cached credentials agents get as they are. It also caps what `fob exec`'s endpoints and `--token-file` serve. A `command` integration's credentials are handed out as its program returns them, since fob cannot ask the program for a shorter lifetime; set the program's own lifetime instead.

AWS sessions whose length the provider sets (Identity Center roles, console sign-ins) are shortened instead with STS `GetScopedCredentials`, a copy of the session that ends sooner and keeps its identity, logged in CloudTrail as `fob exec` (or `fob exec (agent)` with `mark = true`, plus `sha256:<16hex>` of the canonicalized policy when a scope-down policy is applied); the role needs `sts:GetScopedCredentials`, and fob fails rather than hand out the full session when it is refused. `[[agent.aws_policies]]` (first match wins, with `policy` inline or `policy_file` from disk; use `profiles = ["*/*/*"]` on a final entry as a catch-all default) attaches an IAM scope-down policy (up to 2,048 bytes in canonical form, rejecting duplicate keys and characters outside `U+0020..=U+00FF` plus tab/LF/CR) to the same `GetScopedCredentials` call, covering both environment variables and `fob exec --server`. People (and agents wanting an extra narrowing layer) can also pass `fob exec --scope-policy <path>`, which layers on top of any `[agent]` policy. Google accounts' and Azure tokens keep the provider's lifetime.

What AWS documents about scoped credentials, and so about `max_ttl` and scope-down policies on these sessions:

- **The permission is never implied.** `sts:GetScopedCredentials` must be allowed by the role's policies (`AdministratorAccess` allows it; a custom permission set may not), and an SCP may deny it above a lifetime with the `sts:DurationSeconds` condition key, so a `max_ttl` above an organisation's cap fails too. Try it once with `fob exec --scope-policy <file allowing everything> <profile> -- aws sts get-caller-identity` before relying on it.
- **A scope-down does not follow into another role.** Scoped credentials that may call `sts:AssumeRole` can assume a role whose session has none of the scope-down, so an agent given a profile can still reach the roles that profile may assume, including ones `[agent] profiles` or `exclude_profiles` keeps from it (`fob list` warns when it finds one). Deny `sts:AssumeRole*` in the policy for such profiles, as AWS's own deny-list example does:

  ```toml
  [[agent.aws_policies]]
  profiles = ["acme/*/PowerUserAccess"]
  policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"sts:AssumeRole*","Resource":"*"}]}'
  ```
- **Some services refuse scoped credentials:** Amazon MemoryDB, AWS Quick, Amazon CloudSearch, Neptune before engine 1.2.0.0 and older OpenSearch Service software releases. Agents' calls to them fail while `max_ttl` or a policy applies.
- **Cached KMS data keys:** services that cache data keys without the session's context may still decrypt data the session read recently, even when the policy removes the KMS permissions.
- **Layers:** a session takes at most three scope-down policies, fewer when the session token grows too large (`PackedPolicyTooLarge`). fob adds at most two (the `[agent]` policy and `--scope-policy`); a `command` integration whose program already returns scoped credentials leaves less room.
- **Revoking:** scoped credentials share their session's issue time, so revoking the role's active sessions revokes them too, and they cannot be revoked on their own; `fob revoke` only forgets them.

## Error codes

When fob fails under an agent, the last line of stderr is `fob-error: ` and JSON with a `code`, the `message` and the values the code needs, so the agent acts on the code rather than the wording; people see only the message, and `OMNIFOB_ERROR_FORMAT=json` adds the line for scripts:

```text
fob: getting credentials for acme/dev/ReadOnly: not signed in to 'acme'; run `fob login acme`
fob-error: {"code":"login_required","integration":"acme","message":"getting credentials for acme/dev/ReadOnly: not signed in to 'acme'; run `fob login acme`","run":"fob login acme","start":"fob login acme --start --json","two_step":true,"wait":"fob login acme --wait"}
```

| Code                    | Values                                            | Meaning                                                                                                                             |
| ----------------------- | ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `login_required`        | `integration`, `run`, `two_step`, `start`, `wait` | The integration needs `fob login`; with `two_step` true, an agent can run `start` and then `wait` (`fob login --start` / `--wait`). |
| `profile_ambiguous`     | `candidates`, `matches`, `query`                  | Several profiles match, or under an agent the words were not a full id.                                                             |
| `profile_not_found`     | `query`                                           | No profile matches.                                                                                                                 |
| `not_open_to_agents`    | `profile`, `integration`, `account`               | `[agent] profiles` keeps the profile (or every role `fob discover aws` would search, or a GitHub account outside fob) from agents.  |
| `mfa_required`          | `profile`, `run`                                  | A code from the MFA device is needed; `run` in a terminal asks for it.                                                              |
| `vault_locked`          | `vault`                                           | The encrypted vault has not been unlocked since boot.                                                                               |
| `use_exec`              | `run`, `profile`                                  | The command would print credentials or change the shell; run what `run` says (`fob exec`, or `fob console` without `--print`).      |
| `config_invalid`        | `path`                                            | The config file does not load, cannot be read, or the file `--config` names does not exist or has a path that is not Unicode.       |
| `integration_not_found` | `integration`, `configured`                       | No integration of that name.                                                                                                        |
| `busy`                  | `integration`                                     | Another command has been renewing or changing the sign-in for too long. Nothing is wrong with it: try again.                        |
| `other`                 |                                                   | Anything else; the message says what.                                                                                               |

`fob check --json` (`{ "results": [...], "warnings": [...] }`) names what each result checked (`profile` or `integration`; a failed profile check also names the `integration` it uses) and gives a failed check's `code` too, and `--json` outputs on `status`, `list`, `sync`, `check` and `discover aws` include a `warnings` array (`message`, plus `integration` and `run` where one applies). On stderr, warnings print as `fob: warning: <message>` unless `OMNIFOB_LOG` is set for debugging. Outside `fob exec` (which keeps exit status `125` per `env`'s convention), commands exit with status `3` when sign-in is required (`login_required`) and `1` on other failures, so scripts can detect expired sign-ins without parsing stderr. Codes keep their meaning across releases; new ones may be added.

`fob sync --json` prints one object whether all, some or none of the integrations synced:

```json
{
  "integrations": [{ "name": "acme", "profiles": 12 }],
  "dropped": [],
  "failures": [
    {
      "integration": "cf",
      "stage": "discover",
      "code": "login_required",
      "message": "not signed in to 'cf'; run `fob login cf`",
      "run": "fob login cf"
    }
  ],
  "warnings": []
}
```

- `integrations` has those whose profiles were saved, also when nothing about them changed. `dropped` names those a full sync removed because the config no longer has them.
- `failures` has a row per integration that was not updated, with its code and values. Its `stage` is `discover` when the provider did not answer with its profiles, and `save` when they were found but not saved. The profiles of an earlier sync stay in use.
- `unsaved` is there only when writing the profiles failed, with the `code` and `message`: also when nothing was found that could be a row in `failures`, only integrations to drop.
- The exit status is `0` when every integration synced, `3` when all that failed need a sign-in, and `1` otherwise, as for `fob check`.
- When several fail, the `fob-error` line has their common code, or `other` when they differ, the values they share, and the same rows as `failures`.
- When the command cannot start (a config that does not load, an unknown integration), it prints no object, only the error.

## Audit log

```toml
[audit]
enabled = true
```

appends one JSON line to `~/.local/state/omnifob/audit.jsonl` for each event in a credential's handout, to people and agents alike: the time, the event, command, profile, integration, the agent's marker variable when an agent ran it, how it was handed over (`env`, `credential-process`, `aws-container`, `azure-identity`, `gcp-adc`, `k8s-exec`, `console`, ...), when it expires and a minted Cloudflare token's ID. Never a secret, a URL, a policy or the command's arguments.

| `event`         | Written                                                                                                                                                                                                                                                                                                                                                    |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `handed`        | As the credentials reach whoever asked, once what is handed over is ready: just before `fob creds` or `fob env` prints them or Cargo gets its answer, and once git has its answer, the clipboard took them or the browser opened. Output that could not be made records nothing, and `expires_at` is that of what was handed over, such as an EKS token's. |
| `launch`        | Just before the command of `fob exec` or `fob gh` starts with them, once everything before has worked. On Unix fob becomes a command without endpoints, so nothing follows when it starts; its exit is not recorded.                                                                                                                                       |
| `launch-failed` | After a `launch` whose command did not start: not found, or not permitted.                                                                                                                                                                                                                                                                                 |
| `revoked`       | After a command that had a token for it alone (`fob exec --revoke`, or `auto_revoke`), once the token is gone.                                                                                                                                                                                                                                             |
| `revoke-failed` | Instead of `revoked` when the token could not be deleted; it stays tracked, and `fob revoke` tries again.                                                                                                                                                                                                                                                  |

- A command's endpoints renew credentials as it runs; renewals are not recorded, and `expires_at` is that of the first.
- A failure to write the log is reported and does not stop the command. Without `enabled`, nothing is written.
- The file is private and only grows, by a few hundred bytes per entry; fob neither rotates nor trims it, so move or delete it as you like (a command running meanwhile starts a new one). Anyone who can read it learns which profiles were used, when, by which agent and with which tools, not what was done with them.
