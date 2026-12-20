# omnifob

omnifob is a CLI for managing cloud credentials. Sign in once, then switch accounts and roles without editing environment variables.

```sh
fob exec dev read -- aws s3 ls
fob exec cf workers -- wrangler deploy
fob console dev read
```

`fob` discovers AWS accounts and roles, Google Cloud projects, Azure subscriptions and Cloudflare accounts. It also manages multiple GitHub accounts and [API tokens for other services](docs/guides/configuration.md#token-only-providers-token).

`fob exec` passes credentials to the command without printing them or changing your shell. It uses short-lived credentials where supported and stores long-lived secrets in the [OS keychain by default](docs/guides/secrets.md).

## Install

Choose one method or [download a binary](https://github.com/garysassano/omnifob/releases) for Linux, macOS or Windows. [Verify a download](docs/README.md#release-binaries).

```sh
mise use -g github:garysassano/omnifob
cargo binstall omnifob
cargo install --locked omnifob   # build from source
```

## Quick start

Run `fob add` to choose a provider and follow the sign-in prompts. Each sign-in is an **integration**. The accounts and roles you can use appear as **profiles**.

```sh
fob add --login
fob list
```

Already have AWS profiles in `~/.aws/config`? Run `fob import aws --write` and then `fob login` instead. See [Migrating from other tools](docs/guides/migrating.md) for other setups.

Pick a profile from `fob list`. For example, if `fob list` shows `acme/dev/ReadOnly`, check which identity the AWS CLI will use.

```sh
fob exec acme/dev/ReadOnly -- aws sts get-caller-identity
```

In a terminal, you can shorten the profile to `dev read` if those words identify it uniquely. To use the same profile across commands, [enable shell integration](docs/guides/usage.md#in-the-current-shell) and run `fob use dev read`. Run `fob unuse` when you’re done.

<details>
<summary>Prefer to write the config by hand?</summary>

Put the entries you need in `~/.config/omnifob/config.toml`, then run `fob login`. Choose your own integration names and replace the example values.

```toml
[integrations.acme]
type = "aws-sso"
start_url = "https://acme.awsapps.com/start"
sso_region = "eu-central-1"

[integrations.google]
type = "gcp"

[integrations.work]
type = "azure"

[integrations.cf]
type = "cloudflare"
sign_in = "token"

[integrations.me]
type = "github"
username = "octocat"

[integrations.hetzner]
type = "token"
preset = "hetzner"
```

See [Configuration](docs/guides/configuration.md) for other AWS sign-in methods, token presets and custom commands.

</details>

## Coding agents

When `fob` detects a coding agent, it requires full profile IDs and returns structured errors instead of prompting. You can limit which profiles agents may use and how long their sessions last.

The [agent setup guide](docs/guides/agents.md) covers the [omnifob skill](skills/omnifob/SKILL.md), access rules and audit logs.

## Documentation

[Using fob](docs/guides/usage.md) · [Configuration](docs/guides/configuration.md) · [Supported providers and testing status](docs/providers/README.md) · [SDKs and other tools](docs/guides/other-tools.md) · [All guides](docs/README.md)
