# Other tools

`fob exec` covers most tools: they read credentials from the environment. This page covers the rest: tools that want a profile name, a credential helper, a file or a local endpoint.

- [Credentials as JSON or another tool's format](#credentials-for-other-tools)
- [AWS profiles in `~/.aws/config`](#aws-profiles-in-awsconfig)
- [fnox](#fnox)
- [SDKs that read no token from the environment](#sdks-that-read-no-token-from-the-environment)
- [Kubernetes](#kubernetes)
- [Google executable-sourced credentials](#google-executable-sourced-credentials)
- [Cargo](#cargo)

## Credentials for other tools

```sh
fob creds acme/prod/ReadOnly                              # JSON: profile, env, expires_at
fob creds acme/prod/ReadOnly --format credential-process  # for ~/.aws/config
fob creds cf/personal/workers --format fnox               # for a fnox command lease
```

AWS profiles export `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_CREDENTIAL_EXPIRATION` and `AWS_ACCOUNT_ID`, which the AWS SDKs use for account-based endpoints, plus `AWS_REGION` and `AWS_DEFAULT_REGION` when a Region is configured. The `credential-process` format carries the account as `AccountId`. These replace any you set yourself: an `AWS_ACCOUNT_ID` in your shell is overwritten by `fob exec` and `fob use`. With the account known, the SDKs send requests to account-based endpoints (DynamoDB, S3) on other hosts than the regional ones, which matters for firewall and VPC endpoint allowlists; `AWS_ACCOUNT_ID_ENDPOINT_MODE=disabled` turns that off.

## AWS profiles in `~/.aws/config`

For tools that want `--profile` or `AWS_PROFILE`, `fob export aws-config` prints one `[profile fob-<integration>-<account>-<role>]` per discovered role, each using `credential_process = fob creds ... --format credential-process`:

```sh
fob export aws-config --write
aws s3 ls --profile fob-acme-prod-ReadOnly
```

- `--write` keeps them in a marked block of `~/.aws/config` (backing up the previous file) and never touches anything outside it; the file is replaced in one step, keeping its permissions, and a symbolic link to it stays a link.
- Editors and GUI tools often run without your shell's `PATH`: `--absolute` writes the full path of the `fob` binary you ran instead, with symbolic links resolved, so run the export again after upgrading fob. On Linux and macOS a path with a space is written in double quotes; on Windows a path that needs quotes is refused, so put `fob` on `PATH` there instead.
- A config named with `--config` is written into each line too.
- An integration that is signed out and has no profiles left from an earlier sync would lose the ones in the block, so nothing is written until you run `fob login` or `fob remove` for it.
- A name that a section of your own already has stays yours, and that profile is left out with a warning, since the AWS CLI refuses a file with one section twice. `--prefix` gives the block other names.
- With no AWS profiles, nothing is written and an old block is removed, and a block whose end marker is gone is refused rather than guessed at.

## fnox

```toml
[leases.cloudflare]
type = "command"
create_command = "fob creds cf/personal/workers --format fnox"
```

## SDKs that read no token from the environment

`fob exec` also serves the credentials the way each cloud's SDKs look for them when no variable will do, from an endpoint on `127.0.0.1` that lives as long as the command and answers only requests carrying its random secret:

- **Azure**: an Azure profile's command gets a managed identity endpoint, as App Service runs one (`IDENTITY_ENDPOINT` and `IDENTITY_HEADER`). The Azure Identity libraries' `DefaultAzureCredential` and `ManagedIdentityCredential` then get tokens for any resource (Resource Manager, Key Vault, Storage, Graph) from your sign-in, without `~/.azure`. Variables that would make them pick another credential (`AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `MSI_ENDPOINT`, ...) are removed. The `az` CLI uses it only after `az login --identity`, which writes `~/.azure`, so it keeps its own sign-in.
- **Google Cloud**: a Google profile's command gets Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS`, a private file deleted afterwards) whose token URL is the endpoint, so the client libraries get the profile's token and come back for a new one when it nears its end. The file holds the endpoint's secret, not a Google token. `--token-file` gives gcloud its token in a private file (`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`) that fob rewrites before the token expires, so a long-running script's gcloud calls keep working.
- **AWS**: with `--server`, the command gets a container credentials endpoint (`AWS_CONTAINER_CREDENTIALS_FULL_URI` and `AWS_CONTAINER_AUTHORIZATION_TOKEN`) instead of the key variables, and the SDKs and the AWS CLI fetch renewed credentials from it, so a dev server or an IDE started with `fob exec --server` outlives a one-hour session. A `[default]` profile in `~/.aws/config` or `~/.aws/credentials` wins over the endpoint, since every SDK reads the shared files before the container provider; the endpoint's credentials apply when the default profile has none.

The endpoints and the token file start with the credentials the command was given and share every renewal. The terms are those of the start: `--ttl`, `--scope-policy` and what `[agent]` allows apply to each renewal, and an edited policy file takes effect with the next `fob exec`. `--server` refuses long-lived access keys, as from a `command` helper that returns no session token, since the endpoint's format has no room for them; a helper's credentials without an expiry are asked for again about every hour.

`--no-server` turns the Azure and Google endpoints off. The endpoints never prompt: a request that would need an MFA code, because a role's session ended during the run, is answered with an error that says to run `fob exec <profile> -- true` in a terminal.

A provider that cannot be reached, is out of order or throttles is answered with HTTP 503, after which the SDKs may ask again; the sign-in is kept. A sign-in that ended, or anything else a person has to do first, gets a 403 (AWS) or a 400 with `invalid_grant` (Azure and Google), with the command to run in the message.

```sh
fob exec work/prod/user -- python deploy.py              # DefaultAzureCredential works
fob exec google/proj-a/user -- go run ./cmd/importer     # ADC works
fob exec acme/dev/Admin --server -- code .               # renewed for the IDE's lifetime
```

## Kubernetes

`fob creds --format k8s-exec` writes the `ExecCredential` a kubectl exec plugin returns: for an AWS profile an EKS token (`--cluster <name>`, made as `aws eks get-token` makes it, in the profile's Region or `--region`), for a Google profile its access token (GKE), and for an Azure profile an Entra ID token for AKS's server application, as `kubelogin` asks for it. It answers in the `apiVersion` kubectl asks for.

```yaml
users:
  - name: eks-dev
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: fob
        args: [creds, acme/dev/Admin, --format, k8s-exec, --cluster, dev]
        interactiveMode: Never
```

## Google executable-sourced credentials

Google's executable-sourced credentials take a third-party token and exchange it at Google's STS through a workload identity pool; they cannot take an access token. `fob creds <google profile> --format gcp-executable` prints the executable response with your account's Google ID token, and `fob export gcp-adc <profile> --audience <provider>` writes an ADC file that runs it, for a workload identity pool provider that trusts `https://accounts.google.com` (with the OAuth client's ID as an allowed audience); a service account profile adds impersonation of that account. The file holds no token, and the libraries run fob only with `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1`. Without such a pool, `fob exec` is the way to give the libraries your token.

## Cargo

`fob add crates-io --login` stores a crates.io API token in the keychain, so `fob exec crates-io -- cargo publish` exports `CARGO_REGISTRY_TOKEN` without leaving a token in `~/.cargo/credentials.toml`.

To let `cargo publish`, `cargo yank` and `cargo owner` ask fob directly without `fob exec`, configure fob as a Cargo credential provider in `~/.cargo/config.toml` (Cargo invokes `fob --cargo-plugin` using its JSON credential provider protocol v1):

```toml
[registry]
global-credential-providers = ["fob", "cargo:token"]
```

- Later entries in `global-credential-providers` have higher precedence, so `cargo:token` still checks `CARGO_REGISTRY_TOKEN` first (keeping `fob exec <other> -- cargo publish` working) and falls back to `fob` when no token is in the environment or credentials file.
- With no profile argument, `fob` serves crates.io's index URLs when a single integration exports `CARGO_REGISTRY_TOKEN`, and returns `url-not-supported` for other registries so private registries keep using their own provider (such as an AWS CodeArtifact helper).
- When several crates.io integrations are configured, the one `fob exec` or `fob use` named is used; otherwise, or for an alternative registry backed by a `token` or `command` integration in fob, name the profile explicitly (and optionally `--config <path>`):

  ```toml
  [registries.my-registry]
  index = "sparse+https://registry.example.com/index/"
  credential-provider = ["fob", "my-registry/default/token"]
  ```

- A registry gets only the token exported for it: `CARGO_REGISTRY_TOKEN` for crates.io, and `CARGO_REGISTRIES_<NAME>_TOKEN` for another, the variable Cargo itself reads (`CARGO_REGISTRIES_MY_REGISTRY_TOKEN` above; a `token` integration sets it under `secrets`, a `command` one in its output). Cargo asks a provider in `global-credential-providers` for every registry, so a profile with a token for another one answers `url-not-supported` and Cargo goes on to its next provider; a profile with no registry token at all is an error. A registry given with `--index` has no name, and gets none.
- `cargo login` and `cargo logout` return `operation-not-supported`: tokens come only from `fob login`. Under a coding agent, `[agent]` profile rules and `[audit]` logging apply, and explicit profile arguments must be full profile ids.
- Each request gets exactly one answer. A request longer than 1 MiB or not in UTF-8 gets an error that does not quote it, and the next one is read as Cargo sent it.
