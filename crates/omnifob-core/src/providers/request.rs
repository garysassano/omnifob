//! What each profile asks its provider for, as the config, the profile and
//! the context have it now: the part of them that decides which credentials
//! come back. Cached credentials are used only for the request they answered
//! ([`crate::cache`]).
//!
//! The config's types are taken apart field by field, so a new key does not
//! compile until it is decided here whether it changes the credentials.
//! Labels, consoles, browsers and time limits do not.

use anyhow::{Context, anyhow, bail};
use jiff::SignedDuration;
use serde::Serialize;

use crate::cache::Request;
use crate::config::{
    AwsIamConfig, AwsLoginConfig, AwsSsoConfig, AzureConfig, ChainedRole, CloudflareConfig,
    CloudflareTemplate, CloudflareTokenType, CommandConfig, CommandFormat, CrossPartitionRole,
    GcpConfig, GcpServiceAccount, IamRole, LoginRole,
};
use crate::providers::{aws, cloudflare};
use crate::{Integration, Profile, Target};

/// Whole seconds and nanoseconds.
type Length = (i64, i32);

fn length(d: SignedDuration) -> Length {
    (d.as_secs(), d.subsec_nanos())
}

#[derive(Serialize)]
enum Inputs<'a> {
    AwsSso {
        start_url: &'a str,
        sso_region: &'a str,
        role: SsoRole<'a>,
    },
    AwsIamSession {
        sts_region: &'a str,
        region: Option<&'a str>,
        mfa_serial: Option<&'a str>,
        duration: Option<Length>,
    },
    AwsIamRole {
        sts_region: &'a str,
        no_session: bool,
        role: Assumed<'a>,
    },
    AwsLogin {
        login_region: &'a str,
        region: Option<&'a str>,
    },
    AwsLoginRole {
        login_region: &'a str,
        role: Assumed<'a>,
    },
    Command {
        command: &'a [String],
        credential_process: bool,
        ttl: Option<Length>,
        region: Option<&'a str>,
    },
    Gcp {
        client_id: Option<&'a str>,
        project_id: &'a str,
        quota_project: Option<&'a str>,
    },
    GcpServiceAccount {
        client_id: Option<&'a str>,
        email: &'a str,
        project: Option<&'a str>,
        quota_project: Option<&'a str>,
        lifetime: Option<Length>,
        delegates: &'a [String],
        scopes: Option<&'a [String]>,
    },
    Azure {
        login_host: &'a str,
        tenant: Option<&'a str>,
        tenant_id: &'a str,
        subscription_id: &'a str,
        agent_session: Option<String>,
    },
    Cloudflare {
        oauth: bool,
        client_id: Option<&'a str>,
        user_token: bool,
        account_id: &'a str,
        template: &'a str,
        permissions: &'a [String],
        optional: &'a [String],
        ttl: Length,
        r2_buckets: &'a [String],
        s3: bool,
        ips: &'a [String],
        zones: &'a [String],
        marked: bool,
    },
}

#[derive(Serialize)]
enum SsoRole<'a> {
    PermissionSet {
        account_id: &'a str,
        role_name: &'a str,
        region: Option<&'a str>,
    },
    Chained {
        via_account_id: &'a str,
        via_role: &'a str,
        role: Assumed<'a>,
    },
    CrossPartition {
        via_account_id: &'a str,
        via_role: &'a str,
        role_arn: &'a str,
        audience: &'a str,
        region: &'a str,
        source_region: &'a str,
        signing_algorithm: &'a str,
        session_name: &'a str,
        duration: Length,
    },
}

/// A role from STS `AssumeRole`.
#[derive(Serialize)]
struct Assumed<'a> {
    role_arn: &'a str,
    /// As sent, so an agent that is marked and a person get their own.
    session_name: &'a str,
    source_identity: Option<&'a str>,
    external_id: Option<&'a str>,
    mfa_serial: Option<&'a str>,
    duration: Option<Length>,
    region: Option<&'a str>,
}

/// The request of a permission set's role, which `fob discover` also caches.
pub(crate) fn sso_role(
    name: &str,
    config: &AwsSsoConfig,
    account_id: &str,
    role_name: &str,
) -> anyhow::Result<Request> {
    let role = SsoRole::PermissionSet {
        account_id,
        role_name,
        region: config.region.as_deref(),
    };
    sso(name, config, role)
}

fn sso(name: &str, config: &AwsSsoConfig, role: SsoRole<'_>) -> anyhow::Result<Request> {
    Request::new(
        name,
        &Inputs::AwsSso {
            start_url: &config.start_url,
            sso_region: &config.sso_region,
            role,
        },
    )
}

/// The request of an IAM user's session, which is also what its roles are
/// assumed with.
pub(crate) fn iam_session(name: &str, config: &AwsIamConfig) -> anyhow::Result<Request> {
    let AwsIamConfig {
        account: _,
        region,
        session_name: _,
        mfa_serial,
        session_duration,
        roles: _,
        browser: _,
    } = config;
    Request::new(
        name,
        &Inputs::AwsIamSession {
            sts_region: aws::iam::sts_region(config),
            region: region.as_deref(),
            mfa_serial: mfa_serial.as_deref(),
            duration: session_duration.map(length),
        },
    )
}

/// What `profile` asks for, or why the config no longer has it.
pub(crate) fn resolve(integration: &Integration, profile: &Profile) -> anyhow::Result<Request> {
    let name = profile.integration.as_str();
    match (integration, &profile.target) {
        (
            Integration::AwsSso(c),
            Target::Aws {
                account_id,
                role_name,
                account_name: _,
            },
        ) => sso_role(name, c, account_id, role_name),
        (Integration::AwsSso(c), Target::AwsChained { label, account_id }) => {
            let role = c.chained_role(label, account_id).with_context(|| {
                format!("no chained role '{label}' in integration '{name}'; run `fob sync`")
            })?;
            chained(name, c, &role)
        }
        (Integration::AwsSso(c), Target::AwsCrossPartition { label, account_id }) => {
            let role = c.cross_partition.get(label).with_context(|| {
                format!("no cross-partition role '{label}' in integration '{name}'; run `fob sync`")
            })?;
            same_account(profile, role.account_id(), account_id)?;
            cross_partition(name, c, role)
        }
        (Integration::AwsIam(c), Target::AwsIamSession { account_id: _ }) => iam_session(name, c),
        (Integration::AwsIam(c), Target::AwsIamRole { label, account_id }) => {
            let role = c.roles.get(label).with_context(|| {
                format!("no role '{label}' in integration '{name}'; run `fob sync`")
            })?;
            same_account(profile, role.account_id(), account_id)?;
            iam_role(name, c, role)
        }
        (Integration::AwsLogin(c), Target::AwsLogin { account_id: _ }) => Request::new(
            name,
            &Inputs::AwsLogin {
                login_region: &c.login_region,
                region: c.region.as_deref(),
            },
        ),
        (Integration::AwsLogin(c), Target::AwsLoginRole { label, account_id }) => {
            let role = c.roles.get(label).with_context(|| {
                format!("no role '{label}' in integration '{name}'; run `fob sync`")
            })?;
            same_account(profile, role.account_id(), account_id)?;
            login_role(name, c, role)
        }
        (Integration::Command(c), Target::Command { aws }) => command(profile, c, *aws),
        (
            Integration::Gcp(c),
            Target::Gcp {
                project_id,
                project_name: _,
            },
        ) => Request::new(
            name,
            &Inputs::Gcp {
                client_id: c.client_id.as_deref(),
                project_id,
                quota_project: c.quota_project.as_deref(),
            },
        ),
        (
            Integration::Gcp(c),
            Target::GcpServiceAccount {
                label,
                project_id: _,
            },
        ) => {
            let account = c.service_accounts.get(label).with_context(|| {
                format!("no service account '{label}' in integration '{name}'; run `fob sync`")
            })?;
            service_account(name, c, account)
        }
        (
            Integration::Azure(c),
            Target::Azure {
                subscription_id,
                subscription_name: _,
                tenant_id,
            },
        ) => azure(name, c, subscription_id, tenant_id),
        (
            Integration::Cloudflare(c),
            Target::Cloudflare {
                account_id,
                account_name: _,
                template,
            },
        ) => {
            if let Some(configured) = &c.account_id {
                same_account(profile, configured, account_id)?;
            }
            cloudflare(name, c, account_id, template)
        }
        _ => Err(anyhow!(
            "profile '{}' does not match integration type '{}'; run `fob sync`",
            profile.id,
            integration.kind()
        )),
    }
}

/// Fails when the profile was synced for another account than its role is
/// configured in now: its credentials would be labelled with the old one.
fn same_account(profile: &Profile, configured: &str, synced: &str) -> anyhow::Result<()> {
    if !configured.eq_ignore_ascii_case(synced) {
        bail!(
            "the config now has {} in another account than when it was synced; run `fob sync`",
            profile.id
        );
    }
    Ok(())
}

fn chained(name: &str, config: &AwsSsoConfig, role: &ChainedRole) -> anyhow::Result<Request> {
    let ChainedRole {
        via_account_id,
        via_role,
        role_arn,
        session_name,
        source_identity,
        external_id,
        region,
        mfa_serial,
        duration,
    } = role;
    let role = SsoRole::Chained {
        via_account_id,
        via_role,
        role: Assumed {
            role_arn,
            session_name: effective_name(session_name, &config.session_name),
            source_identity: source_identity.as_deref(),
            external_id: external_id.as_deref(),
            mfa_serial: mfa_serial.as_deref(),
            duration: duration.map(length),
            region: region.as_deref().or(config.region.as_deref()),
        },
    };
    sso(name, config, role)
}

fn cross_partition(
    name: &str,
    config: &AwsSsoConfig,
    role: &CrossPartitionRole,
) -> anyhow::Result<Request> {
    let CrossPartitionRole {
        via_account_id,
        via_role,
        role_arn,
        audience,
        region,
        source_region: _,
        signing_algorithm,
        session_name: _,
        duration: _,
    } = role;
    let role = SsoRole::CrossPartition {
        via_account_id,
        via_role,
        role_arn,
        audience,
        region,
        source_region: role.source_region(config),
        signing_algorithm: signing_algorithm.as_str(),
        session_name: role.session_name(config),
        duration: length(role.duration_or_default()),
    };
    sso(name, config, role)
}

fn iam_role(name: &str, config: &AwsIamConfig, role: &IamRole) -> anyhow::Result<Request> {
    let IamRole {
        role_arn,
        session_name,
        source_identity,
        external_id,
        region,
        duration,
        console_duration: _,
        no_session,
    } = role;
    Request::new(
        name,
        &Inputs::AwsIamRole {
            sts_region: aws::iam::sts_region(config),
            no_session: *no_session,
            role: Assumed {
                role_arn,
                session_name: effective_name(session_name, &config.session_name),
                source_identity: source_identity.as_deref(),
                external_id: external_id.as_deref(),
                // Through the session, or with `no_session` the role itself.
                mfa_serial: config.mfa_serial.as_deref(),
                duration: duration.map(length),
                region: region.as_deref().or(config.region.as_deref()),
            },
        },
    )
}

fn login_role(name: &str, config: &AwsLoginConfig, role: &LoginRole) -> anyhow::Result<Request> {
    let LoginRole {
        role_arn,
        session_name,
        source_identity,
        external_id,
        region,
        mfa_serial,
        duration,
    } = role;
    Request::new(
        name,
        &Inputs::AwsLoginRole {
            login_region: &config.login_region,
            role: Assumed {
                role_arn,
                session_name: effective_name(session_name, &config.session_name),
                source_identity: source_identity.as_deref(),
                external_id: external_id.as_deref(),
                mfa_serial: mfa_serial.as_deref(),
                duration: duration.map(length),
                region: region.as_deref().or(config.region.as_deref()),
            },
        },
    )
}

fn effective_name<'a>(role: &'a Option<String>, integration: &'a Option<String>) -> &'a str {
    role.as_deref()
        .or(integration.as_deref())
        .unwrap_or(aws::default_session_name())
}

/// What the program reads besides its arguments (its files, the environment,
/// which file `PATH` finds) is unknown here; `--no-cache` is for when that
/// changed.
fn command(profile: &Profile, config: &CommandConfig, aws: bool) -> anyhow::Result<Request> {
    let CommandConfig {
        command,
        format,
        account: _,
        name: _,
        timeout: _,
        ttl,
        region,
        console: _,
        browser: _,
    } = config;
    let credential_process = *format == CommandFormat::CredentialProcess;
    if credential_process != aws {
        bail!(
            "the config has another `format` for '{}' than when it was synced; run `fob sync`",
            profile.integration
        );
    }
    Request::new(
        &profile.integration,
        &Inputs::Command {
            command,
            credential_process,
            ttl: ttl.map(length),
            region: region.as_deref(),
        },
    )
}

fn service_account(
    name: &str,
    config: &GcpConfig,
    account: &GcpServiceAccount,
) -> anyhow::Result<Request> {
    let GcpServiceAccount {
        email,
        project: _,
        quota_project,
        lifetime,
        delegates,
        scopes,
    } = account;
    Request::new(
        name,
        &Inputs::GcpServiceAccount {
            client_id: config.client_id.as_deref(),
            email,
            project: account.project(),
            quota_project: quota_project.as_deref().or(config.quota_project.as_deref()),
            lifetime: lifetime.map(length),
            delegates,
            scopes: scopes.as_deref(),
        },
    )
}

fn azure(
    name: &str,
    config: &AzureConfig,
    subscription_id: &str,
    tenant_id: &str,
) -> anyhow::Result<Request> {
    Request::new(
        name,
        &Inputs::Azure {
            login_host: config.cloud.login_host(),
            tenant: config.tenant.as_deref(),
            tenant_id,
            subscription_id,
            agent_session: super::azure::agent_session(),
        },
    )
}

fn cloudflare(
    name: &str,
    config: &CloudflareConfig,
    account_id: &str,
    template_name: &str,
) -> anyhow::Result<Request> {
    let template = cloudflare::template(config, template_name).with_context(|| {
        format!("no Cloudflare template named '{template_name}' for '{name}'; run `fob sync`")
    })?;
    let CloudflareTemplate {
        permissions,
        optional,
        ttl,
        r2_buckets,
        s3,
        ips,
        zones,
    } = template;
    Request::new(
        name,
        &Inputs::Cloudflare {
            oauth: config.uses_oauth(),
            client_id: config.client_id.as_deref(),
            user_token: config.minting() == CloudflareTokenType::User,
            account_id,
            template: template_name,
            permissions,
            optional,
            ttl: length(ttl.unwrap_or(config.ttl)),
            r2_buckets,
            s3: *s3,
            ips: ips.as_ref().unwrap_or(&config.ips),
            zones,
            marked: crate::Context::current().mark_agent(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use crate::context::{Agent, Context};

    const SSO: &str = r#"[integrations.x]
type = "aws-sso"
start_url = "https://x.awsapps.com/start"
sso_region = "eu-west-1"
region = "eu-west-1"
session_name = "me"
browser = "work"
console_duration = "1h"
[integrations.x.chained.deploy]
via_account_id = "111111111111"
via_role = "Admin"
role_name = "Deploy"
accounts = ["222222222222"]
external_id = "ext"
source_identity = "someone"
duration = "30m"
[integrations.x.cross_partition.gov]
via_account_id = "111111111111"
via_role = "Admin"
role_arn = "arn:aws-us-gov:iam::222222222222:role/Audit"
audience = "aud"
region = "us-gov-west-1"
source_region = "us-east-1"
signing_algorithm = "ES384"
duration = "1h"
[browsers.work]
type = "chrome"
[browsers.home]
type = "chrome"
"#;

    const IAM: &str = r#"[integrations.x]
type = "aws-iam"
account = "main"
region = "eu-west-1"
session_name = "me"
mfa_serial = "arn:aws:iam::111111111111:mfa/me"
session_duration = "8h"
[integrations.x.roles.prod]
role_arn = "arn:aws:iam::222222222222:role/Deploy"
external_id = "ext"
source_identity = "someone"
duration = "45m"
console_duration = "1h"
"#;

    const LOGIN: &str = r#"[integrations.x]
type = "aws-login"
login_region = "eu-west-1"
account = "main"
region = "eu-west-1"
session_name = "me"
[integrations.x.roles.prod]
role_arn = "arn:aws:iam::222222222222:role/Deploy"
external_id = "ext"
duration = "45m"
"#;

    const COMMAND: &str = r#"[integrations.x]
type = "command"
command = ["helper", "--role", "reader"]
name = "label"
region = "eu-west-1"
format = "credential-process"
timeout = "10s"
ttl = "30m"
"#;

    const GCP: &str = r#"[integrations.x]
type = "gcp"
projects = ["p"]
quota_project = "quota"
[integrations.x.service_accounts.ci]
email = "ci@p.iam.gserviceaccount.com"
delegates = ["middle@p.iam.gserviceaccount.com"]
scopes = ["https://www.googleapis.com/auth/devstorage.read_only"]
lifetime = "30m"
"#;

    const AZURE: &str = r#"[integrations.x]
type = "azure"
tenant = "one.example"
subscriptions = ["Dev"]
"#;

    const CLOUDFLARE: &str = r#"[integrations.x]
type = "cloudflare"
sign_in = "token"
account_id = "0123456789abcdef0123456789abcdef"
account_name = "Main"
ttl = "1h"
ips = ["192.0.2.1"]
[integrations.x.templates.t]
permissions = ["Workers Scripts Write"]
optional = ["D1 Read"]
r2_buckets = ["logs"]
zones = ["one.example"]
"#;

    fn inputs(text: &str, target: &Target) -> anyhow::Result<String> {
        let config = Config::parse(text)?;
        let profile = Profile::new("x", "account", "leaf", target.clone());
        Ok(resolve(config.integration("x")?, &profile)?
            .inputs()
            .to_string())
    }

    /// Checks that each edit of `text` asks for other credentials, and that
    /// none of the `alike` ones does.
    fn check(text: &str, target: Target, changes: &[(&str, &str)], alike: &[(&str, &str)]) {
        let before = inputs(text, &target).unwrap();
        for (edits, differs) in [(changes, true), (alike, false)] {
            for (from, to) in edits {
                assert_eq!(text.matches(from).count(), 1, "{from}");
                let after = inputs(&text.replace(from, to), &target).unwrap();
                assert_eq!(before != after, differs, "{target:?}: {from} -> {to}");
            }
        }
    }

    #[test]
    fn aws_requests_follow_the_config() {
        let portal = [
            ("https://x.", "https://y."),
            ("sso_region = \"eu-west-1\"", "sso_region = \"eu-west-2\""),
        ];
        let region = ("\nregion = \"eu-west-1\"", "\nregion = \"eu-west-3\"");
        let shown = [
            ("browser = \"work\"", "browser = \"home\""),
            ("console_duration = \"1h\"", "console_duration = \"2h\""),
        ];
        let role = Target::Aws {
            account_id: "111111111111".into(),
            account_name: "Dev".into(),
            role_name: "Admin".into(),
        };
        check(SSO, role, &[&portal[..], &[region]].concat(), &shown);
        let chained = Target::AwsChained {
            label: "deploy".into(),
            account_id: "222222222222".into(),
        };
        let table = "[integrations.x.chained.deploy]\nvia_account_id = \"111111111111\"\nvia_role = \"Admin\"";
        check(
            SSO,
            chained,
            &[
                &portal[..],
                &[
                    region,
                    (table, &table.replace("1111", "3333")),
                    (table, &table.replace("Admin", "Other")),
                    ("role_name = \"Deploy\"", "role_name = \"Reader\""),
                    (
                        "role_name = \"Deploy\"",
                        "role_name = \"Deploy\"\npath = \"/team/\"",
                    ),
                    ("external_id = \"ext\"", "external_id = \"other\""),
                    (
                        "source_identity = \"someone\"",
                        "source_identity = \"another\"",
                    ),
                    ("duration = \"30m\"", "duration = \"20m\""),
                    (
                        "duration = \"30m\"",
                        "duration = \"30m\"\nmfa_serial = \"arn:aws:iam::111111111111:mfa/me\"",
                    ),
                    ("session_name = \"me\"", "session_name = \"you\""),
                ],
            ]
            .concat(),
            &shown,
        );
        let gov = Target::AwsCrossPartition {
            label: "gov".into(),
            account_id: "222222222222".into(),
        };
        check(
            SSO,
            gov,
            &[
                &portal[..],
                &[
                    ("role/Audit", "role/Admin"),
                    ("audience = \"aud\"", "audience = \"other\""),
                    ("us-gov-west-1", "us-gov-east-1"),
                    (
                        "source_region = \"us-east-1\"",
                        "source_region = \"us-east-2\"",
                    ),
                    ("ES384", "RS256"),
                    (
                        "duration = \"1h\"\n[browsers.work]",
                        "duration = \"2h\"\n[browsers.work]",
                    ),
                    ("session_name = \"me\"", "session_name = \"you\""),
                ],
            ]
            .concat(),
            &shown,
        );

        let identity = [
            ("region = \"eu-west-1\"", "region = \"eu-west-3\""),
            ("mfa/me", "mfa/other"),
        ];
        let session = Target::AwsIamSession {
            account_id: "111111111111".into(),
        };
        check(
            IAM,
            session,
            &[&identity[..], &[("\"8h\"", "\"1h\"")]].concat(),
            &[
                ("account = \"main\"", "account = \"renamed\""),
                ("role/Deploy", "role/Other"),
            ],
        );
        let role = |label: &str| Target::AwsIamRole {
            label: label.into(),
            account_id: "222222222222".into(),
        };
        let assumed = [
            ("role/Deploy", "role/Other"),
            ("external_id = \"ext\"", "external_id = \"other\""),
            ("duration = \"45m\"", "duration = \"20m\""),
            ("session_name = \"me\"", "session_name = \"you\""),
        ];
        check(
            IAM,
            role("prod"),
            &[
                &identity[..],
                &assumed,
                &[
                    (
                        "source_identity = \"someone\"",
                        "source_identity = \"another\"",
                    ),
                    ("external_id", "no_session = true\nexternal_id"),
                ],
            ]
            .concat(),
            &[
                ("account = \"main\"", "account = \"renamed\""),
                ("console_duration = \"1h\"", "console_duration = \"2h\""),
            ],
        );

        let login = [
            (
                "login_region = \"eu-west-1\"",
                "login_region = \"eu-west-2\"",
            ),
            region,
        ];
        let label = [("account = \"main\"", "account = \"renamed\"")];
        let account = Target::AwsLogin {
            account_id: "111111111111".into(),
        };
        check(LOGIN, account, &login, &label);
        let role = Target::AwsLoginRole {
            label: "prod".into(),
            account_id: "222222222222".into(),
        };
        check(LOGIN, role, &[&login[..], &assumed].concat(), &label);
    }

    #[test]
    fn other_requests_follow_the_config() {
        check(
            COMMAND,
            Target::Command { aws: true },
            &[
                ("reader", "writer"),
                ("\"helper\"", "\"other\""),
                // The same words, split otherwise.
                ("\"--role\", \"reader\"", "\"--role reader\""),
                ("eu-west-1", "eu-west-3"),
                ("30m", "20m"),
            ],
            &[
                ("name = \"label\"", "name = \"other\""),
                ("10s", "20s"),
                (
                    "10s\"",
                    "10s\"\nconsole = \"https://console.example.test/\"",
                ),
            ],
        );
        let quota = ("quota_project = \"quota\"", "quota_project = \"other\"");
        let client = (
            "projects = [\"p\"]",
            "projects = [\"p\"]\nclient_id = \"id\"\nclient_secret = \"secret\"",
        );
        let listed = [("projects = [\"p\"]", "projects = [\"p\", \"q\"]")];
        let project = Target::Gcp {
            project_id: "p".into(),
            project_name: "P".into(),
        };
        check(GCP, project, &[quota, client], &listed);
        let account = Target::GcpServiceAccount {
            label: "ci".into(),
            project_id: Some("p".into()),
        };
        check(
            GCP,
            account,
            &[
                quota,
                client,
                ("\"ci@p.", "\"cd@p."),
                ("middle@", "other@"),
                ("read_only", "read_write"),
                ("30m", "20m"),
                ("lifetime", "project = \"q\"\nlifetime"),
            ],
            &listed,
        );
        let subscription = Target::Azure {
            subscription_id: "s".into(),
            subscription_name: "S".into(),
            tenant_id: "t".into(),
        };
        check(
            AZURE,
            subscription,
            &[
                ("one.example", "two.example"),
                ("type = \"azure\"", "type = \"azure\"\ncloud = \"us-gov\""),
            ],
            &[("\"Dev\"", "\"Dev\", \"Prod\"")],
        );
        let token = |account: &str, template: &str| Target::Cloudflare {
            account_id: account.into(),
            account_name: "Main".into(),
            template: template.into(),
        };
        let id = "0123456789abcdef0123456789abcdef";
        check(
            CLOUDFLARE,
            token(id, "t"),
            &[
                ("Scripts Write", "Scripts Read"),
                ("D1 Read", "D1 Write"),
                ("\"logs\"", "\"other\""),
                ("one.example", "two.example"),
                ("192.0.2.1", "192.0.2.2"),
                ("optional", "ips = []\noptional"),
                ("optional", "s3 = true\noptional"),
                ("optional", "ttl = \"2h\"\noptional"),
                ("ttl = \"1h\"", "ttl = \"2h\""),
            ],
            &[("account_name = \"Main\"", "account_name = \"Other\"")],
        );
    }

    #[test]
    fn profiles_the_config_no_longer_has_are_refused() {
        let refused = |text: &str, target: Target| {
            let error = format!("{:#}", inputs(text, &target).unwrap_err());
            assert!(error.contains("run `fob sync`"), "{error}");
        };
        let account_id = || "222222222222".to_string();
        let label = || "gone".to_string();
        refused(
            SSO,
            Target::AwsChained {
                label: label(),
                account_id: account_id(),
            },
        );
        refused(
            SSO,
            Target::AwsCrossPartition {
                label: label(),
                account_id: account_id(),
            },
        );
        refused(SSO, Target::Command { aws: false });
        refused(
            IAM,
            Target::AwsIamRole {
                label: label(),
                account_id: account_id(),
            },
        );
        refused(
            LOGIN,
            Target::AwsLoginRole {
                label: label(),
                account_id: account_id(),
            },
        );
        refused(
            GCP,
            Target::GcpServiceAccount {
                label: label(),
                project_id: None,
            },
        );
        refused(COMMAND, Target::Command { aws: false });
        // The role moved to another account, with no sync since.
        let moved = || "333333333333".to_string();
        refused(
            IAM,
            Target::AwsIamRole {
                label: "prod".into(),
                account_id: moved(),
            },
        );
        refused(
            LOGIN,
            Target::AwsLoginRole {
                label: "prod".into(),
                account_id: moved(),
            },
        );
        refused(
            SSO,
            Target::AwsCrossPartition {
                label: "gov".into(),
                account_id: moved(),
            },
        );
        for (account_id, template) in [("other", "t"), ("0123456789abcdef0123456789abcdef", "gone")]
        {
            refused(
                CLOUDFLARE,
                Target::Cloudflare {
                    account_id: account_id.into(),
                    account_name: "Main".into(),
                    template: template.into(),
                },
            );
        }
    }

    /// A marked agent does not get what was issued to a person, where the
    /// provider sees the mark.
    #[test]
    fn marked_agents_ask_for_their_own_credentials() {
        let unnamed = IAM.replace("session_name = \"me\"\n", "");
        let role = Target::AwsIamRole {
            label: "prod".into(),
            account_id: "222222222222".into(),
        };
        let token = Target::Cloudflare {
            account_id: "0123456789abcdef0123456789abcdef".into(),
            account_name: "Main".into(),
            template: "t".into(),
        };
        let subscription = Target::Azure {
            subscription_id: "s".into(),
            subscription_name: "S".into(),
            tenant_id: "t".into(),
        };
        let session = Target::AwsIamSession {
            account_id: "111111111111".into(),
        };
        let cases = [
            (unnamed.as_str(), role.clone(), true),
            (IAM, role, false),
            (IAM, session, false),
            (CLOUDFLARE, token, true),
            (AZURE, subscription, true),
        ];
        let agent = |mark: bool| {
            Context::builder()
                .agent(Some(Agent {
                    session_id: Some("session-1".into()),
                    mark,
                }))
                .build()
        };
        for (text, target, differs) in cases {
            let asked = |mark: bool| {
                let _cx = agent(mark).enter();
                inputs(text, &target).unwrap()
            };
            assert_eq!(asked(false) != asked(true), differs, "{target:?}");
        }
    }
}
