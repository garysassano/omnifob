//! `fob import aws` and `fob export aws-config`: moving configuration between
//! omnifob and the AWS config file.

use anyhow::{Context, bail};
use omnifob_core::profile::slug;
use omnifob_core::{Config, Integration, Profile, paths};

use crate::App;
use crate::files::{FileEdit, aws_config_file, write_atomically};
use crate::sync::Skipped;

/// `fob export gcp-adc`: an `external_account` ADC file whose subject
/// token comes from `fob creds <profile> --format gcp-executable`. It holds
/// no token, so it may be written anywhere.
pub(crate) fn export_gcp_adc(
    app: &App,
    profile: &Profile,
    audience: &str,
    absolute: bool,
    write: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    use omnifob_core::provision::{check_wif_audience, gcp_executable_adc};
    check_wif_audience(audience)?;
    let impersonate = match (
        &profile.target,
        app.config.integration(&profile.integration)?,
    ) {
        (omnifob_core::Target::Gcp { .. }, _) => None,
        (omnifob_core::Target::GcpServiceAccount { label, .. }, Integration::Gcp(c)) => Some(
            c.service_accounts
                .get(label)
                .with_context(|| format!("no service account '{label}'; run `fob sync`"))?
                .email
                .clone(),
        ),
        _ => anyhow::bail!("{} is not a Google Cloud profile", profile.id),
    };
    let program = fob_program(absolute)?;
    let command = format!("{program} creds {} --format gcp-executable", profile.id);
    let adc = gcp_executable_adc(&command, audience, impersonate.as_deref());
    let text = serde_json::to_string_pretty(&adc)? + "\n";
    match write {
        Some(path) => {
            write_atomically(path, text)?;
            eprintln!(
                "fob: wrote {}; set GOOGLE_APPLICATION_CREDENTIALS to it, and GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1 so the client libraries run fob",
                path.display()
            );
        }
        None => {
            print!("{text}");
            eprintln!(
                "fob: the client libraries run fob only with GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1"
            );
        }
    }
    Ok(())
}

/// How generated configuration runs fob: `fob`, or this binary's full path.
fn fob_program(absolute: bool) -> anyhow::Result<String> {
    let program = if absolute {
        let exe = std::env::current_exe().context("finding the path of this fob binary")?;
        let exe = exe
            .to_str()
            .with_context(|| format!("the path {} is not valid Unicode", exe.display()))?;
        omnifob_core::import::credential_process_program(exe, cfg!(windows))?
    } else {
        "fob".to_string()
    };
    // A config named with --config goes into the line, so the tool that
    // runs it reads the same config.
    match crate::CONFIG_FLAG.get() {
        Some(config) => {
            let config = config.to_str().with_context(|| {
                format!("the config path {} is not valid Unicode", config.display())
            })?;
            let config = omnifob_core::import::credential_process_program(config, cfg!(windows))
                .map_err(|_| {
                    anyhow::anyhow!(
                        "the config path {config:?} cannot be written in the generated command; \
                         move the config to a plainer path"
                    )
                })?;
            Ok(format!("{program} --config {config}"))
        }
        None => Ok(program),
    }
}

/// Fails unless `prefix` keeps AWS profile names to characters the AWS
/// config file reads back: letters, digits and `-_.+@`.
fn check_prefix(prefix: &str) -> anyhow::Result<()> {
    if let Some(c) = prefix
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '@')))
    {
        bail!(
            "--prefix {prefix:?} has {c:?}; AWS profile names may hold letters, digits and -_.+@"
        );
    }
    Ok(())
}

pub(crate) fn export_aws_config(
    app: &App,
    skipped: &Skipped,
    prefix: &str,
    absolute: bool,
    write: bool,
    file: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    use omnifob_core::import::{aws_block, aws_config_block, replace_aws_block};
    check_prefix(prefix)?;
    let program = fob_program(absolute)?;
    let edit = if write {
        Some(FileEdit::open(aws_config_file(file)?)?)
    } else {
        None
    };
    // The file's text around omnifob's block, and the block.
    let (mut outside, mut old_block) = (String::new(), None);
    if let Some(edit) = &edit {
        outside = edit.text().to_string();
        let at = aws_block(&outside).with_context(|| {
            format!(
                "omnifob's block in {} is damaged; repair or delete it by hand, then run this again",
                edit.path().display()
            )
        })?;
        old_block = at.map(|at| outside.drain(at).collect::<String>());
        skipped.keep_exported(old_block.as_deref().unwrap_or_default(), edit.path())?;
    }
    let profiles: Vec<&Profile> = app.cache.all().filter(|p| p.target.is_aws()).collect();
    let regions: std::collections::BTreeMap<String, String> = profiles
        .iter()
        .filter_map(|p| {
            let integration = app.config.integration(&p.integration).ok()?;
            if let Integration::AwsIam(c) = integration {
                let region = match &p.target {
                    omnifob_core::Target::AwsIamRole { label, .. } => c
                        .roles
                        .get(label)
                        .and_then(|r| r.region.clone())
                        .or_else(|| c.region.clone()),
                    _ => c.region.clone(),
                }?;
                return Some((p.id.clone(), region));
            }
            if let Integration::AwsLogin(c) = integration {
                let region = match &p.target {
                    omnifob_core::Target::AwsLoginRole { label, .. } => {
                        c.roles.get(label).and_then(|r| r.region.clone())
                    }
                    _ => None,
                }
                .or_else(|| c.region.clone())
                .unwrap_or_else(|| c.login_region.clone());
                return Some((p.id.clone(), region));
            }
            if let Integration::Command(c) = integration {
                return Some((p.id.clone(), c.region.clone()?));
            }
            let Integration::AwsSso(c) = integration else {
                return None;
            };
            let region = match &p.target {
                omnifob_core::Target::AwsChained { label, account_id } => c
                    .chained_role(label, account_id)
                    .and_then(|r| r.region.clone())
                    .or_else(|| c.region.clone()),
                // Always set: the destination partition's Region, which the
                // portal's region cannot be.
                omnifob_core::Target::AwsCrossPartition { label, .. } => {
                    c.cross_partition.get(label).map(|r| r.region.clone())
                }
                _ => c.region.clone(),
            }?;
            Some((p.id.clone(), region))
        })
        .collect();
    let (block, clashes) = aws_config_block(&profiles, &outside, prefix, &regions, &program);
    for clash in &clashes {
        let why = match &clash.kept {
            Some(kept) => format!(
                "is {kept}'s already; rename one of the integrations or accounts to tell them apart"
            ),
            None => "is a section of your own; rename or delete that one, or pass --prefix".into(),
        };
        eprintln!(
            "fob: left out {}: its AWS profile name {} {why}",
            clash.left_out, clash.name
        );
    }
    let written = profiles.len() - clashes.len();
    let Some(edit) = edit else {
        if written == 0 {
            eprintln!("fob: no AWS profiles to export; run `fob sync`");
        } else {
            print!("{block}");
        }
        return Ok(());
    };
    let path = edit.path().to_path_buf();
    let existing = edit.text().to_string();
    // No profiles: an empty block is not added, and an old one goes.
    if written == 0 && old_block.is_none() {
        eprintln!("fob: no AWS profiles to export; run `fob sync`");
        return Ok(());
    }
    let block = if written == 0 { String::new() } else { block };
    let updated = replace_aws_block(&existing, &block)?;
    if updated == existing {
        eprintln!("fob: {} is up to date", path.display());
        return Ok(());
    }
    if !existing.is_empty() {
        let backup = backup_path(&path);
        back_up(&path, &existing, &backup)
            .with_context(|| format!("backing up to {}", backup.display()))?;
        eprintln!("fob: backed up the previous file to {}", backup.display());
    }
    edit.save(&updated)?;
    if written == 0 {
        eprintln!(
            "fob: removed omnifob's block from {}: there are no AWS profiles to export",
            path.display()
        );
        return Ok(());
    }
    eprintln!(
        "fob: wrote {written} profile(s) to omnifob's block in {}; use them with --profile {prefix}<integration>-<account>-<role>",
        path.display()
    );
    Ok(())
}

/// Writes `text`, the content of `path`, to `backup` with the permissions of
/// `path`, so a config holding keys is not copied somewhere more readable.
/// The earlier backup stays until the new one takes its place.
fn back_up(path: &std::path::Path, text: &str, backup: &std::path::Path) -> anyhow::Result<()> {
    // A link would be written through, to a file that is no backup.
    if backup.is_symlink() {
        std::fs::remove_file(backup)?;
    }
    let permissions = std::fs::metadata(path)?.permissions();
    // Before the content, since the write keeps what the file has.
    #[cfg(unix)]
    if backup.exists() {
        std::fs::set_permissions(backup, permissions.clone())?;
    }
    write_atomically(backup, text)?;
    std::fs::set_permissions(backup, permissions)?;
    Ok(())
}

/// `<file>.omnifob-backup` next to the file: the suffix is appended, so
/// `--file work.ini` backs up to `work.ini.omnifob-backup` rather than
/// replacing the extension.
fn backup_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".omnifob-backup");
    name.into()
}

/// Leaves in `chained` only accounts and rules not already covered by
/// `existing`: accounts already given by a configured rule (with the same
/// source role and destination ARN) are dropped, and remaining rules get
/// unique labels where theirs is already taken.
fn keep_new(
    existing: &omnifob_core::config::AwsSsoConfig,
    chained: &mut std::collections::BTreeMap<String, omnifob_core::config::ChainedRule>,
) {
    let Ok(partition) = existing.arn_partition() else {
        return;
    };
    let configured_labels: Vec<String> = existing.chained.keys().map(|l| slug(l)).collect();
    let incoming = std::mem::take(chained);
    for (label, mut rule) in incoming {
        let accounts = std::mem::take(&mut rule.accounts);
        rule.accounts = accounts
            .into_iter()
            .filter(|account| {
                let role = rule.role_for(account, &partition);
                !existing.chained.values().any(|ex| {
                    let generated = ex.role_for(account, &partition);
                    ex.applies_to(account)
                        && generated.via_account_id == role.via_account_id
                        && generated.via_role == role.via_role
                        && generated.role_arn == role.role_arn
                })
            })
            .collect();
        if rule.accounts.is_empty() {
            continue;
        }
        let taken = |l: &str| configured_labels.contains(&slug(l)) || chained.contains_key(l);
        chained.insert(unique_label(&label, taken), rule);
    }
}

/// `label`, or `label-2`, `label-3`, ... until `taken` refuses none.
fn unique_label(label: &str, taken: impl Fn(&str) -> bool) -> String {
    let mut unique = label.to_string();
    let mut n = 1;
    while taken(&unique) {
        n += 1;
        unique = format!("{label}-{n}");
    }
    unique
}

/// Appends `toml` to the config file, after checking that the result is a
/// valid config; returns the file's path.
fn append_to_config(toml: &str) -> anyhow::Result<std::path::PathBuf> {
    let edit = FileEdit::config()?;
    let path = edit.path().to_path_buf();
    let existing = edit.text();
    let separator = if existing.is_empty() || existing.ends_with("\n\n") {
        ""
    } else if existing.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    let updated = format!("{existing}{separator}{toml}");
    edit.save_config(&updated)?;
    Ok(path)
}

/// `fob discover aws`: searches the integration's Identity Center roles (or
/// those of the `via` permission sets) for IAM roles they may assume in
/// their own account, and prints what is not configured yet as chained
/// tables, folding a role found in several accounts into a rule, as
/// `fob import aws` does. Under an agent, only profiles open to it search.
/// What `fob discover aws` does with what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoverOutput {
    /// Print it as config, for review.
    Print,
    /// Append it to the config.
    Write,
    /// Print it as JSON.
    Json,
}

pub(crate) async fn discover_aws(
    app: &App,
    integration: &str,
    via: &[String],
    all: bool,
    trust_only: bool,
    output: DiscoverOutput,
) -> anyhow::Result<()> {
    let options = omnifob_core::providers::aws::discover::Options { trust_only };
    match app.config.integration(integration)? {
        Integration::AwsSso(config) => {
            discover_sso(app, integration, config, via, all, options, output).await
        }
        Integration::AwsIam(_) | Integration::AwsLogin(_) => {
            if !via.is_empty() {
                bail!("--via names permission sets, which only aws-sso integrations have");
            }
            discover_identity(app, integration, all, options, output).await
        }
        other => bail!(
            "'{integration}' is a {} integration; discovery searches aws-sso, aws-iam and \
             aws-login integrations",
            other.kind()
        ),
    }
}

/// Drops the tooling roles unless `all`, and says how many went.
fn without_tooling(
    discovery: &mut omnifob_core::providers::aws::discover::Discovery,
    all: bool,
) -> usize {
    use omnifob_core::providers::aws::discover::is_tooling;
    let before = discovery.found.len();
    if !all {
        discovery
            .found
            .retain(|f| !is_tooling(f.role.role_arn.rsplit('/').next().unwrap_or_default()));
    }
    before - discovery.found.len()
}

/// Reports what was left out, skipped or found only by trust, and returns
/// the roles that may be written: those the simulator allowed or the
/// policies were estimated to allow. Trust-only roles are listed, never
/// written.
fn report_discovery<'a>(
    integration: &str,
    discovery: &'a omnifob_core::providers::aws::discover::Discovery,
    hidden: usize,
) -> Vec<&'a omnifob_core::providers::aws::discover::Found> {
    use omnifob_core::providers::aws::discover::Basis;
    if hidden > 0 {
        eprintln!(
            "fob: left out {hidden} CDK bootstrap or other tooling role(s); pass --all to include \
             them"
        );
    }
    for skipped in &discovery.skipped {
        eprintln!(
            "fob: skipped {}/{}/{}: {}",
            integration, skipped.source.segment, skipped.source.via_role, skipped.reason
        );
    }
    for role in &discovery.unreadable {
        eprintln!("fob: left out {role}: its trust policy could not be read");
    }
    let (trusted, writable): (Vec<_>, Vec<_>) = discovery
        .found
        .iter()
        .partition(|f| f.basis == Basis::TrustOnly);
    for found in &trusted {
        eprintln!(
            "fob: {} ({}) trusts {}, unchecked: neither the simulator nor its policies could be \
             read; try it, or ask an administrator (not written)",
            found.label, found.role.role_arn, found.role.via_role
        );
    }
    writable
}

/// Prints a role's conditions and the other sources that may assume it.
fn note_found(found: &omnifob_core::providers::aws::discover::Found) {
    if !found.conditions.is_empty() {
        eprintln!(
            "fob: {} ({}): conditions fob did not check: {}",
            found.label,
            found.role.role_arn,
            found.conditions.join("; ")
        );
    }
    if !found.also_via.is_empty() {
        eprintln!(
            "fob: {} ({}): also assumable from {}; written from {}",
            found.label,
            found.role.role_arn,
            found.also_via.join(", "),
            found.role.via_role
        );
    }
}

/// The comment above what discovery writes.
fn found_header(found: &[&omnifob_core::providers::aws::discover::Found]) -> String {
    use omnifob_core::providers::aws::discover::Basis;
    let mut header = String::from(
        "# Found by `fob discover aws`: the policy simulator lets the source assume these\n\
         # roles. Trust-policy conditions and resource control policies are not checked,\n\
         # so a role can still refuse.\n",
    );
    if found.iter().any(|f| f.basis == Basis::Estimated) {
        header.push_str(
            "# Where the simulator was refused, the source's own policies were read instead,\n\
             # without SCPs or the permissions boundary.\n",
        );
    }
    header
}

async fn discover_sso(
    app: &App,
    integration: &str,
    config: &omnifob_core::config::AwsSsoConfig,
    via: &[String],
    all: bool,
    options: omnifob_core::providers::aws::discover::Options,
    output: DiscoverOutput,
) -> anyhow::Result<()> {
    use omnifob_core::import::{chained_toml, fold_chained};
    use omnifob_core::providers::aws::discover::{Origin, Source, discover_from};
    let agent_limits = crate::agent::active() && app.config.agent.restricts();
    let all_sources = app
        .cache
        .all()
        .filter(|p| p.integration == integration)
        .filter_map(|p| match &p.target {
            omnifob_core::Target::Aws {
                account_id,
                role_name,
                ..
            } if via.is_empty() || via.contains(role_name) => Some((
                p,
                Source {
                    account_id: account_id.clone(),
                    segment: p.id.split('/').nth(1)?.to_string(),
                    via_role: role_name.clone(),
                    profile_id: p.id.clone(),
                },
            )),
            _ => None,
        });
    let (open, closed): (Vec<_>, Vec<_>) =
        all_sources.partition(|(p, _)| !agent_limits || app.config.agent.allows(&p.id));
    let sources: Vec<Source> = open.into_iter().map(|(_, s)| s).collect();
    if sources.is_empty() && !closed.is_empty() {
        return Err(not_open_to_agents(integration, closed.len()));
    }
    // Never synced because it is not signed in: say so, with the code an
    // agent acts on, rather than that it has no roles.
    if sources.is_empty() && !app.cache.integrations.contains_key(integration) {
        return Err(not_signed_in(integration));
    }
    if sources.is_empty() {
        bail!(
            "no Identity Center role of '{integration}' to search{}; see `fob list {integration}`",
            if via.is_empty() {
                String::new()
            } else {
                format!(" named {}", via.join(" or "))
            }
        );
    }
    eprintln!(
        "fob: searching {} role(s) of '{integration}' with iam:ListRoles and the policy simulator",
        sources.len()
    );
    let origin = Origin::Sso(config);
    let mut discovery = app
        .with_login(|| discover_from(integration, &origin, sources.clone(), options))
        .await?;
    let hidden = without_tooling(&mut discovery, all);
    if output == DiscoverOutput::Json {
        let json = discovery_json(integration, &discovery, hidden, |f| {
            configured(config, &f.role)
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    let writable = report_discovery(integration, &discovery, hidden);
    let mut chained = std::collections::BTreeMap::new();
    for found in &writable {
        if configured(config, &found.role) {
            continue;
        }
        note_found(found);
        chained.insert(found.label.clone(), found.role.clone());
    }
    let mut rules = fold_chained(chained);
    keep_new(config, &mut rules);
    // A rule found in every account its permission set was searched in
    // could cover accounts added later too, which only the user can judge.
    for (label, rule) in &rules {
        if rule.via_account_id.is_some() {
            continue;
        }
        let searched: std::collections::BTreeSet<&str> = sources
            .iter()
            .filter(|s| s.via_role == rule.via_role)
            .map(|s| s.account_id.as_str())
            .collect();
        let skipped = discovery
            .skipped
            .iter()
            .any(|s| s.source.via_role == rule.via_role);
        if !skipped
            && searched.len() > 1
            && rule
                .accounts
                .iter()
                .map(String::as_str)
                .eq(searched.iter().copied())
        {
            eprintln!(
                "fob: chained.{label} lists every account where {} was searched; remove \
                 `accounts` to cover accounts added later as well",
                rule.via_role
            );
        }
    }
    if rules.is_empty() {
        eprintln!("fob: nothing new found");
        return Ok(());
    }
    let mut toml = found_header(&writable);
    let found = chained_toml(integration, &rules);
    toml.push_str(found.trim_start());
    eprintln!("fob: found {} chained role(s)", rules.len());
    print_or_write(integration, &toml, output)
}

/// `fob discover aws` on an `aws-iam` or `aws-login` integration: roles in
/// the identity's account that it may assume, as `roles` tables.
async fn discover_identity(
    app: &App,
    integration: &str,
    all: bool,
    options: omnifob_core::providers::aws::discover::Options,
    output: DiscoverOutput,
) -> anyhow::Result<()> {
    use omnifob_core::providers::aws::discover::{Origin, Source, discover_from};
    let session = app.cache.all().find(|p| {
        p.integration == integration
            && matches!(
                p.target,
                omnifob_core::Target::AwsIamSession { .. } | omnifob_core::Target::AwsLogin { .. }
            )
    });
    let Some(session) = session else {
        if !app.cache.integrations.contains_key(integration) {
            return Err(not_signed_in(integration));
        }
        bail!(
            "'{integration}' has no session profile to search with; see `fob list {integration}`"
        );
    };
    if crate::agent::active()
        && app.config.agent.restricts()
        && !app.config.agent.allows(&session.id)
    {
        return Err(not_open_to_agents(integration, 1));
    }
    let account_id = session.target.account_id().unwrap_or_default().to_string();
    let source = Source {
        account_id,
        segment: session.id.split('/').nth(1).unwrap_or_default().to_string(),
        via_role: session
            .id
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string(),
        profile_id: session.id.clone(),
    };
    eprintln!(
        "fob: searching the roles of {} with iam:ListRoles and the policy simulator",
        session.id
    );
    let origin = Origin::identity(&app.config, session)?;
    let mut discovery = app
        .with_login(|| discover_from(integration, &origin, vec![source.clone()], options))
        .await?;
    let hidden = without_tooling(&mut discovery, all);
    let configured_arns: Vec<&str> = match app.config.integration(integration)? {
        Integration::AwsIam(c) => c.roles.values().map(|r| r.role_arn.as_str()).collect(),
        Integration::AwsLogin(c) => c.roles.values().map(|r| r.role_arn.as_str()).collect(),
        _ => Vec::new(),
    };
    let labels: Vec<String> = match app.config.integration(integration)? {
        Integration::AwsIam(c) => c.roles.keys().map(|k| k.to_lowercase()).collect(),
        Integration::AwsLogin(c) => c.roles.keys().map(|k| k.to_lowercase()).collect(),
        _ => Vec::new(),
    };
    if output == DiscoverOutput::Json {
        let json = discovery_json(integration, &discovery, hidden, |f| {
            configured_arns.contains(&f.role.role_arn.as_str())
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }
    let writable = report_discovery(integration, &discovery, hidden);
    let mut roles = std::collections::BTreeMap::new();
    let mut taken = labels;
    for found in &writable {
        if configured_arns.contains(&found.role.role_arn.as_str()) {
            continue;
        }
        note_found(found);
        let mut label = found.label.clone();
        let mut n = 1;
        while taken.contains(&label) {
            n += 1;
            label = format!("{}-{n}", found.label);
        }
        taken.push(label.clone());
        roles.insert(label, found.role.role_arn.clone());
    }
    if roles.is_empty() {
        eprintln!("fob: nothing new found");
        return Ok(());
    }
    let mut toml = found_header(&writable);
    toml.push_str(omnifob_core::import::role_arns_toml(integration, &roles).trim_start());
    eprintln!("fob: found {} role(s)", roles.len());
    print_or_write(integration, &toml, output)
}

/// Prints what discovery found for review, or appends it to the config.
fn print_or_write(integration: &str, toml: &str, output: DiscoverOutput) -> anyhow::Result<()> {
    if output == DiscoverOutput::Print {
        print!("{toml}");
        eprintln!(
            "fob: review them, then run again with --write to append them to {}",
            paths::config_file()?.display()
        );
        return Ok(());
    }
    let path = append_to_config(toml)?;
    eprintln!(
        "fob: added them to {}; run `fob sync {integration}`",
        path.display()
    );
    Ok(())
}

fn not_open_to_agents(integration: &str, closed: usize) -> anyhow::Error {
    omnifob_core::Coded::new(
        omnifob_core::Code::NotOpenToAgents,
        format!(
            "none of the {closed} role(s) of '{integration}' to search is open to agents; ask the \
             user to run `fob discover aws {integration}` or to give agents access"
        ),
    )
    .with("integration", integration)
    .into()
}

fn not_signed_in(integration: &str) -> anyhow::Error {
    omnifob_core::Error::needs_login(
        integration,
        format!("'{integration}' is not signed in, so its roles are not known"),
    )
    .into()
}

/// Whether the config already covers `role` through a `chained` rule.
fn configured(
    config: &omnifob_core::config::AwsSsoConfig,
    role: &omnifob_core::config::ChainedRole,
) -> bool {
    let target = role.account_id();
    config.arn_partition().is_ok_and(|partition| {
        config.chained.values().any(|rule| {
            let generated = rule.role_for(target, &partition);
            rule.applies_to(target)
                && generated.via_account_id == role.via_account_id
                && generated.via_role == role.via_role
                && generated.role_arn == role.role_arn
        })
    })
}

/// What `fob discover aws --json` prints: each role found with what it
/// needs and whether the config has it already, the sources skipped and
/// why, the roles whose trust policy could not be read, and how many
/// tooling roles were left out.
fn discovery_json(
    integration: &str,
    discovery: &omnifob_core::providers::aws::discover::Discovery,
    hidden: usize,
    configured: impl Fn(&omnifob_core::providers::aws::discover::Found) -> bool,
) -> serde_json::Value {
    let found: Vec<_> = discovery
        .found
        .iter()
        .map(|f| {
            serde_json::json!({
                "label": f.label,
                "role_arn": f.role.role_arn,
                "via_account_id": f.role.via_account_id,
                "via_role": f.role.via_role,
                "also_via": f.also_via,
                "conditions": f.conditions,
                "basis": f.basis.as_str(),
                "configured": configured(f),
            })
        })
        .collect();
    let skipped: Vec<_> = discovery
        .skipped
        .iter()
        .map(|s| {
            serde_json::json!({
                "profile": format!("{integration}/{}/{}", s.source.segment, s.source.via_role),
                "account_id": s.source.account_id,
                "via_role": s.source.via_role,
                "reason": s.reason,
            })
        })
        .collect();
    serde_json::json!({
        "found": found,
        "skipped": skipped,
        "unreadable": discovery.unreadable,
        "hidden_tooling_roles": hidden,
        "warnings": crate::logging::warnings_json(),
    })
}

/// The integration an earlier import made for `base`: `base` itself, else
/// `base-2`, `base-3`... where the import stepped past names that other
/// integrations already held. Without this, an `aws-iam` or `aws-login`
/// profile named like an integration of another type came in again as a
/// new integration on every import.
fn imported_as<'a>(
    config: &'a Config,
    base: &str,
    is: impl Fn(&Integration) -> bool,
) -> Option<(&'a str, &'a Integration)> {
    (1..)
        .map(|n| match n {
            1 => base.to_string(),
            n => format!("{base}-{n}"),
        })
        .map_while(|name| config.integrations.get_key_value(&name))
        .find(|(_, integration)| is(integration))
        .map(|(name, integration)| (name.as_str(), integration))
}

/// An integration that may be what an earlier import made of `base` though
/// [`imported_as`] does not reach it, as a name before it is free by now:
/// `base-2` once the `base` of another type has been removed. A profile in
/// the AWS config with that very name (`profiles`) accounts for it otherwise.
fn maybe_imported_as<'a>(
    config: &'a Config,
    base: &str,
    profiles: &[String],
    is: impl Fn(&Integration) -> bool,
) -> Option<&'a str> {
    let numbered = |name: &str| {
        name.strip_prefix(base)
            .and_then(|rest| rest.strip_prefix('-'))
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n > 1)
    };
    config
        .integrations
        .iter()
        .find(|(name, integration)| numbered(name) && is(integration) && !profiles.contains(name))
        .map(|(name, _)| name.as_str())
}

/// Says that `profile` was left out, as it may be configured as `name`.
fn left_out(profile: &str, base: &str, name: &str) {
    eprintln!(
        "fob: left out profile '{profile}': '{name}' may be what an earlier import made of it. If it is, run `fob rename {name} {base}` and import again; otherwise add '{base}' with `fob add`"
    );
}

pub(crate) fn import_aws(
    config: &Config,
    file: Option<std::path::PathBuf>,
    write: bool,
) -> anyhow::Result<()> {
    use omnifob_core::import::{
        aws_iam_user_toml, aws_import, aws_login_toml, aws_portal_toml, chained_toml,
        iam_roles_toml, normalize_start_url,
    };
    let file = aws_config_file(file)?;
    let text =
        std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;

    // Configured portals, by normalised start URL.
    let configured: std::collections::BTreeMap<
        String,
        (&String, &omnifob_core::config::AwsSsoConfig),
    > = config
        .integrations
        .iter()
        .filter_map(|(name, i)| match i {
            Integration::AwsSso(c) => Some((normalize_start_url(&c.start_url), (name, c))),
            _ => None,
        })
        .collect();
    let mut taken: Vec<String> = config.integrations.keys().cloned().collect();
    let mut unique = |name: &mut String| {
        let base = name.clone();
        let mut n = 1;
        while taken.contains(name) {
            n += 1;
            *name = format!("{base}-{n}");
        }
        taken.push(name.clone());
    };
    let mut sections = Vec::new();
    let (mut new_portals, mut new_chained) = (0, 0);
    let mut new_users = Vec::new();
    let import = aws_import(&text);
    for skipped in &import.skipped {
        eprintln!(
            "fob: skipped profile '{}': {}",
            skipped.profile, skipped.reason
        );
    }
    for mut portal in import.portals {
        if let Some((name, existing)) = configured.get(&portal.start_url) {
            keep_new(existing, &mut portal.chained);
            if portal.chained.is_empty() {
                eprintln!(
                    "fob: {} is already configured as '{name}'",
                    portal.start_url
                );
            } else {
                eprintln!(
                    "fob: {} is configured as '{name}'; {} chained role(s) to add",
                    portal.start_url,
                    portal.chained.len(),
                );
                new_chained += portal.chained.len();
                let toml = chained_toml(name, &portal.chained);
                sections.push(toml.trim_start().to_string());
            }
            continue;
        }
        unique(&mut portal.name);
        eprintln!(
            "fob: {} as '{}': {} profile(s), {} chained role(s)",
            portal.start_url,
            portal.name,
            portal.profiles,
            portal.chained.len(),
        );
        new_portals += 1;
        new_chained += portal.chained.len();
        sections.push(aws_portal_toml(&portal));
    }
    let names = import.iam_users.iter().map(|user| user.name.clone());
    let users: Vec<String> = names.collect();
    for mut user in import.iam_users {
        // An aws-iam integration named after the profile is taken to be the
        // same user, so importing again adds only new roles.
        if let Some((name, Integration::AwsIam(existing))) =
            imported_as(config, &user.name, |i| matches!(i, Integration::AwsIam(_)))
        {
            user.name = name.to_string();
            let labels: Vec<String> = existing.roles.keys().map(|l| slug(l)).collect();
            user.roles.retain(|label, _| !labels.contains(label));
            if user.roles.is_empty() {
                eprintln!(
                    "fob: profile '{}' (an access key) is already configured as '{}'",
                    user.profile, user.name
                );
            } else {
                eprintln!(
                    "fob: profile '{}' (an access key) is configured as '{}'; {} role(s) to add",
                    user.profile,
                    user.name,
                    user.roles.len()
                );
                new_chained += user.roles.len();
                sections.push(
                    iam_roles_toml(&user.name, &user.roles)
                        .trim_start()
                        .to_string(),
                );
            }
            continue;
        }
        if let Some(name) = maybe_imported_as(config, &user.name, &users, |i| {
            matches!(i, Integration::AwsIam(_))
        }) {
            left_out(&user.profile, &user.name, name);
            continue;
        }
        unique(&mut user.name);
        eprintln!(
            "fob: profile '{}' (an access key) as aws-iam '{}': {} role(s)",
            user.profile,
            user.name,
            user.roles.len()
        );
        new_chained += user.roles.len();
        sections.push(aws_iam_user_toml(&user));
        new_users.push(user.name);
    }
    let mut new_logins = Vec::new();
    let names = import.logins.iter().map(|login| login.name.clone());
    let logins: Vec<String> = names.collect();
    for mut login in import.logins {
        // An aws-login integration named after the profile is taken to be
        // the same sign-in.
        if let Some((name, _)) = imported_as(config, &login.name, |i| {
            matches!(i, Integration::AwsLogin(_))
        }) {
            login.name = name.to_string();
            eprintln!(
                "fob: profile '{}' (an `aws login` sign-in) is already configured as '{}'",
                login.profile, login.name
            );
            continue;
        }
        if let Some(name) = maybe_imported_as(config, &login.name, &logins, |i| {
            matches!(i, Integration::AwsLogin(_))
        }) {
            left_out(&login.profile, &login.name, name);
            continue;
        }
        unique(&mut login.name);
        eprintln!(
            "fob: profile '{}' (an `aws login` sign-in) as aws-login '{}' in {}",
            login.profile, login.name, login.login_region
        );
        sections.push(aws_login_toml(&login));
        new_logins.push(login.name);
    }
    if sections.is_empty() {
        eprintln!("fob: nothing new to import");
        return Ok(());
    }
    let mut key_hint = if new_users.is_empty() {
        String::new()
    } else {
        let logins: Vec<String> = new_users
            .iter()
            .map(|n| format!("`fob login {n}`"))
            .collect();
        format!(
            "; the access keys were not imported: run {} to store each one in the keychain",
            logins.join(", ")
        )
    };
    if !new_logins.is_empty() {
        let logins: Vec<String> = new_logins
            .iter()
            .map(|n| format!("`fob login {n}`"))
            .collect();
        key_hint.push_str(&format!(
            "; the `aws login` sessions stay with the AWS CLI: run {} to sign in through omnifob",
            logins.join(", ")
        ));
    }
    let toml = sections.join("\n");
    if !write {
        print!("{toml}");
        eprintln!(
            "fob: review the names, then run again with --write to append them to {}{key_hint}",
            paths::config_file()?.display()
        );
        return Ok(());
    }
    let path = append_to_config(&toml)?;
    eprintln!(
        "fob: added {} integration(s) and {new_chained} role(s) or rule(s) to {}; run `fob sync`, or `fob login <name>` for new integrations{key_hint}",
        new_portals + new_users.len() + new_logins.len(),
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backups_append_their_suffix() {
        assert_eq!(
            backup_path(std::path::Path::new("/home/me/.aws/config")),
            std::path::PathBuf::from("/home/me/.aws/config.omnifob-backup")
        );
        assert_eq!(
            backup_path(std::path::Path::new("work.ini")),
            std::path::PathBuf::from("work.ini.omnifob-backup")
        );
    }
}
