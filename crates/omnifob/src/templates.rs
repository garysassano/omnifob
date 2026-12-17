//! `fob cloudflare`: permissions and token templates.

use anyhow::{Context, bail};
use omnifob_core::providers::cloudflare;
use omnifob_core::{Config, Integration, paths};

use crate::cli::CloudflareCommand;
use crate::files::write_atomically;
use crate::picker::{Choice, Picker, Tone};
use crate::{App, interactive, ui};

impl App {
    pub(crate) async fn cloudflare(&self, command: CloudflareCommand) -> anyhow::Result<()> {
        let cloudflare_config = |name: &str| match self.config.integration(name)? {
            Integration::Cloudflare(c) => Ok(c.clone()),
            other => bail!(
                "'{name}' is an {} integration, not cloudflare",
                other.kind()
            ),
        };
        match command {
            CloudflareCommand::Permissions {
                integration,
                filter,
                json,
            } => {
                let config = cloudflare_config(&integration)?;
                let groups = self
                    .with_login(|| cloudflare::permission_groups(&integration, &config))
                    .await?;
                let filter = filter.map(|f| f.to_lowercase());
                let shown = groups.iter().filter(|group| {
                    filter
                        .as_ref()
                        .is_none_or(|f| group.name.to_lowercase().contains(f))
                });
                // The last part of the first scope: `account`, `zone`, `user`.
                let scope = |group: &cloudflare::PermissionGroup| {
                    group
                        .scopes
                        .first()
                        .map_or("", |s| s.rsplit('.').next().unwrap_or(s))
                        .to_string()
                };
                if json {
                    let rows: Vec<serde_json::Value> = shown
                        .map(|group| {
                            serde_json::json!({
                                "name": group.name,
                                "id": group.id,
                                "scope": scope(group),
                                "scopes": group.scopes,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                    return Ok(());
                }
                for group in shown {
                    println!("{:<50} {}", group.name, scope(group));
                }
            }
            CloudflareCommand::Templates { integration, json } => {
                let config = cloudflare_config(&integration)?;
                let mut templates = cloudflare::builtin_templates();
                templates.extend(config.templates.clone());
                if json {
                    let rows: Vec<serde_json::Value> = templates
                        .iter()
                        .map(|(name, template)| {
                            let ttl = template.ttl.unwrap_or(config.ttl);
                            serde_json::json!({
                                "name": name,
                                "builtin": !config.templates.contains_key(name),
                                "permissions": template.permissions,
                                "optional": template.optional,
                                "ttl": format!("{ttl:#}"),
                                "r2_buckets": template.r2_buckets,
                                "zones": template.zones,
                                "s3": template.s3,
                                "ips": template.ips.as_ref().unwrap_or(&config.ips),
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                    return Ok(());
                }
                for (name, template) in templates {
                    let ttl = template.ttl.unwrap_or(config.ttl);
                    println!("{name} ({ttl:#}): {}", template.permissions.join(", "));
                    if !template.optional.is_empty() {
                        println!("  when available: {}", template.optional.join(", "));
                    }
                    if !template.r2_buckets.is_empty() {
                        println!("  R2 buckets: {}", template.r2_buckets.join(", "));
                    }
                    if !template.zones.is_empty() {
                        println!("  zones: {}", template.zones.join(", "));
                    }
                    if template.s3 {
                        println!("  with R2 S3 credentials");
                    }
                    let ips = template.ips.as_ref().unwrap_or(&config.ips);
                    if !ips.is_empty() {
                        println!("  usable from: {}", ips.join(", "));
                    }
                }
            }
            CloudflareCommand::AddTemplate { .. } => unreachable!("handled in run"),
        }
        Ok(())
    }

    /// Writes a new Cloudflare template to the config and syncs, so its
    /// profiles can be used at once. `template` holds what the command line
    /// gave; without permissions, they are picked interactively.
    pub(crate) async fn add_template(
        &mut self,
        integration: &str,
        name: &str,
        mut template: omnifob_core::config::CloudflareTemplate,
        replace: bool,
    ) -> anyhow::Result<()> {
        // Before signing in or picking permissions, which the name or a bad
        // option would waste.
        omnifob_core::config::check_name("template name", name)?;
        template
            .check_options()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let config = match self.config.integration(integration)? {
            Integration::Cloudflare(c) => c.clone(),
            other => bail!(
                "'{integration}' is an {} integration, not cloudflare",
                other.kind()
            ),
        };
        if config.templates.contains_key(name) && !replace {
            bail!(
                "'{integration}' already has a template named '{name}'; add --replace to overwrite it"
            );
        }
        let groups = self
            .with_login(|| cloudflare::permission_groups(integration, &config))
            .await?;
        let permissions = if template.permissions.is_empty() {
            if !interactive() {
                bail!(
                    "name the permissions with --permission, or run this in a terminal to pick them"
                );
            }
            pick_permissions(&cloudflare::services(&groups, config.minting()))?
        } else {
            // Check the names now rather than at the first mint, and store
            // them as Cloudflare spells them.
            cloudflare::resolve_permissions(&template.permissions, &groups)?
                .into_iter()
                .map(|g| g.name.clone())
                .collect()
        };
        if permissions.is_empty() {
            bail!("no permissions picked; nothing was saved");
        }
        if cloudflare::builtin_templates().contains_key(name) {
            eprintln!(
                "fob: '{name}' replaces the built-in template of that name for '{integration}'"
            );
        }

        // Optional permissions are kept as given: an account that does not
        // offer one now may later, which is what they are for.
        template.permissions = permissions;
        let path = paths::config_file()?;
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let text = omnifob_core::config::add_cloudflare_template(
            &text,
            integration,
            name,
            &template,
            replace,
        )?;
        write_atomically(&path, &text)?;
        self.config = Config::parse(&text)?;
        eprintln!(
            "fob: added template '{name}' to '{integration}' ({}):",
            path.display()
        );
        for permission in &template.permissions {
            eprintln!("       {permission}");
        }
        for permission in &template.optional {
            eprintln!("       {permission} (when available)");
        }
        self.sync(&[integration.to_string()], false, false).await
    }
}

/// Lets the user pick services and an access level for each, the way the
/// dashboard's token form does, but searchable. Returns permission names.
pub(crate) fn pick_permissions(services: &[cloudflare::Service]) -> anyhow::Result<Vec<String>> {
    // Index of the chosen permission per service: read, write or another.
    let mut chosen: std::collections::BTreeMap<usize, String> = std::collections::BTreeMap::new();
    let mut cursor = 0;
    loop {
        let mut choices = vec![match chosen.len() {
            0 => Choice::new("Done").detail("cancel: nothing picked yet"),
            n => Choice::new("Done").detail(format!(
                "save {n} permission{}",
                if n == 1 { "" } else { "s" }
            )),
        }];
        choices.extend(services.iter().enumerate().map(|(i, s)| {
            let choice = Choice::new(s.name.as_str()).detail(s.scope().to_string());
            match chosen.get(&i) {
                Some(permission) => choice.state(Tone::Good, permission.as_str()),
                None => choice,
            }
        }));
        let picked = Picker {
            title: "Template permissions",
            prompt: "Pick a service, then its access. Pick Done to save.",
            enter: "pick",
            search: true,
            start: Some(cursor),
            sorts: Vec::new(),
        }
        .pick(&choices)?
        .ok_or_else(|| ui::cancelled("Cancelled; nothing was saved."))?;
        if picked == 0 {
            return Ok(chosen.into_values().collect());
        }
        cursor = picked;
        let index = picked - 1;
        let service = &services[index];
        let mut options: Vec<(String, Option<String>)> = Vec::new();
        if let Some(g) = &service.read {
            options.push(("Read".into(), Some(g.name.clone())));
        }
        if let Some(g) = &service.write {
            options.push(("Edit (read and write)".into(), Some(g.name.clone())));
        }
        for g in &service.other {
            options.push((g.name.clone(), Some(g.name.clone())));
        }
        if chosen.contains_key(&index) {
            options.push(("None (remove)".into(), None));
        }
        let choices: Vec<Choice> = options
            .iter()
            .map(|(label, _)| Choice::new(label.as_str()))
            .collect();
        let Some(level) = (Picker {
            title: "Template permissions",
            prompt: &format!("Access to {}:", service.name),
            enter: "pick",
            search: false,
            start: None,
            sorts: Vec::new(),
        })
        .pick(&choices)?
        else {
            continue;
        };
        match &options[level].1 {
            Some(name) => chosen.insert(index, name.clone()),
            None => chosen.remove(&index),
        };
    }
}
