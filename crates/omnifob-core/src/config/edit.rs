//! Changes to `config.toml` that keep its comments and layout.

use anyhow::{Context, bail};

use super::{CloudflareTemplate, Config, check_integration_name, check_name, matches_segment};

/// The config's text as a document to edit.
fn parse(text: &str) -> anyhow::Result<toml_edit::DocumentMut> {
    text.parse()
        .map_err(|e: toml_edit::TomlError| crate::redact::toml_error(text, e.message(), e.span()))
        .context("parsing the config")
}

/// Renames an integration in the text of a config file, keeping comments,
/// layout and its sub-tables (chained roles, templates).
pub fn rename_integration(text: &str, old: &str, new: &str) -> anyhow::Result<Renamed> {
    check_integration_name(new)?;
    let mut doc = parse(text)?;
    let integrations = doc
        .get_mut("integrations")
        .and_then(|i| i.as_table_like_mut())
        .context("the config has no [integrations] table")?;
    if integrations.contains_key(new) {
        bail!("an integration named '{new}' already exists");
    }
    if !integrations.contains_key(old) {
        bail!("no integration named '{old}'");
    }
    // Every entry is taken out and put back in order, so the renamed one
    // keeps its place in an inline table and among dotted keys too, where
    // order is the order written rather than a table header's position.
    let entries: Vec<(toml_edit::Key, toml_edit::Item)> = integrations
        .iter()
        .filter_map(|(name, item)| Some((integrations.key(name)?.clone(), item.clone())))
        .collect();
    let others: Vec<String> = entries
        .iter()
        .map(|(key, _)| key.get().to_string())
        .filter(|name| name != old)
        .collect();
    integrations.clear();
    for (key, item) in entries {
        let key = if key.get() == old {
            toml_edit::Key::new(new)
                .with_leaf_decor(key.leaf_decor().clone())
                .with_dotted_decor(key.dotted_decor().clone())
        } else {
            key
        };
        integrations.entry_format(&key).or_insert(item);
    }
    let references = rename_references(&mut doc, old, new, &others);
    let text = doc.to_string();
    Config::parse(&text).context("the renamed config is not valid")?;
    Ok(Renamed { text, references })
}

/// A config renamed by [`rename_integration`].
#[derive(Debug)]
pub struct Renamed {
    /// The config's new text.
    pub text: String,
    /// Where profile ids or patterns under the old name were rewritten, as
    /// `[agent] profiles`, `[directories]`, `labels[0].profiles` or
    /// `browsers.<name>.containers[0].profiles`.
    pub references: Vec<String>,
}

/// Rewrites profile ids and patterns that start with `<old>/` to start with
/// `<new>/`. A pattern that covered `old` through a wildcard and does not
/// cover `new` gets one for `<new>/` beside it, or makes way for it when it
/// covers none of the `others`. In `[agent] profiles` and `exclude_profiles`, `[directories]`, `[[labels]]` and
/// `[[browsers.*.containers]]`, keeping comments; returns where.
fn rename_references(
    doc: &mut toml_edit::DocumentMut,
    old: &str,
    new: &str,
    others: &[String],
) -> Vec<String> {
    let prefix = format!("{old}/");
    let rewrite = |value: &mut toml_edit::Value| -> bool {
        let Some(rest) = value.as_str().and_then(|s| s.strip_prefix(&prefix)) else {
            return false;
        };
        let decor = value.decor().clone();
        let mut renamed = toml_edit::Value::from(format!("{new}/{rest}"));
        *renamed.decor_mut() = decor;
        *value = renamed;
        true
    };
    let rewrite_array = |array: Option<&mut toml_edit::Array>| -> bool {
        let Some(array) = array else {
            return false;
        };
        let mut changed = false;
        for value in array.iter_mut() {
            changed |= rewrite(value);
        }
        let covers =
            |pattern: &str, name: &str| matches_segment(pattern.as_bytes(), name.as_bytes());
        let mut i = 0;
        while let Some(value) = array.get(i) {
            i += 1;
            let Some((integration, rest)) = value.as_str().and_then(|s| s.split_once('/')) else {
                continue;
            };
            let added = format!("{new}/{rest}");
            if !covers(integration, old)
                || covers(integration, new)
                || array.iter().any(|v| v.as_str() == Some(&added))
            {
                continue;
            }
            let kept = others.iter().any(|name| covers(integration, name));
            let mut added = toml_edit::Value::from(added);
            *added.decor_mut() = value.decor().clone();
            changed = true;
            if !kept {
                array.replace_formatted(i - 1, added);
                continue;
            }
            // In front, where it takes over the line break and indentation.
            added.decor_mut().set_suffix("");
            array.insert_formatted(i - 1, added);
            if let Some(value) = array.get_mut(i) {
                value.decor_mut().set_prefix(" ");
            }
            i += 1;
        }
        changed
    };
    let rewrite_table_array = |item: Option<&mut toml_edit::Item>| -> Vec<usize> {
        let mut hits = Vec::new();
        let Some(item) = item else {
            return hits;
        };
        if let Some(tables) = item.as_array_of_tables_mut() {
            for (i, table) in tables.iter_mut().enumerate() {
                if rewrite_array(table.get_mut("profiles").and_then(|p| p.as_array_mut())) {
                    hits.push(i);
                }
            }
        } else if let Some(array) = item.as_array_mut() {
            for (i, value) in array.iter_mut().enumerate() {
                if let Some(table) = value.as_inline_table_mut()
                    && rewrite_array(table.get_mut("profiles").and_then(|p| p.as_array_mut()))
                {
                    hits.push(i);
                }
            }
        }
        hits
    };
    let mut references = Vec::new();
    if rewrite_array(
        doc.get_mut("agent")
            .and_then(|a| a.get_mut("profiles"))
            .and_then(|p| p.as_array_mut()),
    ) {
        references.push("[agent] profiles".to_string());
    }
    if rewrite_array(
        doc.get_mut("agent")
            .and_then(|a| a.get_mut("exclude_profiles"))
            .and_then(|p| p.as_array_mut()),
    ) {
        references.push("[agent] exclude_profiles".to_string());
    }
    for i in rewrite_table_array(doc.get_mut("agent").and_then(|a| a.get_mut("aws_policies"))) {
        references.push(format!("agent.aws_policies[{i}].profiles"));
    }
    if let Some(dirs) = doc
        .get_mut("directories")
        .and_then(|d| d.as_table_like_mut())
    {
        let mut changed = false;
        for (_, item) in dirs.iter_mut() {
            if let Some(value) = item.as_value_mut() {
                changed |= rewrite(value);
            }
        }
        if changed {
            references.push("[directories]".to_string());
        }
    }
    for i in rewrite_table_array(doc.get_mut("labels")) {
        references.push(format!("labels[{i}].profiles"));
    }
    if let Some(browsers) = doc.get_mut("browsers").and_then(|b| b.as_table_like_mut()) {
        for (name, browser) in browsers.iter_mut() {
            for i in rewrite_table_array(browser.get_mut("containers")) {
                references.push(format!("browsers.{name}.containers[{i}].profiles"));
            }
        }
    }
    references
}

/// Adds a template to a Cloudflare integration in the config text, keeping
/// the rest of the file as it is. An existing template of that name is
/// replaced only with `replace`.
pub fn add_cloudflare_template(
    text: &str,
    integration: &str,
    name: &str,
    template: &CloudflareTemplate,
    replace: bool,
) -> anyhow::Result<String> {
    check_name("template name", name)?;
    let mut doc = parse(text)?;
    let item = doc
        .get_mut("integrations")
        .and_then(|i| i.get_mut(integration))
        .filter(|i| i.is_table_like())
        .with_context(|| format!("no integration named '{integration}'"))?;
    let inline = item.is_inline_table();
    let table = item
        .as_table_like_mut()
        .context("an integration is a table")?;
    if table
        .get("type")
        .and_then(|t| t.as_str())
        .is_none_or(|t| t != "cloudflare")
    {
        bail!("'{integration}' is not a cloudflare integration");
    }
    if !table.contains_key("templates") {
        let templates = if inline {
            toml_edit::Item::Value(toml_edit::InlineTable::new().into())
        } else {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            toml_edit::Item::Table(t)
        };
        table.insert("templates", templates);
    }
    let templates = table
        .get_mut("templates")
        .filter(|t| t.is_table_like())
        .context("`templates` must be a table")?;
    let inline = templates.is_inline_table();
    let templates = templates
        .as_table_like_mut()
        .context("`templates` is a table")?;
    if templates.contains_key(name) && !replace {
        bail!("integration '{integration}' already has a template named '{name}'");
    }
    let mut new = toml_edit::Table::new();
    new["permissions"] =
        toml_edit::value(template.permissions.iter().collect::<toml_edit::Array>());
    if !template.optional.is_empty() {
        new["optional"] = toml_edit::value(template.optional.iter().collect::<toml_edit::Array>());
    }
    if let Some(ttl) = template.ttl {
        new["ttl"] = toml_edit::value(format!("{ttl:#}"));
    }
    if !template.r2_buckets.is_empty() {
        new["r2_buckets"] =
            toml_edit::value(template.r2_buckets.iter().collect::<toml_edit::Array>());
    }
    if template.s3 {
        new["s3"] = toml_edit::value(true);
    }
    if !template.zones.is_empty() {
        new["zones"] = toml_edit::value(template.zones.iter().collect::<toml_edit::Array>());
    }
    if let Some(ips) = &template.ips {
        new["ips"] = toml_edit::value(ips.iter().collect::<toml_edit::Array>());
    }
    let inline_entry = inline || templates.get(name).is_some_and(|old| old.is_inline_table());
    let mut new = if inline_entry {
        toml_edit::Item::Value(new.into_inline_table().into())
    } else {
        toml_edit::Item::Table(new)
    };
    match templates.get_mut(name) {
        // A replaced template keeps its place in the file and the comments
        // on its header and on the keys it still has.
        Some(old) => {
            keep_layout(old, &mut new);
            *old = new;
        }
        None => {
            templates.insert(name, new);
        }
    }
    let text = doc.to_string();
    Config::parse(&text).context("the new template does not make a valid config")?;
    Ok(text)
}

/// Gives `new` the place and comments of the item it replaces: a table's
/// header comments and position in the file, an inline table's spacing, and
/// the comments on each key both have.
fn keep_layout(old: &toml_edit::Item, new: &mut toml_edit::Item) {
    match (old, &mut *new) {
        (toml_edit::Item::Table(old), toml_edit::Item::Table(new)) => {
            new.set_position(old.position());
            *new.decor_mut() = old.decor().clone();
        }
        (toml_edit::Item::Value(old), toml_edit::Item::Value(new)) => {
            *new.decor_mut() = old.decor().clone();
        }
        _ => return,
    }
    let (Some(old), Some(new)) = (old.as_table_like(), new.as_table_like_mut()) else {
        return;
    };
    let keys: Vec<String> = new.iter().map(|(key, _)| key.to_string()).collect();
    for key in keys {
        if let (Some(old_key), Some(mut new_key)) = (old.key(&key), new.key_mut(&key)) {
            *new_key.leaf_decor_mut() = old_key.leaf_decor().clone();
            *new_key.dotted_decor_mut() = old_key.dotted_decor().clone();
        }
        if let (Some(old_value), Some(new_value)) = (
            old.get(&key).and_then(|i| i.as_value()),
            new.get_mut(&key).and_then(|i| i.as_value_mut()),
        ) {
            *new_value.decor_mut() = old_value.decor().clone();
        }
    }
}

/// A value `fob add` writes for a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewValue {
    String(String),
    /// An array of strings, as `projects`.
    Strings(Vec<String>),
    /// An inline table of strings, as a token integration's `vars`.
    Map(Vec<(String, String)>),
}

impl From<&str> for NewValue {
    fn from(s: &str) -> Self {
        NewValue::String(s.to_string())
    }
}

impl From<String> for NewValue {
    fn from(s: String) -> Self {
        NewValue::String(s)
    }
}

impl NewValue {
    fn to_toml(&self) -> toml_edit::Value {
        match self {
            NewValue::String(s) => s.as_str().into(),
            NewValue::Strings(items) => items.iter().collect::<toml_edit::Array>().into(),
            NewValue::Map(entries) => {
                let mut table = toml_edit::InlineTable::new();
                for (key, value) in entries {
                    table.insert(key, value.as_str().into());
                }
                table.into()
            }
        }
    }
}

/// An integration's table as `fob add` writes it: `[integrations.<name>]`
/// with `type` and then `keys` in order. Values are quoted as TOML needs.
pub fn integration_toml(name: &str, kind: &str, keys: &[(&str, NewValue)]) -> String {
    let mut table = toml_edit::Table::new();
    table["type"] = toml_edit::value(kind);
    for (key, value) in keys {
        table[*key] = toml_edit::Item::Value(value.to_toml());
    }
    let mut integrations = toml_edit::Table::new();
    integrations.set_implicit(true);
    integrations.insert(name, toml_edit::Item::Table(table));
    let mut doc = toml_edit::DocumentMut::new();
    doc.insert("integrations", toml_edit::Item::Table(integrations));
    doc.to_string()
}

/// Appends a new integration to the text of a config file, leaving the rest
/// of the file as it is. Fails when the name is taken or the result would not
/// load, so a bad value is reported before anything is written.
pub fn add_integration(
    text: &str,
    name: &str,
    kind: &str,
    keys: &[(&str, NewValue)],
) -> anyhow::Result<String> {
    check_integration_name(name)?;
    let existing = Config::parse(text).context("parsing the config")?;
    if existing.integrations.contains_key(name) {
        bail!("an integration named '{name}' already exists");
    }
    let text = if text.trim().is_empty() {
        integration_toml(name, kind, keys)
    } else if let Ok(mut doc) = text.parse::<toml_edit::DocumentMut>()
        && let Some(integrations) = doc
            .get_mut("integrations")
            .and_then(|i| i.as_inline_table_mut())
    {
        // When `integrations = { ... }` is an inline table, appending a
        // `[integrations.<name>]` header would be duplicate-key TOML.
        let mut table = toml_edit::InlineTable::new();
        table.insert("type", kind.into());
        for (key, value) in keys {
            table.insert(*key, value.to_toml());
        }
        integrations.insert(name, table.into());
        doc.to_string()
    } else {
        let table = integration_toml(name, kind, keys);
        let separator = if text.ends_with("\n\n") {
            ""
        } else if text.ends_with('\n') {
            "\n"
        } else {
            "\n\n"
        };
        format!("{text}{separator}{table}")
    };
    Config::parse(&text)
        .context("the new integration does not make a valid config; nothing was written")?;
    Ok(text)
}

/// Sets `key` to the string `value` in integration `name`'s table of a
/// config file's text, leaving the rest of the file as it is. Fails when
/// there is no such integration or the result would not load.
pub fn set_integration_key(
    text: &str,
    name: &str,
    key: &str,
    value: &str,
) -> anyhow::Result<String> {
    let mut doc = parse(text)?;
    let table = doc
        .get_mut("integrations")
        .and_then(|i| i.get_mut(name))
        .and_then(|t| t.as_table_like_mut())
        .with_context(|| format!("no integration named '{name}' in the config"))?;
    table.insert(key, toml_edit::value(value));
    let text = doc.to_string();
    Config::parse(&text)
        .with_context(|| format!("setting {key} for '{name}' does not make a valid config"))?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    #[test]
    fn a_key_is_set_in_one_integration_keeping_the_rest() {
        let text = "# mine\n[integrations.me] # personal\ntype = \"github\"\nusername = \"octocat\"\noauth_app = \"own\"\n\n[integrations.other]\ntype = \"github\"\nusername = \"monalisa\"\n";
        let set = set_integration_key(text, "me", "client_id", "Ov23li").unwrap();
        assert_eq!(
            set,
            text.replace(
                "oauth_app = \"own\"\n",
                "oauth_app = \"own\"\nclient_id = \"Ov23li\"\n"
            )
        );
        let error = set_integration_key(text, "nope", "client_id", "x").unwrap_err();
        assert!(error.to_string().contains("no integration named 'nope'"));
        let error = set_integration_key(text, "me", "client_id", "a b").unwrap_err();
        assert!(format!("{error:#}").contains("not an OAuth app's client ID"));
    }

    #[test]
    fn renames_keep_comments_order_and_subtables() {
        let text = "# mine\n[integrations.mine] # personal\ntype = \"aws-sso\"\nstart_url = \"https://a.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n\n[integrations.mine.chained.lab]\nvia_account_id = \"111111111111\"\nvia_role = \"A\"\nrole_name = \"R\"\naccounts = [\"222222222222\"]\n\n[integrations.cf]\ntype = \"cloudflare\"\nsign_in = \"token\"\n";
        let renamed = rename_integration(text, "mine", "aws").unwrap();
        assert_eq!(
            renamed.text,
            text.replace("integrations.mine", "integrations.aws")
        );
        assert!(renamed.references.is_empty());
        assert!(
            rename_integration(text, "mine", "cf")
                .unwrap_err()
                .to_string()
                .contains("already exists")
        );
        assert!(
            rename_integration(text, "nope", "x")
                .unwrap_err()
                .to_string()
                .contains("no integration")
        );
        for bad in ["a/b", "a b", "", "a\"b"] {
            assert!(
                rename_integration(text, "mine", bad).is_err(),
                "{bad:?} is refused"
            );
        }
    }

    #[test]
    fn renames_rewrite_profile_references_and_keep_their_comments() {
        let text = r#"[integrations.mine]
type = "aws-sso"
start_url = "https://a.awsapps.com/start"
sso_region = "eu-west-1"

[agent]
profiles = ["mine/dev/*", # dev
  "other/*/*"]
exclude_profiles = ["mine/*/root"]

[directories]
"~/code/a" = "mine/dev/Admin" # a
"~/code/b" = "other/x/Y"

[[labels]]
profiles = ["mine/*-prd/*"]
env = "prod"

[[labels]]
profiles = ["*/dev/*"]
env = "dev"

[browsers.ff]
type = "firefox"

[[browsers.ff.containers]]
profiles = ["mine/prod/*"]
color = "red"
"#;
        let renamed = rename_integration(text, "mine", "aws").unwrap();
        assert_eq!(
            renamed.references,
            [
                "[agent] profiles",
                "[agent] exclude_profiles",
                "[directories]",
                "labels[0].profiles",
                "browsers.ff.containers[0].profiles"
            ]
        );
        assert_eq!(
            renamed.text,
            text.replace("integrations.mine", "integrations.aws")
                .replace("\"mine/", "\"aws/")
        );
    }

    #[test]
    fn adds_cloudflare_templates() {
        let text = "# mine\n[integrations.cf] # work\ntype = \"cloudflare\"\nsign_in = \"token\"\n\n[integrations.mine]\ntype = \"aws-sso\"\nstart_url = \"https://a.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n";
        let template = CloudflareTemplate {
            permissions: vec!["Pages Write".into(), "Zone Read".into()],
            optional: vec![],
            ttl: Some(SignedDuration::from_mins(90)),
            ..Default::default()
        };
        let added = add_cloudflare_template(text, "cf", "pages", &template, false).unwrap();
        assert!(
            added.starts_with("# mine\n[integrations.cf] # work\n"),
            "{added}"
        );
        let config = Config::parse(&added).unwrap();
        let Integration::Cloudflare(cf) = config.integration("cf").unwrap() else {
            panic!("not cloudflare");
        };
        assert_eq!(cf.templates["pages"], template);
        let err = |r: anyhow::Result<String>| r.unwrap_err().to_string();
        assert!(
            err(add_cloudflare_template(
                &added, "cf", "pages", &template, false
            ))
            .contains("already has")
        );
        assert!(add_cloudflare_template(&added, "cf", "pages", &template, true).is_ok());
        assert!(
            err(add_cloudflare_template(text, "mine", "x", &template, false))
                .contains("not a cloudflare")
        );
        assert!(
            err(add_cloudflare_template(text, "nope", "x", &template, false))
                .contains("no integration")
        );
        for bad in ["a/b", "my pages", ""] {
            assert!(
                add_cloudflare_template(text, "cf", bad, &template, false).is_err(),
                "{bad:?} is refused"
            );
        }
    }

    #[test]
    fn replaced_templates_keep_their_place_and_comments() {
        let text = "[integrations.cf]\ntype = \"cloudflare\"\nsign_in = \"token\"\n\n# Pages deploys\n[integrations.cf.templates.pages] # CI\n# what CI needs\npermissions = [\"Pages Write\"] # deploy\nttl = \"1h\"\n\n[integrations.mine]\ntype = \"aws-sso\"\nstart_url = \"https://a.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n";
        let template = CloudflareTemplate {
            permissions: vec!["Pages Write".into(), "Zone Read".into()],
            ..Default::default()
        };
        let replaced = add_cloudflare_template(text, "cf", "pages", &template, true).unwrap();
        assert_eq!(
            replaced,
            text.replace(
                "permissions = [\"Pages Write\"] # deploy\nttl = \"1h\"\n",
                "permissions = [\"Pages Write\", \"Zone Read\"] # deploy\n"
            )
        );
    }

    #[test]
    fn inline_tables_are_edited_in_place() {
        let text = "[integrations]\ncf = { type = \"cloudflare\", sign_in = \"token\", templates = { dns = { permissions = [\"DNS Write\"] } } }\nmine = { type = \"aws-sso\", start_url = \"https://a.awsapps.com/start\", sso_region = \"eu-west-1\" }\n";
        let template = CloudflareTemplate {
            permissions: vec!["Pages Write".into()],
            ..Default::default()
        };
        let added = add_cloudflare_template(text, "cf", "pages", &template, false).unwrap();
        let config = Config::parse(&added).unwrap();
        let Integration::Cloudflare(cf) = config.integration("cf").unwrap() else {
            panic!("not cloudflare");
        };
        assert_eq!(cf.templates["pages"], template);
        assert!(cf.templates.contains_key("dns"));

        let renamed = rename_integration(text, "mine", "aws").unwrap();
        assert_eq!(renamed.text, text.replace("\nmine = ", "\naws = "));

        let whole = "integrations = { cf = { type = \"cloudflare\", sign_in = \"token\" } }\n";
        let added = add_cloudflare_template(whole, "cf", "pages", &template, false).unwrap();
        assert!(Config::parse(&added).is_ok(), "{added}");
        let renamed = rename_integration(whole, "cf", "c").unwrap();
        assert_eq!(renamed.text, whole.replace("{ cf =", "{ c ="));
        let added_int = add_integration(whole, "g", "gcp", &[]).unwrap();
        let cfg = Config::parse(&added_int).unwrap();
        assert!(cfg.integrations.contains_key("cf") && cfg.integrations.contains_key("g"));

        // An inline template inside a normal `[integrations.cf.templates]`
        // table stays inline and keeps its comment when replaced.
        let mixed = "[integrations.cf]\ntype = \"cloudflare\"\nsign_in = \"token\"\n[integrations.cf.templates]\npages = { permissions = [\"Pages Write\"] } # deploy\n";
        let replaced = add_cloudflare_template(
            mixed,
            "cf",
            "pages",
            &CloudflareTemplate {
                permissions: vec!["Pages Write".into(), "Zone Read".into()],
                ..Default::default()
            },
            true,
        )
        .unwrap();
        assert!(
            replaced.contains("pages = {") && replaced.contains("# deploy"),
            "{replaced}"
        );
        assert!(Config::parse(&replaced).is_ok(), "{replaced}");

        let policies = "[integrations.mine]\ntype = \"gcp\"\n\n[[agent.aws_policies]]\nprofiles = [\"mine/prod/*\"] # live\npolicy_file = \"~/policy.json\"\n";
        let renamed = rename_integration(policies, "mine", "work").unwrap();
        assert_eq!(renamed.references, ["agent.aws_policies[0].profiles"]);
        assert!(renamed.text.contains("profiles = [\"work/prod/*\"] # live"));

        // Inline arrays of tables in `labels` and `browsers.*.containers`
        // are rewritten by `rename_integration` too.
        let inline_refs = "labels = [{ env = \"prod\", profiles = [\"mine/*/*\"] }]\n[integrations.mine]\ntype = \"gcp\"\n[browsers.work]\ntype = \"firefox\"\ncontainers = [{ color = \"red\", profiles = [\"mine/*/*\"] }]\n";
        let renamed = rename_integration(inline_refs, "mine", "work").unwrap();
        assert_eq!(
            renamed.references,
            ["labels[0].profiles", "browsers.work.containers[0].profiles"]
        );
        assert!(renamed.text.contains("profiles = [\"work/*/*\"]"));
        assert!(!renamed.text.contains("\"mine/*/*\""));
    }

    /// A rule that covered the integration through a wildcard still does:
    /// otherwise renaming could open an excluded profile to agents.
    #[test]
    fn renames_keep_wildcard_rules_covering_the_integration() {
        let text = r#"labels = [{ env = "prod", profiles = ["m*/prod/*"] }]

[integrations.mine]
type = "gcp"

[integrations.main]
type = "gcp"

[agent]
profiles = ["*/*/*", "*i*/dev/*"]
exclude_profiles = [
  "m*/*/root", # never
  "other/*/*",
]

[[agent.aws_policies]]
profiles = ["m*e/prod/*"]
policy = "{}"
"#;
        let renamed = rename_integration(text, "mine", "work").unwrap();
        for expected in [
            r#"profiles = ["work/prod/*", "m*/prod/*"]"#,
            r#"profiles = ["*/*/*", "work/dev/*", "*i*/dev/*"]"#,
            "exclude_profiles = [\n  \"work/*/root\", \"m*/*/root\", # never\n",
            // Covered nothing else, so it would only be left over.
            r#"profiles = ["work/prod/*"]"#,
        ] {
            assert!(renamed.text.contains(expected), "{}", renamed.text);
        }
        assert_eq!(
            renamed.references,
            [
                "[agent] profiles",
                "[agent] exclude_profiles",
                "agent.aws_policies[0].profiles",
                "labels[0].profiles",
            ]
        );
        // A name the wildcard still matches needs nothing.
        let renamed = rename_integration(text, "mine", "mint").unwrap();
        assert_eq!(renamed.references, ["agent.aws_policies[0].profiles"]);
        // Nor does one the rule names already.
        let named = "[integrations.a1]\ntype = \"gcp\"\n[agent]\nexclude_profiles = [\"b/*/*\", \"a*/*/*\"]\n";
        let renamed = rename_integration(named, "a1", "b").unwrap();
        assert!(renamed.references.is_empty(), "{}", renamed.text);
    }

    #[test]
    fn added_integrations_go_at_the_end_and_must_load() {
        let keys = [
            ("start_url", "https://acme.awsapps.com/start".into()),
            ("sso_region", "eu-west-1".into()),
        ];
        // A new file holds just the integration.
        let text = add_integration("", "acme", "aws-sso", &keys).unwrap();
        assert_eq!(
            text,
            "[integrations.acme]\ntype = \"aws-sso\"\n\
             start_url = \"https://acme.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n"
        );
        // An existing file keeps its text, comments included.
        let existing =
            "# mine\n[integrations.cf] # work\ntype = \"cloudflare\"\nsign_in = \"token\"\n";
        let text = add_integration(existing, "john.doe", "gcp", &[]).unwrap();
        assert_eq!(
            text,
            format!("{existing}\n[integrations.\"john.doe\"]\ntype = \"gcp\"\n")
        );
        assert!(
            Config::parse(&text)
                .unwrap()
                .integrations
                .contains_key("john.doe")
        );
        let projects = NewValue::Strings(vec!["a".into(), "b".into()]);
        let text = add_integration(existing, "g", "gcp", &[("projects", projects)]).unwrap();
        assert!(text.ends_with("[integrations.g]\ntype = \"gcp\"\nprojects = [\"a\", \"b\"]\n"));

        // A taken name, a bad name and a value the config refuses fail
        // without a result to write.
        let err = add_integration(existing, "cf", "gcp", &[]).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        let err = add_integration(existing, "a b", "gcp", &[]).unwrap_err();
        assert!(err.to_string().contains("integration name"), "{err}");
        let bad = [
            ("start_url", "https://acme.awsapps.com/start".into()),
            ("sso_region", "attacker.example#".into()),
        ];
        let err = format!(
            "{:#}",
            add_integration("", "acme", "aws-sso", &bad).unwrap_err()
        );
        assert!(
            err.contains("nothing was written") && err.contains("not an AWS Region name"),
            "{err}"
        );
    }
}
