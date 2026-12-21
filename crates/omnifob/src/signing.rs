//! Interactive SSH enrollment. Git owns the directory rules, the SSH agent
//! owns signing, and GitHub's settings page is the only writer on GitHub.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use dialoguer::{Confirm, Input};
use omnifob_core::process::{self, Limits};
use omnifob_core::providers::github;
use omnifob_core::{Code, Coded, Config, Integration};

use crate::cli::SigningCommand;
use crate::gh::git;

const SETTINGS: &str = "https://github.com/settings/keys";
const USER: &str = "credential.https://github.com.username";
const HEADER: &str = "# Managed by fob github signing setup\n";

pub(crate) async fn run(config: &Config, command: SigningCommand) -> Result<ExitCode> {
    let selected = match &command {
        SigningCommand::Setup { integration, .. } => {
            ensure!(
                crate::interactive(),
                "signing setup requires a human in an interactive terminal"
            );
            Some(integration)
        }
        SigningCommand::Check { integration } => integration.as_ref(),
    };
    if let Some(name) = selected {
        ensure!(
            matches!(config.integration(name)?, Integration::GitHub(_)),
            "'{name}' is not a GitHub integration"
        );
    }
    let mut count = 0;
    let mut ok = true;
    for (name, integration) in &config.integrations {
        let Integration::GitHub(account) = integration else {
            continue;
        };
        if selected.is_some_and(|s| s != name) {
            continue;
        }
        let login = &account.username;
        let id = github::profile_id(name, login);
        if crate::agent::active() && !config.agent.allows(&id) {
            if selected.is_some() {
                return Err(Coded::new(
                    Code::NotOpenToAgents,
                    format!("{id} is not open to agents"),
                )
                .with("profile", id)
                .into());
            }
            continue;
        }
        count += 1;
        if let SigningCommand::Setup {
            dir, public_key, ..
        } = &command
        {
            setup(config, name, login, dir.as_deref(), public_key.as_deref()).await?;
            for (next, candidate) in &config.integrations {
                if let Integration::GitHub(other) = candidate
                    && next != name
                    && !file(&other.username)?.exists()
                    && confirm(&format!("Set up {next} ({}) next?", other.username))?
                {
                    setup(config, next, &other.username, None, None).await?;
                }
            }
        } else {
            match check(login).await {
                Ok((key, scope)) => println!(
                    "{name}  {login}  {}  registered  {scope}  signing untested",
                    key.fingerprint
                ),
                Err(e) => {
                    println!("{name}  {login}  {e:#}");
                    ok = false;
                }
            }
        }
    }
    ensure!(count > 0, "no GitHub integrations available");
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

struct PublicKey {
    text: String,
    blob: Vec<u8>,
    fingerprint: String,
}

impl PublicKey {
    fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        ensure!(
            text.len() <= 16384 && !text.contains(['\n', '\r']),
            "expected one OpenSSH public key"
        );
        let mut words = text.split_ascii_whitespace();
        let kind = words.next().context("missing key type")?;
        ensure!(
            ["ssh-", "ecdsa-", "sk-"]
                .iter()
                .any(|k| kind.starts_with(k)),
            "expected a public SSH key"
        );
        let data = words.next().context("missing public key data")?;
        let blob = STANDARD.decode(data).context("invalid SSH public key")?;
        let text = format!("{kind} {data}");
        // Never send a comment, private key or arbitrary file to the clipboard.
        let result = process::run(
            Command::new("ssh-keygen").args(["-l", "-E", "sha256", "-f", "-"]),
            Some(format!("{text}\n").as_bytes()),
            Limits::PROBE,
        )?
        .success()
        .context("ssh-keygen rejected the public key")?;
        let fingerprint = std::str::from_utf8(&result)?
            .split_ascii_whitespace()
            .nth(1)
            .filter(|s| s.starts_with("SHA256:"))
            .context("missing SSH fingerprint")?
            .to_owned();
        Ok(Self {
            text,
            blob,
            fingerprint,
        })
    }

    fn read(path: &Path) -> Result<Self> {
        ensure!(
            path.extension().is_some_and(|s| s == "pub"),
            "select an OpenSSH .pub file"
        );
        let meta = path.metadata().context("cannot read the public key file")?;
        ensure!(
            meta.is_file() && meta.len() <= 16384,
            "expected a small public key file"
        );
        Self::parse(&std::fs::read_to_string(path)?)
    }
}

fn home() -> Result<PathBuf> {
    std::env::home_dir()
        .filter(|p| p.is_absolute())
        .context("cannot find the home directory")
}

fn file(login: &str) -> Result<PathBuf> {
    Ok(home()?
        .join(".config/git")
        .join(format!("omnifob-{}.inc", login.to_ascii_lowercase())))
}

fn git_path(path: &Path) -> Result<String> {
    let path = path.to_str().context("use a UTF-8 path")?;
    ensure!(
        !path.chars().any(char::is_control),
        "control character in Git path"
    );
    if cfg!(windows) {
        Ok(path.trim_start_matches(r"\\?\").replace('\\', "/"))
    } else {
        Ok(path.to_owned())
    }
}

fn setting(args: &[&str], key: &str) -> Result<Option<String>> {
    let result = process::run(
        git().arg("config").args(args).args(["--get", key]),
        None,
        Limits::PROBE,
    )?;
    if result.status.code() == Some(1) {
        return Ok(None);
    }
    let bytes = result
        .success()
        .with_context(|| format!("cannot read Git setting {key}"))?;
    Ok(Some(String::from_utf8(bytes)?.trim_end().to_owned()))
}

fn check_settings(source: &[&str], login: &str, email: &str, key: &str) -> Result<()> {
    for (name, expected) in [
        (USER, login),
        ("user.email", email),
        ("user.signingKey", key),
        ("gpg.format", "ssh"),
        ("commit.gpgSign", "true"),
    ] {
        ensure!(
            setting(source, name)?.as_deref() == Some(expected),
            "Git {name} differs from the signing setup. Inspect git config --show-origin --get {name}"
        );
    }
    if setting(source, "gpg.ssh.program")?.is_some_and(|s| s != "ssh-keygen") {
        bail!("custom gpg.ssh.program requires manual review");
    }
    Ok(())
}

async fn check(login: &str) -> Result<(PublicKey, &'static str)> {
    let (public, scope) = local_settings(login)?;
    ensure!(
        github::signing_key_registered(login, &public.blob).await?,
        "key {} is missing on GitHub",
        public.fingerprint
    );
    Ok((public, scope))
}

fn local_settings(login: &str) -> Result<(PublicKey, &'static str)> {
    let path = file(login)?;
    ensure!(
        path.is_file(),
        "not configured by fob. Run fob github signing setup"
    );
    let path = git_path(&path)?;
    let source = ["--file", &path, "--no-includes"];
    let key = setting(&source, "user.signingKey")?.context("missing signing key")?;
    let public = PublicKey::parse(
        key.strip_prefix("key::")
            .context("expected a pinned public key")?,
    )?;
    let email = setting(&source, "user.email")?.context("missing committer email")?;
    check_settings(&source, login, &email, &key)?;
    let rules = rules_for(&path)?;
    ensure!(!rules.is_empty(), "missing global Git includeIf rule");
    let mut scope = "directory rule only";
    if let Some(dir) = git_dir()? {
        let global = setting(&["--global", "--includes"], USER)?;
        let effective = setting(&[], USER)?;
        if rules.iter().any(|rule| matches_tree(rule, &dir))
            || [global, effective]
                .iter()
                .flatten()
                .any(|user| user.eq_ignore_ascii_case(login))
        {
            check_settings(&["--global", "--includes"], login, &email, &key)?;
            check_settings(&[], login, &email, &key)?;
            scope = "repository settings match";
        }
    }
    Ok((public, scope))
}

fn git_dir() -> Result<Option<String>> {
    let result = process::run(
        git().args(["rev-parse", "--absolute-git-dir"]),
        None,
        Limits::PROBE,
    )?;
    result
        .success()
        .map(|bytes| Ok(String::from_utf8(bytes)?.trim_end().to_owned()))
        .transpose()
}

// Check even if an overriding include changed both the HTTPS and signing identity.
fn matches_tree(rule: &str, dir: &str) -> bool {
    let Some((kind, root)) = rule.trim_end_matches(".path").split_once(':') else {
        return false;
    };
    if kind.ends_with("/i") {
        dir.to_lowercase().starts_with(&root.to_lowercase())
    } else {
        dir.starts_with(root)
    }
}

fn rules_for(path: &str) -> Result<Vec<String>> {
    let result = process::run(
        git().args([
            "config",
            "--global",
            "--no-includes",
            "-z",
            "--get-regexp",
            r"^includeif\.gitdir(/i)?:.*\.path$",
        ]),
        None,
        Limits::PROBE,
    )?;
    if result.status.code() == Some(1) {
        return Ok(vec![]);
    }
    let bytes = result
        .success()
        .context("cannot read global Git directory rules")?;
    Ok(std::str::from_utf8(&bytes)?
        .split('\0')
        .filter_map(|s| s.split_once('\n'))
        .filter(|(_, value)| *value == path)
        .map(|(rule, _)| rule.to_owned())
        .collect())
}

fn confirm(question: &str) -> Result<bool> {
    Ok(Confirm::new()
        .with_prompt(question)
        .default(false)
        .interact()?)
}

fn prompt(question: &str) -> Result<String> {
    Ok(Input::<String>::new()
        .with_prompt(question)
        .interact_text()?)
}

fn choose_key(login: &str, path: Option<&Path>, existing: Option<&str>) -> Result<PublicKey> {
    if let Some(path) = path {
        return PublicKey::read(path);
    }
    if let Some(text) = existing.and_then(|s| s.strip_prefix("key::")) {
        let key = PublicKey::parse(text)?;
        if confirm(&format!("Reuse {} for {login}?", key.fingerprint))? {
            return Ok(key);
        }
    }
    if !confirm("Generate a dedicated Ed25519 key with OpenSSH?")? {
        return PublicKey::read(Path::new(&prompt("Path to your SSH agent's .pub file")?));
    }
    let dir = home()?.join(".ssh");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("sign-{login}"));
    let public = path.with_extension("pub");
    ensure!(
        !path.try_exists()? && !public.try_exists()?,
        "key path already exists. Select an existing .pub file or create a new key at a different path"
    );
    eprintln!(
        "Enter a nonempty passphrase directly into ssh-keygen. Keep the private file outside any agent sandbox."
    );
    ensure!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-C", "git-signing", "-f"])
            .arg(&path)
            .status()?
            .success(),
        "ssh-keygen failed"
    );
    ensure!(
        !process::run(
            Command::new("ssh-keygen")
                .args(["-y", "-P", "", "-f"])
                .arg(&path),
            None,
            Limits::PROBE
        )?
        .status
        .success(),
        "the key has an empty passphrase. No enrollment attempted. Protect or replace the key before retrying"
    );
    eprintln!(
        "Add {} to your SSH agent in a trusted terminal. Require per-use approval where supported.",
        path.display()
    );
    ensure!(
        confirm("Ready to test the signer?")?,
        "key created. Resume with --public-key {}",
        public.display()
    );
    PublicKey::read(&public)
}

// Test exactly what Git will use, without loading config, templates or hooks
// from the working repository or executing a configured signing program.
fn test_signature(key: &PublicKey) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let dir = scratch.path();
    let allowed = dir.join("allowed");
    std::fs::write(
        &allowed,
        format!("test@example.invalid namespaces=\"git\" {}\n", key.text),
    )?;
    let invoke = |args: &[&str]| -> Result<()> {
        let mut cmd = git();
        cmd.current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", dir.join("empty"))
            .env("GIT_CEILING_DIRECTORIES", dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "gpg.format=ssh",
                "-c",
                &format!("user.signingKey=key::{}", key.text),
                "-c",
                &format!("gpg.ssh.allowedSignersFile={}", git_path(&allowed)?),
            ])
            .args(args);
        let done = process::run(
            &mut cmd,
            None,
            Limits {
                timeout: Duration::from_secs(90),
                ..Limits::PROBE
            },
        )?;
        ensure!(
            done.status.success(),
            "Git {} failed in the signing test. Check Git, OpenSSH and the key loaded in your SSH agent",
            args[0]
        );
        Ok(())
    };
    invoke(&["init", "--quiet", "--template="])?;
    invoke(&[
        "commit",
        "--allow-empty",
        "--quiet",
        "-S",
        "-m",
        "Local signing test",
    ])?;
    invoke(&["verify-commit", "HEAD"])
}

async fn enroll(config: &Config, name: &str, login: &str, key: &PublicKey) -> Result<()> {
    if github::signing_key_registered(login, &key.blob).await? {
        eprintln!("Already registered with {login}.");
        return Ok(());
    }
    eprintln!(
        "Check that GitHub shows {login}. Choose New SSH key → Signing Key and paste the public key. Confirm {}.",
        key.fingerprint
    );
    if confirm("Copy the public key to the clipboard?")?
        && crate::clipboard::write(&key.text).is_ok()
    {
        eprintln!("Copied the public key.");
    } else {
        eprintln!("{}", key.text);
    }
    if let Err(e) = crate::browser::open(config, name, SETTINGS) {
        eprintln!("Could not open the browser ({e}). Open {SETTINGS}");
    }
    eprintln!("Waiting up to two minutes for the public key on {login}…");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let Ok(found) =
            tokio::time::timeout_at(deadline, github::signing_key_registered(login, &key.blob))
                .await
        else {
            break;
        };
        if found? {
            return Ok(());
        }
    }
    bail!(
        "registration not confirmed for {login}. Check the browser account and retry with the same public key. Git settings are unchanged"
    )
}

fn rule(root: &Path) -> Result<String> {
    let path = git_path(root)?;
    ensure!(
        root.parent().is_some() && !path.contains(['*', '?', '[', ']', '\\']),
        "use a dedicated Git directory without wildcard characters"
    );
    let case = if cfg!(windows) { "/i" } else { "" };
    Ok(format!("includeif.gitdir{case}:{path}/.path"))
}

async fn setup(
    config: &Config,
    name: &str,
    login: &str,
    dir: Option<&Path>,
    public_key: Option<&Path>,
) -> Result<()> {
    let path = file(login)?;
    let dest = git_path(&path)?;
    let root = match dir {
        Some(dir) => dir.to_owned(),
        None => prompt("Directory containing this account's repositories")?.into(),
    }
    .canonicalize()
    .context("cannot find the Git directory")?;
    ensure!(
        root.is_dir() && !matches_tree(&rule(&root)?, &dest),
        "choose a repository tree outside the signing configuration"
    );
    let rule = rule(&root)?;
    let rules = rules_for(&dest)?;
    for integration in config.integrations.values() {
        if let Integration::GitHub(other) = integration
            && !other.username.eq_ignore_ascii_case(login)
        {
            for other_rule in rules_for(&git_path(&file(&other.username)?)?)? {
                ensure!(
                    other_rule != rule,
                    "another GitHub account already uses this signing directory"
                );
            }
        }
    }
    ensure!(
        rules.iter().all(|r| r == &rule),
        "another directory already uses this signing configuration. Review git config --global --edit before changing it"
    );
    let before = std::fs::read_to_string(&path).or_else(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Ok(String::new())
        } else {
            Err(e)
        }
    })?;
    ensure!(
        before.is_empty() || before.starts_with(HEADER),
        "refusing to overwrite an unmanaged Git config"
    );
    let old = if before.is_empty() {
        None
    } else {
        setting(&["--file", &dest], "user.signingKey")?
    };
    let browser = &crate::browser::targets(config, name)[0].label;
    eprintln!(
        "{name} · GitHub {login} · {browser}\nGit tree {}",
        root.display()
    );
    let email = prompt("Verified GitHub committer email for this account")?;
    ensure!(
        email.contains('@')
            && !email.chars().any(|c| c.is_control()
                || c.is_whitespace()
                || matches!(c, '"' | '\\' | '#' | ';')),
        "invalid committer email"
    );
    let key = choose_key(login, public_key, old.as_deref())?;
    let pinned = format!("key::{}", key.text);
    for other in config.integrations.values() {
        if let Integration::GitHub(other) = other
            && !other.username.eq_ignore_ascii_case(login)
        {
            let other = file(&other.username)?;
            if other.is_file() {
                ensure!(
                    setting(
                        &["--file", &git_path(&other)?, "--no-includes"],
                        "user.signingKey"
                    )?
                    .as_ref()
                        != Some(&pinned),
                    "this key is pinned to another GitHub identity. Use a dedicated key"
                );
            }
        }
    }
    let text = format!(
        "{HEADER}[credential \"https://github.com\"]\n\tusername = {login}\n[user]\n\temail = {email}\n\tsigningKey = {pinned}\n[gpg]\n\tformat = ssh\n[commit]\n\tgpgSign = true\n"
    );
    eprintln!(
        "Proposed Git include {rule} → {dest}\nHTTPS username {login}\nCommitter {email}\nAutomatic SSH signing with {}",
        key.fingerprint
    );
    ensure!(
        confirm("Sign and verify a disposable local commit, then check enrollment?")?,
        "cancelled"
    );
    test_signature(&key)?;
    eprintln!("Local signature verified.");
    enroll(config, name, login, &key).await?;
    if before != text || rules.is_empty() {
        ensure!(
            confirm("Apply these Git settings to this tree?")?,
            "key registered. Git settings unchanged"
        );
        std::fs::create_dir_all(path.parent().unwrap())?;
        let edit = crate::files::FileEdit::open(path)?;
        ensure!(
            edit.text() == before && rules_for(&dest)? == rules,
            "Git settings changed during setup. Review and retry"
        );
        if before != text {
            edit.save(&text)?;
        }
        if rules.is_empty() {
            ensure!(
                git()
                    .args(["config", "--global", "--add", &rule, &dest])
                    .status()?
                    .success(),
                "Git could not add the include. Retry with the same key"
            );
        }
    }
    let (saved, scope) =
        local_settings(login).context("key registered. Review the saved Git settings")?;
    ensure!(
        saved.blob == key.blob,
        "saved signing key differs from the enrolled one"
    );
    eprintln!("Checked {scope}.");
    eprintln!(
        "Signing configured for {login}. Check GitHub's verification on your next pushed commit."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_private_and_multiline_input_without_echoing_it() {
        for input in [
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "ssh-ed25519 YWJj\nssh-ed25519 eHl6",
            "ssh-rsa ###",
        ] {
            let error = PublicKey::parse(input).err().unwrap().to_string();
            assert!(!error.contains(input));
        }
    }

    #[test]
    fn windows_directory_rules_match_components_case_insensitively() {
        let rule = "includeif.gitdir/i:C:/Git/.path";
        assert!(matches_tree(rule, "c:/git/project/.git"));
        assert!(!matches_tree(rule, "C:/git-other/project/.git"));
    }
}
