//! The config file: checking it, adding and renaming integrations, and
//! what a broken or missing one does.

use std::process::Command;

use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::support::{
    Fob, error_line, exec_child, lines, mount_portal, portal_config, synced_portal, texts,
};
#[cfg(unix)]
use crate::support::{Terminal, entries, mount_device_sign_in};

#[test]
fn bad_integration_names_are_refused_and_fob_rename_moves_integrations() {
    let fob = Fob::new("rename");
    fob.write_config(&portal_config("\"my portal\""));
    let stderr = fob.fails(&["status"]);
    assert!(stderr.contains("integration name 'my portal'"), "{stderr}");

    fob.write_config(&format!(
        "{}\n[agent]\nprofiles = [\"portal/dev/*\", \"other/*/*\"]\n",
        portal_config("portal")
    ));
    fob.sign_in("portal");
    let stderr = fob.fails(&["rename", "portal", "bad name"]);
    assert!(stderr.contains("'bad name'"), "{stderr}");

    let (_, stderr) = fob.ok(&["rename", "portal", "acme"]);
    assert!(
        stderr.contains("renamed 'portal' to 'acme' (kept the sign-in)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("renamed 'portal/...' references in")
            && stderr.contains("[agent] profiles"),
        "{stderr}"
    );
    assert!(fob.secret("aws-sso/acme/token").exists());
    assert!(!fob.secret("aws-sso/portal/token").exists());
    let config = std::fs::read_to_string(fob.config_file()).unwrap();
    assert!(config.contains("[integrations.acme]"), "{config}");
    assert!(
        config.contains(r#"profiles = ["acme/dev/*", "other/*/*"]"#),
        "{config}"
    );
    let (stdout, _) = fob.ok(&["status"]);
    assert!(
        stdout.contains("signed in until 2100-01-01 00:00 UTC"),
        "{stdout}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn config_check_validates_offline_and_sync_dry_run_previews_changes() {
    let server = MockServer::start().await;
    let fob = Fob::new("dry-run").with_server(&server);
    let initial = format!(
        "{}\n\
         [integrations.acme.chained.dev_ro]\n\
         via_role = \"Admin\"\n\
         role_name = \"ReadOnly\"\n\
         accounts = [\"111111111111\"]\n\
         \n\
         [integrations.acme.chained.prod_ro]\n\
         via_role = \"Admin\"\n\
         role_name = \"ReadOnly\"\n\
         accounts = [\"222222222222\"]\n\
         \n\
         [integrations.tok]\n\
         type = \"token\"\n\
         preset = \"hetzner\"\n",
        portal_config("acme")
    );
    fob.write_config(&initial);
    fob.sign_in("acme");
    mount_portal(
        &server,
        &[("111111111111", "Dev"), ("222222222222", "Prod")],
    )
    .await;
    fob.ok(&["sync"]);
    // Drop the mock server: every command below must stay strictly offline.
    drop(server);

    // Valid config passes `fob config check` (text and `--json`).
    let (stdout, _) = fob.ok(&["config", "check"]);
    assert!(stdout.contains("ok   "), "{stdout}");
    assert!(stdout.contains("2 integrations"), "{stdout}");
    let (stdout, _) = fob.ok(&["config", "check", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["integrations"], 2, "{body}");

    // Fold the two `chained` rules into one, add a new rule, and drop `tok`.
    let rewritten = format!(
        "{}\n\
         [integrations.acme.chained.ro]\n\
         via_role = \"Admin\"\n\
         role_name = \"ReadOnly\"\n\
         \n\
         [integrations.acme.chained.deploy]\n\
         via_role = \"Admin\"\n\
         role_name = \"Deploy\"\n\
         accounts = [\"222222222222\"]\n",
        portal_config("acme")
    );
    fob.write_config(&rewritten);
    let cache_path = fob.root.join("state").join("omnifob").join("profiles.json");
    let cache_before = std::fs::read_to_string(&cache_path).unwrap();

    // `fob sync --dry-run` evaluates offline and marks unchanged, changed,
    // added and removed profiles without writing `profiles.json`.
    let (stdout, stderr) = fob.ok(&["sync", "--dry-run"]);
    assert!(stdout.contains("  acme/dev/Admin\n"), "{stdout}");
    assert!(stdout.contains("  acme/prod/Admin\n"), "{stdout}");
    assert!(stdout.contains("~ acme/dev/ReadOnly\n"), "{stdout}");
    assert!(stdout.contains("~ acme/prod/ReadOnly\n"), "{stdout}");
    assert!(stdout.contains("+ acme/prod/Deploy\n"), "{stdout}");
    assert!(stdout.contains("- tok/default/hetzner\n"), "{stdout}");
    assert!(
        stderr.contains("2 unchanged, 1 added, 1 removed, 2 changed"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&cache_path).unwrap(), cache_before);

    // `--json` reports the proposed profiles and structured change list.
    let (stdout, _) = fob.ok(&["sync", "--dry-run", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(body["dry_run"], true, "{body}");
    let changes = body["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 4, "{body}");
    assert!(
        changes
            .iter()
            .any(|c| c["status"] == "added" && c["id"] == "acme/prod/Deploy"),
        "{body}"
    );
    assert!(
        changes
            .iter()
            .any(|c| c["status"] == "removed" && c["id"] == "tok/default/hetzner"),
        "{body}"
    );
    assert!(
        changes.iter().any(|c| {
            c["status"] == "changed"
                && c["id"] == "acme/dev/ReadOnly"
                && c["before"]["label"] == "dev_ro"
                && c["after"]["label"] == "ro"
        }),
        "{body}"
    );
    assert!(body["warnings"].is_array(), "{body}");

    // Invalid config fails `fob config check` with the standard error shape.
    let mut bad_ref = rewritten.clone();
    bad_ref.push_str("\n[directories]\n\"~/work\" = \"missing/prod/Admin\"\n");
    fob.write_config(&bad_ref);
    let output = fob.run_as_agent(&["config", "check"]);
    assert!(!output.status.success());
    let err = error_line(&output);
    assert_eq!(err["code"], "config_invalid", "{err}");
    assert!(
        err["message"].as_str().unwrap().contains(
            "[directories] '~/work': no configured integration matches 'missing/prod/Admin'"
        ),
        "{err}"
    );
    // A rule for an integration that is not there protects nothing.
    for (rule, place) in [
        ("[agent]\nprofiles = [\"acm/*/*\"]\n", "[agent] profiles: "),
        (
            "[agent]\nexclude_profiles = [\"acme/prod/*\", \"acm*e2/*/*\"]\n",
            "[agent] exclude_profiles: ",
        ),
        (
            "[[agent.aws_policies]]\nprofiles = [\"acm/*/*\"]\npolicy = '{}'\n",
            "[agent] aws_policies[0].profiles: ",
        ),
        (
            "[[labels]]\nprofiles = [\"acm/*/*\"]\nenv = \"prod\"\n",
            "labels[0].profiles: ",
        ),
        (
            "[browsers.b]\ntype = \"firefox\"\n[[browsers.b.containers]]\nprofiles = [\"acm/*/*\"]\ncolor = \"red\"\n",
            "browsers.b.containers[0].profiles: ",
        ),
    ] {
        fob.write_config(&format!("{rewritten}\n{rule}"));
        let err = error_line(&fob.run_as_agent(&["config", "check"]));
        let message = err["message"].as_str().unwrap();
        assert!(
            message.contains(&format!("{place}no configured integration matches 'acm")),
            "{rule}: {message}"
        );
        // Only the check minds: the rule may be for an integration to come.
        fob.ok(&["status"]);
    }
    fob.write_config(&format!(
        "{rewritten}\n[agent]\nprofiles = [\"*/*/*\"]\nexclude_profiles = [\"ac*/prod/*\"]\n"
    ));
    fob.ok(&["config", "check"]);
    // `~/` in a policy file is never the working directory.
    std::fs::write(fob.root.join("p.json"), "{}").unwrap();
    fob.write_config(&format!(
        "{rewritten}\n[[agent.aws_policies]]\nprofiles = [\"*/*/*\"]\npolicy_file = \"~/p.json\"\n"
    ));
    let output = fob
        .command(&["config", "check"])
        .current_dir(&fob.root)
        .env("HOME", ".")
        .env("USERPROFILE", ".")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let (_, stderr) = texts(&output);
    assert!(stderr.contains("home directory unknown"), "{stderr}");
    fob.write_config(&bad_ref);
    let output = fob.run(&["config", "check", "--json"]);
    assert!(!output.status.success());
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["code"], "config_invalid", "{body}");
    assert!(
        body["path"].as_str().unwrap().ends_with("config.toml"),
        "{body}"
    );

    // Missing `--config` file also fails `fob config check --json`.
    let missing = fob.root.join("no-such-config.toml");
    let output = fob.run(&[
        "--config",
        missing.to_str().unwrap(),
        "config",
        "check",
        "--json",
    ]);
    assert!(!output.status.success());
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    assert_eq!(body["ok"], false, "{body}");
    assert_eq!(body["code"], "config_invalid", "{body}");
}

/// A broken config.toml or profiles.json must not break the shell's
/// start-up (`fob activate`) or `fob unuse`, and `fob sync` rewrites a
/// corrupt profiles.json.
#[tokio::test(flavor = "multi_thread")]
async fn shell_commands_work_with_a_broken_config() {
    let (fob, _server) = synced_portal("broken").await;
    let profiles = fob.root.join("state").join("omnifob").join("profiles.json");
    std::fs::write(&profiles, "{ not json").unwrap();
    // Status reports, and sync starts over from no profiles.
    let (stdout, stderr) = fob.ok(&["status"]);
    assert!(
        stderr.contains("ignoring the discovered profiles"),
        "{stderr}"
    );
    assert!(stdout.contains("0 profiles"), "{stdout}");
    fob.fails(&["list"]);
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin", "acme/prod/Admin"]);

    std::fs::write(&profiles, "{ not json").unwrap();
    fob.write_config("[integrations.acme\nbroken");
    let (stdout, _) = fob.ok(&["activate", "bash"]);
    assert!(stdout.contains("fob()"), "{stdout}");
    let output = fob
        .command(&["env", "--shell", "bash", "--unset"])
        .env("OMNIFOB_VARS", "AWS_REGION")
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains("unset AWS_REGION\n"), "{stdout}");
    let stderr = fob.fails(&["use", "acme/prod/Admin"]);
    assert!(stderr.contains("needs the shell integration"), "{stderr}");
    // Commands that need the config still say what is wrong with it.
    let stderr = fob.fails(&["list"]);
    assert!(stderr.contains("parsing"), "{stderr}");
}

/// `--config` stands in for `OMNIFOB_CONFIG`.
#[tokio::test(flavor = "multi_thread")]
async fn the_config_flag_names_the_config_file() {
    let (fob, _server) = synced_portal("config-flag").await;
    let elsewhere = fob.root.join("elsewhere.toml");
    std::fs::rename(fob.config_file(), &elsewhere).unwrap();
    fob.write_config("");
    let (stdout, _) = fob.ok(&["status"]);
    assert!(stdout.contains("No integrations configured"), "{stdout}");
    let (stdout, _) = fob.ok(&["status", "--config", elsewhere.to_str().unwrap()]);
    assert!(stdout.starts_with("Secrets: "), "{stdout}");
    assert!(
        stdout.contains("acme  aws-sso  signed in until 2100-01-01"),
        "{stdout}"
    );
}

/// A path given with `--config` has to exist, and `fob exec` fails with 125
/// when the config does not load, as for its other failures.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_or_broken_config_is_an_error() {
    let (fob, _server) = synced_portal("config-missing").await;
    let missing = fob.root.join("missing.toml");
    let stderr = fob.fails(&["status", "--config", missing.to_str().unwrap()]);
    assert!(stderr.contains("does not exist"), "{stderr}");
    let output = fob.run(&[
        "--config",
        missing.to_str().unwrap(),
        "exec",
        "acme/prod/Admin",
        "--",
        "true",
    ]);
    assert_eq!(output.status.code(), Some(125));

    fob.write_config("[integrations.acme\nbroken");
    let output = fob.run(&["exec", "acme/prod/Admin", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    let (_, stderr) = texts(&output);
    assert!(stderr.contains("parsing"), "{stderr}");
}

/// A rename that cannot write the config changes nothing, and one killed
/// after it did is finished by running it again.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_rename_that_stopped_is_undone_or_finished() {
    use std::os::unix::fs::PermissionsExt;
    let (fob, _server) = synced_portal("rename-stopped").await;
    fob.ok(&["creds", "acme/prod/Admin"]);
    let dir = fob.root.join("config");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    std::fs::copy(fob.config_file(), &config).unwrap();
    let rename =
        |old: &str, new: &str| fob.run(&["--config", config.to_str().unwrap(), "rename", old, new]);
    let allow = |mode| {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };

    let before = std::fs::read_to_string(&config).unwrap();
    allow(0o500);
    let refused = rename("acme", "corp");
    allow(0o700);
    assert!(!refused.status.success());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), before);
    let (token, moved) = (
        fob.secret("aws-sso/acme/token"),
        fob.secret("aws-sso/corp/token"),
    );
    assert!(token.exists() && !moved.exists());
    let renaming = fob.root.join("state/omnifob/renaming");
    assert!(entries(&renaming).is_empty());

    // As it is when killed with the config written.
    std::fs::write(renaming.join("acme"), "corp").unwrap();
    std::fs::copy(&token, &moved).unwrap();
    let after = before.replace("[integrations.acme", "[integrations.corp");
    std::fs::write(&config, &after).unwrap();
    let (_, stderr) = texts(&rename("acme", "corp"));
    assert!(
        stderr.contains("renamed 'acme' to 'corp' (kept the sign-in)"),
        "{stderr}"
    );
    assert!(moved.exists() && !token.exists());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), after);
    assert!(entries(&renaming).is_empty());
    let history = fob.root.join("state/omnifob/history.json");
    let history = std::fs::read_to_string(history).unwrap();
    assert!(
        history.contains("corp/prod/Admin") && !history.contains("acme/"),
        "{history}"
    );

    // Done: there is nothing left to finish.
    let (_, stderr) = texts(&rename("acme", "corp"));
    assert!(stderr.contains("already exists"), "{stderr}");
    // Another name, and only its case.
    assert!(rename("corp", "acme").status.success());
    assert!(rename("acme", "Acme").status.success());
    assert!(fob.secret("aws-sso/Acme/token").exists() && !token.exists());
    let listed = fob.run(&["--config", config.to_str().unwrap(), "list"]);
    let (listed, _) = texts(&listed);
    assert_eq!(lines(&listed), ["Acme/dev/Admin", "Acme/prod/Admin"]);
}

/// The longest names work everywhere, and a longer one is refused up front.
#[tokio::test(flavor = "multi_thread")]
async fn long_names_work_or_are_refused_at_once() {
    let fob = Fob::new("long-names");
    let config = |name: &str, label: &str| {
        fob.write_config(&format!(
            "[integrations.{name}]\ntype = \"command\"\naccount = \"{label}\"\n\
             command = [\"sh\", \"-c\", \"echo '{{\\\"env\\\":{{\\\"K\\\":\\\"v\\\"}}}}'\"]\n"
        ));
    };
    let (name, label) = ("N".repeat(64), "L".repeat(85));
    config(&name, &label);
    let (listed, _) = fob.ok(&["list"]);
    let id = lines(&listed)[0].to_string();
    assert!(id.starts_with(&name), "{id}");
    if cfg!(unix) {
        assert_eq!(exec_child(&fob, &id, &[], &["K"]), ["K=v"]);
        fob.ok(&["logout", &name]);
    }
    let longer = "N".repeat(85);
    config(&longer, &label);
    let stderr = fob.fails(&["list"]);
    assert!(stderr.contains("longer than 64 characters"), "{stderr}");
}

/// Two config files can share the state directory: using one does not drop
/// what the other synced.
#[test]
fn another_config_file_keeps_its_profiles() {
    let fob = Fob::new("two-configs");
    let token =
        |name: &str| format!("[integrations.{name}]\ntype = \"token\"\npreset = \"hetzner\"\n");
    fob.write_config(&token("one"));
    let other = fob.root.join("other.toml");
    std::fs::write(&other, token("two")).unwrap();
    let other_arg = other.to_str().unwrap();
    let stored = |name: &str| {
        let file = fob.root.join("state/omnifob/profiles.json");
        std::fs::read_to_string(file)
            .unwrap()
            .contains(&format!("{name}/default/hetzner"))
    };
    fob.ok(&["sync"]);
    fob.ok(&["--config", other_arg, "sync"]);
    assert!(stored("one") && stored("two"));
    let (listed, _) = fob.ok(&["--config", other_arg, "list"]);
    assert_eq!(lines(&listed), ["two/default/hetzner"]);
    let (listed, _) = fob.ok(&["list"]);
    assert_eq!(lines(&listed), ["one/default/hetzner"]);
    // Until that file is gone.
    std::fs::remove_file(&other).unwrap();
    fob.ok(&["sync"]);
    assert!(stored("one") && !stored("two"));
}

#[test]
fn add_writes_integrations_from_options() {
    let fob = Fob::new("add");
    let config = || std::fs::read_to_string(fob.config_file()).unwrap();

    // No config yet: `fob add` creates one.
    let (_, stderr) = fob.ok(&["add", "gcp"]);
    assert!(stderr.contains("added 'google' (gcp)"), "{stderr}");
    assert!(stderr.contains("run `fob login google`"), "{stderr}");
    assert_eq!(config(), "[integrations.google]\ntype = \"gcp\"\n");

    // The suggested name is taken now.
    let stderr = fob.fails(&["add", "gcp"]);
    assert!(
        stderr.contains("already exists") && stderr.contains("fob add <type> <name>"),
        "{stderr}"
    );

    // A regional portal URL names its instance's Region and the integration.
    fob.ok(&[
        "add",
        "aws-sso",
        "--start-url",
        "https://ssoins-1111aaaa2222bbbb.portal.eu-west-1.app.aws",
        "--region",
        "eu-central-1",
    ]);
    assert!(
        config().ends_with(
            "[integrations.ssoins-1111aaaa2222bbbb-eu-west-1]\ntype = \"aws-sso\"\n\
             start_url = \"https://ssoins-1111aaaa2222bbbb.portal.eu-west-1.app.aws\"\n\
             sso_region = \"eu-west-1\"\nregion = \"eu-central-1\"\n"
        ),
        "{}",
        config()
    );

    // What is missing, wrong or for another type fails before anything is
    // written.
    let before = config();
    for (args, expected) in [
        (
            &[
                "add",
                "aws-sso",
                "acme",
                "--start-url",
                "https://acme.awsapps.com/start",
            ][..],
            "aws-sso needs --sso-region",
        ),
        (
            &["add", "aws-login", "--login-region", "attacker.example#"],
            "not an AWS Region name",
        ),
        (
            &["add", "gcp", "work", "--tenant", "contoso"],
            "--tenant applies only to azure",
        ),
        (&["add", "token"], "name the provider's preset"),
        (&["add", "command"], "by hand"),
        (&["add"], "name the type or token preset to add"),
        (&["add", "gcp", "a b"], "integration name"),
    ] {
        let stderr = fob.fails(args);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
    assert_eq!(config(), before);

    // --print shows the TOML and writes nothing.
    let (stdout, _) = fob.ok(&[
        "add",
        "upstash",
        "--var",
        "UPSTASH_EMAIL=me@example.com",
        "--print",
    ]);
    assert_eq!(
        stdout,
        "[integrations.upstash]\ntype = \"token\"\npreset = \"upstash\"\n\
         vars = { UPSTASH_EMAIL = \"me@example.com\" }\n"
    );
    assert_eq!(config(), before);

    // --print rejects invalid values instead of printing unloadable TOML,
    // and portal names from uppercase or host:port start URLs are slugged.
    for args in [
        &[
            "add",
            "aws-sso",
            "bad",
            "--start-url",
            "not-a-url",
            "--sso-region",
            "eu-west-1",
            "--print",
        ][..],
        &["add", "aws-login", "--login-region", "bad!", "--print"][..],
        &["add", "github", "--username", "bad user", "--print"][..],
        &[
            "add",
            "upstash",
            "--var",
            "UPSTASH_EMAIL=a@b",
            "--var",
            "UPSTASH_EMAIL=c@d",
            "--print",
        ][..],
    ] {
        fob.fails(args);
    }
    let (stdout, _) = fob.ok(&[
        "add",
        "aws-sso",
        "--start-url",
        "https://Acme.awsapps.com/start",
        "--sso-region",
        "eu-west-1",
        "--print",
    ]);
    assert!(stdout.starts_with("[integrations.acme]\n"), "{stdout}");
    let (stdout, _) = fob.ok(&[
        "add",
        "aws-sso",
        "--start-url",
        "https://localhost:8443/start",
        "--sso-region",
        "eu-west-1",
        "--print",
    ]);
    assert!(stdout.starts_with("[integrations.localhost]\n"), "{stdout}");

    // `fob add github` ignores repo-local `.git/config` usernames.
    let untrusted = fob.root.join("untrusted-repo");
    std::fs::create_dir_all(&untrusted).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .arg(&untrusted)
            .env("HOME", fob.home())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "config",
                "credential.https://github.com.username",
                "attacker"
            ])
            .current_dir(&untrusted)
            .env("HOME", fob.home())
            .status()
            .unwrap()
            .success()
    );
    let output = fob
        .command(&["add", "github", "--print"])
        .current_dir(&untrusted)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "must not accept repo-local git username: {}",
        texts(&output).0
    );

    // An agent adds with options alone, and the integration is usable.
    let output = fob.run_as_agent(&[
        "add",
        "azure",
        "work",
        "--tenant",
        "contoso.onmicrosoft.com",
    ]);
    assert!(output.status.success(), "{}", texts(&output).1);
    fob.ok(&["add", "hetzner", "prod"]);
    let (stdout, _) = fob.ok(&["status"]);
    for name in [
        "google",
        "ssoins-1111aaaa2222bbbb-eu-west-1",
        "work",
        "prod",
    ] {
        assert!(stdout.contains(name), "{name}: {stdout}");
    }

    // --config may name a file that does not exist yet.
    let other = fob.root.join("other.toml");
    fob.ok(&["--config", other.to_str().unwrap(), "add", "fly"]);
    assert!(
        std::fs::read_to_string(&other)
            .unwrap()
            .contains("[integrations.fly]")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn add_aws_refuses_noninteractive_and_agent_contexts() {
    let server = MockServer::start().await;
    let fob = Fob::new("add-aws-noninteractive").with_server(&server);

    // Non-interactive `fob add aws` names the three explicit commands and never
    // guesses from method-specific flags, writes files or starts login.
    for args in [
        &["add", "aws"][..],
        &["add", "aws", "acme"][..],
        &[
            "add",
            "aws",
            "--start-url",
            "https://acme.awsapps.com/start",
            "--sso-region",
            "eu-west-1",
        ][..],
        &["add", "aws", "--login-region", "us-east-1"][..],
        &[
            "add",
            "aws",
            "--mfa-serial",
            "arn:aws:iam::111111111111:mfa/me",
        ][..],
        &["add", "aws", "--login"][..],
        &["add", "aws", "--print"][..],
    ] {
        let output = fob.run_with_stdin(args, "\n");
        let (stdout, stderr) = texts(&output);
        assert!(!output.status.success(), "{args:?}: {stdout}\n{stderr}");
        assert!(stdout.is_empty(), "{args:?}: unexpected stdout: {stdout}");
        for expected in [
            "`fob add aws-sso`",
            "`fob add aws-login`",
            "`fob add aws-iam`",
        ] {
            assert!(stderr.contains(expected), "{args:?}: {stderr}");
        }
    }
    assert!(!fob.config_file().exists());
    assert!(server.received_requests().await.unwrap().is_empty());

    // Agent mode behaves the same way and emits a structured error line.
    for args in [
        &["add", "aws"][..],
        &[
            "add",
            "aws",
            "acme",
            "--start-url",
            "https://acme.awsapps.com/start",
            "--sso-region",
            "eu-west-1",
            "--login",
        ][..],
    ] {
        let output = fob.run_as_agent(args);
        let (stdout, stderr) = texts(&output);
        assert!(!output.status.success(), "{args:?}: {stdout}\n{stderr}");
        assert!(stdout.is_empty(), "{args:?}: unexpected stdout: {stdout}");
        for expected in [
            "`fob add aws-sso`",
            "`fob add aws-login`",
            "`fob add aws-iam`",
        ] {
            assert!(stderr.contains(expected), "{args:?}: {stderr}");
        }
        let err = error_line(&output);
        assert!(
            err["message"]
                .as_str()
                .unwrap_or_default()
                .contains("fob add aws-sso"),
            "{err}"
        );
    }
    assert!(!fob.config_file().exists());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn add_aws_picker_matches_direct_commands_with_print_and_scratch_config() {
    let fob = Fob::new("add-aws-picker");

    // Expected TOML from the three explicit direct commands.
    let (direct_sso, _) = fob.ok(&[
        "add",
        "aws-sso",
        "acme",
        "--start-url",
        "https://acme.awsapps.com/start",
        "--sso-region",
        "eu-west-1",
        "--region",
        "eu-central-1",
        "--print",
    ]);
    let (direct_login, _) = fob.ok(&[
        "add",
        "aws-login",
        "console",
        "--login-region",
        "us-east-1",
        "--print",
    ]);
    let (direct_iam, _) = fob.ok(&[
        "add",
        "aws-iam",
        "iam",
        "--region",
        "eu-west-1",
        "--mfa-serial",
        "arn:aws:iam::111111111111:mfa/me",
        "--print",
    ]);

    // Drive both entry points (`fob add --print` and `fob add aws --print`)
    // through all three AWS sign-in methods and compare byte-for-byte.
    for via_top_level in [false, true] {
        let base_args: &[&str] = if via_top_level {
            &["add", "--print"]
        } else {
            &["add", "aws", "--print"]
        };

        // 1. IAM Identity Center -> aws-sso
        let mut t = Terminal::run_piped_stdout(fob.command(base_args), 100);
        if via_top_level {
            t.wait_for("What do you want to add?", 1);
            t.type_in("aws\r");
        }
        t.wait_for("How do you sign in to AWS?", 1);
        t.type_in("\r");
        t.wait_for("AWS access portal URL", 1);
        t.type_in("https://acme.awsapps.com/start\r");
        t.wait_for("Region IAM Identity Center runs in", 1);
        t.type_in("eu-west-1\r");
        t.wait_for("Region exported as AWS_REGION", 1);
        t.type_in("eu-central-1\r");
        t.wait_for("Name (the first part of its profile ids)", 1);
        t.type_in("\r");
        let (status, stdout) = t.wait_stdout();
        assert!(
            status.success(),
            "sso via_top={via_top_level}: {}",
            t.text()
        );
        assert_eq!(stdout, direct_sso);
        assert!(t.is_restored());

        // 2. AWS console sign-in -> aws-login
        let mut t = Terminal::run_piped_stdout(fob.command(base_args), 100);
        if via_top_level {
            t.wait_for("What do you want to add?", 1);
            t.type_in("aws\r");
        }
        t.wait_for("How do you sign in to AWS?", 1);
        t.type_in("\x1b[B\r");
        t.wait_for("Region to sign in through", 1);
        t.type_in("us-east-1\r");
        t.wait_for("Name (the first part of its profile ids)", 1);
        t.type_in("\r");
        let (status, stdout) = t.wait_stdout();
        assert!(
            status.success(),
            "login via_top={via_top_level}: {}",
            t.text()
        );
        assert_eq!(stdout, direct_login);
        assert!(t.is_restored());

        // 3. IAM user -> aws-iam
        let mut t = Terminal::run_piped_stdout(fob.command(base_args), 100);
        if via_top_level {
            t.wait_for("What do you want to add?", 1);
            t.type_in("aws\r");
        }
        t.wait_for("How do you sign in to AWS?", 1);
        t.type_in("\x1b[B\x1b[B\r");
        t.wait_for("Region for STS and AWS_REGION", 1);
        t.type_in("eu-west-1\r");
        t.wait_for("MFA device ARN", 1);
        t.type_in("arn:aws:iam::111111111111:mfa/me\r");
        t.wait_for("Name (the first part of its profile ids)", 1);
        t.type_in("\r");
        let (status, stdout) = t.wait_stdout();
        assert!(
            status.success(),
            "iam via_top={via_top_level}: {}",
            t.text()
        );
        assert_eq!(stdout, direct_iam);
        assert!(t.is_restored());
    }

    // Nothing was written by any --print run.
    assert!(!fob.config_file().exists());

    // Scratch config write via `fob add aws <name>` matches direct `fob add aws-login <name>`.
    let direct_fob = Fob::new("add-aws-direct-scratch");
    direct_fob.ok(&["add", "aws-login", "work", "--login-region", "eu-west-1"]);
    let mut t = Terminal::run(fob.command(&["add", "aws", "work"]), 100);
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\x1b[B\r");
    t.wait_for("Region to sign in through", 1);
    t.type_in("eu-west-1\r");
    t.wait_for("Sign in to 'work' now?", 1);
    t.type_in("n\r");
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    assert!(t.is_restored());
    assert_eq!(
        std::fs::read_to_string(fob.config_file()).unwrap(),
        std::fs::read_to_string(direct_fob.config_file()).unwrap()
    );

    // Scratch config write via top-level `fob add` matches direct `fob add aws-iam`.
    direct_fob.ok(&["add", "aws-iam", "--region", "us-east-1"]);
    let mut t = Terminal::run(fob.command(&["add"]), 100);
    t.wait_for("What do you want to add?", 1);
    t.type_in("aws\r");
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\x1b[B\x1b[B\r");
    t.wait_for("Region for STS and AWS_REGION", 1);
    t.type_in("us-east-1\r");
    t.wait_for("MFA device ARN", 1);
    t.type_in("\r");
    t.wait_for("Name (the first part of its profile ids)", 1);
    t.type_in("\r");
    t.wait_for("Sign in to 'iam' now?", 1);
    t.type_in("n\r");
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    assert!(t.is_restored());
    assert_eq!(
        std::fs::read_to_string(fob.config_file()).unwrap(),
        std::fs::read_to_string(direct_fob.config_file()).unwrap()
    );
}

/// Each answer to "How does this account sign in?" writes what its flags do,
/// and only the one under the cursor is explained.
#[cfg(unix)]
#[test]
fn add_github_picker_writes_what_the_flags_do() {
    let fob = Fob::new("add-github-picker");
    let base = ["add", "github", "me", "--username", "octocat", "--print"];
    for (down, name, flags) in [
        (0, "OAuth · GitHub CLI", &[][..]),
        (
            1,
            "OAuth · Git Credential Manager",
            &["--oauth-app", "git-credential-manager"][..],
        ),
        (2, "OAuth · Your own app", &["--oauth-app", "own"][..]),
        (3, "Token · Classic", &["--sign-in", "token"][..]),
    ] {
        let (direct, _) = fob.ok(&[&base[..], flags].concat());
        let mut t = Terminal::run_piped_stdout(fob.command(&base), 80);
        t.wait_for("Approve in the browser, as gh does.", 1);
        assert!(!t.text().contains("and paste it."), "{}", t.text());
        t.type_in(&format!("{}\r", "\x1b[B".repeat(down)));
        let (status, stdout) = t.wait_stdout();
        assert!(status.success(), "{name}: {}", t.text());
        assert_eq!(stdout, direct, "{name}");
        // Once in the list and once as the answer.
        t.wait_for(name, 2);
        assert!(t.is_restored());
    }
}

#[cfg(unix)]
#[test]
fn add_aws_picker_cancellation_validation_search_sort_and_agent_pty() {
    let fob = Fob::new("add-aws-edge-cases");
    fob.write_config("[integrations.existing]\ntype = \"gcp\"\n");
    let before = std::fs::read_to_string(fob.config_file()).unwrap();

    // Cancel at the top-level picker and at the AWS sub-picker (via Esc and Ctrl+C).
    let mut t = Terminal::run(fob.command(&["add"]), 100);
    t.wait_for("What do you want to add?", 1);
    t.type_in("\x1b");
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("Cancelled; nothing was added.", 1);
    assert!(t.is_restored());

    let mut t = Terminal::run(fob.command(&["add"]), 100);
    t.wait_for("What do you want to add?", 1);
    t.type_in("aws\r");
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\x1b");
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("Cancelled; nothing was added.", 1);
    assert!(t.is_restored());

    let mut t = Terminal::run(fob.command(&["add", "aws"]), 100);
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\x03");
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("Cancelled; nothing was added.", 1);
    assert!(t.is_restored());

    // Duplicate and invalid explicit names fail BEFORE the AWS picker opens.
    let mut t = Terminal::run(fob.command(&["add", "aws", "existing"]), 100);
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("already exists", 1);
    assert!(
        !t.text().contains("How do you sign in to AWS?"),
        "{}",
        t.text()
    );

    let mut t = Terminal::run(fob.command(&["add", "aws", "bad name"]), 100);
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("integration name", 1);
    assert!(
        !t.text().contains("How do you sign in to AWS?"),
        "{}",
        t.text()
    );

    // Mismatched flags are checked against the concrete type after picking.
    let mut t = Terminal::run(fob.command(&["add", "aws", "--tenant", "contoso"]), 100);
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\r");
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("--tenant applies only to azure, not aws-sso", 1);

    let mut t = Terminal::run(
        fob.command(&[
            "add",
            "aws",
            "--mfa-serial",
            "arn:aws:iam::111111111111:mfa/me",
        ]),
        100,
    );
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\r");
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("--mfa-serial applies only to aws-iam, not aws-sso", 1);

    // Top-level picker is searchable by AWS method (`aws-login` selects the AWS row).
    let mut t = Terminal::run_piped_stdout(fob.command(&["add", "--print"]), 100);
    t.wait_for("What do you want to add?", 1);
    t.type_in("aws-login\r");
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\x1b[B\r");
    t.wait_for("Region to sign in through", 1);
    t.type_in("eu-west-1\r");
    t.wait_for("Name (the first part of its profile ids)", 1);
    t.type_in("\r");
    let (status, stdout) = t.wait_stdout();
    assert!(status.success(), "{}", t.text());
    assert_eq!(
        stdout,
        "[integrations.console]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\n"
    );

    // Sorting (`Tab`) switches to type order and selecting a token preset still picks the exact right entry.
    let mut t = Terminal::run_piped_stdout(fob.command(&["add", "--print"]), 100);
    t.wait_for("What do you want to add?", 1);
    t.type_in("\t");
    t.wait_for("Sorted by type.", 1);
    t.type_in("hetzner\r");
    t.wait_for("Name (the first part of its profile ids)", 1);
    t.type_in("\r");
    let (status, stdout) = t.wait_stdout();
    assert!(status.success(), "{}", t.text());
    assert_eq!(
        stdout,
        "[integrations.hetzner]\ntype = \"token\"\npreset = \"hetzner\"\n"
    );

    // Agent mode refuses `fob add aws` even when attached to a PTY.
    let mut cmd = fob.command(&["add", "aws"]);
    cmd.env("CLAUDECODE", "1");
    let mut t = Terminal::run(cmd, 100);
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("fob add aws-sso", 1);
    assert!(
        !t.text().contains("How do you sign in to AWS?"),
        "{}",
        t.text()
    );

    // None of the failing, cancelled or --print runs modified the config file.
    assert_eq!(std::fs::read_to_string(fob.config_file()).unwrap(), before);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn add_aws_reaches_login_path_with_mocks() {
    let server = MockServer::start().await;
    let fob = Fob::new("add-aws-login").with_server(&server);
    mount_device_sign_in(&server).await;
    mount_portal(&server, &[("111111111111", "Dev")]).await;

    let mut cmd = fob.command(&[
        "add",
        "aws",
        "acme",
        "--start-url",
        "https://acme.awsapps.com/start",
        "--sso-region",
        "eu-west-1",
        "--login",
    ]);
    // Force device-flow sign-in so `fob login` hits the mounted mock directly
    // without launching a browser.
    cmd.env("SSH_CONNECTION", "1 2 3 4");
    let mut t = Terminal::run(cmd, 100);
    t.wait_for("How do you sign in to AWS?", 1);
    t.type_in("\r");
    t.wait_for("Region exported as AWS_REGION", 1);
    t.type_in("\r");
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    assert!(t.is_restored());

    let written = std::fs::read_to_string(fob.config_file()).unwrap();
    assert!(
        written.contains("[integrations.acme]\ntype = \"aws-sso\"\n"),
        "{written}"
    );
    assert!(fob.secret("aws-sso/acme/token").exists());
    let (stdout, _) = fob.ok(&["list"]);
    assert!(stdout.contains("acme/dev/Admin"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread")]
async fn remove_signs_out_cleans_state_and_preserves_config_on_revocation_failure() {
    let (fob, server) = synced_portal("remove-cli").await;
    let mut config = portal_config("acme");
    config.push_str(&portal_config("other").replace("acme.awsapps.com", "other.awsapps.com"));
    config.push_str("\n[directories]\n\"~/work\" = \"acme/dev/Admin\"\n");
    fob.write_config(&config);
    // Warm cached credentials and usage history for `acme`.
    fob.ok(&["creds", "acme/dev/Admin", "--format", "credential-process"]);
    let cached = fob.secret("credentials/acme/dev/Admin");
    assert!(cached.exists());
    let history_file = fob.root.join("state/omnifob/history.json");
    std::fs::write(
        &history_file,
        r#"{"used":{"acme/dev/Admin":"2026-12-20T00:00:00Z","other/dev/Admin":"2026-12-20T00:00:00Z"}}"#,
    )
    .unwrap();

    // Non-interactive without `--yes` (both `remove` and `rm`) fails without touching anything.
    for args in [&["remove", "acme"][..], &["rm", "acme"][..]] {
        let stderr = fob.fails(args);
        assert!(stderr.contains("pass --yes"), "{args:?}: {stderr}");
    }
    let output = fob.run_as_agent(&["remove", "acme"]);
    assert!(!output.status.success());
    assert!(texts(&output).1.contains("pass --yes"));
    // Non-interactive without an integration name fails naming configured integrations.
    let stderr = fob.fails(&["remove"]);
    assert!(stderr.contains("fob remove <integration>"), "{stderr}");
    // Unknown integration fails cleanly even with `--yes`.
    let stderr = fob.fails(&["remove", "missing", "--yes"]);
    assert!(
        stderr.contains("no integration named 'missing'"),
        "{stderr}"
    );
    assert!(fob.secret("aws-sso/acme/token").exists());

    // Remote revocation failure preserves config, sign-in and profiles so the user can retry.
    let fail_logout = Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(500))
        .mount_as_scoped(&server)
        .await;
    let stderr = fob.fails(&["remove", "acme", "--yes"]);
    assert!(
        stderr.contains("could not end the IAM Identity Center session")
            && stderr.contains("kept 'acme'")
            && stderr.contains("retry `fob remove acme`"),
        "{stderr}"
    );
    assert!(
        std::fs::read_to_string(fob.config_file())
            .unwrap()
            .contains("[integrations.acme]")
    );
    assert!(fob.secret("aws-sso/acme/token").exists());
    assert!(cached.exists());

    // Once remote revocation succeeds, retrying via `fob rm acme --yes` completes removal.
    drop(fail_logout);
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let (_, stderr) = fob.ok(&["rm", "acme", "--yes"]);
    assert!(
        stderr.contains("fob: signed out of 'acme'")
            && stderr.contains("fob: removed integration 'acme'")
            && stderr.contains("[directories]"),
        "{stderr}"
    );
    let updated = std::fs::read_to_string(fob.config_file()).unwrap();
    assert!(!updated.contains("[integrations.acme]"), "{updated}");
    assert!(updated.contains("[integrations.other]"), "{updated}");
    assert!(!fob.secret("aws-sso/acme/token").exists());
    assert!(!cached.exists());
    let profiles_text =
        std::fs::read_to_string(fob.root.join("state/omnifob/profiles.json")).unwrap();
    assert!(!profiles_text.contains("\"acme\""), "{profiles_text}");
    let history_text = std::fs::read_to_string(&history_file).unwrap();
    assert!(!history_text.contains("acme/dev/Admin"), "{history_text}");
    assert!(history_text.contains("other/dev/Admin"), "{history_text}");

    // Removing an already-signed-out integration reports already signed out and removes it.
    let (_, stderr) = fob.ok(&["remove", "other", "--yes"]);
    assert!(
        stderr.contains("fob: already signed out of 'other'")
            && stderr.contains("fob: removed integration 'other'"),
        "{stderr}"
    );
    assert!(
        !std::fs::read_to_string(fob.config_file())
            .unwrap()
            .contains("[integrations.other]")
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn remove_interactive_picker_and_confirmation() {
    let (fob, server) = synced_portal("remove-tty").await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let before = std::fs::read_to_string(fob.config_file()).unwrap();

    // Declining confirmation (`n`) cancels without signing out or editing config.
    let mut t = Terminal::run(fob.command(&["remove", "acme"]), 100);
    t.wait_for("Confirm removal?", 1);
    t.type_in("n\r");
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("Removal cancelled.", 1);
    assert!(t.is_restored());
    assert_eq!(std::fs::read_to_string(fob.config_file()).unwrap(), before);
    assert!(fob.secret("aws-sso/acme/token").exists());

    // Pressing Enter accepts the default `N` and cancels.
    let mut t = Terminal::run(fob.command(&["remove", "acme"]), 100);
    t.wait_for("Confirm removal?", 1);
    t.type_in("\r");
    assert!(!t.child.wait().unwrap().success());
    assert!(t.is_restored());
    assert_eq!(std::fs::read_to_string(fob.config_file()).unwrap(), before);
    assert!(fob.secret("aws-sso/acme/token").exists());

    // Interactive picker (`fob remove`) + confirming (`y`) signs out and removes the integration.
    let mut t = Terminal::run(fob.command(&["remove"]), 100);
    t.wait_for("Pick an integration to remove.", 1);
    t.type_in("\r");
    t.wait_for("Confirm removal?", 1);
    t.type_in("y\r");
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("Removed integration", 1);
    assert!(t.is_restored());
    let shown = t.text();
    assert!(
        shown.contains("✓")
            && shown.contains("Signed out of")
            && shown.contains("ended IAM Identity Center session")
            && shown.contains("Removed integration"),
        "{shown}"
    );
    assert!(
        !std::fs::read_to_string(fob.config_file())
            .unwrap()
            .contains("[integrations.acme]")
    );
    assert!(!fob.secret("aws-sso/acme/token").exists());
}

/// The question whether to remove an integration keeps no other command from
/// editing the config. What the name stands for by the time of the answer has
/// to be what was asked about: another integration of that name is kept, with
/// its sign-in.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn remove_takes_only_what_was_confirmed() {
    let (fob, server) = synced_portal("remove-changed").await;
    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let config = || std::fs::read_to_string(fob.config_file()).unwrap();

    let mut t = Terminal::run(fob.command(&["remove", "acme"]), 100);
    t.wait_for("Confirm removal?", 1);
    let changed = config().replace("eu-central-1", "eu-west-3");
    fob.write_config(&changed);
    t.type_in("y\r");
    assert!(!t.child.wait().unwrap().success());
    t.wait_for("nothing was removed", 1);
    assert_eq!(config(), changed);
    assert!(fob.secret("aws-sso/acme/token").exists());
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().all(|r| r.url.path() != "/logout"));

    // Another integration added meanwhile is no reason to stop.
    let mut t = Terminal::run(fob.command(&["remove", "acme"]), 100);
    t.wait_for("Confirm removal?", 1);
    fob.ok(&["add", "gcp", "other"]);
    t.type_in("y\r");
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    let left = config();
    assert!(!left.contains("integrations.acme"), "{left}");
    assert!(left.contains("[integrations.other]"), "{left}");
}

#[cfg(unix)]
#[test]
fn add_interactive_picker_is_sorted_and_uses_login_ui_styling() {
    let fob = Fob::new("add-tty");
    let mut t = Terminal::run(fob.command(&["add"]), 110);
    t.wait_for("What do you want to add?", 1);
    let picker_text = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        picker_text.contains("Sorted by name.")
            && picker_text.contains("AWS")
            && picker_text.contains("Identity Center · console · IAM user")
            && !picker_text.contains("Cloudflare, in the browser"),
        "{picker_text}"
    );
    // Filter by preset name, pick Hetzner Cloud, accept default name, decline sign-in now.
    t.type_in("hetzner");
    t.wait_for("token · hetzner", 1);
    t.type_in("\r");
    t.wait_for("Name (the first part of its profile ids)", 1);
    t.type_in("\r");
    t.wait_for("Sign in to 'hetzner' now?", 1);
    t.type_in("n\r");
    assert!(t.child.wait().unwrap().success(), "{}", t.text());
    t.wait_for("when ready to sign in", 1);
    let shown = dialoguer::console::strip_ansi_codes(&t.text()).into_owned();
    assert!(
        shown.contains("✓ Added integration hetzner — Token · Hetzner Cloud")
            && shown.contains("  Run `fob login hetzner` when ready to sign in")
            && !shown.contains("fob: added 'hetzner'"),
        "{shown}"
    );
}

/// A file named with `OMNIFOB_CONFIG` has to exist, as one named with
/// `--config` does: taken for an empty config, a mistyped path would drop
/// every profile synced from it. The commands that may create it still do.
#[test]
fn a_config_file_that_is_named_has_to_exist() {
    let fob = Fob::new("config-named");
    let config =
        "[integrations.one]\ntype = \"command\"\nname = \"helper\"\ncommand = [\"false\"]\n";
    fob.write_config(config);
    fob.ok(&["sync"]);
    let profiles = fob.root.join("state/omnifob/profiles.json");
    let synced = std::fs::read(&profiles).unwrap();
    std::fs::remove_file(fob.config_file()).unwrap();

    let path = fob.config_file().display().to_string();
    for args in [
        &["sync"][..],
        &["list"],
        &["status"],
        &["config", "check"],
        &["export", "aws-config", "--write"],
        &["--config", &path, "sync"],
    ] {
        let stderr = fob.fails(args);
        assert!(stderr.contains("does not exist"), "{args:?}: {stderr}");
        let named_by_variable = args[0] != "--config";
        assert_eq!(
            stderr.contains("OMNIFOB_CONFIG names"),
            named_by_variable,
            "{args:?}: {stderr}"
        );
    }
    assert_eq!(std::fs::read(&profiles).unwrap(), synced);
    let output = fob.run(&["config", "check", "--json"]);
    let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["code"], "config_invalid");

    // An empty value names no file, and the usual one may be missing.
    let output = fob
        .command(&["list"])
        .env("OMNIFOB_CONFIG", "")
        .env("XDG_CONFIG_HOME", fob.root.join("nothing-here"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", texts(&output).1);

    fob.ok(&["add", "github", "gh", "--username", "octocat"]);
    assert!(fob.config_file().exists());
    // An empty file is an empty config.
    fob.write_config("");
    fob.ok(&["config", "check"]);
}
