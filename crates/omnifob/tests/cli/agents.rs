//! What an agent may see and run, and the codes failures carry for it.

use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer};

use crate::support::{
    Fob, error_line, exec_child, lines, mount_portal, portal_config, sts, synced_portal, texts,
};

#[tokio::test(flavor = "multi_thread")]
async fn excluded_profiles_are_kept_from_agents_and_a_way_around_is_named() {
    let server = MockServer::start().await;
    let fob = Fob::new("exclude").with_server(&server);
    let base = format!(
        "{}[integrations.acme.chained.root]\nvia_role = \"Admin\"\n\n\
         [integrations.acme.cross_partition.gov-audit]\n\
         via_account_id = \"111111111111\"\nvia_role = \"Admin\"\n\
         role_arn = \"arn:aws-us-gov:iam::222222222222:role/GovAudit\"\n\
         audience = \"omnifob\"\nregion = \"us-gov-west-1\"\n\n\
         [agent]\nexclude_profiles = [\"acme/*/root\", \"acme/gov-audit/*\"]\n",
        portal_config("acme")
    );
    fob.write_config(&base);
    fob.sign_in("acme");
    mount_portal(&server, &[("111111111111", "Dev")]).await;
    fob.ok(&["sync"]);

    // Agents see the kept profiles marked, are refused them, and are not
    // told which open profile can walk around the exclusion.
    let output = fob.run_as_agent(&["list", "--json"]);
    assert!(output.status.success());
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    let open = |id: &str| {
        body["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .unwrap()["open_to_agents"]
            .clone()
    };
    assert_eq!(open("acme/dev/root"), json!(false), "{body}");
    assert_eq!(open("acme/gov-audit/GovAudit"), json!(false), "{body}");
    assert_eq!(open("acme/dev/Admin"), json!(true), "{body}");
    let agent_warnings = body["warnings"].to_string();
    assert!(!agent_warnings.contains("may assume"), "{agent_warnings}");
    assert!(!agent_warnings.contains("may reach"), "{agent_warnings}");
    let error = error_line(&fob.run_as_agent(&["exec", "acme/dev/root", "--", "true"]));
    assert_eq!(error["code"], "not_open_to_agents", "{error}");

    // For people, `fob list` names the open source profile and the STS action
    // to deny for each kind of excluded role.
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let warnings = body["warnings"].to_string();
    assert!(
        warnings.contains("acme/dev/Admin is open to agents and may assume acme/dev/root")
            && warnings.contains("sts:AssumeRole*"),
        "{warnings}"
    );
    assert!(
        warnings.contains("acme/dev/Admin is open to agents and may reach acme/gov-audit/GovAudit")
            && warnings.contains("sts:GetWebIdentityToken"),
        "{warnings}"
    );

    // A scope-down policy for the source answers both warnings.
    fob.write_config(&format!(
        "{base}[[agent.aws_policies]]\nprofiles = [\"acme/*/Admin\"]\n\
         policy = '{{\"Version\":\"2012-10-17\",\"Statement\":[{{\"Effect\":\"Allow\",\"NotAction\":[\"sts:AssumeRole*\",\"sts:GetWebIdentityToken\"],\"Resource\":\"*\"}}]}}'\n"
    ));
    let (stdout, _) = fob.ok(&["list", "--json"]);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let warnings = body["warnings"].to_string();
    assert!(!warnings.contains("may assume"), "{warnings}");
    assert!(!warnings.contains("may reach"), "{warnings}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_gets_no_credentials_printed() {
    let (fob, _server) = synced_portal("agent-print").await;
    for args in [
        &["creds", "acme/prod/Admin"][..],
        &["env", "acme/prod/Admin", "--shell", "bash"],
    ] {
        let output = fob.run_as_agent(args);
        let (stdout, stderr) = texts(&output);
        assert!(!output.status.success(), "{args:?}: {stdout}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(
            stderr.contains("not printing credentials into an agent's output; run the command as `fob exec acme/prod/Admin -- <command>`"),
            "{stderr}"
        );
    }
    let output = fob.run_as_agent(&["console", "acme/prod/Admin", "--print"]);
    let (stdout, stderr) = texts(&output);
    assert!(!output.status.success() && stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("not printing the console sign-in URL"),
        "{stderr}"
    );
    // credential_process hands the output to the SDK, not to the agent.
    let args = ["creds", "acme/prod/Admin", "--format", "credential-process"];
    let output = fob.run_as_agent(&args);
    assert!(output.status.success(), "{:?}", texts(&output));
    assert_eq!(texts(&output).0, fob.ok(&args).0);
    // OMNIFOB_AGENT=0 turns the detection off.
    let output = fob
        .command(&["creds", "acme/prod/Admin"])
        .env("CLAUDECODE", "1")
        .env("OMNIFOB_AGENT", "0")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", texts(&output));
    let stderr = texts(&fob.run_as_agent(&["use", "acme/prod/Admin"])).1;
    assert!(stderr.contains("starts in a new shell"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_names_profiles_in_full_and_within_its_allowlist() {
    let (fob, _server) = synced_portal("agent-select").await;
    let creds = |query: &str| fob.run_as_agent(&["creds", query, "--format", "credential-process"]);
    // A query that a person may use picks one profile; an agent must be exact.
    fob.ok(&["creds", "prod", "--format", "credential-process"]);
    let stderr = texts(&creds("prod")).1;
    assert!(
        stderr
            .contains("name the profile by its full id: 'prod' matches 1 profile: acme/prod/Admin"),
        "{stderr}"
    );
    let stderr = texts(&fob.run_as_agent(&["exec", "--", "true"])).1;
    assert!(stderr.contains("name a profile by its full id"), "{stderr}");
    assert!(creds("acme/prod/Admin").status.success());

    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nprofiles = [\"acme/dev/*\"]\n");
    fob.write_config(&config);
    assert!(creds("acme/dev/Admin").status.success());
    let output = creds("acme/prod/Admin");
    assert!(!output.status.success());
    assert!(
        texts(&output)
            .1
            .contains("acme/prod/Admin is not open to agents"),
        "{:?}",
        texts(&output)
    );
    // People are not limited by it.
    fob.ok(&["creds", "acme/prod/Admin", "--format", "credential-process"]);
}

/// Under an agent, or with `OMNIFOB_ERROR_FORMAT=json`, a failure ends with
/// a line programs read: its code and the values to act on, so the agent
/// does not depend on the wording.
#[tokio::test(flavor = "multi_thread")]
async fn failures_carry_a_code_for_agents_and_scripts() {
    let (fob, _server) = synced_portal("error-codes").await;
    let output = fob.run_as_agent(&["exec", "prod", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    let error = error_line(&output);
    assert_eq!(error["code"], "profile_ambiguous", "{error}");
    assert_eq!(error["query"], "prod", "{error}");
    assert_eq!(error["candidates"], json!(["acme/prod/Admin"]), "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("name the profile by its full id"),
        "{error}"
    );

    let error = error_line(&fob.run_as_agent(&["exec", "nothing-like-it", "--", "true"]));
    assert_eq!(error["code"], "profile_not_found", "{error}");
    let error = error_line(&fob.run_as_agent(&["creds", "acme/prod/Admin"]));
    assert_eq!(error["code"], "use_exec", "{error}");
    assert_eq!(
        error["run"], "fob exec acme/prod/Admin -- <command>",
        "{error}"
    );
    let error = error_line(&fob.run_as_agent(&["login", "nope"]));
    assert_eq!(error["code"], "integration_not_found", "{error}");
    assert_eq!(error["configured"], json!(["acme"]), "{error}");
    let missing = fob.root.join("missing.toml");
    let error = error_line(&fob.run_as_agent(&["--config", missing.to_str().unwrap(), "list"]));
    assert_eq!(error["code"], "config_invalid", "{error}");
    let error = error_line(&fob.run_as_agent(&["console", "acme/prod/Admin", "--print"]));
    assert_eq!(error["code"], "use_exec", "{error}");
    assert_eq!(error["run"], "fob console acme/prod/Admin", "{error}");
    // A marker turned off is no agent: no line for programs.
    let output = fob
        .command(&["exec", "nothing-like-it", "--", "true"])
        .env("CLAUDECODE", "0")
        .output()
        .unwrap();
    let (_, stderr) = texts(&output);
    assert!(!stderr.contains("fob-error"), "{stderr}");

    // People see the message alone, unless they ask for the line.
    let stderr = fob.fails(&["exec", "nothing-like-it", "--", "true"]);
    assert!(!stderr.contains("fob-error"), "{stderr}");
    let output = fob
        .command(&["exec", "nothing-like-it", "--", "true"])
        .env("OMNIFOB_ERROR_FORMAT", "json")
        .output()
        .unwrap();
    assert_eq!(error_line(&output)["code"], "profile_not_found");

    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nprofiles = [\"acme/dev/*\"]\n");
    fob.write_config(&config);
    let error = error_line(&fob.run_as_agent(&["exec", "acme/prod/Admin", "--", "true"]));
    assert_eq!(error["code"], "not_open_to_agents", "{error}");
    assert_eq!(error["profile"], "acme/prod/Admin", "{error}");

    fob.write_config(&portal_config("acme"));
    std::fs::remove_file(fob.secret("aws-sso/acme/token")).unwrap();
    let error = error_line(&fob.run_as_agent(&["exec", "acme/dev/Admin", "--", "true"]));
    assert_eq!(error["code"], "login_required", "{error}");
    assert_eq!(error["integration"], "acme", "{error}");
    assert_eq!(error["run"], "fob login acme", "{error}");
    // Identity Center signs in in two steps, which an agent can start.
    assert_eq!(error["two_step"], true, "{error}");
    assert_eq!(error["start"], "fob login acme --start --json", "{error}");
    assert_eq!(error["wait"], "fob login acme --wait", "{error}");
    let check_out = fob.run(&["check", "--json"]);
    assert_eq!(check_out.status.code(), Some(3));
    let (stdout, _) = texts(&check_out);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let rows = &body["results"];
    assert_eq!(rows[0]["code"], "login_required", "{body}");
    assert_eq!(rows[0]["two_step"], true, "{body}");
    // Non-exec commands requiring login exit with status 3.
    let creds_out = fob.run(&["creds", "acme/dev/Admin"]);
    assert_eq!(creds_out.status.code(), Some(3));
    // A token only the user can paste cannot.
    let mut config = portal_config("acme");
    config.push_str("\n[integrations.tok]\ntype = \"token\"\npreset = \"hetzner\"\n");
    fob.write_config(&config);
    let tok_check = fob.run(&["check", "--integration", "tok", "--json"]);
    assert_eq!(tok_check.status.code(), Some(3));
    let (stdout, _) = texts(&tok_check);
    let body: Value = serde_json::from_str(&stdout).unwrap();
    let rows = &body["results"];
    assert_eq!(rows[0]["code"], "login_required", "{body}");
    assert_eq!(rows[0]["two_step"], false, "{body}");
    assert!(rows[0].get("start").is_none(), "{body}");

    fob.write_config("[integrations.acme\nbroken");
    let error = error_line(&fob.run_as_agent(&["list"]));
    assert_eq!(error["code"], "config_invalid", "{error}");
    assert!(
        error["path"].as_str().unwrap().ends_with("config.toml"),
        "{error}"
    );
}

/// Under `[agent] max_ttl`, an Identity Center role's session, whose length
/// the permission set sets, reaches an agent's command shortened with
/// `GetScopedCredentials`: in the variables, and from the `--server`
/// endpoint the SDKs renew from.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_gets_shortened_sessions_from_the_endpoint_too() {
    let (fob, server) = synced_portal("agent-max-ttl").await;
    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nmax_ttl = \"30m\"\n");
    fob.write_config(&config);
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=GetScopedCredentials"))
        .and(body_string_contains("DurationSeconds=1800"))
        .respond_with(sts(
            "GetScopedCredentials",
            "<Credentials><AccessKeyId>ASIASCOPED</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials>",
        ))
        // Once for each command: the endpoint starts with what it has.
        .expect(2)
        .mount(&server)
        .await;
    let printed = exec_child(
        &fob,
        "acme/dev/Admin",
        &[("CLAUDECODE", "1")],
        &["AWS_ACCESS_KEY_ID"],
    );
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIASCOPED"]);
    let me = std::env::current_exe().unwrap();
    let output = fob.run_as_agent(&[
        "exec",
        "acme/dev/Admin",
        "--server",
        "--",
        me.to_str().unwrap(),
        "child_fetches_container_credentials",
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("child: AccessKeyId ASIASCOPED"), "{stdout}");
    // A person's commands get the session as it is.
    let printed = exec_child(&fob, "acme/dev/Admin", &[], &["AWS_ACCESS_KEY_ID"]);
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIA111111111111"]);
}

/// A copy of the agent skill from another release is pointed out, once
/// however many skill folders link to it: by `fob status`, and to agents
/// by `fob list`, the first command the skill has them run.
#[tokio::test(flavor = "multi_thread")]
async fn an_out_of_date_agent_skill_is_pointed_out() {
    let (fob, _server) = synced_portal("skill").await;
    let skill = |dir: &str, version: &str| {
        let dir = fob.home().join(dir).join("omnifob");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: omnifob\nmetadata:\n  fob-version: \"{version}\"\n---\n"),
        )
        .unwrap();
    };
    skill(".claude/skills", env!("CARGO_PKG_VERSION"));
    let (stdout, _) = fob.ok(&["status"]);
    assert!(!stdout.contains("Note:"), "{stdout}");
    skill(".agents/skills", "0.0.1");
    let (stdout, _) = fob.ok(&["status"]);
    let notes: Vec<&str> = stdout.lines().filter(|l| l.starts_with("Note:")).collect();
    assert_eq!(notes.len(), 1, "{stdout}");
    assert!(notes[0].contains("describes fob 0.0.1"), "{stdout}");
    assert!(notes[0].contains("original source"), "{stdout}");
    let (stdout, _) = fob.ok(&["status", "--json"]);
    let value: Value = serde_json::from_str(&stdout).unwrap();
    let current: Vec<bool> = value["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["current"].as_bool().unwrap())
        .collect();
    assert_eq!(current, [false, true], "{value}");

    let (_, stderr) = fob.ok(&["list"]);
    assert!(!stderr.contains("describes fob"), "{stderr}");
    let output = fob.run_as_agent(&["list"]);
    let (_, stderr) = texts(&output);
    assert!(stderr.contains("describes fob 0.0.1"), "{stderr}");
    assert!(stderr.contains("original source"), "{stderr}");
    assert!(!stderr.contains("npx skills"), "{stderr}");
}

/// Under an agent, `fob list` shows every profile but marks the ones
/// `[agent] profiles` keeps from it.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_sees_which_profiles_are_closed_to_it() {
    let (fob, _server) = synced_portal("agent-list").await;
    let mut config = portal_config("acme");
    config.push_str("\n[agent]\nprofiles = [\"acme/dev/*\"]\n");
    fob.write_config(&config);
    let output = fob.run_as_agent(&["list"]);
    let (stdout, _) = texts(&output);
    assert_eq!(
        lines(&stdout),
        [
            "acme/dev/Admin   dev?   admin?",
            "acme/prod/Admin  prod?  admin?  (not open to agents)"
        ]
    );
    assert!(!stdout.contains("OMNIFOB_AGENT"), "{stdout}");
    let output = fob.run_as_agent(&["list", "--json"]);
    let body: Value = serde_json::from_str(&texts(&output).0).unwrap();
    let profiles = &body["profiles"];
    assert_eq!(profiles[0]["open_to_agents"], true);
    assert_eq!(profiles[1]["open_to_agents"], false);
    // People see the list as it is.
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["acme/dev/Admin", "acme/prod/Admin"]);
    let (stdout, _) = fob.ok(&["list", "--json"]);
    assert!(!stdout.contains("open_to_agents"), "{stdout}");
}
