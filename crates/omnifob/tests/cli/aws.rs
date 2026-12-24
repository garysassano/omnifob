//! AWS: IAM users, console sign-in, discovery, import and `export aws-config`.

use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use crate::support::{
    Fob, browser_is_here, browser_sign_in, entries, error_line, exec_child, lines, pairs,
    portal_config, sts, synced_portal, texts,
};

#[tokio::test(flavor = "multi_thread")]
async fn export_writes_the_aws_config_atomically_and_rename_warns_about_it() {
    let (fob, _server) = synced_portal("export").await;
    let original = "[profile mine]\nregion = us-east-1\n";
    std::fs::write(fob.aws_config(), original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fob.aws_config(), std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    let (stdout, _) = fob.ok(&["export", "aws-config"]);
    assert!(
        stdout.contains(
            "[profile fob-acme-dev-Admin]\ncredential_process = fob creds acme/dev/Admin --format credential-process\nregion = eu-central-1\n"
        ),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(fob.aws_config()).unwrap(),
        original,
        "printed, not written"
    );

    let (_, stderr) = fob.ok(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("wrote 2 profile(s)"), "{stderr}");
    let written = std::fs::read_to_string(fob.aws_config()).unwrap();
    assert_eq!(written, format!("{original}\n{stdout}"));
    // The previous file is backed up, and no temporary file is left.
    assert_eq!(
        entries(&fob.root.join("aws")),
        ["config", "config.omnifob-backup"]
    );
    assert_eq!(
        std::fs::read_to_string(fob.root.join("aws").join("config.omnifob-backup")).unwrap(),
        original
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["config", "config.omnifob-backup"] {
            let mode = std::fs::metadata(fob.root.join("aws").join(file))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o640, "{file}");
        }
    }
    let (_, stderr) = fob.ok(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("is up to date"), "{stderr}");

    let (_, stderr) = fob.ok(&["rename", "acme", "corp"]);
    assert!(stderr.contains("profiles are now corp/..."), "{stderr}");
    assert!(stderr.contains("still has profiles for 'acme'"), "{stderr}");
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["corp/dev/Admin", "corp/prod/Admin"]);
    fob.ok(&["export", "aws-config", "--write"]);
    let exported = std::fs::read_to_string(fob.aws_config()).unwrap();
    assert!(exported.contains("creds corp/dev/Admin") && !exported.contains("acme/"));
    let (_, stderr) = fob.ok(&["rename", "corp", "acme"]);
    assert!(stderr.contains("still has profiles for 'corp'"), "{stderr}");
}

/// `fob export aws-config` refuses a prefix the AWS config cannot hold and
/// a block whose end marker is gone, writes no empty block, and names the
/// config given with `--config` in each line.
#[tokio::test(flavor = "multi_thread")]
async fn export_checks_its_prefix_and_the_existing_block() {
    let (fob, _server) = synced_portal("export-checks").await;
    let stderr = fob.fails(&["export", "aws-config", "--prefix", "my fob "]);
    assert!(stderr.contains("--prefix"), "{stderr}");
    std::fs::create_dir_all(fob.root.join("aws")).unwrap();
    let orphaned = format!("{}\n[profile x]\n", omnifob_core::import::AWS_BLOCK_BEGIN);
    std::fs::write(fob.aws_config(), &orphaned).unwrap();
    let stderr = fob.fails(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("# END omnifob"), "{stderr}");
    assert_eq!(std::fs::read_to_string(fob.aws_config()).unwrap(), orphaned);
    #[cfg(unix)]
    {
        let config = fob.config_file();
        let (stdout, _) = fob.ok(&["--config", config.to_str().unwrap(), "export", "aws-config"]);
        assert!(
            stdout.contains(&format!(
                "credential_process = fob --config {} creds acme/dev/Admin",
                config.display()
            )),
            "{stdout}"
        );
    }
}

/// An export that cannot find an integration's profiles leaves the ones it
/// wrote earlier alone, since they may well work, and says what to do.
#[tokio::test(flavor = "multi_thread")]
async fn export_never_deletes_profiles_it_could_not_look_up() {
    let (fob, _server) = synced_portal("export-skipped").await;
    let helper = "\n[integrations.helper]\ntype = \"command\"\nname = \"tool\"\ncommand = [\"false\"]\nformat = \"credential-process\"\n";
    fob.write_config(&format!("{}{helper}", portal_config("acme")));
    fob.ok(&["sync", "helper"]);
    fob.ok(&["export", "aws-config", "--write"]);
    let files = || {
        ["config", "config.omnifob-backup"]
            .map(|file| std::fs::read_to_string(fob.root.join("aws").join(file)).ok())
    };
    let before = files();
    let written = before[0].clone().unwrap();
    assert!(written.contains("creds acme/dev/Admin") && written.contains("creds helper/"));

    // Signed out, with nothing left of the last sync.
    fob.ok(&["logout", "acme"]);
    std::fs::remove_file(fob.root.join("state/omnifob/profiles.json")).unwrap();
    let output = fob.run(&["export", "aws-config", "--write"]);
    let stderr = texts(&output).1;
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    for expected in ["profiles of 'acme'", "fob login acme", "fob remove acme"] {
        assert!(stderr.contains(expected), "{expected}: {stderr}");
    }
    assert_eq!(files(), before);
    // Printing deletes nothing, so it goes on with what there is.
    let (stdout, _) = fob.ok(&["export", "aws-config"]);
    assert!(stdout.contains("creds helper/") && !stdout.contains("creds acme/"));

    // One whose profiles are not in the block has none to lose.
    let other = portal_config("other").replace("https://", "https://other-");
    fob.write_config(&format!("{other}{helper}"));
    fob.ok(&["export", "aws-config", "--write"]);
    let updated = files()[0].clone().unwrap();
    assert!(updated.contains("creds helper/") && !updated.contains("creds acme/"));

    // A config that is there and has no integrations still empties it.
    fob.write_config("");
    let (_, stderr) = fob.ok(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("removed omnifob's block"), "{stderr}");
    assert!(!files()[0].clone().unwrap().contains("omnifob"));
}

/// The AWS CLI refuses the whole file when a section is in it twice, so a
/// name the user's own section has is theirs.
#[tokio::test(flavor = "multi_thread")]
async fn export_leaves_out_names_the_file_already_has() {
    let (fob, _server) = synced_portal("export-taken").await;
    std::fs::create_dir_all(fob.root.join("aws")).unwrap();
    let mine = "[profile  fob-acme-dev-Admin] # mine\nregion = us-east-1\n";
    std::fs::write(fob.aws_config(), mine).unwrap();
    // The second run finds the block already there.
    for expected in ["wrote 1 profile(s)", "is up to date"] {
        let (_, stderr) = fob.ok(&["export", "aws-config", "--write"]);
        assert!(stderr.contains("left out acme/dev/Admin"), "{stderr}");
        assert!(stderr.contains("--prefix"), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
        let written = std::fs::read_to_string(fob.aws_config()).unwrap();
        assert!(written.starts_with(mine), "{written}");
        assert_eq!(
            written.matches("fob-acme-dev-Admin]").count(),
            1,
            "{written}"
        );
        assert!(written.contains("[profile fob-acme-prod-Admin]"));
    }
    fob.ok(&["export", "aws-config", "--write", "--prefix", "x-"]);
    let written = std::fs::read_to_string(fob.aws_config()).unwrap();
    assert!(written.contains("[profile x-acme-dev-Admin]"), "{written}");
}

/// Damaged markers are reported whether or not there is a profile to write.
#[test]
fn export_checks_the_block_without_profiles_too() {
    let fob = Fob::new("export-stray");
    fob.write_config("");
    std::fs::create_dir_all(fob.root.join("aws")).unwrap();
    std::fs::write(fob.aws_config(), "[default]\n# END omnifob\n").unwrap();
    let stderr = fob.fails(&["export", "aws-config", "--write"]);
    assert!(stderr.contains("is damaged"), "{stderr}");
}

#[test]
fn export_gives_console_sign_in_profiles_their_region() {
    let fob = Fob::new("export-login");
    fob.write_config(
        "[integrations.console]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\nregion = \"eu-central-1\"\n",
    );
    std::fs::create_dir_all(fob.keyring()).unwrap();
    let session = json!({
        "login_session": "arn:aws:iam::123456789012:user/alice",
        "account_id": "123456789012",
        "client_id": "arn:aws:signin:::devtools/same-device",
        "region": "eu-west-1",
        "refresh_token": "refresh-1",
        "dpop_key": "",
        "access_key_id": "ASIAX",
        "secret_access_key": "secret",
        "session_token": "session",
        "expires_at": "2100-01-01T00:00:00Z",
        "issued_at": "2026-01-01T00:00:00Z",
    });
    std::fs::write(fob.secret("aws-login/console/session"), session.to_string()).unwrap();
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["export", "aws-config"]);
    assert!(
        stdout.contains(
            "credential_process = fob creds console/123456789012/alice --format credential-process\nregion = eu-central-1\n"
        ),
        "{stdout}"
    );
}

#[test]
fn import_brings_in_console_sign_ins_and_skips_what_the_config_would_refuse() {
    let fob = Fob::new("import-aws");
    fob.write_config(
        "[integrations.console]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\n",
    );
    std::fs::write(
        fob.aws_config(),
        "[profile p]\r\nsso_start_url = https://acme.awsapps.com/start\r\nsso_region = us-east-1\r\n\
         sso_account_id = 111111111111\r\nsso_role_name = Admin\r\n\
         [profile Deploy]\r\nrole_arn = arn:aws:iam::222222222222:role/Deploy\r\nsource_profile = p\r\n\
         [profile deploy]\r\nrole_arn = arn:aws:iam::333333333333:role/Deploy\r\nsource_profile = p\r\n\
         [profile typo]\r\nrole_arn = arn:aws:iam::2222:role/Deploy\r\nsource_profile = p\r\n\
         [profile console]\r\nlogin_session = arn:aws:iam::111111111111:user/me\r\nregion = eu-west-1\r\n\
         [profile laptop]\r\nlogin_session = arn:aws:iam::111111111111:user/me\r\nregion = us-west-2\r\n",
    )
    .unwrap();
    let (stdout, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("skipped profile 'typo'"), "{stderr}");
    assert!(
        stderr.contains(
            "profile 'console' (an `aws login` sign-in) is already configured as 'console'"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "profile 'laptop' (an `aws login` sign-in) as aws-login 'laptop' in us-west-2"
        ),
        "{stderr}"
    );
    assert!(
        stdout.contains(
            "[integrations.laptop]\ntype = \"aws-login\"\nlogin_region = \"us-west-2\"\n"
        ),
        "{stdout}"
    );
    // One role name assumed in two accounts from the same hub permission set
    // folds into a hub-and-spoke chained rule.
    assert!(
        stdout.contains(
            "[integrations.acme.chained.\"deploy\"]\nvia_account_id = \"111111111111\"\n\
             via_role = \"Admin\"\nrole_name = \"Deploy\"\n\
             accounts = [\"222222222222\", \"333333333333\"]\n"
        ),
        "{stdout}"
    );

    let (_, stderr) = fob.ok(&["import", "aws", "--write"]);
    assert!(
        stderr.contains("`fob login laptop` to sign in through omnifob"),
        "{stderr}"
    );
    let config = omnifob_core::Config::load(&fob.config_file()).unwrap();
    assert!(matches!(
        config.integrations["laptop"],
        omnifob_core::Integration::AwsLogin(_)
    ));
    let omnifob_core::Integration::AwsSso(portal) = &config.integrations["acme"] else {
        panic!("{:?}", config.integrations.keys());
    };
    let rule = &portal.chained["deploy"];
    assert_eq!(rule.via_account_id.as_deref(), Some("111111111111"));
    assert_eq!(rule.accounts, ["222222222222", "333333333333"]);
    let (_, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("nothing new to import"), "{stderr}");
}

#[test]
fn import_folds_a_role_every_account_has_into_a_rule_once() {
    let fob = Fob::new("import-rules");
    fob.write_config("");
    let mut text = String::from(
        "[sso-session acme]\nsso_start_url = https://acme.awsapps.com/start\nsso_region = eu-west-1\n",
    );
    for (name, account) in [("dev", "111111111111"), ("prd", "222222222222")] {
        text.push_str(&format!(
            "[profile {name}-pe]\nsso_session = acme\nsso_account_id = {account}\nsso_role_name = pe\n\
             [profile {name}-root]\nsource_profile = {name}-pe\nrole_arn = arn:aws:iam::{account}:role/root\n"
        ));
    }
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (_, stderr) = fob.ok(&["import", "aws", "--write"]);
    assert!(stderr.contains("1 chained role(s)"), "{stderr}");
    let config = omnifob_core::Config::load(&fob.config_file()).unwrap();
    let omnifob_core::Integration::AwsSso(portal) = &config.integrations["acme"] else {
        panic!("{:?}", config.integrations.keys());
    };
    assert_eq!(
        portal.chained["root"].accounts,
        ["111111111111", "222222222222"]
    );

    // A third account's role is one the rule does not cover yet, so it comes
    // in as a new rule for that account; the two already covered are skipped.
    text.push_str(
        "[profile ops-pe]\nsso_session = acme\nsso_account_id = 333333333333\nsso_role_name = pe\n\
         [profile ops-root]\nsource_profile = ops-pe\nrole_arn = arn:aws:iam::333333333333:role/root\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (stdout, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("1 chained role(s) to add"), "{stderr}");
    assert!(
        stdout.contains("chained.\"root-2\"]")
            && stdout.contains("role_name = \"root\"")
            && stdout.contains("accounts = [\"333333333333\"]"),
        "{stdout}"
    );

    // Importing again adds nothing: the new rule written for the third account
    // is already covered.
    fob.ok(&["import", "aws", "--write"]);
    let (_, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("nothing new to import"), "{stderr}");

    // Another role in the same account comes in under its own label, and the
    // config still loads.
    text.push_str(
        "[profile root]\nsource_profile = ops-pe\nrole_arn = arn:aws:iam::333333333333:role/admin\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (stdout, _) = fob.ok(&["import", "aws"]);
    assert!(stdout.contains("chained.\"admin\"]"), "{stdout}");
    fob.ok(&["import", "aws", "--write"]);
    let config = omnifob_core::Config::load(&fob.config_file()).unwrap();
    let omnifob_core::Integration::AwsSso(portal) = &config.integrations["acme"] else {
        panic!("{:?}", config.integrations.keys());
    };
    assert_eq!(portal.chained["admin"].role_name, "admin");
    assert_eq!(portal.chained["admin"].accounts, ["333333333333"]);
}

/// An access key or `aws login` profile named like an integration of
/// another type comes in as `<name>-2` once, and importing again finds it
/// there instead of adding `<name>-3`.
#[test]
fn import_aws_finds_what_it_renamed_last_time() {
    let fob = Fob::new("import-aws-renamed");
    fob.write_config(
        "[integrations.work]\ntype = \"aws-sso\"\nstart_url = \"https://work.awsapps.com/start\"\nsso_region = \"eu-west-1\"\n\n\
         [integrations.laptop]\ntype = \"gcp\"\n",
    );
    let mut text = String::from(
        "[profile work]\nregion = eu-west-1\n\
         [profile ops]\nsource_profile = work\nrole_arn = arn:aws:iam::111111111111:role/ops\n\
         [profile laptop]\nlogin_session = arn:aws:iam::111111111111:user/me\nregion = us-west-2\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (_, stderr) = fob.ok(&["import", "aws", "--write"]);
    assert!(stderr.contains("as aws-iam 'work-2'"), "{stderr}");
    assert!(stderr.contains("as aws-login 'laptop-2'"), "{stderr}");

    let (_, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("nothing new to import"), "{stderr}");
    assert!(
        stderr.contains("is already configured as 'work-2'")
            && stderr.contains("is already configured as 'laptop-2'"),
        "{stderr}"
    );

    // A new role goes to the integration made last time.
    text.push_str(
        "[profile dev]\nsource_profile = work\nrole_arn = arn:aws:iam::222222222222:role/dev\n",
    );
    std::fs::write(fob.aws_config(), &text).unwrap();
    let (stdout, stderr) = fob.ok(&["import", "aws"]);
    assert!(
        stderr.contains("is configured as 'work-2'; 1 role(s) to add"),
        "{stderr}"
    );
    assert!(
        stdout.contains("[integrations.work-2.roles.\"dev\"]"),
        "{stdout}"
    );
}

/// Once the integration that took a profile's own name is gone, `work-2` may
/// or may not be what `work` was imported as, so it is not guessed: neither
/// is a second one added nor another user's roles.
#[test]
fn import_aws_leaves_out_what_it_may_have_renamed() {
    let fob = Fob::new("import-aws-gap");
    fob.write_config(
        "[integrations.work-2]\ntype = \"aws-iam\"\n\n\
         [integrations.laptop-3]\ntype = \"aws-login\"\nlogin_region = \"us-west-2\"\n",
    );
    let text = "[profile work]\nregion = eu-west-1\n\
         [profile ops]\nsource_profile = work\nrole_arn = arn:aws:iam::111111111111:role/ops\n\
         [profile laptop]\nlogin_session = arn:aws:iam::111111111111:user/me\nregion = us-west-2\n";
    std::fs::write(fob.aws_config(), text).unwrap();
    let (_, stderr) = fob.ok(&["import", "aws"]);
    for expected in [
        "fob rename work-2 work",
        "fob rename laptop-3 laptop",
        "nothing new to import",
    ] {
        assert!(stderr.contains(expected), "{expected}: {stderr}");
    }
    // As the message says.
    fob.ok(&["rename", "work-2", "work"]);
    let (stdout, _) = fob.ok(&["import", "aws"]);
    assert!(
        stdout.contains("[integrations.work.roles.\"ops\"]"),
        "{stdout}"
    );

    // A profile named `laptop-3` accounts for that integration.
    let both = format!(
        "{text}[profile laptop-3]\nlogin_session = arn:aws:iam::222222222222:user/me\nregion = us-west-2\n"
    );
    std::fs::write(fob.aws_config(), both).unwrap();
    let (_, stderr) = fob.ok(&["import", "aws"]);
    assert!(stderr.contains("as aws-login 'laptop'"), "{stderr}");
}

/// The backup is a file of its own with the config's permissions, whatever
/// was there before.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn export_backs_up_to_a_private_file() {
    use std::os::unix::fs::PermissionsExt;
    let (fob, _server) = synced_portal("export-backup").await;
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    let backup = fob.root.join("aws/config.omnifob-backup");
    let elsewhere = fob.root.join("elsewhere");
    std::fs::write(&elsewhere, "mine").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &backup).unwrap();
    for (n, original) in ["[profile a]\n", "[profile b]\n"].into_iter().enumerate() {
        std::fs::write(fob.aws_config(), original).unwrap();
        std::fs::set_permissions(fob.aws_config(), mode(0o600)).unwrap();
        fob.ok(&["export", "aws-config", "--write"]);
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), original, "{n}");
        let meta = std::fs::symlink_metadata(&backup).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        // The next one narrows it again.
        std::fs::set_permissions(&backup, mode(0o644)).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "mine");
}

/// The account whose role signed an AWS request, from the access key ID
/// `mount_role_credentials` hands out (`ASIA<account>`).
fn signing_account(request: &Request) -> String {
    let auth = request.headers["authorization"].to_str().unwrap();
    let key = auth.split("Credential=").nth(1).unwrap();
    key.trim_start_matches("ASIA")[..12].to_string()
}

/// Mocks IAM for `fob discover aws`: in each account, the permission set's
/// role, an `admin-root` role and a CDK bootstrap role trusting the
/// account, which the simulator allows, and a `lambda` role trusting a
/// service.
async fn mount_iam(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=ListRoles"))
        .respond_with(|r: &Request| {
            let account = signing_account(r);
            let trust = |principal: &str| {
                format!(
                    r#"{{"Statement":{{"Effect":"Allow","Principal":{principal},"Action":"sts:AssumeRole"}}}}"#
                )
                .bytes()
                .map(|b| match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                        (b as char).to_string()
                    }
                    _ => format!("%{b:02X}"),
                })
                .collect::<String>()
            };
            let root = trust(&format!(r#"{{"AWS":"arn:aws:iam::{account}:root"}}"#));
            let role = |path: &str, name: &str, trust: &str| {
                format!(
                    "<member><Path>{path}</Path><RoleName>{name}</RoleName><RoleId>AROA{name}</RoleId>\
                     <Arn>arn:aws:iam::{account}:role{path}{name}</Arn><CreateDate>2020-01-01T00:00:00Z</CreateDate>\
                     <AssumeRolePolicyDocument>{trust}</AssumeRolePolicyDocument></member>"
                )
            };
            let members = [
                role("/aws-reserved/sso.amazonaws.com/", "AWSReservedSSO_Admin_0123456789abcdef", &root),
                role("/", "admin-root", &root),
                role("/", &format!("cdk-hnb659fds-deploy-role-{account}-eu-west-1"), &root),
                role("/", "lambda", &trust(r#"{"Service":"lambda.amazonaws.com"}"#)),
            ]
            .concat();
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(format!(
                    r#"<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><IsTruncated>false</IsTruncated><Roles>{members}</Roles></ListRolesResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></ListRolesResponse>"#
                ))
        })
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_string_contains("Action=SimulatePrincipalPolicy"))
        .respond_with(|r: &Request| {
            let account = signing_account(r);
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/xml")
                .set_body_string(format!(
                    r#"<SimulatePrincipalPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>sts:AssumeRole</EvalActionName><EvalResourceName>arn:aws:iam::${{Account}}:${{RelativeId}}</EvalResourceName><EvalDecision>allowed</EvalDecision><ResourceSpecificResults><member><EvalResourceName>arn:aws:iam::{account}:role/admin-root</EvalResourceName><EvalResourceDecision>allowed</EvalResourceDecision></member><member><EvalResourceName>arn:aws:iam::{account}:role/cdk-hnb659fds-deploy-role-{account}-eu-west-1</EvalResourceName><EvalResourceDecision>allowed</EvalResourceDecision></member></ResourceSpecificResults></member></EvaluationResults></SimulatePrincipalPolicyResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></SimulatePrincipalPolicyResponse>"#
                ))
        })
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_writes_a_rule_for_a_role_every_account_has() {
    let (fob, server) = synced_portal("discover").await;
    mount_iam(&server).await;
    let (stdout, stderr) = fob.ok(&["discover", "aws", "acme", "--via", "Admin"]);
    assert!(stderr.contains("found 1 chained role(s)"), "{stderr}");
    assert!(
        stdout.starts_with("# Found by `fob discover aws`"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[integrations.acme.chained.\"admin-root\"]"),
        "{stdout}"
    );
    assert!(!stdout.contains("lambda"), "{stdout}");
    assert!(!stdout.contains("cdk-"), "{stdout}");
    assert!(
        stderr.contains("left out 2 CDK bootstrap or other tooling role(s); pass --all"),
        "{stderr}"
    );
    assert!(
        stderr.contains("chained.admin-root lists every account where Admin was searched"),
        "{stderr}"
    );
    // CDK bootstrap roles differ by account, so they stay tables.
    let (stdout, _) = fob.ok(&["discover", "aws", "acme", "--via", "Admin", "--all"]);
    assert!(stdout.contains("cdk-hnb659fds-deploy-role-"), "{stdout}");

    let (stdout, _) = fob.ok(&["discover", "aws", "acme", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["hidden_tooling_roles"], 2, "{json}");
    assert_eq!(json["found"].as_array().unwrap().len(), 2, "{json}");
    assert_eq!(json["found"][0]["via_role"], "Admin", "{json}");
    assert_eq!(json["found"][0]["configured"], false, "{json}");
    assert_eq!(json["found"][0]["conditions"], json!([]), "{json}");
    assert!(
        json["found"][0]["role_arn"]
            .as_str()
            .unwrap()
            .ends_with(":role/admin-root"),
        "{json}"
    );
    assert_eq!(json["skipped"], serde_json::json!([]), "{json}");
    let stderr = fob.fails(&["discover", "aws", "acme", "--json", "--write"]);
    assert!(stderr.contains("cannot be used with"), "{stderr}");

    fob.ok(&["discover", "aws", "acme", "--write"]);
    fob.ok(&["sync"]);
    let (stdout, _) = fob.ok(&["list", "root"]);
    assert_eq!(
        lines(&stdout),
        ["acme/dev/admin-root", "acme/prod/admin-root"]
    );
    // Found again, it is configured already.
    let (_, stderr) = fob.ok(&["discover", "aws", "acme"]);
    assert!(stderr.contains("nothing new found"), "{stderr}");
    let (stdout, _) = fob.ok(&["discover", "aws", "acme", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["found"][0]["configured"], true, "{json}");

    let stderr = fob.fails(&["discover", "aws", "acme", "--via", "Nobody"]);
    assert!(
        stderr.contains("no Identity Center role of 'acme' to search named Nobody"),
        "{stderr}"
    );
    let stderr = fob.fails(&["discover", "aws", "nope"]);
    assert!(stderr.contains("no integration named 'nope'"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_asks_for_a_sign_in_rather_than_finding_nothing() {
    let (fob, server) = synced_portal("discover-signed-out").await;
    mount_iam(&server).await;
    fob.ok(&["logout", "acme"]);
    let output = fob.run_as_agent(&["discover", "aws", "acme"]);
    assert!(!output.status.success());
    let error = error_line(&output);
    assert_eq!(error["code"], "login_required", "{error}");

    // Never synced, since it was never signed in: the same code.
    let fresh = Fob::new("discover-never-signed-in").with_server(&server);
    fresh.write_config(&portal_config("acme"));
    let error = error_line(&fresh.run_as_agent(&["discover", "aws", "acme"]));
    assert_eq!(error["code"], "login_required", "{error}");

    // Under an agent kept from every role, the refusal says so.
    fob.write_config(&format!(
        "{}[agent]\nprofiles = [\"other/*/*\"]\n",
        portal_config("acme")
    ));
    fob.sign_in("acme");
    let error = error_line(&fob.run_as_agent(&["discover", "aws", "acme"]));
    assert_eq!(error["code"], "not_open_to_agents", "{error}");
}

/// STS and the federation endpoint: the IAM user `me` in 123456789012, its
/// session `ASIASESSION`, roles `ASIAROLE`, and console sign-in tokens.
async fn mount_sts(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/federation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "SigninToken": "signin-1" })),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(|r: &Request| {
            let body = pairs(&String::from_utf8_lossy(&r.body));
            let credentials = |key: &str| {
                format!("<Credentials><AccessKeyId>{key}</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2100-01-01T00:00:00Z</Expiration></Credentials>")
            };
            match body.get("Action").map(String::as_str) {
                Some("GetCallerIdentity") => sts(
                    "GetCallerIdentity",
                    "<Arn>arn:aws:iam::123456789012:user/me</Arn><UserId>AIDAEXAMPLE</UserId><Account>123456789012</Account>",
                ),
                Some("GetSessionToken") => sts("GetSessionToken", &credentials("ASIASESSION")),
                Some("AssumeRole") => sts(
                    "AssumeRole",
                    &format!(
                        "{}<AssumedRoleUser><AssumedRoleId>AROA:omnifob</AssumedRoleId><Arn>arn:aws:sts::222222222222:assumed-role/Deploy/omnifob</Arn></AssumedRoleUser>",
                        credentials("ASIAROLE")
                    ),
                ),
                _ => ResponseTemplate::new(400),
            }
        })
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mfa_code_no_one_can_enter_is_mfa_required() {
    let server = MockServer::start().await;
    mount_sts(&server).await;
    let fob = Fob::new("aws-iam-mfa").with_server(&server);
    fob.write_config(
        r#"[integrations.legacy]
type = "aws-iam"
region = "eu-west-1"
mfa_serial = "arn:aws:iam::123456789012:mfa/me"
"#,
    );
    fob.ok_with_stdin(
        &["login", "legacy", "--token-stdin"],
        "AKIAEXAMPLE\nlong-term-secret\n",
    );
    let output = fob.run_as_agent(&["exec", "legacy/123456789012/session", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    let error = error_line(&output);
    assert_eq!(error["code"], "mfa_required", "{error}");
    assert_eq!(error["profile"], "legacy/123456789012/session", "{error}");
    assert_eq!(
        error["run"], "fob exec legacy/123456789012/session -- true",
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_iam_user_signs_in_from_stdin_and_runs_commands() {
    let server = MockServer::start().await;
    mount_sts(&server).await;
    let fob = Fob::new("aws-iam").with_server(&server);
    fob.write_config(
        r#"[integrations.legacy]
type = "aws-iam"
region = "eu-west-1"

[integrations.legacy.roles.prod]
role_arn = "arn:aws:iam::222222222222:role/Deploy"
"#,
    );
    // The clipboard holds one value at most; the key has two.
    let stderr = fob.fails(&["login", "legacy", "--from-clipboard"]);
    assert!(stderr.contains("pipe both to --token-stdin"), "{stderr}");
    let (_, stderr) = fob.ok_with_stdin(
        &["login", "legacy", "--token-stdin"],
        "AKIAEXAMPLE\n  long-term-secret\n",
    );
    assert!(stderr.contains("legacy: 2 profiles"), "{stderr}");
    assert!(fob.secret("aws-iam/legacy/key").exists());
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(
        lines(&stdout),
        ["legacy/123456789012/session", "legacy/prod/Deploy"]
    );

    let printed = exec_child(
        &fob,
        "legacy/prod/Deploy",
        &[],
        &["AWS_ACCESS_KEY_ID", "AWS_ACCOUNT_ID", "AWS_REGION"],
    );
    assert_eq!(
        printed,
        [
            "AWS_ACCESS_KEY_ID=ASIAROLE",
            "AWS_ACCOUNT_ID=222222222222",
            "AWS_REGION=eu-west-1"
        ]
    );
    let printed = exec_child(
        &fob,
        "legacy/123456789012/session",
        &[],
        &["AWS_ACCESS_KEY_ID"],
    );
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIASESSION"]);
    // The long-term key is never handed out.
    let (stdout, _) = fob.ok(&["creds", "legacy/123456789012/session"]);
    assert!(
        !stdout.contains("AKIAEXAMPLE"),
        "the long-term key is handed out"
    );

    let (stdout, _) = fob.ok(&["console", "legacy/prod/Deploy", "--print"]);
    assert!(stdout.contains("SigninToken=signin-1"), "{stdout}");

    let (_, stderr) = fob.ok(&["logout", "legacy"]);
    assert!(stderr.contains("signed out of 'legacy'"), "{stderr}");
    assert!(!fob.secret("aws-iam/legacy/key").exists());
    let stderr = fob.fails(&["exec", "legacy/prod/Deploy", "--no-cache", "--", "true"]);
    assert!(stderr.contains("fob login legacy"), "{stderr}");
}

/// AWS Sign-In's token endpoint: a code gives `ASIALOGIN1`, each refresh
/// `ASIALOGIN2`, both for an hour.
async fn mount_aws_sign_in(server: &MockServer) {
    let id_token = {
        use base64::Engine;
        let encode = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        format!(
            "{}.{}.",
            encode(r#"{"alg":"none"}"#),
            encode(r#"{"sub":"arn:aws:iam::123456789012:user/alice"}"#)
        )
    };
    Mock::given(method("POST"))
        .and(path("/v1/token"))
        .respond_with(move |r: &Request| {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            let key = match body["grantType"].as_str() {
                Some("authorization_code") => "ASIALOGIN1",
                _ => "ASIALOGIN2",
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "accessToken": {
                    "accessKeyId": key,
                    "secretAccessKey": "secret",
                    "sessionToken": "session",
                },
                "tokenType": "aws_sigv4",
                "expiresIn": 3600,
                "refreshToken": "refresh-1",
                "idToken": id_token,
            }))
        })
        .mount(server)
        .await;
}

async fn token_requests(server: &MockServer, grant: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| {
            r.url.path() == "/v1/token"
                && serde_json::from_slice::<Value>(&r.body).unwrap()["grantType"] == grant
        })
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_console_sign_in_signs_in_in_the_browser_and_renews() {
    if !browser_is_here() {
        return;
    }
    let server = MockServer::start().await;
    mount_aws_sign_in(&server).await;
    mount_sts(&server).await;
    let fob = Fob::new("aws-login").with_server(&server);
    fob.write_config(
        "[integrations.console]\ntype = \"aws-login\"\nlogin_region = \"eu-west-1\"\n",
    );
    let stderr = fob.fails(&["login", "console", "--token-stdin"]);
    assert!(stderr.contains("it takes no token"), "{stderr}");

    let signed_in = browser_sign_in(&fob, &["login", "console", "--no-browser"], "");
    assert!(signed_in.status.success(), "{}", signed_in.stderr);
    assert_eq!(
        signed_in.query["client_id"],
        "arn:aws:signin:::devtools/same-device"
    );
    assert!(
        signed_in
            .stderr
            .contains("signed in to AWS as arn:aws:iam::123456789012:user/alice"),
        "{}",
        signed_in.stderr
    );
    let (stdout, _) = fob.ok(&["list"]);
    assert_eq!(lines(&stdout), ["console/123456789012/alice"]);
    let profile = "console/123456789012/alice";
    let printed = exec_child(&fob, profile, &[], &["AWS_ACCESS_KEY_ID", "AWS_REGION"]);
    assert_eq!(
        printed,
        ["AWS_ACCESS_KEY_ID=ASIALOGIN1", "AWS_REGION=eu-west-1"]
    );

    // Background renewal refreshes the sign-in's credentials with its
    // refresh token and DPoP key, and the next command gets them.
    assert_eq!(token_requests(&server, "refresh_token").await, 0);
    fob.age_credentials(profile, 8, 7);
    fob.ok(&["renew", profile]);
    assert_eq!(token_requests(&server, "refresh_token").await, 1);
    let printed = exec_child(&fob, profile, &[], &["AWS_ACCESS_KEY_ID"]);
    assert_eq!(printed, ["AWS_ACCESS_KEY_ID=ASIALOGIN2"]);

    let (stdout, _) = fob.ok(&["console", profile, "--print"]);
    assert!(stdout.contains("SigninToken=signin-1"), "{stdout}");
    // A working sign-in is kept.
    let (_, stderr) = fob.ok(&["login", "console", "--no-browser"]);
    assert!(!stderr.contains("signed in to AWS"), "{stderr}");
    assert_eq!(token_requests(&server, "authorization_code").await, 1);

    fob.ok(&["logout", "console"]);
    assert!(!fob.secret("aws-login/console/session").exists());
}
