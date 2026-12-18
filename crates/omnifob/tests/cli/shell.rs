//! Shell integration: `fob env`, activation and the wrapper.

#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
use serde_json::json;
use wiremock::MockServer;

use crate::support::texts;
#[cfg(unix)]
use crate::support::{FOB, Fob, lines, synced_portal};
use crate::token::{mount_token_check, token_fob};

/// The shell wrapper recognises `use` and `unuse` after `--config`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_shell_wrapper_sees_use_after_the_config_flag() {
    let (fob, _server) = synced_portal("wrapper-config").await;
    let elsewhere = fob.root.join("elsewhere.toml");
    std::fs::rename(fob.config_file(), &elsewhere).unwrap();
    let bin_dir = Path::new(FOB).parent().unwrap();
    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let base = fob.command(&[]);
    let mut bash = Command::new("bash");
    for (name, value) in base.get_envs() {
        match value {
            Some(value) => bash.env(name, value),
            None => bash.env_remove(name),
        };
    }
    let script = r#"eval "$(fob activate bash)"
fob --config "$1" use acme/prod/Admin || exit 1
echo "profile=$OMNIFOB_PROFILE"
fob --config="$1" unuse || exit 1
echo "after=${OMNIFOB_PROFILE:-none}"
fob --config "$1" use acme/prod/Admin || exit 1
# Help is printed, not run as shell code, and leaves the profile active.
fob use --help | grep -q '^Usage: fob use' || exit 2
fob unuse --help >/dev/null || exit 3
echo "kept=$OMNIFOB_PROFILE"
# A failing `unuse` fails the wrapper too.
fob --config "$1" unuse extra 2>/dev/null && exit 4
echo "still=$OMNIFOB_PROFILE"
"#;
    let output = bash
        .env("PATH", path)
        .args(["-c", script, "bash", elsewhere.to_str().unwrap()])
        .output()
        .unwrap();
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert_eq!(
        lines(&stdout),
        [
            "profile=acme/prod/Admin",
            "after=none",
            "kept=acme/prod/Admin",
            "still=acme/prod/Admin"
        ]
    );
}

/// `fob env` prints each shell's code, `--unset` removes what the active
/// profile set, and `fob activate` defines `fob use` for each shell.
#[tokio::test(flavor = "multi_thread")]
async fn env_and_activate_speak_each_shell() {
    let server = MockServer::start().await;
    mount_token_check(&server).await;
    let fob = token_fob("shells", &server);
    fob.ok_with_stdin(&["login", "tok", "--token-stdin"], "good-1\n");
    let env = |shell: &str| fob.ok(&["env", "tok/default/token", "--shell", shell]).0;
    for shell in ["bash", "zsh"] {
        let code = env(shell);
        assert!(code.contains("export EXAMPLE_TOKEN='good-1'"), "{code}");
        assert!(
            code.contains("export OMNIFOB_PROFILE='tok/default/token'"),
            "{code}"
        );
    }
    let code = env("fish");
    assert!(code.contains("set -gx EXAMPLE_TOKEN 'good-1'"), "{code}");
    let code = env("powershell");
    assert!(code.contains("$Env:EXAMPLE_TOKEN = 'good-1'"), "{code}");

    let unset = |shell: &str| {
        let output = fob
            .command(&["env", "--unset", "--shell", shell])
            .env("OMNIFOB_VARS", "EXAMPLE_TOKEN,OMNIFOB_PROFILE")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", texts(&output));
        texts(&output).0
    };
    let code = unset("bash");
    assert!(code.contains("unset EXAMPLE_TOKEN"), "{code}");
    let code = unset("fish");
    assert!(code.contains("set -e EXAMPLE_TOKEN"), "{code}");
    let code = unset("powershell");
    assert!(code.contains("Remove-Item"), "{code}");
    assert!(code.contains("EXAMPLE_TOKEN"), "{code}");

    for (shell, defines) in [
        ("bash", "fob()"),
        ("zsh", "fob()"),
        ("fish", "function fob"),
        ("powershell", "function fob"),
    ] {
        let (code, _) = fob.ok(&["activate", shell]);
        assert!(code.contains(defines), "{shell}: {code}");
    }
}

/// `fob activate` in clean Bash, Zsh, Fish and PowerShell shells, each that
/// is installed (Bash always, Zsh on macOS, and those CI requires):
/// completion, `fob use` and `fob unuse` replacing a prior profile, a config
/// path with spaces and shell metacharacters, a value that must not run as
/// code, and a broken config at startup. The fixtures in `tests/shells`
/// print `ok` or `FAIL` per check, never a value, and exit with success once
/// all have run.
#[cfg(unix)]
#[test]
fn activation_works_in_each_shell() {
    let fob = Fob::new("shells-live");
    let bin = fob.root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(FOB, bin.join("fob")).unwrap();
    std::fs::create_dir_all(fob.home()).unwrap();
    let dir = fob.root.join("conf dir $(touch PWNED);'q");
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("c&f.toml");
    let expected = r#"it's $(touch PWNED) `x` "q" \ end"#;
    let a = json!({ "env": { "A_TOKEN": expected } }).to_string();
    let b = json!({ "env": { "B_TOKEN": "b-value" } }).to_string();
    std::fs::write(
        &conf,
        format!(
            "[integrations.a]\ntype = \"command\"\ncommand = [\"printf\", \"%s\", {}]\n\n\
             [integrations.b]\ntype = \"command\"\ncommand = [\"printf\", \"%s\", {}]\n",
            toml_string(&a),
            toml_string(&b)
        ),
    )
    .unwrap();
    let broken = fob.root.join("broken.toml");
    std::fs::write(&broken, "not = [valid").unwrap();

    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/shells");
    let shells: [(&str, &[&str], &str, usize); 4] = [
        ("bash", &["--norc", "--noprofile"], "activate.bash", 12),
        ("zsh", &["-f"], "activate.zsh", 14),
        ("fish", &["--no-config"], "activate.fish", 12),
        (
            "pwsh",
            &["-NoProfile", "-NonInteractive", "-File"],
            "activate.ps1",
            10,
        ),
    ];
    let mut ran = Vec::new();
    for (shell, flags, fixture, checks) in shells {
        let Some(program) = on_path(shell) else {
            eprintln!("{shell} is not installed; skipped");
            continue;
        };
        // Only the variables the other tests give fob: nothing such as
        // `BASH_ENV` from the machine's setup.
        let template = fob.command(&[]);
        let mut cmd = Command::new(program);
        cmd.env_clear();
        for (name, value) in template.get_envs() {
            if let Some(value) = value {
                cmd.env(name, value);
            }
        }
        let output = cmd
            .args(flags)
            .arg(fixtures.join(fixture))
            .current_dir(&fob.root)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("OMNIFOB_CONFIG", fob.root.join("missing.toml"))
            .env("CONF", &conf)
            .env("EXPECTED", expected)
            .env("BROKEN", &broken)
            .output()
            .unwrap();
        let (stdout, stderr) = texts(&output);
        assert!(output.status.success(), "{shell}: {stdout}\n{stderr}");
        let results: Vec<&str> = stdout
            .lines()
            .filter(|l| l.starts_with("ok ") || l.starts_with("FAIL "))
            .collect();
        let failed: Vec<&&str> = results.iter().filter(|l| l.starts_with("FAIL")).collect();
        assert!(failed.is_empty(), "{shell}: {failed:?}\n{stdout}\n{stderr}");
        assert_eq!(results.len(), checks, "{shell}: {stdout}\n{stderr}");
        assert!(!fob.root.join("PWNED").exists(), "{shell}");
        ran.push(shell);
    }
    // Each machine has Bash, and macOS also Zsh, its login shell; CI names
    // the others its runners install in `OMNIFOB_TEST_SHELLS`. Those must
    // have run, so a missing one fails rather than skips.
    let mut required = vec!["bash".to_string()];
    if cfg!(target_os = "macos") {
        required.push("zsh".into());
    }
    if let Ok(more) = std::env::var("OMNIFOB_TEST_SHELLS") {
        required.extend(more.split_whitespace().map(String::from));
    }
    for shell in &required {
        assert!(
            ran.contains(&shell.as_str()),
            "{shell} did not run: {ran:?}"
        );
    }
}

/// The first `name` on `PATH`.
#[cfg(unix)]
fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

/// `text` as a TOML basic string.
#[cfg(unix)]
fn toml_string(text: &str) -> String {
    // JSON's escapes are TOML's for these characters.
    serde_json::to_string(text).unwrap()
}
