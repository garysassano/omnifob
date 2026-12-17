//! Renames stopped at every write to the keychain: failing there once,
//! failing from there on, and killed there. Each leaves a sign-in that works
//! under the name the config has, and the next rename finishes the job.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};

use keyring_core::api::{CredentialApi, CredentialStoreApi};
use keyring_core::{Credential, Entry, Error, Result};
use omnifob_core::config::{Config, Integration};
use omnifob_core::providers::SignInRename;
use omnifob_core::providers::cloudflare::{self, MintedToken, Owner};
use omnifob_core::store::{self, Keychain};
use omnifob_core::{Context, paths};
use serde_json::{Value, json};

use crate::support::Scratch;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Stop {
    Fails,
    KeepsFailing,
    Killed,
}

#[derive(Debug, Default)]
struct Memory {
    secrets: BTreeMap<String, Vec<u8>>,
    /// How many more writes work, and what the next one does.
    stop: Option<(usize, Stop)>,
    stopped: bool,
}

#[derive(Debug, Clone, Default)]
struct Flaky(Arc<Mutex<Memory>>);

#[derive(Debug)]
struct Secret(Flaky, String);

impl Flaky {
    fn write(&self, change: impl FnOnce(&mut BTreeMap<String, Vec<u8>>)) -> Result<()> {
        let mut memory = self.0.lock().unwrap();
        match memory.stop {
            Some((0, stop)) => {
                memory.stopped = true;
                if stop != Stop::KeepsFailing {
                    memory.stop = None;
                }
                drop(memory);
                if stop == Stop::Killed {
                    // No hook, so the output has no backtrace for each.
                    std::panic::resume_unwind(Box::new("killed"));
                }
                return Err(Error::PlatformFailure("the keychain is locked".into()));
            }
            Some((left, stop)) => memory.stop = Some((left - 1, stop)),
            None => {}
        }
        change(&mut memory.secrets);
        Ok(())
    }

    fn stop_after(&self, writes: usize, stop: Stop) {
        let mut memory = self.0.lock().unwrap();
        (memory.stop, memory.stopped) = (Some((writes, stop)), false);
    }

    /// Whether a write was stopped; from here on they all work.
    fn restart(&self) -> bool {
        let mut memory = self.0.lock().unwrap();
        memory.stop = None;
        memory.stopped
    }

    /// The stored sign-ins, without the marks of which cache entries count.
    fn sign_ins(&self) -> BTreeMap<String, Value> {
        let memory = self.0.lock().unwrap();
        let all = memory.secrets.iter();
        all.filter(|(key, _)| !key.contains("generation"))
            .map(|(key, value)| (key.clone(), serde_json::from_slice(value).unwrap()))
            .collect()
    }
}

impl CredentialStoreApi for Flaky {
    fn vendor(&self) -> String {
        "flaky".into()
    }

    fn id(&self) -> String {
        "flaky".into()
    }

    fn build(&self, _: &str, user: &str, _: Option<&HashMap<&str, &str>>) -> Result<Entry> {
        Ok(Entry::new_with_credential(Arc::new(Secret(
            self.clone(),
            user.to_string(),
        ))))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl CredentialApi for Secret {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        self.0.write(|secrets| {
            secrets.insert(self.1.clone(), secret.to_vec());
        })
    }

    fn get_secret(&self) -> Result<Vec<u8>> {
        let memory = self.0.0.lock().unwrap();
        memory.secrets.get(&self.1).cloned().ok_or(Error::NoEntry)
    }

    fn delete_credential(&self) -> Result<()> {
        self.get_secret()?;
        self.0.write(|secrets| {
            secrets.remove(&self.1);
        })
    }

    fn get_credential(&self) -> Result<Option<Arc<Credential>>> {
        self.get_secret().map(|_| None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        None
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

const PROVIDERS: [(&str, &[&str]); 8] = [
    (
        "type = \"aws-sso\"\nstart_url = \"https://x.awsapps.com/start\"\nsso_region = \"eu-west-1\"",
        &[
            "aws-sso/old/token",
            "aws-sso/old/client/device-code",
            "aws-sso/old/pending",
        ],
    ),
    (
        "type = \"aws-iam\"",
        &["aws-iam/old/key", "aws-iam/old/session"],
    ),
    (
        "type = \"aws-login\"\nlogin_region = \"eu-west-1\"",
        &["aws-login/old/session"],
    ),
    ("type = \"gcp\"", &["gcp/old/oauth"]),
    (
        "type = \"azure\"",
        &["azure/old/oauth", "azure/old/pending"],
    ),
    (
        "type = \"github\"\nusername = \"octocat\"",
        &["github/old/token", "github/old/pending"],
    ),
    (
        "type = \"cloudflare\"\nsign_in = \"token\"",
        &["cloudflare/old/bootstrap", "cloudflare/old/oauth"],
    ),
    (
        "type = \"token\"\npreset = \"hetzner\"",
        &["token/old/secrets"],
    ),
];

fn renamed(sign_ins: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    let keys = sign_ins.iter();
    keys.map(|(key, value)| (key.replace("/old/", "/new/"), value.clone()))
        .collect()
}

fn tracked(integration: &str) -> Vec<(String, String)> {
    let mut all = Vec::new();
    cloudflare::update_catalog(integration, |catalog| {
        for (profile, tokens) in &catalog.minted {
            all.extend(tokens.iter().map(|t| (profile.clone(), t.id.clone())));
        }
    })
    .unwrap();
    all
}

/// Renames as `fob rename` does, with `committed` for the config.
async fn rename(integration: &Integration, committed: &mut bool) -> anyhow::Result<()> {
    let rename = if *committed {
        SignInRename::resume("old", "new", integration)
            .await?
            .expect("a stopped rename")
    } else {
        SignInRename::begin("old", "new", integration).await?
    };
    *committed = true;
    rename.finish()
}

/// As [`rename`], caught where it is killed.
async fn try_rename(integration: &Integration, committed: &mut bool) -> bool {
    // Polled on this thread, where the test's context is.
    let mut run = std::pin::pin!(rename(integration, committed));
    std::future::poll_fn(|cx| {
        match std::panic::catch_unwind(AssertUnwindSafe(|| run.as_mut().poll(cx))) {
            Ok(poll) => poll.map(|result| result.is_ok()),
            Err(_) => std::task::Poll::Ready(false),
        }
    })
    .await
}

#[tokio::test]
async fn a_rename_stopped_at_any_write_can_be_finished() {
    for (provider, keys) in PROVIDERS {
        let integration = Config::parse(&format!("[integrations.old]\n{provider}\n"))
            .unwrap()
            .integrations
            .remove("old")
            .unwrap();
        for stop in [Stop::Fails, Stop::KeepsFailing, Stop::Killed] {
            let mut stops = 0;
            for writes in 0.. {
                let what = format!("{provider}: {stop:?} after {writes}");
                let flaky = Flaky::default();
                let scratch = Scratch::new("rename", omnifob_core::Endpoints::default());
                let _context = Context::builder()
                    .state_dir(&scratch.state)
                    .keychain(Keychain::Custom {
                        name: "flaky".into(),
                        store: Arc::new(flaky.clone()),
                    })
                    .build()
                    .enter();
                for key in keys {
                    store::set(key, &json!({ "value": key })).unwrap();
                }
                let is_cloudflare = matches!(integration, Integration::Cloudflare(_));
                if is_cloudflare {
                    cloudflare::update_catalog("old", |c| {
                        c.user_tag = Some("tag".into());
                        c.track("old/acct/dev", token("t1"));
                    })
                    .unwrap();
                }
                let mut expected = flaky.sign_ins();
                assert_eq!(expected.len(), keys.len(), "{what}");

                flaky.stop_after(writes, stop);
                let mut committed = false;
                let whole = try_rename(&integration, &mut committed).await;
                if !flaky.restart() {
                    assert!(whole, "{what}");
                    break;
                }
                stops += 1;
                assert!(!whole, "{what}");

                // Whichever name counts has all of it.
                let stored = flaky.sign_ins();
                let name = if committed { "new" } else { "old" };
                let usable = match committed {
                    true => renamed(&expected),
                    false => expected.clone(),
                };
                for (key, value) in &usable {
                    assert_eq!(stored.get(key), Some(value), "{what}: {key}");
                }
                if is_cloudflare {
                    let ids = [(format!("{name}/acct/dev"), "t1".to_string())];
                    assert_eq!(tracked(name), ids, "{what}");
                    // It goes on being used under the name that counts.
                    cloudflare::update_catalog(name, |c| {
                        c.track(&format!("{name}/acct/dev"), token("t2"));
                    })
                    .unwrap();
                }
                let signed_in = &keys[0].replace("/old/", &format!("/{name}/"));
                store::set(signed_in, &json!("renewed")).unwrap();
                expected.insert(keys[0].to_string(), json!("renewed"));

                assert!(try_rename(&integration, &mut committed).await, "{what}");
                assert_eq!(flaky.sign_ins(), renamed(&expected), "{what}");
                if is_cloudflare {
                    let mut ids = tracked("new");
                    ids.sort();
                    let dev = "new/acct/dev".to_string();
                    let both = [(dev.clone(), "t1".to_string()), (dev, "t2".to_string())];
                    assert_eq!(ids, both, "{what}");
                    assert_eq!(tracked("old"), [], "{what}");
                }
                let notes = paths::state_dir().unwrap().join("renaming");
                assert_eq!(std::fs::read_dir(notes).unwrap().count(), 0, "{what}");
            }
            assert!(stops > keys.len(), "{provider}: {stops} stops");
        }
    }
}

fn token(id: &str) -> MintedToken {
    MintedToken {
        id: id.into(),
        owner: Some(Owner::Account("acct".into())),
        expires_at: Some("2100-01-01T00:00:00Z".parse().unwrap()),
    }
}

/// What another integration left under the new name is not overwritten.
#[tokio::test]
async fn a_sign_in_stored_under_the_new_name_is_kept() {
    let _scratch = Scratch::new("rename-taken", omnifob_core::Endpoints::default());
    let config =
        Config::parse("[integrations.old]\ntype = \"cloudflare\"\nsign_in = \"token\"\n").unwrap();
    let integration = &config.integrations["old"];
    let begin = async || match SignInRename::begin("old", "new", integration).await {
        Ok(_) => panic!("it began"),
        Err(e) => e.to_string(),
    };
    store::set("cloudflare/old/oauth", &json!("ours")).unwrap();
    store::set("cloudflare/new/oauth", &json!("theirs")).unwrap();
    let err = begin().await;
    assert!(err.contains("still stored under 'new'"), "{err}");
    let theirs: Option<Value> = store::get("cloudflare/new/oauth").unwrap();
    assert_eq!(theirs, Some(json!("theirs")));

    store::delete("cloudflare/new/oauth").unwrap();
    cloudflare::update_catalog("new", |c| c.track("new/acct/dev", token("t1"))).unwrap();
    let err = begin().await;
    assert!(err.contains("still tracks tokens"), "{err}");
    assert_eq!(tracked("new").len(), 1);
    let copy: Option<Value> = store::get("cloudflare/new/oauth").unwrap();
    assert_eq!(copy, None);
}
