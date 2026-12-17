//! Cached credentials, bound to what they were asked for.
//!
//! An entry is found by its profile's id, which says little about how its
//! credentials come about: another command, role, scope or Region can stand
//! behind the same id once the config is edited, and another account once
//! someone signs in again. So each entry also holds a digest of the
//! [`Request`] it answers and of its integration's *generation*, and is used
//! only for that same request in that same generation.
//!
//! A generation is a random value in the same store as the credentials, so
//! everything that shares the store (another state directory, a library)
//! shares it too. It is made when credentials are first cached and deleted
//! when a sign-in is stored or removed ([`replacing_sign_in`]). Without one,
//! nothing cached is valid.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{Credentials, store};

/// Part of every digest: raised when what a [`Request`] holds changes
/// meaning, so entries of older releases are no longer used.
const VERSION: u8 = 1;

/// Making a generation is two calls to the store.
const GENERATION_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// How a set of credentials is kept.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    bound_to: String,
    pub(crate) credentials: Credentials,
}

/// What credentials are asked for: everything in the config, the profile and
/// the context that decides what the provider issues or what omnifob adds to
/// it. Not `Debug`, as a command's arguments may hold a secret.
pub(crate) struct Request {
    integration: String,
    inputs: String,
}

/// A request in the generation its answer belongs to.
pub(crate) struct Binding(String);

fn generation_key(integration: &str) -> String {
    format!("{}{integration}", store::GENERATION_PREFIX)
}

impl Request {
    pub(crate) fn new(integration: &str, inputs: &impl Serialize) -> anyhow::Result<Self> {
        Ok(Self {
            integration: integration.to_string(),
            inputs: serde_json::to_string(inputs)?,
        })
    }

    /// What tells this request from another, for tests to compare.
    #[cfg(test)]
    pub(crate) fn inputs(&self) -> &str {
        &self.inputs
    }

    fn in_generation(&self, generation: &str) -> Binding {
        let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        digest.update(&[VERSION]);
        // Its length is fixed, so the two parts cannot run into each other.
        digest.update(generation.as_bytes());
        digest.update(self.inputs.as_bytes());
        Binding(URL_SAFE_NO_PAD.encode(digest.finish()))
    }

    /// The credentials kept under `key`, if they answer this request and are
    /// still fresh.
    pub(crate) fn cached(&self, key: &str) -> Option<Credentials> {
        let read = || -> anyhow::Result<Option<Credentials>> {
            let Some(entry) = store::get::<Entry>(key)? else {
                return Ok(None);
            };
            let Some(generation) = store::get::<String>(&generation_key(&self.integration))? else {
                return Ok(None);
            };
            Ok((entry.bound_to == self.in_generation(&generation).0
                && entry.credentials.is_fresh(Timestamp::now()))
            .then_some(entry.credentials))
        };
        read().unwrap_or_else(|e| {
            tracing::debug!("ignoring unreadable cached credentials: {e:#}");
            None
        })
    }

    /// Ties the answer to the current generation. Called before the
    /// credentials are asked for: should the sign-in be replaced meanwhile,
    /// what the old one gave is not used again.
    pub(crate) async fn bind(&self) -> anyhow::Result<Binding> {
        let key = generation_key(&self.integration);
        if let Some(generation) = store::get::<String>(&key)? {
            return Ok(self.in_generation(&generation));
        }
        // Two commands making one each would lose one's credentials.
        let _lock = store::lock(
            &format!("generation-{}", self.integration),
            GENERATION_LOCK_TIMEOUT,
        )
        .await?;
        if let Some(generation) = store::get::<String>(&key)? {
            return Ok(self.in_generation(&generation));
        }
        let generation = crate::oauth::random_string(16)?;
        store::set(&key, &generation)?;
        Ok(self.in_generation(&generation))
    }
}

/// Keeps `credentials` under `key` as the answer to the bound request.
pub(crate) fn keep(key: &str, binding: &Binding, credentials: &Credentials) -> anyhow::Result<()> {
    store::set(
        key,
        &Entry {
            bound_to: binding.0.clone(),
            credentials: credentials.clone(),
        },
    )
}

/// Makes everything cached for `integration` unusable.
pub(crate) fn forget_all(integration: &str) -> anyhow::Result<()> {
    store::delete(&generation_key(integration)).map(drop)
}

/// Runs `change`, which stores or removes a sign-in, and makes everything
/// cached from the earlier one unusable: before, so a change stopped halfway
/// leaves none of it, and after, for what a command cached in between.
pub(crate) fn replacing_sign_in<T>(
    integration: &str,
    change: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    forget_all(integration)?;
    let changed = change();
    let forgotten = forget_all(integration);
    let changed = changed?;
    forgotten?;
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Context;

    fn request(inputs: &str) -> Request {
        Request::new("acme", &inputs).unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn credentials_answer_only_the_request_and_sign_in_they_came_from() {
        let _cx = Context::builder()
            .keychain(store::Keychain::Memory)
            .build()
            .enter();
        let creds = Credentials {
            token_id: Some("1".into()),
            ..Credentials::default()
        };
        let asked = request("--account secret-argument");
        keep("k", &asked.bind().await.unwrap(), &creds).unwrap();
        assert_eq!(asked.cached("k"), Some(creds.clone()));
        assert_eq!(request("other").cached("k"), None);
        let kept = store::get::<serde_json::Value>("k").unwrap().unwrap();
        assert!(!kept.to_string().contains("secret-argument"), "{kept}");

        // Asked for before the sign-in was replaced, kept after it.
        let late = asked.bind().await.unwrap();
        replacing_sign_in("acme", || Ok(())).unwrap();
        assert_eq!(asked.cached("k"), None);
        keep("k", &late, &creds).unwrap();
        assert_eq!(asked.cached("k"), None);
        let _ = asked.bind().await.unwrap();
        assert_eq!(asked.cached("k"), None);

        // What a release without bindings kept.
        store::set("k", &creds).unwrap();
        assert_eq!(asked.cached("k"), None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_change_of_sign_in_that_fails_leaves_nothing_usable() {
        let _cx = Context::builder()
            .keychain(store::Keychain::Memory)
            .build()
            .enter();
        let asked = request("x");
        keep("k", &asked.bind().await.unwrap(), &Credentials::default()).unwrap();
        let failed = replacing_sign_in("acme", || {
            anyhow::bail!("the store is full") as anyhow::Result<()>
        });
        assert!(failed.is_err());
        assert_eq!(asked.cached("k"), None);
    }
}
