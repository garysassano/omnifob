//! Device sign-ins (RFC 8628): a person approves a code on any device while
//! omnifob polls the provider for the tokens. `fob login` does both in one
//! go; `fob login --start` keeps the attempt in the keychain and ends, and
//! `fob login --wait` goes on with it, in another process and more than once
//! if need be.
//!
//! Nothing is locked while waiting for the person, so a `--wait` can find
//! another one polling for the same code, a newer `--start`, or the sign-in
//! removed or renamed. An [`Attempt`] is known by its device code, and is
//! compared under the sign-in's lock before anything is stored or removed.

use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::sign_in;
use crate::http::Unavailable;
use crate::store;

/// How much longer to wait between polls each time a provider says
/// `slow_down` without a number (RFC 8628, section 3.5).
const SLOW_DOWN: Duration = Duration::from_secs(5);

/// The longest wait between polls while a provider is out of reach.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// A sign-in waiting for approval. Not `Debug`: whoever polls with the
/// device code gets the tokens once the person approves, so it is kept in
/// the keychain like the tokens themselves.
#[derive(Serialize, Deserialize)]
pub(super) struct Attempt<S> {
    /// What it was started with: the client and where it signs in to.
    pub source: S,
    pub device_code: String,
    interval_secs: u64,
    pub expires_at: Timestamp,
    /// The provider refused it, or its code was used. Kept rather than
    /// removed, since another process polling for the same code may be the
    /// one that got the tokens and is about to store them.
    #[serde(default)]
    ended: bool,
}

impl<S> Attempt<S> {
    /// An attempt whose code lasts `expires_in` seconds, polled for every
    /// `interval_secs`, at least a second so a `0` cannot make polling spin.
    pub fn new(source: S, device_code: String, interval_secs: u64, expires_in: i64) -> Self {
        Self {
            source,
            device_code,
            interval_secs: interval_secs.max(1),
            expires_at: Timestamp::now()
                .saturating_add(SignedDuration::from_secs(expires_in))
                .unwrap_or(Timestamp::MAX),
            ended: false,
        }
    }

    fn time_left(&self) -> Duration {
        Duration::try_from(self.expires_at.duration_since(Timestamp::now())).unwrap_or_default()
    }
}

/// What a provider answered one poll, its own codes and statuses apart.
pub(super) enum Poll<T> {
    Approved(T),
    Pending,
    /// Poll less often: this far apart when it said so.
    SlowDown(Option<Duration>),
    /// The code is of no use any more: declined, expired or used.
    Refused(anyhow::Error),
    /// No answer, or one that says nothing about the code.
    Failed(anyhow::Error),
}

/// Why polling ended without tokens.
pub(super) enum PollError {
    /// The attempt is over.
    Ended(anyhow::Error),
    /// The code may still be approved.
    Unanswered(anyhow::Error),
}

impl From<PollError> for anyhow::Error {
    fn from(e: PollError) -> Self {
        match e {
            PollError::Ended(e) | PollError::Unanswered(e) => e,
        }
    }
}

/// Polls with `ask` until the person approves the sign-in, the provider
/// refuses it, or its code expires. While the provider is out of reach it
/// is asked again, ever less often, as the approval is not lost by that.
pub(super) async fn poll<S, T>(
    attempt: &Attempt<S>,
    mut ask: impl AsyncFnMut() -> Poll<T>,
) -> Result<T, PollError> {
    let mut interval = Duration::from_secs(attempt.interval_secs);
    let mut wait = interval;
    let mut missed = false;
    let expired = || {
        PollError::Ended(anyhow::anyhow!(
            "the sign-in was not approved in time, before its code expired"
        ))
    };
    loop {
        tokio::time::sleep(wait.min(attempt.time_left())).await;
        let left = attempt.time_left();
        if left.is_zero() {
            return Err(expired());
        }
        let Ok(answer) = tokio::time::timeout(left, ask()).await else {
            return Err(expired());
        };
        wait = match answer {
            Poll::Approved(tokens) => return Ok(tokens),
            Poll::Pending => interval,
            Poll::SlowDown(apart) => {
                interval = apart.unwrap_or(interval + SLOW_DOWN).max(interval);
                interval
            }
            // The tokens are handed out once, and may have been in the
            // answer that did not arrive.
            Poll::Refused(e) if missed => {
                return Err(PollError::Ended(anyhow::anyhow!(
                    "{e:#}; an earlier answer did not arrive, so if you did approve the sign-in, start it again"
                )));
            }
            Poll::Refused(e) => return Err(PollError::Ended(e)),
            Poll::Failed(e) if Unavailable::caused(&e) => {
                if !missed {
                    tracing::warn!("still waiting for the approval, though asking failed: {e:#}");
                }
                missed = true;
                (wait * 2).min(MAX_BACKOFF.max(interval))
            }
            Poll::Failed(e) => return Err(PollError::Unanswered(e)),
        };
    }
}

/// Where an integration's started sign-in is kept: the key, and the
/// integration's name for messages and the lock.
#[derive(Clone, Copy)]
pub(super) struct Slot<'a> {
    integration: &'a str,
    key: &'a str,
}

/// What became of an attempt in its slot.
enum Found {
    Same,
    Newer,
    Gone,
}

impl<'a> Slot<'a> {
    pub fn new(integration: &'a str, key: &'a str) -> Self {
        Self { integration, key }
    }

    /// Keeps a started `attempt` for `--wait`, in place of an earlier one.
    pub async fn keep<S: Serialize>(self, attempt: &Attempt<S>) -> anyhow::Result<()> {
        let _lock = sign_in::lock(self.integration, sign_in::FOR_A_PERSON).await?;
        store::set(self.key, attempt)
    }

    /// Whether a sign-in waits for its approval here. One whose code expired
    /// does not: nobody can enter that code any more.
    pub fn is_waiting(self) -> anyhow::Result<bool> {
        Ok(store::get::<Attempt<serde::de::IgnoredAny>>(self.key)?
            .is_some_and(|a| !a.ended && !a.time_left().is_zero()))
    }

    /// Forgets the sign-in started here, as when one that still works is
    /// kept instead.
    pub async fn forget(self) -> anyhow::Result<()> {
        let _lock = sign_in::lock(self.integration, sign_in::FOR_A_PERSON).await?;
        store::delete(self.key).map(drop)
    }

    /// The sign-in to go on with. `another` says what it was started for
    /// when that is not what the config has now ("another portal").
    pub async fn started<S: Serialize + DeserializeOwned>(
        self,
        another: impl FnOnce(&S) -> Option<&'static str>,
    ) -> anyhow::Result<Attempt<S>> {
        let name = self.integration;
        let Some(attempt) = store::get::<Attempt<S>>(self.key)? else {
            anyhow::bail!(
                "no device sign-in was started for '{name}'; run `fob login {name} --start` first"
            );
        };
        let unusable = if let Some(another) = another(&attempt.source) {
            format!("the sign-in started for '{name}' was {another}")
        } else if attempt.ended {
            format!("the sign-in started for '{name}' has ended")
        } else if attempt.time_left().is_zero() {
            format!("the code of the sign-in started for '{name}' expired")
        } else {
            return Ok(attempt);
        };
        self.end(&attempt).await;
        anyhow::bail!("{unusable}; run `fob login {name} --start` again")
    }

    /// Removes the sign-in started here if nobody can approve it any more.
    pub async fn tidy(self) -> anyhow::Result<()> {
        let _lock = sign_in::lock(self.integration, sign_in::FOR_A_PERSON).await?;
        if !self.is_waiting()? {
            store::delete(self.key)?;
        }
        Ok(())
    }

    /// Finishes `attempt`: stores what `polled` got with `store`, which
    /// calls [`Slot::take`] under the lock, or ends the attempt if it is
    /// over. One that may still be approved is left as it is.
    pub async fn finish<S: Serialize + DeserializeOwned, T, R>(
        self,
        attempt: Attempt<S>,
        polled: Result<T, PollError>,
        store: impl AsyncFnOnce(T, &Attempt<S>) -> anyhow::Result<R>,
    ) -> anyhow::Result<R> {
        let name = self.integration;
        let e = match polled {
            Ok(tokens) => match store(tokens, &attempt).await {
                Ok(kept) => return Ok(kept),
                Err(e) => e.context(format!(
                    "the sign-in was approved but not kept, and a code works once; run `fob login {name} --start` again"
                )),
            },
            Err(PollError::Ended(e)) => e,
            Err(PollError::Unanswered(e)) => {
                return Err(e.context(format!(
                    "could not ask whether the sign-in of '{name}' was approved; `fob login {name} --wait` goes on with it until {}",
                    attempt.expires_at.strftime("%H:%M UTC")
                )));
            }
        };
        match self.end(&attempt).await {
            Found::Same => Err(e),
            other => {
                tracing::debug!("the sign-in that was replaced meanwhile: {e:#}");
                Err(self.replaced(&other))
            }
        }
    }

    /// Takes `attempt` out to store what it got, under the sign-in's lock,
    /// unless it was replaced or removed meanwhile.
    pub fn take<S: DeserializeOwned>(self, attempt: &Attempt<S>) -> anyhow::Result<()> {
        match self.find(attempt)? {
            Found::Same => store::delete(self.key).map(drop),
            other => Err(self.replaced(&other)),
        }
    }

    fn find<S>(self, attempt: &Attempt<S>) -> anyhow::Result<Found> {
        Ok(
            match store::get::<Attempt<serde::de::IgnoredAny>>(self.key)? {
                Some(a) if a.device_code == attempt.device_code => Found::Same,
                Some(_) => Found::Newer,
                None => Found::Gone,
            },
        )
    }

    /// Marks `attempt` as over, if it is still the one kept. An attempt that
    /// cannot be marked ends with its code anyway.
    async fn end<S: Serialize>(self, attempt: &Attempt<S>) -> Found {
        let end = async {
            let _lock = sign_in::lock(self.integration, sign_in::FOR_A_RENEWAL).await?;
            let found = self.find(attempt)?;
            if let Found::Same = found {
                let Attempt {
                    source,
                    device_code,
                    interval_secs,
                    expires_at,
                    ..
                } = attempt;
                store::set(
                    self.key,
                    &Attempt {
                        source,
                        device_code: device_code.clone(),
                        interval_secs: *interval_secs,
                        expires_at: *expires_at,
                        ended: true,
                    },
                )?;
            }
            anyhow::Ok(found)
        };
        end.await.unwrap_or_else(|e| {
            tracing::debug!("could not note that the started sign-in ended: {e:#}");
            Found::Same
        })
    }

    fn replaced(self, found: &Found) -> anyhow::Error {
        let name = self.integration;
        match found {
            Found::Newer => anyhow::anyhow!(
                "a newer sign-in was started for '{name}' meanwhile, so this one was dropped; run `fob login {name} --wait` to finish the newer one"
            ),
            _ => anyhow::anyhow!(
                "the sign-in started for '{name}' was finished or removed by another command meanwhile; `fob status` shows whether '{name}' is signed in"
            ),
        }
    }
}
