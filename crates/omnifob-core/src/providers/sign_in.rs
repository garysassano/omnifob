//! The lock on an integration's stored sign-in, shared by every omnifob
//! process: held while it is renewed, stored, removed or renamed, so no
//! refresh token is spent twice, and none of these undoes another.
//!
//! Whoever waits reads the sign-in again before acting on it, as it has
//! probably just been renewed. Whoever does not get the lock changes
//! nothing: a command may still use a token that is valid, and otherwise
//! fails with [`Code::Busy`], which says to try again rather than to sign in.
//!
//! Locks are taken in this order, each only when needed, so no two commands
//! wait for each other: `renew-<profile>` (one background renewal),
//! `credentials-<profile>` (one fetch), `sign-in-<integration>`, then those
//! held only for a read and a write: the Cloudflare catalog's,
//! `generation...` ([`crate::cache`]), the vault's, `profiles` and
//! `history`. Nobody waits for a
//! person while holding one of these, except for an MFA code or a program
//! that asks for something, under the second and third.

use std::time::Duration;

use crate::{Code, Coded, Context, store};

/// How long to wait for another command's renewal, which is one request.
pub(crate) const FOR_A_RENEWAL: Duration = Duration::from_secs(30);

/// How long to wait where giving up loses something a person did, such as
/// the sign-in just made, or where the other may be waiting for an MFA code.
pub(crate) const FOR_A_PERSON: Duration = Duration::from_secs(120);

/// Takes the lock, or fails after `wait` (or what the context says).
pub(crate) async fn lock(integration: &str, wait: Duration) -> anyhow::Result<store::Lock> {
    let wait = Context::current().lock_timeout().unwrap_or(wait);
    store::try_lock(&format!("sign-in-{integration}"), wait)
        .await?
        .ok_or_else(|| {
            Coded::new(
                Code::Busy,
                format!(
                    "another command has been renewing or changing the sign-in of '{integration}' for {} s; try again",
                    wait.as_secs()
                ),
            )
            .with("integration", integration)
            .into()
        })
}
