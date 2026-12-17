//! What the provider test suites share.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use omnifob_core::context::{ContextBuilder, Entered};
use omnifob_core::store::{self, Keychain};
use omnifob_core::{Code, Context, Endpoints, classify};
use wiremock::MockServer;

/// A test's own context, entered on the test's thread until this is
/// dropped: a scratch state directory, which is then removed even after a
/// failure, an in-memory keychain, and the endpoints of its mock server.
/// Tests on the default single-threaded runtime can therefore run in
/// parallel without sharing anything.
pub struct Scratch {
    pub state: PathBuf,
    pub context: Context,
    _entered: Entered,
}

/// What `n` requests in a row to a container credentials endpoint over
/// `source` are answered: the statuses and the bodies.
#[allow(dead_code)]
pub async fn container_answers(
    source: omnifob_core::provision::Source,
    n: usize,
) -> Vec<(u16, serde_json::Value)> {
    let mut provision = omnifob_core::provision::aws_container_endpoint(source.into())
        .await
        .unwrap();
    let variable = |name: &str| {
        let found = provision.set.iter().find(|(n, _)| n == name);
        found.unwrap().1.clone()
    };
    let url = variable("AWS_CONTAINER_CREDENTIALS_FULL_URI");
    let token = variable("AWS_CONTAINER_AUTHORIZATION_TOKEN");
    let requests = async {
        let mut answers = Vec::new();
        for _ in 0..n {
            let request = reqwest::Client::new().get(&url);
            let answer = request.header("authorization", &token).send().await;
            let answer = answer.unwrap();
            answers.push((answer.status().as_u16(), answer.json().await.unwrap()));
        }
        answers
    };
    tokio::select! {
        () = provision.tasks.remove(0) => unreachable!(),
        answers = requests => answers,
    }
}

impl Scratch {
    /// A context whose calls go to `endpoints`.
    #[allow(dead_code)]
    pub fn new(name: &str, endpoints: Endpoints) -> Self {
        Self::with(name, Context::builder().endpoints(endpoints))
    }

    /// The context `builder` describes, with a new scratch state directory
    /// named after `name` and an in-memory keychain.
    pub fn with(name: &str, builder: ContextBuilder) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let state = std::env::temp_dir().join(format!(
            "{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&state);
        let context = builder.state_dir(&state).keychain(Keychain::Memory).build();
        let entered = context.enter();
        Self {
            state,
            context,
            _entered: entered,
        }
    }

    /// Enters a context like this one, sharing its state directory and
    /// keychain, whose calls go to `endpoints` instead.
    #[allow(dead_code)]
    pub fn switch_endpoints(&self, endpoints: Endpoints) -> Entered {
        let context = Context::builder()
            .state_dir(&self.state)
            .keychain(self.context.shared_keychain().unwrap())
            .endpoints(endpoints)
            .build();
        context.enter()
    }
}

impl Scratch {
    /// Enters a context like this one, sharing its state directory and
    /// keychain, that waits only `timeout` for another to finish with a
    /// sign-in.
    pub fn waiting(&self, timeout: Duration) -> Entered {
        Context::builder()
            .state_dir(&self.state)
            .keychain(self.context.shared_keychain().unwrap())
            .endpoints(self.context.endpoints().clone())
            .lock_timeout(timeout)
            .build()
            .enter()
    }

    /// Checks that `call`, which has to renew or change the sign-in of
    /// `integration`, gives up while another holds it, saying to try again
    /// and not to sign in, and asks the provider nothing.
    pub async fn refused_while_held<T, E: Into<anyhow::Error>>(
        &self,
        integration: &str,
        server: &MockServer,
        call: impl Future<Output = Result<T, E>>,
    ) {
        let name = format!("sign-in-{integration}");
        let _held = store::try_lock(&name, Duration::ZERO).await.unwrap();
        assert!(_held.is_some());
        let asked = server.received_requests().await.unwrap().len();
        let _short = self.waiting(Duration::from_millis(100));
        let Err(error) = call.await else {
            panic!("went ahead without the lock");
        };
        let error = error.into();
        assert_eq!(classify(&error).0, Code::Busy, "{error:#}");
        assert_eq!(server.received_requests().await.unwrap().len(), asked);
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.state);
    }
}
