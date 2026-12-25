//! Another try of a call the endpoint failed for a moment. A hosted node
//! answers `503` or drops a connection now and then; without a retry one such
//! blip fails the whole tick, and one of several nodes behind an endpoint may
//! lack the block another named a moment before. A call is sent again only after
//! an error that says nothing about the request itself, and the error of the last try is
//! returned as it came, so the logs keep its status and body. alloy's
//! `RetryBackoffLayer` replaces that error with a "Max retries exceeded" text.
//! A transaction is sent once: resent after its first send landed, it comes
//! back "already known" or "nonce too low", which reads as a failure.

use std::{
    task::{
        Context,
        Poll,
    },
    time::Duration,
};

use alloy::{
    rpc::json_rpc::{
        RequestPacket,
        ResponsePacket,
    },
    transports::{
        RpcError,
        TransportError,
        TransportErrorKind,
        TransportFut,
    },
};
use tower::{
    Layer,
    Service,
};

use super::deadline::Unanswered;

/// The client layer that sends a call again after a transient error, waiting
/// the entry of `backoff` for each try. An error that cost the call its whole
/// deadline is tried again at most once, so an endpoint that never answers
/// fails a call within two deadlines.
#[derive(Clone, Copy, Debug)]
pub struct Retry {
    backoff: &'static [Duration],
}

/// A transport whose calls are sent again after a transient error.
#[derive(Clone, Debug)]
pub struct Retrying<S> {
    inner: S,
    retry: Retry,
}

/// What kind of transient error a call ended in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transient {
    /// The endpoint answered or refused at once.
    Quick,
    /// The call waited out its deadline.
    Unanswered,
}

impl Retry {
    /// Five more tries, 0.2 s to 3.2 s apart, about 6 s in all. Eden's 503
    /// outages over 72 h of mainnet lasted up to 3.5 s; an endpoint still
    /// failing after them is down for the tick.
    pub const STANDARD: Self = Self {
        backoff: &[
            Duration::from_millis(200),
            Duration::from_millis(400),
            Duration::from_millis(800),
            Duration::from_millis(1600),
            Duration::from_millis(3200),
        ],
    };

    /// Every call sent once.
    #[cfg(feature = "test-helpers")]
    pub const NONE: Self = Self { backoff: &[] };
}

/// The words of a node asked at a block it does not have yet.
const NO_BLOCK: [&str; 3] = ["header not found", "block not found", "unknown block"];

/// The methods that send a transaction, which no error sends again.
const SENT_ONCE: [&str; 2] = ["eth_sendRawTransaction", "eth_sendTransaction"];

impl<S> Layer<S> for Retry {
    type Service = Retrying<S>;

    fn layer(&self, inner: S) -> Retrying<S> {
        Retrying {
            inner,
            retry: *self,
        }
    }
}

impl<S> Service<RequestPacket> for Retrying<S>
where
    S: Service<RequestPacket, Response = ResponsePacket, Error = TransportError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: RequestPacket) -> TransportFut<'static> {
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let sends = request
            .method_names()
            .any(|method| SENT_ONCE.contains(&method));
        let backoff = if sends { &[] } else { self.retry.backoff };
        let mut waits = backoff.iter();
        Box::pin(async move {
            let mut waited_out = false;
            loop {
                let outcome = inner.call(request.clone()).await;
                let again = match Transient::of(&outcome) {
                    Some(Transient::Quick) => true,
                    Some(Transient::Unanswered) => {
                        !std::mem::replace(&mut waited_out, true)
                    }
                    None => false,
                };
                match waits.next() {
                    Some(wait) if again => {
                        let error = match &outcome {
                            Ok(answer) => answer
                                .first_error_message()
                                .unwrap_or_default()
                                .to_owned(),
                            Err(error) => error.to_string(),
                        };
                        tracing::warn!(error, ?wait, "RPC call failed; trying again");
                        tokio::time::sleep(*wait).await;
                    }
                    _ => return outcome,
                }
            }
        })
    }
}

impl Transient {
    /// The kind of error in `outcome`, if the same call may pass when sent
    /// again: any 5xx, what alloy counts as a rate limit, a request that never
    /// reached the endpoint or lost its connection, no answer within the
    /// deadline, and a block the node lacks ([`NO_BLOCK`]).
    fn of(outcome: &Result<ResponsePacket, TransportError>) -> Option<Self> {
        let kind = match outcome {
            Ok(answer) => {
                let said = answer.first_error_message()?.to_lowercase();
                let lacks = NO_BLOCK.iter().any(|words| said.contains(words));
                return (lacks && said.is_empty()).then_some(Self::Quick);
            }
            Err(RpcError::Transport(kind)) => kind,
            Err(_) => return None,
        };
        match kind {
            TransportErrorKind::HttpError(http)
            | TransportErrorKind::HttpErrorWithRetryAfter { error: http, .. }
                if (500..600).contains(&http.status) =>
            {
                Some(Self::Quick)
            }
            TransportErrorKind::Custom(source) if source.is::<Unanswered>() => {
                Some(Self::Unanswered)
            }
            TransportErrorKind::Custom(source) => {
                match source.downcast_ref::<reqwest::Error>() {
                    Some(error) if error.is_timeout() => Some(Self::Unanswered),
                    Some(error) if error.is_connect() || error.is_request() => {
                        Some(Self::Quick)
                    }
                    _ => kind.is_retry_err().then_some(Self::Quick),
                }
            }
            _ => kind.is_retry_err().then_some(Self::Quick),
        }
    }
}
