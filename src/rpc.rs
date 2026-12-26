//! The JSON-RPC endpoint every network read and rotation goes through. A
//! hosted node's URL holds its API key (Alchemy's `/v2/<key>`) and errors end
//! up in the logs, so neither the endpoint's `Debug` nor an error from its
//! client names more than the host; [`Logs`](crate::logs::Logs) keeps alloy's
//! transport span, which names the whole URL, out of the logs. Each call
//! fails once its endpoint leaves it unanswered past the configured limit, and
//! is sent again a few times after an error a moment's outage explains.

mod deadline;
mod retry;

use std::{
    fmt,
    net::SocketAddr,
    str::FromStr,
    task::{
        Context,
        Poll,
    },
    time::Duration,
};

use alloy::{
    rpc::{
        client::{
            ClientBuilder,
            RpcClient,
        },
        json_rpc::{
            RequestPacket,
            ResponsePacket,
        },
    },
    transports::{
        HttpError,
        RpcError,
        TransportError,
        TransportErrorKind,
        TransportFut,
    },
};
use reqwest::{
    redirect::Policy,
    Client,
};
use tower::{
    Layer,
    Service,
};
use url::Url;

use self::deadline::Deadline;
pub use self::{
    deadline::Unanswered,
    retry::Retry,
};

/// What an error shows where the endpoint's URL stood.
pub const REDACTED: &str = "<RPC_URL>";

/// An `http` or `https` JSON-RPC endpoint. It has no `Display`, and its
/// `Debug` names only the host: the rest of the URL may hold an API key.
#[derive(Clone, PartialEq, Eq)]
pub struct RpcUrl(Url);

/// An `rpc_url` the keeper cannot call.
#[derive(Debug, thiserror::Error)]
pub enum RpcUrlError {
    /// Not a URL at all.
    #[error(transparent)]
    Url(#[from] url::ParseError),
    /// A URL of another scheme.
    #[error("the RPC URL has to be http or https, not {0}")]
    Scheme(String),
}

impl RpcUrl {
    /// A client for this endpoint whose errors never name it, each call and
    /// each connect failing once unanswered for `limit` and sent again after
    /// a transient error ([`Retry::STANDARD`]). It follows no
    /// redirect: the error of a redirected request names the URL the server
    /// picked.
    pub fn client(&self, limit: Duration) -> reqwest::Result<RpcClient> {
        self.client_with(limit, Retry::STANDARD)
    }

    /// The client of [`client`](Self::client), sending a call again as `retry`
    /// allows.
    pub fn client_with(
        &self,
        limit: Duration,
        retry: Retry,
    ) -> reqwest::Result<RpcClient> {
        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(limit)
            .build()?;
        Ok(ClientBuilder::default()
            .layer(retry)
            .layer(Redact(self.clone()))
            .layer(Deadline(limit))
            .http_with_client(http, self.0.clone()))
    }

    /// `text` with the endpoint's URL replaced, and its path and query too:
    /// a server may echo the path it was asked for ("Cannot POST /v2/<key>").
    fn redact(&self, text: &str) -> String {
        let path = Some(self.0.path()).filter(|path| *path != "/");
        [Some(self.0.as_str()), path, self.0.query()]
            .into_iter()
            .flatten()
            .filter(|part| !part.is_empty())
            .fold(text.to_owned(), |text, part| text.replace(part, REDACTED))
    }
}

impl FromStr for RpcUrl {
    type Err = RpcUrlError;

    /// `localhost:port` and `ip:port` mean plain HTTP, as alloy's `connect`
    /// reads them.
    fn from_str(url: &str) -> Result<Self, RpcUrlError> {
        let url = if url.starts_with("localhost:") || url.parse::<SocketAddr>().is_ok() {
            Url::parse(&format!("http://{url}"))
        } else {
            Url::parse(url)
        }?;
        match url.scheme() {
            "http" | "https" => Ok(Self(url)),
            other => Err(RpcUrlError::Scheme(other.to_string())),
        }
    }
}

impl fmt::Debug for RpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RpcUrl")
            .field(&self.0.host_str().unwrap_or_default())
            .finish()
    }
}

/// The client layer that takes its endpoint out of every transport error.
#[derive(Clone, Debug)]
pub(crate) struct Redact(RpcUrl);

/// A transport whose errors never name its endpoint.
#[derive(Clone)]
pub(crate) struct Redacted<S> {
    inner: S,
    redact: Redact,
}

impl Redact {
    /// `error` without the endpoint. reqwest names the URL in every error it
    /// returns, alloy writes a failed read of an error body into the HTTP
    /// error's body text, and a server's own text may echo the path.
    fn apply(&self, error: TransportError) -> TransportError {
        match error {
            RpcError::Transport(TransportErrorKind::Custom(source)) => {
                match source.downcast::<reqwest::Error>() {
                    Ok(error) => TransportErrorKind::custom(error.without_url()),
                    Err(source) => {
                        RpcError::Transport(TransportErrorKind::Custom(source))
                    }
                }
            }
            RpcError::Transport(TransportErrorKind::HttpError(error)) => {
                RpcError::Transport(TransportErrorKind::HttpError(self.http(error)))
            }
            RpcError::Transport(TransportErrorKind::HttpErrorWithRetryAfter {
                error,
                retry_after,
            }) => RpcError::Transport(TransportErrorKind::HttpErrorWithRetryAfter {
                error: self.http(error),
                retry_after,
            }),
            RpcError::DeserError { err, text } => RpcError::DeserError {
                err,
                text: self.0.redact(&text),
            },
            other => other,
        }
    }

    fn http(&self, error: HttpError) -> HttpError {
        HttpError {
            status: error.status,
            body: self.0.redact(&error.body),
        }
    }
}

impl<S> Layer<S> for Redact {
    type Service = Redacted<S>;

    fn layer(&self, inner: S) -> Redacted<S> {
        Redacted {
            inner,
            redact: self.clone(),
        }
    }
}

impl<S> Service<RequestPacket> for Redacted<S>
where
    S: Service<RequestPacket, Response = ResponsePacket, Error = TransportError>,
    S::Future: Send + 'static,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.inner
            .poll_ready(cx)
            .map_err(|error| self.redact.apply(error))
    }

    fn call(&mut self, request: RequestPacket) -> TransportFut<'static> {
        let redact = self.redact.clone();
        let answer = self.inner.call(request);
        Box::pin(async move { answer.await.map_err(|error| redact.apply(error)) })
    }
}
