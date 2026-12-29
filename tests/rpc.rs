//! The JSON-RPC client: what its errors name, and when it sends a call
//! again.

use std::{
    sync::{
        atomic::{
            AtomicUsize,
            Ordering,
        },
        Arc,
    },
    time::Duration,
};

use alloy::{
    primitives::U64,
    providers::{
        Provider,
        RootProvider,
    },
    rpc::json_rpc::{
        ErrorPayload,
        Id,
        Response,
        ResponsePayload,
    },
    transports::{
        HttpError,
        RpcError,
        TransportError,
        TransportErrorKind,
        TransportResult,
    },
};
use keeper::rpc::{
    Retry,
    RpcUrl,
    RpcUrlError,
    Unanswered,
    REDACTED,
};
use tokio::{
    io::{
        AsyncBufReadExt,
        AsyncReadExt,
        AsyncWriteExt,
        BufReader,
    },
    net::TcpListener,
    time::timeout,
};

const KEY: &str = "fake-api-key";
const TOKEN: &str = "fake-token";

/// The limit of a call to an endpoint that answers at once.
const PATIENCE: Duration = Duration::from_secs(10);

/// A 500 whose body stops short of its `content-length`, so the client's
/// read of the error body fails.
const CUT_OFF: &str =
    "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 64\r\n\r\ncut";

/// A redirect to another path on the same host.
const REDIRECT: &str = "HTTP/1.1 307 Temporary Redirect\r\n\
    location: /v3/other-key\r\ncontent-length: 0\r\n\r\n";

/// A 503 with the body Eden's endpoint sent.
const UNAVAILABLE: &str = "HTTP/1.1 503 Service Unavailable\r\n\
    content-length: 18\r\nconnection: close\r\n\r\nserver unavailable";

/// What the endpoint does with one request.
enum Answer {
    /// Sends these bytes back.
    Http(String),
    /// Answers `eth_blockNumber` with this block.
    Block(u64),
    /// Refuses the call with these words, as JSON-RPC.
    Refusal(&'static str),
    /// Keeps the connection open without an answer.
    Silence,
}

impl Answer {
    /// The bytes that answer the request with JSON-RPC id `id`, if any.
    fn to_http(&self, id: u64) -> Option<String> {
        let payload = match self {
            Self::Http(answer) => return Some(answer.clone()),
            Self::Block(number) => {
                ResponsePayload::<U64, ()>::Success(U64::from(*number))
            }
            Self::Refusal(words) => ResponsePayload::Failure(ErrorPayload {
                code: -32000,
                message: (*words).into(),
                data: None,
            }),
            Self::Silence => return None,
        };
        let id = Id::Number(id);
        let body = serde_json::to_string(&Response { id, payload }).unwrap();
        Some(format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ))
    }
}

/// The part of a JSON-RPC request an answer echoes.
#[derive(serde::Deserialize)]
struct Request {
    id: u64,
}

/// An endpoint that reads each request and gives it the next of its
/// answers, the last one again for every later request.
struct Endpoint {
    listener: TcpListener,
    answers: Vec<Answer>,
    requests: Arc<AtomicUsize>,
}

impl Endpoint {
    /// The error a call gets, sent once, from an endpoint that answers
    /// `answer`.
    async fn error_for(answer: String) -> TransportError {
        let (block, _) =
            Self::call(vec![Answer::Http(answer)], PATIENCE, Retry::NONE).await;
        block.unwrap_err()
    }

    /// What `eth_blockNumber` gets from an endpoint that answers
    /// `answers`, through a client that waits `limit` for each call and
    /// sends it again as `retry` allows, and how many requests the
    /// endpoint read.
    async fn call(
        answers: Vec<Answer>,
        limit: Duration,
        retry: Retry,
    ) -> (TransportResult<u64>, usize) {
        let endpoint = Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            answers,
            requests: Arc::default(),
        };
        let provider: RootProvider =
            RootProvider::new(endpoint.rpc_url().client_with(limit, retry).unwrap());
        let requests = endpoint.requests.clone();
        let server = tokio::spawn(endpoint.serve());
        let block = timeout(PATIENCE, provider.get_block_number())
            .await
            .expect("the call ended within its tries");
        server.abort();
        (block, requests.load(Ordering::SeqCst))
    }

    /// The endpoint's URL, holding [`KEY`] in its path and [`TOKEN`] in its
    /// query, the way hosted nodes hold their API keys.
    fn rpc_url(&self) -> RpcUrl {
        let address = self.listener.local_addr().unwrap();
        format!("http://{address}/v2/{KEY}?token={TOKEN}")
            .parse()
            .unwrap()
    }

    async fn serve(self) {
        loop {
            let (stream, _) = self.listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                let read = stream.read_line(&mut line).await.unwrap();
                if read == 0 || line == "\r\n" {
                    break;
                }
                let header = line
                    .split_once(':')
                    .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"));
                if let Some((_, value)) = header {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            let Request { id } = serde_json::from_slice(&body).unwrap();
            let seen = self.requests.fetch_add(1, Ordering::SeqCst);
            let answer = self.answers[seen.min(self.answers.len() - 1)].to_http(id);
            tokio::spawn(async move {
                let Some(answer) = answer else {
                    // Holds the connection open until the test ends.
                    return std::future::pending().await;
                };
                stream.write_all(answer.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    }
}

#[tokio::test]
async fn a_cut_off_error_body_names_no_endpoint() {
    let error = Endpoint::error_for(CUT_OFF.to_owned()).await;
    let Some(TransportErrorKind::HttpError(HttpError { status, body })) =
        error.as_transport_err()
    else {
        panic!("expected an HTTP error, got {error:?}");
    };
    assert_eq!(*status, 500);
    assert!(body.contains("failed to read response body"), "{body}");
    assert!(body.contains(REDACTED), "{body}");
    assert!(!body.contains(KEY), "{body}");
    assert!(!body.contains(TOKEN), "{body}");
}

#[tokio::test]
async fn an_error_body_that_echoes_the_path_names_no_endpoint() {
    let error = Endpoint::error_for(format!(
        "HTTP/1.1 429 Too Many Requests\r\nretry-after: 1\r\nconnection: close\r\n\r\n\
         no capacity left for POST /v2/{KEY}?token={TOKEN}"
    ))
    .await;
    let Some(TransportErrorKind::HttpErrorWithRetryAfter {
        error: HttpError { status, body },
        ..
    }) = error.as_transport_err()
    else {
        panic!("expected an HTTP error with a retry delay, got {error:?}");
    };
    assert_eq!(*status, 429);
    assert_eq!(
        body,
        &format!("no capacity left for POST {REDACTED}?{REDACTED}")
    );
}

#[tokio::test]
async fn a_body_that_is_no_json_names_no_endpoint() {
    let error = Endpoint::error_for(format!(
        "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nCannot POST /v2/{KEY}"
    ))
    .await;
    let RpcError::DeserError { text, .. } = &error else {
        panic!("expected a deserialization error, got {error:?}");
    };
    assert_eq!(text, &format!("Cannot POST {REDACTED}"));
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let error = Endpoint::error_for(REDIRECT.to_owned()).await;
    let Some(TransportErrorKind::HttpError(HttpError { status, .. })) =
        error.as_transport_err()
    else {
        panic!("expected an HTTP error, got {error:?}");
    };
    assert_eq!(*status, 307);
}

/// An endpoint that takes the request but never answers fails the call
/// at its limit.
#[tokio::test]
async fn a_call_left_unanswered_fails_at_the_deadline() {
    let limit = Duration::from_millis(200);
    let (block, requests) =
        Endpoint::call(vec![Answer::Silence], limit, Retry::NONE).await;
    let error = block.unwrap_err();
    let Some(TransportErrorKind::Custom(source)) = error.as_transport_err() else {
        panic!("expected the deadline's error, got {error:?}");
    };
    assert_eq!(source.downcast_ref(), Some(&Unanswered(limit)));
    assert_eq!(requests, 1);
}

/// The run of 06:17 on 2026-11-03: Eden answered one read with a 503.
#[tokio::test]
async fn a_read_answered_after_one_503_succeeds() {
    let answers = vec![Answer::Http(UNAVAILABLE.to_owned()), Answer::Block(42)];
    let (block, requests) = Endpoint::call(answers, PATIENCE, Retry::STANDARD).await;
    assert_eq!(block.unwrap(), 42);
    assert_eq!(requests, 2);
}

#[tokio::test]
async fn a_read_that_keeps_getting_503_fails_with_the_last_503() {
    let answers = vec![Answer::Http(UNAVAILABLE.to_owned())];
    let (block, requests) = Endpoint::call(answers, PATIENCE, Retry::STANDARD).await;
    let error = block.unwrap_err();
    let Some(TransportErrorKind::HttpError(HttpError { status, body })) =
        error.as_transport_err()
    else {
        panic!("expected the endpoint's 503, got {error:?}");
    };
    assert_eq!((*status, body.as_str()), (503, "server unavailable"));
    assert_eq!(requests, 6);
}

#[tokio::test]
async fn a_read_refused_for_what_it_asks_is_sent_once() {
    let (block, requests) = Endpoint::call(
        vec![Answer::Http(REDIRECT.to_owned())],
        PATIENCE,
        Retry::STANDARD,
    )
    .await;
    let error = block.unwrap_err();
    let Some(TransportErrorKind::HttpError(HttpError { status, .. })) =
        error.as_transport_err()
    else {
        panic!("expected an HTTP error, got {error:?}");
    };
    assert_eq!(*status, 307);
    assert_eq!(requests, 1);
}

/// A node behind the endpoint lacks the block another one named latest.
#[tokio::test]
async fn a_read_at_a_block_the_node_lacks_yet_is_sent_again() {
    for words in ["header not found", "Block not found: 0xa", "Unknown block"] {
        let answers = vec![Answer::Refusal(words), Answer::Block(7)];
        let (block, requests) = Endpoint::call(answers, PATIENCE, Retry::STANDARD).await;
        assert_eq!((block.unwrap(), requests), (7, 2), "{words}");
    }
    let answers = vec![Answer::Refusal("execution reverted"), Answer::Block(7)];
    let (block, requests) = Endpoint::call(answers, PATIENCE, Retry::STANDARD).await;
    assert!(block.unwrap_err().to_string().contains("reverted"));
    assert_eq!(requests, 1);
}

/// Each unanswered try costs the whole deadline, so a dead endpoint gets
/// one more try, not three.
#[tokio::test]
async fn an_unanswered_read_is_sent_again_once() {
    let limit = Duration::from_millis(200);
    let (block, requests) =
        Endpoint::call(vec![Answer::Silence], limit, Retry::STANDARD).await;
    let error = block.unwrap_err();
    let Some(TransportErrorKind::Custom(source)) = error.as_transport_err() else {
        panic!("expected the deadline's error, got {error:?}");
    };
    assert_eq!(source.downcast_ref(), Some(&Unanswered(limit)));
    assert_eq!(requests, 2);
}

/// A rotation sent into a 503 is not sent again: its first send may have
/// landed. A read after it on the same client is.
#[tokio::test]
async fn a_transaction_is_sent_once_and_a_read_on_its_client_again() {
    let endpoint = Endpoint {
        listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        answers: vec![
            Answer::Http(UNAVAILABLE.to_owned()),
            Answer::Http(UNAVAILABLE.to_owned()),
            Answer::Block(42),
        ],
        requests: Arc::default(),
    };
    let provider: RootProvider =
        RootProvider::new(endpoint.rpc_url().client(PATIENCE).unwrap());
    let requests = endpoint.requests.clone();
    let server = tokio::spawn(endpoint.serve());
    let sent = provider.send_raw_transaction(&[0x02]).await;
    assert!(sent.is_err(), "the 503 reached the caller");
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(provider.get_block_number().await.unwrap(), 42);
    assert_eq!(requests.load(Ordering::SeqCst), 3);
    server.abort();
}

#[test]
fn a_websocket_endpoint_is_refused() {
    let error = format!("ws://127.0.0.1:1/v2/{KEY}")
        .parse::<RpcUrl>()
        .unwrap_err();
    assert!(
        matches!(&error, RpcUrlError::Scheme(scheme) if scheme == "ws"),
        "{error:?}"
    );
}

#[test]
fn host_and_port_mean_plain_http() {
    for (bare, full) in [
        ("localhost:8545", "http://localhost:8545"),
        ("127.0.0.1:8545", "http://127.0.0.1:8545"),
    ] {
        assert_eq!(
            bare.parse::<RpcUrl>().unwrap(),
            full.parse::<RpcUrl>().unwrap()
        );
    }
}

#[test]
fn debug_names_only_the_host() {
    let url: RpcUrl = format!("https://eth-mainnet.g.alchemy.com/v2/{KEY}")
        .parse()
        .unwrap();
    assert_eq!(format!("{url:?}"), r#"RpcUrl("eth-mainnet.g.alchemy.com")"#);
}
