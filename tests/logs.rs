//! The log output the binary installs.

use std::{
    io,
    sync::{
        Arc,
        Mutex,
    },
    time::Duration,
};

use alloy::providers::{
    Provider,
    RootProvider,
};
use keeper::{
    logs::Logs,
    rpc::RpcUrl,
    KeeperConfig,
};
use tracing::subscriber::with_default;
use tracing_subscriber::{
    filter::LevelFilter,
    util::SubscriberInitExt,
    EnvFilter,
};

const KEY: &str = "fake-api-key";

/// Far longer than a refused connection takes.
const PATIENCE: Duration = Duration::from_secs(10);

/// Every line a subscriber writes, kept to read back.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A network file that misspells Telegram's key loads: the file is read
/// leniently. The log then names the issuer the network does not serve, and
/// only that one.
#[test]
fn loading_names_an_issuer_without_a_contract() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("sepolia.toml"),
        "[network]\n\
         name = \"sepolia\"\n\
         [contracts]\n\
         google_jwt_roots = \"0xb7a2ce28e71dbb9c877d2b5a48de33b5f0e6838d\"\n\
         telegram_jwks_roots = \"0xb7a2ce28e71dbb9c877d2b5a48de33b5f0e6838d\"\n",
    )
    .unwrap();
    let config = dir.path().join("keeper.toml");
    std::fs::write(
        &config,
        "[[networks]]\n\
         network_file = \"sepolia.toml\"\n\
         rpc_url = \"http://127.0.0.1:1\"\n",
    )
    .unwrap();
    let log = Log::default();
    let writer = log.clone();
    let logs = Logs {
        filter: EnvFilter::new("info"),
        writer: move || writer.clone(),
    };
    with_default(logs.subscriber(), || KeeperConfig::load(&config)).unwrap();
    let log = log.text();
    let told: Vec<_> = log
        .lines()
        .filter(|line| line.contains("names no roots contract"))
        .collect();
    assert_eq!(told.len(), 1, "{log}");
    assert!(told[0].contains("sepolia"), "{log}");
    assert!(told[0].to_lowercase().contains("telegram"), "{log}");
}

// The only test here that installs the process-wide subscriber, as the binary
// does.
#[tokio::test]
async fn trace_logs_name_no_endpoint() {
    let log = Log::default();
    let writer = log.clone();
    Logs {
        filter: EnvFilter::new("trace"),
        writer: move || writer.clone(),
    }
    .subscriber()
    .init();
    tracing::trace!("logging at trace");
    let url: RpcUrl = format!("http://127.0.0.1:1/v2/{KEY}").parse().unwrap();
    let provider: RootProvider = RootProvider::new(url.client(PATIENCE).unwrap());
    provider.get_block_number().await.unwrap_err();
    let log = log.text();
    assert!(log.contains("logging at trace"), "{log}");
    assert!(log.contains("connecting to 127.0.0.1:1"), "{log}");
    assert!(log.contains("starting new connection"), "{log}");
    assert!(log.contains("trying again"), "{log}");
    assert!(!log.contains(KEY), "{log}");
}

#[test]
fn the_level_follows_the_filter() {
    let logs = Logs {
        filter: EnvFilter::new("info"),
        writer: io::sink,
    };
    assert_eq!(
        tracing::Subscriber::max_level_hint(&logs.subscriber()),
        Some(LevelFilter::INFO)
    );
}
