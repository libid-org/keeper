//! Where the keeper takes notarized readings from.

use std::time::Duration;

use keeper::{
    jwks::Issuer,
    proof::{
        read_once,
        ProofSource,
    },
    KeeperConfig,
};
use tokio::{
    net::TcpListener,
    time::sleep,
};

fn base_config() -> KeeperConfig {
    toml::from_str("").unwrap()
}

#[test]
fn notary_url_accepts_tcp_scheme_and_bare_host_port() {
    for url in ["tcp://127.0.0.1:7047", "127.0.0.1:7047"] {
        let config = KeeperConfig {
            notary_url: Some(url.into()),
            ..base_config()
        };
        let ProofSource::Notary(addr) = ProofSource::from_config(&config).unwrap();
        assert_eq!(addr, "127.0.0.1:7047");
    }
}

#[test]
fn notary_url_without_port_is_rejected() {
    let config = KeeperConfig {
        notary_url: Some("tcp://localhost".into()),
        ..base_config()
    };
    assert!(ProofSource::from_config(&config).is_err());
}

#[test]
fn missing_proof_source_is_an_error() {
    assert!(ProofSource::from_config(&base_config()).is_err());
}

/// A notary that accepts and never answers costs one attempt, not the
/// tick.
#[tokio::test]
async fn a_silent_notary_times_the_session_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let _held = listener.accept().await;
        sleep(Duration::from_secs(10)).await;
    });
    let read = read_once(&addr, Issuer::Telegram, Duration::from_millis(200));
    assert!(read.await.unwrap().is_none());
}
