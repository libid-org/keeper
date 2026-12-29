//! One tick of the keeper, driven through doubles of what it reads and
//! sends, and the checks it makes before it submits anything.

mod fee_cap;
mod floor;
mod issuers;
mod networks;
mod pending;
mod rotation_bound;

use std::{
    ptr,
    time::Duration,
};

use alloy::primitives::{
    Address,
    U256,
};
use keeper::{
    config::ResolvedNetwork,
    decision::LiveKeys,
    jwks::Issuer,
    run::Target,
    Keeper,
    KeeperConfig,
};

/// The API key in [`network`]'s endpoint, which nothing listens on.
const KEY: &str = "fake-api-key";

fn network(signer: Option<&str>) -> ResolvedNetwork {
    ResolvedNetwork {
        name: "n".into(),
        rpc_url: format!("http://127.0.0.1:1/v2/{KEY}").parse().unwrap(),
        rpc_timeout: Duration::from_secs(10),
        signer: signer.map(|spec| spec.to_string().into()),
        google_jwt_roots: Some(Address::ZERO),
        telegram_jwt_roots: None,
        balance_floor: None,
        max_fee_per_gas: Some(U256::from(20_000_000_000_u64)),
    }
}

fn config(notary_url: Option<&str>) -> KeeperConfig {
    KeeperConfig {
        notary_url: notary_url.map(str::to_string),
        ..toml::from_str("").unwrap()
    }
}

#[test]
fn submitting_needs_a_proof_source() {
    let keeper = Keeper {
        config: config(None),
        networks: vec![network(Some(&"ab".repeat(32)))],
    };
    let err = keeper.check_can_submit().unwrap_err();
    assert!(err.to_string().contains("notary_url"), "{err:#}");
}

#[test]
fn submitting_needs_a_gas_signer_on_every_network() {
    let keeper = Keeper {
        config: config(Some("tcp://127.0.0.1:7047")),
        networks: vec![network(Some(&"ab".repeat(32))), network(None)],
    };
    let err = keeper.check_can_submit().unwrap_err();
    assert!(err.to_string().contains("no gas signer"), "{err:#}");
}

#[test]
fn a_malformed_signer_spec_is_refused_up_front() {
    let keeper = Keeper {
        config: config(Some("tcp://127.0.0.1:7047")),
        networks: vec![network(Some("0xabc"))],
    };
    let err = keeper.check_can_submit().unwrap_err();
    assert!(err.to_string().contains("gas signer spec"), "{err:#}");
}

#[test]
fn submitting_needs_a_fee_cap_on_every_network() {
    let uncapped = ResolvedNetwork {
        max_fee_per_gas: None,
        ..network(Some(&"ab".repeat(32)))
    };
    let keeper = Keeper {
        config: config(Some("tcp://127.0.0.1:7047")),
        networks: vec![network(Some(&"ab".repeat(32))), uncapped],
    };
    let err = keeper.check_can_submit().unwrap_err();
    assert!(
        err.to_string()
            .contains("network 'n' has no `max_fee_per_gas`"),
        "{err:#}"
    );
}

#[test]
fn a_notary_and_a_signer_per_network_pass() {
    let keeper = Keeper {
        config: config(Some("tcp://127.0.0.1:7047")),
        networks: vec![
            network(Some(&"ab".repeat(32))),
            network(Some("alias/keeper-gas")),
        ],
    };
    keeper.check_can_submit().unwrap();
}

#[tokio::test]
async fn a_failed_read_names_no_endpoint() {
    let network = network(None);
    let target = Target {
        network: &network,
        issuer: Issuer::Google,
        contract: Address::ZERO,
    };
    let live = LiveKeys {
        keys: Vec::new(),
        entries: 0,
    };
    let error = target.read(&config(None), &live).await.unwrap_err();
    let message = format!("{error:#} {error:?}");
    assert!(message.contains("error sending request"), "{message}");
    assert!(!message.contains(KEY), "{message}");
}

#[tokio::test]
async fn a_failed_submission_names_no_endpoint() {
    let network = network(Some(&"ab".repeat(32)));
    let target = Target {
        network: &network,
        issuer: Issuer::Google,
        contract: Address::ZERO,
    };
    let error = target.submit(Vec::new(), 0).await.unwrap_err();
    let message = format!("{error:#} {error:?}");
    assert!(message.contains("quoteRotation() failed"), "{message}");
    assert!(message.contains("error sending request"), "{message}");
    assert!(!message.contains(KEY), "{message}");
}

/// Built anew, a KMS key's wallet asks AWS for the public key each time.
#[tokio::test]
async fn a_network_builds_its_payer_once() {
    let network = network(Some(&"ab".repeat(32)));
    let first = network.payer().await.unwrap();
    assert!(ptr::eq(first, network.payer().await.unwrap()));
}

#[test]
fn a_printed_network_names_its_signer_without_the_key() {
    let key = "ab".repeat(32);
    let printed = format!("{:?}", network(Some(&key)));
    assert!(printed.contains("local private key"), "{printed}");
    assert!(!printed.contains(&key), "{printed}");
}
