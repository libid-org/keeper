//! The fee cap on a network's sends: the gas signer signs a request only when
//! the fee alloy's fillers put in it is at most the network's
//! `max_fee_per_gas`, on a 1559 fill and a legacy one alike.

use alloy::{
    network::TransactionBuilder,
    primitives::{
        Address,
        B256,
        U256,
    },
    providers::{
        Provider,
        ProviderBuilder,
    },
    rpc::types::TransactionRequest,
    transports::mock::Asserter,
};
use libid_signer::SignerSource;

use keeper::fee::{
    mock::FeeAnswers,
    CappedSigner,
    FeeCap,
    FeeRefused,
};

/// The cap every test sends under, in wei per gas.
const CAP: u128 = 20_000_000_000;

/// The hash the node answers a broadcast with.
const SENT: B256 = B256::repeat_byte(7);

fn cap() -> FeeCap {
    FeeCap {
        network: "n".into(),
        wei: U256::from(CAP),
    }
}

/// A node the test key sends through under [`cap`].
trait CappedSend {
    /// A send whose fill only asks the node for its fee: the hash the node
    /// answers the broadcast with.
    async fn send(self) -> anyhow::Result<B256>;
}

impl CappedSend for Asserter {
    async fn send(self) -> anyhow::Result<B256> {
        let (wallet, _) = SignerSource::from_spec(&"ab".repeat(32))?
            .build_wallet(None)
            .await?;
        let provider = ProviderBuilder::new()
            .filler(CappedSigner::new(wallet, cap()))
            .connect_mocked_client(self);
        let tx = TransactionRequest::default()
            .with_to(Address::ZERO)
            .with_nonce(0)
            .with_chain_id(1)
            .with_gas_limit(100_000);
        let pending = provider.send_transaction(tx).await?;
        Ok(*pending.tx_hash())
    }
}

/// The refusal of a filled fee one wei above the cap.
fn above_cap() -> String {
    FeeRefused::AboveCap {
        network: "n".into(),
        cap: U256::from(CAP),
        fee: U256::from(CAP + 1),
    }
    .to_string()
}

/// The node quotes a base fee whose 1559 fill is one wei above the cap: the
/// send fails before it is signed, so nothing is broadcast.
#[tokio::test]
async fn a_1559_fill_above_the_cap_is_refused() {
    let node = Asserter::new();
    node.quote_1559(CAP / 2);
    let err = node.send().await.unwrap_err();
    assert!(format!("{err:#}").contains(&above_cap()), "{err:#}");
}

/// The node has no base fee and quotes a gas price one wei above the cap: the
/// legacy fill is refused the same way.
#[tokio::test]
async fn a_legacy_fill_above_the_cap_is_refused() {
    let node = Asserter::new();
    node.quote_legacy(CAP + 1);
    let err = node.send().await.unwrap_err();
    assert!(format!("{err:#}").contains(&above_cap()), "{err:#}");
}

/// A 1559 fill under the cap is signed and broadcast.
#[tokio::test]
async fn a_1559_fill_under_the_cap_is_sent() {
    let node = Asserter::new();
    node.quote_1559((CAP - 1) / 2);
    node.push_success(&SENT);
    assert_eq!(node.send().await.unwrap(), SENT);
}

/// A legacy fill at exactly the cap is signed and broadcast.
#[tokio::test]
async fn a_legacy_fill_at_the_cap_is_sent() {
    let node = Asserter::new();
    node.quote_legacy(CAP);
    node.push_success(&SENT);
    assert_eq!(node.send().await.unwrap(), SENT);
}

/// A request carrying neither fee field is refused: the cap holds no fee
/// shape it does not read.
#[test]
fn a_request_without_a_fee_is_refused() {
    let err = cap().check(&TransactionRequest::default()).unwrap_err();
    assert!(matches!(err, FeeRefused::NoFee { .. }), "{err}");
}

/// The refusal names the network, the cap and the filled fee, and nothing the
/// node sent.
#[test]
fn the_refusal_names_the_network_the_cap_and_the_fee() {
    assert_eq!(
        above_cap(),
        "network 'n': the filled fee of 20000000001 wei per gas is above its \
         max_fee_per_gas of 20000000000 wei"
    );
}
