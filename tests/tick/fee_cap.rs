//! A rotation the fee cap refuses: nothing is broadcast and the tick fails, so
//! `once` exits non-zero.

use std::{
    cell::RefCell,
    time::Duration,
};

use alloy::{
    primitives::{
        Address,
        U256,
    },
    rpc::client::RpcClient,
    sol_types::SolValue,
    transports::mock::Asserter,
};
use anyhow::Result;
use libid_contracts::bindings::ceremony::GoogleJwtRoots as JwtRoots;
use libid_signer::SignerSource;

use keeper::{
    chain::{
        RootsContract,
        RootsReading,
    },
    config::ResolvedNetwork,
    decision::LiveKeys,
    fee::{
        mock::FeeAnswers,
        FeeRefused,
    },
    jwks::{
        Issuer,
        NotarizedJwks,
    },
    run::{
        Io,
        Target,
    },
};

use crate::floor::Payer;

/// The cap the network sets, in wei per gas.
const CAP: u128 = 20_000_000_000;

/// A due key, and a node quoting a 1559 fee one wei above the cap.
struct Spike {
    payer: Payer,
    /// The error `submit` returned.
    refused: RefCell<Option<String>>,
}

impl Spike {
    /// `rotate()` through the network's sender, answered in the order
    /// the send asks: the Notary Fee, the nonce, the gas limit, the fee quote,
    /// the chain id.
    async fn rotate(
        &self,
        target: &Target<'_>,
        calldata: Vec<u8>,
        block: u64,
    ) -> Result<()> {
        let node = Asserter::new();
        node.push_success(&U256::from(1).abi_encode());
        node.push_success(&"0x0");
        node.push_success(&"0x186a0");
        node.quote_1559(CAP / 2);
        node.push_success(&"0x1");
        let (wallet, sender) = SignerSource::from_spec(&"ab".repeat(32))?
            .build_wallet(None)
            .await?;
        let provider = target.network.sender(wallet, RpcClient::mocked(node))?;
        JwtRoots::new(target.contract, &provider)
            .submit_rotation(calldata, sender, block, U256::from(CAP))
            .await?;
        Ok(())
    }
}

impl Io for Spike {
    async fn poll(&self, issuer: Issuer) -> Result<LiveKeys> {
        self.payer.poll(issuer).await
    }

    async fn read(&self, target: &Target<'_>, live: &LiveKeys) -> Result<RootsReading> {
        self.payer.read(target, live).await
    }

    async fn notarize(&self, issuer: Issuer) -> Result<NotarizedJwks> {
        self.payer.notarize(issuer).await
    }

    async fn submit(
        &self,
        target: &Target<'_>,
        calldata: Vec<u8>,
        block: u64,
    ) -> Result<()> {
        let sent = self.rotate(target, calldata, block).await;
        if let Err(e) = &sent {
            self.refused.replace(Some(format!("{e:#}")));
        }
        sent
    }

    async fn balance(&self, network: &ResolvedNetwork) -> Result<U256> {
        self.payer.balance(network).await
    }
}

/// A due rotation whose fill is above the cap is an error of the tick.
#[tokio::test]
async fn a_rotation_above_the_cap_fails_the_tick() {
    let spike = Spike {
        payer: Payer::new(true, None),
        refused: RefCell::new(None),
    };
    let network = ResolvedNetwork {
        name: "n".into(),
        rpc_url: "http://127.0.0.1:1".parse().unwrap(),
        rpc_timeout: Duration::from_secs(10),
        signer: Some("ab".repeat(32).into()),
        google_jwt_roots: Some(Address::ZERO),
        telegram_jwt_roots: None,
        balance_floor: None,
        max_fee_per_gas: Some(U256::from(CAP)),
    };
    let outcome = Io::tick(&spike, &[network], false).await;
    assert_eq!(outcome.rotations_needed, 1, "{outcome:?}");
    assert_eq!(outcome.rotations_submitted, 0, "{outcome:?}");
    assert_eq!(outcome.errors, 1, "{outcome:?}");
    assert!(!outcome.is_success(), "{outcome:?}");
    let refusal = FeeRefused::AboveCap {
        network: "n".into(),
        cap: U256::from(CAP),
        fee: U256::from(CAP + 1),
    }
    .to_string();
    let refused = spike.refused.take().unwrap_or_default();
    assert!(refused.contains(&refusal), "{refused}");
}
