//! The balance floor: after its rotations, a tick fails for each network
//! whose gas signer holds less than the network's floor.

use std::{
    cell::Cell,
    time::Duration,
};

use alloy::primitives::{
    uint,
    Address,
    U256,
};
use anyhow::{
    Context,
    Result,
};
use base64::{
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};

use keeper::{
    chain::RootsReading,
    config::ResolvedNetwork,
    decision::{
        Jwk,
        Jwks,
        KeyVerdict,
        LiveKeys,
    },
    jwks::{
        Issuer,
        NotarizedJwks,
        NotarizedSession,
    },
    run::{
        Io,
        Target,
        TickOutcome,
    },
};

const FLOOR: U256 = uint!(5_000_000_000_000_000_U256);

/// One network whose key is due or fresh, a notary on the set the poll
/// reads, and a gas signer holding `balance` (`None`: the read fails).
pub(crate) struct Payer {
    due: bool,
    balance: Option<U256>,
    submissions: Cell<usize>,
    balance_reads: Cell<usize>,
}

impl Payer {
    pub(crate) fn new(due: bool, balance: Option<U256>) -> Self {
        Self {
            due,
            balance,
            submissions: Cell::new(0),
            balance_reads: Cell::new(0),
        }
    }

    /// One tick over a network with `floor`.
    async fn tick(&self, floor: Option<U256>) -> TickOutcome {
        let network = ResolvedNetwork {
            name: "n".into(),
            rpc_url: "http://127.0.0.1:1".parse().unwrap(),
            rpc_timeout: Duration::from_secs(10),
            signer: Some("ab".repeat(32).into()),
            google_jwt_roots: Some(Address::ZERO),
            telegram_jwt_roots: None,
            balance_floor: floor,
            max_fee_per_gas: None,
        };
        Io::tick(self, &[network], false).await
    }
}

/// Google's JWKS body with one 2048-bit key.
fn body() -> Vec<u8> {
    let keys = vec![Jwk {
        kid: Some("k1".into()),
        kty: None,
        n: Some(URL_SAFE_NO_PAD.encode([1; 256])),
        e: Some("AQAB".into()),
        key_use: None,
        alg: None,
        key_ops: None,
    }];
    serde_json::to_vec(&Jwks { keys }).unwrap()
}

impl Io for Payer {
    async fn poll(&self, _issuer: Issuer) -> Result<LiveKeys> {
        LiveKeys::try_from(&body()[..])
    }

    async fn read(&self, _target: &Target<'_>, _live: &LiveKeys) -> Result<RootsReading> {
        let verdict = if self.due {
            KeyVerdict::Expiring { secs_left: 1 }
        } else {
            KeyVerdict::Fresh {
                secs_left: u64::MAX,
            }
        };
        Ok(RootsReading {
            block: 0,
            keys: vec![("k1".into(), verdict)],
            threshold: 1,
            dropped: Vec::new(),
            held_until: None,
            restored: Vec::new(),
            restore_held_until: None,
            capped_until: None,
        })
    }

    async fn notarize(&self, _issuer: Issuer) -> Result<NotarizedJwks> {
        Ok(NotarizedJwks {
            session: NotarizedSession {
                attested_data: body(),
                notary_signature: Vec::new(),
            },
            body: body(),
        })
    }

    async fn submit(
        &self,
        _target: &Target<'_>,
        _calldata: Vec<u8>,
        _block: u64,
    ) -> Result<()> {
        self.submissions.set(self.submissions.get() + 1);
        Ok(())
    }

    async fn balance(&self, _network: &ResolvedNetwork) -> Result<U256> {
        self.balance_reads.set(self.balance_reads.get() + 1);
        self.balance.context("the node refused the read")
    }
}

/// A key is due and the signer holds a wei under the floor: the rotation is
/// still paid, then the tick fails.
#[tokio::test]
async fn a_due_rotation_is_paid_before_the_floor_fails_the_tick() {
    let payer = Payer::new(true, Some(FLOOR - U256::from(1)));
    let outcome = payer.tick(Some(FLOOR)).await;
    assert_eq!(payer.submissions.get(), 1);
    assert_eq!(outcome.under_floor, 1);
    assert!(!outcome.is_success(), "{outcome:?}");
}

/// Nothing is due and the signer holds a wei under the floor: the tick fails.
#[tokio::test]
async fn a_balance_under_the_floor_fails_a_tick_with_nothing_due() {
    let payer = Payer::new(false, Some(FLOOR - U256::from(1)));
    let outcome = payer.tick(Some(FLOOR)).await;
    assert_eq!(outcome.under_floor, 1);
    assert!(!outcome.is_success(), "{outcome:?}");
}

/// A signer holding exactly the floor passes.
#[tokio::test]
async fn a_balance_at_the_floor_passes() {
    let payer = Payer::new(false, Some(FLOOR));
    let outcome = payer.tick(Some(FLOOR)).await;
    assert!(outcome.is_success(), "{outcome:?}");
}

/// A network without a floor reads no balance.
#[tokio::test]
async fn a_network_without_a_floor_reads_no_balance() {
    let payer = Payer::new(false, None);
    let outcome = payer.tick(None).await;
    assert_eq!(payer.balance_reads.get(), 0);
    assert!(outcome.is_success(), "{outcome:?}");
}

/// A balance the node does not answer is an error, not a pass.
#[tokio::test]
async fn an_unreadable_balance_fails_the_tick() {
    let payer = Payer::new(false, None);
    let outcome = payer.tick(Some(FLOOR)).await;
    assert_eq!(outcome.errors, 1);
    assert!(!outcome.is_success(), "{outcome:?}");
}
