//! A network holding both issuers' roots: each issuer's pass stands on its
//! own, and the network's floor is read once, after both.

use std::{
    cell::{
        Cell,
        RefCell,
    },
    time::Duration,
};

use alloy::primitives::{
    Address,
    U256,
};
use anyhow::Result;

use super::{
    rotation_bound::body,
    tick_with,
    Io,
    Target,
};
use crate::{
    chain::RootsReading,
    config::ResolvedNetwork,
    decision::{
        self,
        KeyVerdict,
        LiveKeys,
    },
    jwks::{
        Issuer,
        NotarizedJwks,
        NotarizedSession,
    },
};

/// Both issuers' keys are due; Telegram's notary reaches a backend with
/// another set than its poll.
#[derive(Default)]
struct Both {
    submitted: RefCell<Vec<Issuer>>,
    balance_reads: Cell<usize>,
}

/// The set the poll reads, and the one the notary reads.
fn sets(issuer: Issuer) -> (&'static [u8], &'static [u8]) {
    match issuer {
        Issuer::Google => (&[1], &[1]),
        Issuer::Telegram => (&[2], &[3]),
    }
}

impl Io for Both {
    async fn poll(&self, issuer: Issuer) -> Result<LiveKeys> {
        decision::parse_jwks(&body(sets(issuer).0))
    }

    async fn read(&self, _target: &Target<'_>, live: &LiveKeys) -> Result<RootsReading> {
        Ok(RootsReading {
            keys: vec![(
                live.keys[0].kid.clone(),
                KeyVerdict::Expiring { secs_left: 1 },
            )],
            dropped: Vec::new(),
            held_until: None,
            restored: Vec::new(),
            restore_held_until: None,
            capped_until: None,
        })
    }

    async fn notarize(&self, issuer: Issuer) -> Result<NotarizedJwks> {
        let body = body(sets(issuer).1);
        Ok(NotarizedJwks {
            session: NotarizedSession {
                attested_data: body.clone(),
                notary_signature: Vec::new(),
            },
            body,
        })
    }

    async fn submit(&self, target: &Target<'_>, _calldata: Vec<u8>) -> Result<()> {
        self.submitted.borrow_mut().push(target.issuer);
        Ok(())
    }

    async fn balance(&self, _network: &ResolvedNetwork) -> Result<U256> {
        self.balance_reads.set(self.balance_reads.get() + 1);
        Ok(U256::ZERO)
    }
}

/// Telegram's notarized set differs from its poll, so it submits nothing,
/// and Google still rotates. The signer is under the floor: one network,
/// one balance read, one failure.
#[tokio::test]
async fn each_issuer_rotates_alone_and_the_floor_is_read_once() {
    let network = ResolvedNetwork {
        name: "n".into(),
        rpc_url: "http://127.0.0.1:1".parse().unwrap(),
        rpc_timeout: Duration::from_secs(10),
        signer: Some("ab".repeat(32)),
        google_jwt_roots: Some(Address::ZERO),
        telegram_jwt_roots: Some(Address::repeat_byte(1)),
        balance_floor: Some(U256::from(1)),
    };
    let both = Both::default();
    let outcome = tick_with(&both, &[network], false).await;
    assert_eq!(*both.submitted.borrow(), [Issuer::Google]);
    assert_eq!((outcome.contracts_read, outcome.rotations_needed), (2, 2));
    assert_eq!(both.balance_reads.get(), 1);
    assert_eq!(outcome.under_floor, 1);
}
