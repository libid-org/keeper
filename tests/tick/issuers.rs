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

use crate::rotation_bound::body;
use keeper::{
    chain::RootsReading,
    config::{
        ResolvedNetwork,
        DROP_HOLD,
    },
    decision::{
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
    },
};

/// The renewal threshold the readings are classified under.
const THRESHOLD: u64 = 7 * 24 * 60 * 60;

/// Both issuers' keys are due; one issuer can be stopped by its notary or by
/// its contract.
#[derive(Default)]
struct Both {
    /// How long both renewals have been due, in seconds.
    due_for: u64,
    /// Its notary reaches a backend with another set than its poll.
    lagging: Option<Issuer>,
    /// Its contract caps rotations.
    capped: Option<Issuer>,
    submitted: RefCell<Vec<Issuer>>,
    balance_reads: Cell<usize>,
}

/// The key set each issuer's poll reads.
trait Polled {
    /// The set the poll reads.
    fn polled(self) -> &'static [u8];
}

impl Polled for Issuer {
    fn polled(self) -> &'static [u8] {
        match self {
            Issuer::Google => &[1],
            Issuer::Telegram => &[2],
        }
    }
}

impl Io for Both {
    async fn poll(&self, issuer: Issuer) -> Result<LiveKeys> {
        LiveKeys::try_from(&body(issuer.polled())[..])
    }

    async fn read(&self, target: &Target<'_>, live: &LiveKeys) -> Result<RootsReading> {
        Ok(RootsReading {
            block: 0,
            keys: vec![(
                live.keys[0].kid.clone(),
                KeyVerdict::Expiring {
                    secs_left: THRESHOLD - self.due_for,
                },
            )],
            threshold: THRESHOLD,
            dropped: Vec::new(),
            held_until: None,
            restored: Vec::new(),
            restore_held_until: None,
            capped_until: (self.capped == Some(target.issuer)).then_some(1),
        })
    }

    async fn notarize(&self, issuer: Issuer) -> Result<NotarizedJwks> {
        let body = body(if self.lagging == Some(issuer) {
            &[3]
        } else {
            issuer.polled()
        });
        Ok(NotarizedJwks {
            session: NotarizedSession {
                attested_data: body.clone(),
                notary_signature: Vec::new(),
            },
            body,
        })
    }

    async fn submit(
        &self,
        target: &Target<'_>,
        _calldata: Vec<u8>,
        _block: u64,
    ) -> Result<()> {
        self.submitted.borrow_mut().push(target.issuer);
        Ok(())
    }

    async fn balance(&self, _network: &ResolvedNetwork) -> Result<U256> {
        self.balance_reads.set(self.balance_reads.get() + 1);
        Ok(U256::ZERO)
    }
}

fn network(balance_floor: Option<U256>) -> ResolvedNetwork {
    ResolvedNetwork {
        name: "n".into(),
        rpc_url: "http://127.0.0.1:1".parse().unwrap(),
        rpc_timeout: Duration::from_secs(10),
        signer: Some("ab".repeat(32).into()),
        google_jwt_roots: Some(Address::ZERO),
        telegram_jwt_roots: Some(Address::repeat_byte(1)),
        balance_floor,
        max_fee_per_gas: None,
    }
}

/// Telegram's notarized set differs from its poll, so it submits nothing,
/// and Google still rotates. The signer is under the floor: one network,
/// one balance read, one failure.
#[tokio::test]
async fn each_issuer_rotates_alone_and_the_floor_is_read_once() {
    let both = Both {
        lagging: Some(Issuer::Telegram),
        ..Both::default()
    };
    let outcome = both.tick(&[network(Some(U256::from(1)))], false).await;
    assert_eq!(*both.submitted.borrow(), [Issuer::Google]);
    assert_eq!((outcome.contracts_read, outcome.rotations_needed), (2, 2));
    assert_eq!(both.balance_reads.get(), 1);
    assert_eq!(outcome.under_floor, 1);
}

/// A renewal that a differing set puts off fails the tick only once it has been
/// due for longer than the hold: the keys are trusted for days yet.
#[tokio::test]
async fn a_renewal_put_off_fails_the_tick_after_the_hold() {
    for (due_for, errors) in [
        (0, 0),
        (DROP_HOLD.as_secs(), 0),
        (DROP_HOLD.as_secs() + 1, 1),
    ] {
        let both = Both {
            due_for,
            lagging: Some(Issuer::Telegram),
            ..Both::default()
        };
        let outcome = both.tick(&[network(None)], false).await;
        assert_eq!(*both.submitted.borrow(), [Issuer::Google]);
        assert_eq!(outcome.errors, errors, "due for {due_for} s");
    }
}

/// Google's contract is capped, so its pass submits nothing, and Telegram,
/// which runs after it, still rotates.
#[tokio::test]
async fn a_capped_google_leaves_telegram_its_turn() {
    let both = Both {
        capped: Some(Issuer::Google),
        ..Both::default()
    };
    let outcome = both.tick(&[network(None)], false).await;
    assert_eq!(*both.submitted.borrow(), [Issuer::Telegram]);
    assert_eq!((outcome.contracts_read, outcome.rotations_needed), (2, 1));
}
