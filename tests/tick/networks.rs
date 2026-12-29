//! One tick over two networks: neither waits for the other, and one with an
//! unconfirmed rotation gets no second send.

use std::{
    cell::{
        Cell,
        RefCell,
    },
    time::Duration,
};

use alloy::{
    primitives::{
        Address,
        TxHash,
        U256,
    },
    providers::PendingTransactionError,
};
use anyhow::{
    bail,
    Result,
};
use tokio::{
    sync::Barrier,
    time::timeout,
};

use keeper::{
    chain::{
        RootsReading,
        Unconfirmed,
    },
    config::ResolvedNetwork,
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
        TickOutcome,
    },
};

use crate::rotation_bound::body;

/// The network whose rotations get no receipt.
const SILENT: &str = "silent";
const OTHER: &str = "other";

/// Two networks whose first reads, and whose Google sends, end only once both
/// began.
struct Pair {
    reads: Barrier,
    sends: Barrier,
    /// How many readings each contract answers as due before a rotation lands.
    due_readings: usize,
    /// The network whose contracts cannot be read.
    unreadable: Option<&'static str>,
    read: Cell<usize>,
    sent: RefCell<Vec<(String, Issuer)>>,
}

impl Pair {
    fn new(due_readings: usize) -> Self {
        Self {
            reads: Barrier::new(2),
            sends: Barrier::new(2),
            due_readings,
            unreadable: None,
            read: Cell::new(0),
            sent: RefCell::default(),
        }
    }

    /// One tick over both networks, each with the roots of `issuers`.
    async fn tick(&self, issuers: &[Issuer]) -> TickOutcome {
        let roots = |issuer: Issuer| issuers.contains(&issuer).then_some(Address::ZERO);
        let networks = [SILENT, OTHER].map(|name| ResolvedNetwork {
            name: name.into(),
            rpc_url: "http://127.0.0.1:1".parse().unwrap(),
            rpc_timeout: Duration::from_secs(10),
            signer: None,
            google_jwt_roots: roots(Issuer::Google),
            telegram_jwt_roots: roots(Issuer::Telegram),
            balance_floor: None,
            max_fee_per_gas: None,
        });
        timeout(Duration::from_secs(5), Io::tick(self, &networks, false))
            .await
            .expect("one network waits for the other")
    }
}

impl Io for Pair {
    async fn poll(&self, _issuer: Issuer) -> Result<LiveKeys> {
        LiveKeys::try_from(&body(&[1])[..])
    }

    async fn read(&self, target: &Target<'_>, live: &LiveKeys) -> Result<RootsReading> {
        let earlier = self.read.replace(self.read.get() + 1);
        if earlier < 2 {
            self.reads.wait().await;
        }
        if self.unreadable == Some(target.network.name.as_str()) {
            bail!("the node is away");
        }
        let due = earlier < 2 * self.due_readings;
        let verdict = if due {
            KeyVerdict::Untrusted
        } else {
            KeyVerdict::Fresh {
                secs_left: u64::MAX,
            }
        };
        Ok(RootsReading {
            block: 0,
            keys: vec![(live.keys[0].kid.clone(), verdict)],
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
                attested_data: body(&[1]),
                notary_signature: Vec::new(),
            },
            body: body(&[1]),
        })
    }

    async fn submit(
        &self,
        target: &Target<'_>,
        _calldata: Vec<u8>,
        _block: u64,
    ) -> Result<()> {
        let name = &target.network.name;
        self.sent.borrow_mut().push((name.clone(), target.issuer));
        if target.issuer == Issuer::Google {
            self.sends.wait().await;
            if name == SILENT {
                let error = PendingTransactionError::FailedToRegister;
                return Err(Unconfirmed::Receipt(TxHash::ZERO, error).into());
            }
        }
        Ok(())
    }

    async fn balance(&self, _network: &ResolvedNetwork) -> Result<U256> {
        unreachable!("neither network sets a floor")
    }
}

/// Both contracts are read at once and sent to at once.
#[tokio::test]
async fn the_networks_go_beside_each_other() {
    let pair = Pair::new(usize::MAX / 2);
    let outcome = pair.tick(&[Issuer::Google]).await;
    assert_eq!(outcome.contracts_read, 2);
    assert_eq!(outcome.rotations_submitted, 1);
    assert_eq!(outcome.errors, 1);
}

/// The first network's roots cannot be read: the tick fails, and the second still
/// gets its rotation.
#[tokio::test]
async fn an_unreadable_network_leaves_the_next_its_rotation() {
    let pair = Pair {
        unreadable: Some(SILENT),
        ..Pair::new(usize::MAX / 2)
    };
    let outcome = pair.tick(&[Issuer::Telegram]).await;
    assert_eq!((outcome.contracts_read, outcome.errors), (1, 1));
    assert_eq!(*pair.sent.borrow(), [(OTHER.into(), Issuer::Telegram)]);
}

/// Google's rotation on one network got no receipt: Telegram's, by the same
/// signer, would replace it and stays unsent there.
#[tokio::test]
async fn an_unconfirmed_rotation_keeps_the_next_issuers_back() {
    let pair = Pair::new(usize::MAX / 2);
    let outcome = pair.tick(&Issuer::ALL).await;
    assert!(outcome.unconfirmed.contains(SILENT));
    let telegram: Vec<_> = pair
        .sent
        .borrow()
        .iter()
        .filter(|(_, issuer)| *issuer == Issuer::Telegram)
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(telegram, [OTHER]);
    assert!(!outcome.is_success(), "{outcome:?}");
}

/// A rotation of an earlier tick lands while the notary's session runs: the
/// reading before the send finds the keys trusted, and nothing is sent.
#[tokio::test]
async fn a_rotation_that_landed_meanwhile_is_not_sent_again() {
    let pair = Pair::new(1);
    let outcome = pair.tick(&[Issuer::Google]).await;
    assert_eq!(outcome.rotations_needed, 2);
    assert_eq!(outcome.rotations_submitted, 0);
    assert!(pair.sent.borrow().is_empty());
    assert!(outcome.is_success(), "{outcome:?}");
}
