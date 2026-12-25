//! What a disagreement between Google's backends costs: the tick against a
//! model of `GoogleJwtRoots` with a two-hour grace for a key only the previous
//! generation lists, while the poll and the notary each see one backend.

use std::{
    cell::{
        Cell,
        RefCell,
    },
    collections::BTreeSet,
    time::{
        Duration,
        UNIX_EPOCH,
    },
};

use alloy::{
    primitives::{
        Address,
        Bytes,
        B256,
        U256,
    },
    providers::ProviderBuilder,
    sol_types::SolCall,
    transports::mock::Asserter,
};
use anyhow::{
    bail,
    Result,
};
use base64::{
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};
use libid_contracts::bindings::ceremony::GoogleJwtRoots::{
    self as JwtRoots,
    currentKeysCall,
    currentKeysReturn,
    rotateCall,
    trustedHashExpiresAtCall,
    Generation,
};

use keeper::{
    chain::{
        mock::RootsAnswers,
        RootsContract,
        RootsReading,
    },
    config::{
        ResolvedNetwork,
        DROP_HOLD,
        ROTATION_CAP,
    },
    decision::{
        Jwk,
        Jwks,
        JwksKey,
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

const HOUR: u64 = 60 * 60;
/// How long a reading keeps its keys trusted.
const READING_LIFETIME: u64 = 30 * 24 * HOUR;
/// How long a key only the previous generation lists stays trusted.
const PREVIOUS_GRACE: u64 = 2 * HOUR;
/// The keeper's default renewal threshold.
const THRESHOLD: u64 = 7 * 24 * HOUR;
const START: u64 = 1_700_000_000;

/// Google's JWKS body listing `kids`, each with a 2048-bit modulus of its own.
pub(crate) fn body(kids: &[u8]) -> Vec<u8> {
    let keys = kids
        .iter()
        .map(|&kid| Jwk {
            kid: Some(format!("k{kid}")),
            kty: None,
            n: Some(URL_SAFE_NO_PAD.encode([kid; 256])),
            e: Some("AQAB".into()),
            key_use: None,
            alg: None,
            key_ops: None,
        })
        .collect();
    serde_json::to_vec(&Jwks { keys }).unwrap()
}

fn moduli(kids: &[u8]) -> BTreeSet<B256> {
    LiveKeys::try_from(&body(kids)[..])
        .unwrap()
        .keys
        .into_iter()
        .map(|key| key.modulus_hash)
        .collect()
}

/// `GoogleJwtRoots` as it answers with the previous grace: the current
/// generation trusted for a reading's lifetime, a key only the previous one
/// lists until the grace set when it moved there.
struct Roots {
    current: (u64, BTreeSet<B256>),
    previous: (u64, BTreeSet<B256>),
    previous_until: u64,
}

impl Roots {
    fn trusted_until(&self, modulus: &B256) -> u64 {
        if self.current.1.contains(modulus) {
            self.current.0 + READING_LIFETIME
        } else if self.previous.1.contains(modulus) {
            self.previous_until
        } else {
            0
        }
    }

    /// The answers to [`RootsContract::read`]'s calls for `google_keys` on `issuer`'s
    /// roots at `now`, in its order.
    fn answers(&self, issuer: Issuer, google_keys: &[JwksKey], now: u64) -> Asserter {
        let asserter = Asserter::new();
        asserter.push_roots(issuer, now);
        for key in google_keys {
            let expiry = U256::from(self.trusted_until(&key.modulus_hash));
            asserter.push_success(&Bytes::from(
                trustedHashExpiresAtCall::abi_encode_returns(&expiry),
            ));
        }
        let generations = currentKeysReturn {
            current: Generation {
                observedAt: self.current.0,
                moduli: self.current.1.iter().copied().collect(),
            },
            previous: Generation {
                observedAt: self.previous.0,
                moduli: self.previous.1.iter().copied().collect(),
            },
        };
        asserter.push_success(&Bytes::from(currentKeysCall::abi_encode_returns(
            &generations,
        )));
        asserter
    }

    /// `rotate` with a reading of `moduli` made at `observed_at`, mined at
    /// `block`: the same set refreshes the current generation, another set
    /// moves it to previous.
    fn apply(
        &mut self,
        observed_at: u64,
        moduli: BTreeSet<B256>,
        block: u64,
    ) -> Result<()> {
        if observed_at <= self.current.0 {
            bail!("NotNewer");
        }
        if moduli != self.current.1 {
            self.previous_until =
                (self.current.0 + READING_LIFETIME).min(block + PREVIOUS_GRACE);
            self.previous = (
                self.current.0,
                std::mem::replace(&mut self.current.1, moduli),
            );
        }
        self.current.0 = observed_at;
        Ok(())
    }
}

/// One network with one issuer's roots, one poll backend and one notary
/// backend per tick, and the chain's clock.
struct Backends {
    issuer: Issuer,
    now: Cell<u64>,
    roots: RefCell<Roots>,
    poll: RefCell<Vec<u8>>,
    session: RefCell<Vec<u8>>,
    submissions: Cell<usize>,
    /// The chain time of each rotation, in order.
    rotated_at: RefCell<Vec<u64>>,
}

impl Backends {
    fn new(roots: Roots, now: u64) -> Self {
        Self {
            issuer: Issuer::Google,
            now: Cell::new(now),
            roots: RefCell::new(roots),
            poll: RefCell::default(),
            session: RefCell::default(),
            submissions: Cell::new(0),
            rotated_at: RefCell::default(),
        }
    }

    /// Four days of hourly ticks of `pattern(tick)`'s `(poll, session)` sets
    /// on `issuer`'s roots, from a chain whose reading lists `OLD` and has no
    /// previous generation; the hours K2 read untrusted.
    async fn run(
        issuer: Issuer,
        pattern: impl Fn(u64) -> (&'static [u8], &'static [u8]),
    ) -> (Self, u64) {
        let backends = Self {
            issuer,
            ..Self::new(
                Roots {
                    current: (START, moduli(OLD)),
                    previous: (0, BTreeSet::new()),
                    previous_until: 0,
                },
                START + HOUR,
            )
        };
        let key = moduli(&[2]).pop_first().unwrap();
        let mut untrusted = 0;
        for tick in 0..4 * 24 {
            if backends.roots.borrow().trusted_until(&key) <= backends.now.get() {
                untrusted += 1;
            }
            let (poll, session) = pattern(tick);
            backends.tick(poll, session).await;
        }
        (backends, untrusted)
    }

    /// Asserts at most `most` rotations in the hold that starts at each
    /// rotation.
    fn assert_per_hold(&self, most: usize) {
        let at = self.rotated_at.borrow();
        for (i, start) in at.iter().enumerate() {
            let inside = at[i..]
                .iter()
                .take_while(|t| **t < start + DROP_HOLD.as_secs())
                .count();
            assert!(
                inside <= most,
                "{inside} rotations in the hold from {start}: {at:?}"
            );
        }
    }

    /// One tick at the current clock, the poll answering `poll` and the
    /// notary `session`; then the clock moves an hour. Whether the tick
    /// succeeded: one whose two sets agree does, unless a published key is
    /// not trusted when it starts.
    async fn tick(&self, poll: &[u8], session: &[u8]) -> bool {
        self.poll.replace(body(poll));
        self.session.replace(body(session));
        let trusted = moduli(poll)
            .iter()
            .all(|key| self.roots.borrow().trusted_until(key) > self.now.get());
        let outcome = Io::tick(self, &[self.issuer.network()], false).await;
        assert!(
            outcome.is_success() || poll != session || !trusted,
            "{outcome:?}"
        );
        self.now.set(self.now.get() + HOUR);
        outcome.is_success()
    }
}

impl Io for Backends {
    async fn poll(&self, _issuer: Issuer) -> Result<LiveKeys> {
        LiveKeys::try_from(&self.poll.borrow()[..])
    }

    async fn read(&self, target: &Target<'_>, live: &LiveKeys) -> Result<RootsReading> {
        let asserter =
            self.roots
                .borrow()
                .answers(target.issuer, &live.keys, self.now.get());
        let provider = ProviderBuilder::new().connect_mocked_client(asserter);
        JwtRoots::new(target.contract, &provider)
            .read(
                target.issuer,
                live,
                THRESHOLD,
                UNIX_EPOCH + Duration::from_secs(self.now.get()),
            )
            .await
    }

    /// The record carries the body it reveals; the model reads it back.
    async fn notarize(&self, _issuer: Issuer) -> Result<NotarizedJwks> {
        let body = self.session.borrow().clone();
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
        _target: &Target<'_>,
        calldata: Vec<u8>,
        _block: u64,
    ) -> Result<()> {
        let call = rotateCall::abi_decode(&calldata)?;
        let moduli = LiveKeys::try_from(&call.attestedData[..])?
            .keys
            .into_iter()
            .map(|key| key.modulus_hash)
            .collect();
        let now = self.now.get();
        self.roots.borrow_mut().apply(now, moduli, now)?;
        self.submissions.set(self.submissions.get() + 1);
        self.rotated_at.borrow_mut().push(now);
        Ok(())
    }

    async fn balance(&self, _network: &ResolvedNetwork) -> Result<U256> {
        unreachable!("the bound's network sets no floor")
    }
}

/// The network a lone issuer's suite ticks over.
trait Network {
    /// A network with this issuer's roots only.
    fn network(self) -> ResolvedNetwork;
}

impl Network for Issuer {
    fn network(self) -> ResolvedNetwork {
        let roots = |of| (self == of).then_some(Address::ZERO);
        ResolvedNetwork {
            name: "n".into(),
            rpc_url: "http://127.0.0.1:1".parse().unwrap(),
            rpc_timeout: Duration::from_secs(10),
            signer: None,
            google_jwt_roots: roots(Issuer::Google),
            telegram_jwt_roots: roots(Issuer::Telegram),
            balance_floor: None,
            max_fee_per_gas: None,
        }
    }
}

/// The chain dropped K2 an hour ago and the poll's backend lists it again,
/// while every notarized reading comes from a backend without it: K2 is
/// expiring each tick and no reading can restore it, so the keeper pays
/// nothing. Without the set check every tick buys a refresh of {K1}. The first
/// tick is inside K2's grace; from its end on K2 is published and untrusted, and
/// each tick fails, inside the restore hold too.
#[tokio::test]
async fn a_notary_on_the_lagging_backend_pays_nothing() {
    let dropped_at = START + 6 * HOUR;
    let backends = Backends::new(
        Roots {
            current: (dropped_at, moduli(&[1])),
            previous: (START, moduli(&[1, 2])),
            previous_until: dropped_at + PREVIOUS_GRACE,
        },
        dropped_at + HOUR,
    );
    let mut succeeded = Vec::new();
    for _ in 0..24 {
        succeeded.push(backends.tick(&[1, 2], &[1]).await);
    }
    assert_eq!(backends.submissions.get(), 0);
    assert_eq!(succeeded, [vec![true; 1], vec![false; 23]].concat());
}

/// The issuer has just published K2, and the notary still reaches a backend
/// without it: the chain does not trust a published key, so the tick fails. The
/// next, whose two sets agree, rotates K2 in and succeeds.
#[tokio::test]
async fn a_new_key_the_notary_does_not_see_yet_fails_that_tick() {
    let backends = Backends::new(
        Roots {
            current: (START, moduli(&[1])),
            previous: (0, BTreeSet::new()),
            previous_until: 0,
        },
        START + HOUR,
    );
    assert!(!backends.tick(&[1, 2], &[1]).await);
    assert_eq!(backends.submissions.get(), 0);
    assert!(backends.tick(&[1, 2], &[1, 2]).await);
    assert_eq!(backends.submissions.get(), 1);
}

/// The issuer publishes K3 an hour after the second of two swaps: the cap lets
/// no rotation in, and each tick until its end fails, for K3's sign-ins do. The
/// first tick after the cap rotates K3 in.
#[tokio::test]
async fn a_new_key_inside_the_cap_fails_each_tick_and_pays_nothing() {
    let backends = Backends::new(
        Roots {
            current: (START + HOUR, moduli(&[1, 2])),
            previous: (START, moduli(&[1])),
            previous_until: START + HOUR + PREVIOUS_GRACE,
        },
        START + 2 * HOUR,
    );
    let all: &[u8] = &[1, 2, 3];
    while backends.now.get() < START + ROTATION_CAP.as_secs() {
        assert!(!backends.tick(all, all).await);
        assert_eq!(backends.submissions.get(), 0);
    }
    assert!(backends.tick(all, all).await);
    assert_eq!(backends.submissions.get(), 1);
}

/// Two backends, one listing K1 and K2 and one only K1, answer in turn for two
/// days of hourly ticks: the poll mostly reaches the first and the notary
/// mostly the second, each crossing over one tick in five. Each hold buys at
/// most a drop and a restore. Without the hold every crossing pays; without
/// the set check each reading of K1 alone refreshes a set the poll calls
/// stale.
///
/// The shares are uneven because with an even split (poll A,B,A,B and
/// notary A,A,B,B) a wrong-set reading only refreshes and so delays the next
/// drop, and the set check's removal costs nothing (11 rotations either way).
#[tokio::test]
async fn alternating_backends_cost_two_rotations_per_hold() {
    const TICKS: u64 = 48;
    let both: &[u8] = &[1, 2];
    let one: &[u8] = &[1];
    let backends = Backends::new(
        Roots {
            current: (START, moduli(both)),
            previous: (0, BTreeSet::new()),
            previous_until: 0,
        },
        START + HOUR,
    );
    for tick in 0..TICKS {
        let poll = if tick % 5 == 0 { one } else { both };
        let session = if tick % 5 == 4 { both } else { one };
        backends.tick(poll, session).await;
    }
    let bound = 2 * TICKS.div_ceil(DROP_HOLD.as_secs() / HOUR);
    let submissions = backends.submissions.get() as u64;
    assert!(
        submissions <= bound,
        "{submissions} rotations, bound {bound}"
    );
}

const OLD: &[u8] = &[1, 2];
const NEW: &[u8] = &[2, 3];
const THIRD: &[u8] = &[1, 3];

/// A rollover swaps K1 for K3 while two backends disagree, {1,2} and {2,3},
/// and the poll and the notary reach the same one, alternating hourly for
/// four days. Each swap back restores K1 from the previous generation, whose
/// grace reads it expiring, and waits for the hold: 14 rotations. Without the
/// restore hold only the cap stops it (24, two per hold); without either,
/// every tick rotates. Telegram's roots follow the same rules.
#[tokio::test]
async fn a_swap_in_lockstep_costs_one_rotation_per_hold() {
    for issuer in Issuer::ALL {
        let (backends, untrusted) =
            Backends::run(issuer, |t| if t % 2 == 0 { (NEW, NEW) } else { (OLD, OLD) })
                .await;
        assert!(backends.submissions.get() > 0, "{issuer}");
        backends.assert_per_hold(1);
        assert_eq!(untrusted, 0, "{issuer}");
    }
}

/// The same swap with the poll mostly on the old set and the notary mostly on
/// the new one, each crossing one tick in five: 13 rotations, 19 without the
/// restore hold.
#[tokio::test]
async fn a_swap_crossing_one_tick_in_five_costs_one_rotation_per_hold() {
    let (backends, untrusted) = Backends::run(Issuer::Google, |t| {
        (
            if t % 5 == 0 { NEW } else { OLD },
            if t % 5 == 4 { OLD } else { NEW },
        )
    })
    .await;
    backends.assert_per_hold(1);
    assert_eq!(untrusted, 0);
}

/// Three backends, {1,2}, {2,3} and {1,3}, in turn: each set restores a key
/// the previous generation lists, so the restore hold holds it like a swap.
#[tokio::test]
async fn three_sets_in_turn_cost_one_rotation_per_hold() {
    let (backends, _) = Backends::run(Issuer::Google, |t| match t % 3 {
        0 => (NEW, NEW),
        1 => (THIRD, THIRD),
        _ => (OLD, OLD),
    })
    .await;
    backends.assert_per_hold(1);
}

/// Four backends, {2,3}, {3,4}, {4,1} and {1,2}, in turn: each set brings a
/// key neither generation lists, which no hold holds, and drops one the
/// current generation lists. Only the cap bounds it: without the cap every
/// tick rotates.
#[tokio::test]
async fn four_sets_in_turn_cost_two_rotations_per_hold() {
    const CYCLE: [&[u8]; 4] = [&[2, 3], &[3, 4], &[4, 1], &[1, 2]];
    let (backends, _) = Backends::run(Issuer::Google, |t| {
        let set = CYCLE[(t % 4) as usize];
        (set, set)
    })
    .await;
    backends.assert_per_hold(2);
}
