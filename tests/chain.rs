//! Reading a roots contract's trust state and the rotation it takes, against
//! a mocked provider.

use std::{
    slice,
    sync::Arc,
    task::{
        Context,
        Poll,
    },
    time::{
        Duration,
        SystemTime,
        UNIX_EPOCH,
    },
};

use alloy::{
    primitives::{
        keccak256,
        Address,
        Bytes,
        B256,
        U256,
    },
    providers::{
        Provider,
        ProviderBuilder,
    },
    rpc::{
        client::ClientBuilder,
        json_rpc::{
            RequestPacket,
            ResponsePacket,
        },
    },
    sol_types::{
        SolCall,
        SolValue,
    },
    transports::{
        mock::{
            Asserter,
            MockTransport,
        },
        TransportError,
        TransportFut,
    },
};
use libid_contracts::bindings::ceremony::GoogleJwtRoots::{
    self as JwtRoots,
    currentKeysCall,
    currentKeysReturn,
    trustedHashExpiresAtCall,
    Generation,
};

use keeper::{
    chain::{
        mock::RootsAnswers,
        RootsContract,
        RootsReading,
        RotateCalldata,
        MAX_BLOCK_AGE,
    },
    config::{
        DROP_HOLD,
        PREVIOUS_GRACE,
        ROTATION_CAP,
    },
    decision::{
        JwksKey,
        KeyVerdict,
        LiveKeys,
    },
    jwks::{
        Issuer,
        NotarizedSession,
    },
};
use tokio::{
    sync::Barrier,
    time::timeout,
};
use tower::Service;

/// A provider answering `eth_call`s from `answers`, in order.
fn mocked(answers: &[Vec<u8>]) -> impl Provider {
    let asserter = Asserter::new();
    for answer in answers {
        asserter.push_success(&Bytes::from(answer.clone()));
    }
    ProviderBuilder::new().connect_mocked_client(asserter)
}

/// The host's clock at `secs`.
fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn live(entries: usize) -> LiveKeys {
    LiveKeys {
        keys: vec![JwksKey {
            kid: "k".into(),
            modulus_hash: Default::default(),
        }],
        entries,
    }
}

#[tokio::test]
async fn a_contract_pinning_another_host_is_refused() {
    let provider = mocked(&[keccak256("www.googleapis.com").abi_encode()]);
    let err = JwtRoots::new(Address::ZERO, &provider)
        .read(Issuer::Telegram, &live(1), 0, at(NOW))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("pins another host than oauth.telegram.org"),
        "{err:#}"
    );
}

#[tokio::test]
async fn more_entries_than_max_keys_are_refused() {
    let provider = mocked(&[
        keccak256("oauth.telegram.org").abi_encode(),
        U256::from(4).abi_encode(),
    ]);
    let err = JwtRoots::new(Address::ZERO, &provider)
        .read(Issuer::Telegram, &live(5), 0, at(NOW))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("TooManyKeys"), "{err:#}");
}

/// A node whose latest block is older than [`MAX_BLOCK_AGE`] is refused, and
/// one a second younger is read, as is one ahead of the host's clock.
#[tokio::test]
async fn a_latest_block_past_its_age_is_refused() {
    let limit = MAX_BLOCK_AGE.as_secs();
    for (host_now, refused) in [
        (NOW - HOUR, false),
        (NOW + limit, false),
        (NOW + limit + 1, true),
    ] {
        let asserter = Asserter::new();
        asserter.push_roots(Issuer::Google, NOW);
        let trusted = U256::from(NOW + READING_LIFETIME);
        asserter.push_success(&Bytes::from(
            trustedHashExpiresAtCall::abi_encode_returns(&trusted),
        ));
        asserter.push_success(&Bytes::from(currentKeysCall::abi_encode_returns(
            &currentKeysReturn {
                current: Generation {
                    observedAt: NOW,
                    moduli: vec![B256::default()],
                },
                previous: Generation {
                    observedAt: 0,
                    moduli: Vec::new(),
                },
            },
        )));
        let provider = ProviderBuilder::new().connect_mocked_client(asserter);
        let reading = JwtRoots::new(Address::ZERO, &provider)
            .read(Issuer::Google, &live(1), WEEK, at(host_now))
            .await;
        match reading {
            Ok(reading) => assert!(!refused, "{reading:?}"),
            Err(e) => {
                assert!(refused, "{e:#}");
                assert!(
                    e.to_string().contains("latest block is 3601 s old"),
                    "{e:#}"
                );
            }
        }
    }
}

const NOW: u64 = 1_700_000_000;
const HOUR: u64 = 60 * 60;
const WEEK: u64 = 7 * 24 * HOUR;
/// `READING_LIFETIME()` of the lists deployed before `PREVIOUS_GRACE`.
const READING_LIFETIME: u64 = 30 * 24 * HOUR;

fn key(kid: &str, seed: u8) -> JwksKey {
    JwksKey {
        kid: kid.into(),
        modulus_hash: B256::repeat_byte(seed),
    }
}

/// A roots contract holding two generations: it trusts a current key
/// for a month and a key only the previous generation lists until
/// `PREVIOUS_GRACE` after the swap that moved it there.
struct Roots {
    issuer: Issuer,
    current: Generation,
    previous: Generation,
    previous_until: u64,
}

impl Roots {
    /// Lists `current`, read at `observed_at`, and no previous generation.
    fn new(current: Vec<B256>, observed_at: u64) -> Self {
        Self {
            issuer: Issuer::Google,
            current: Generation {
                observedAt: observed_at,
                moduli: current,
            },
            previous: Generation {
                observedAt: 0,
                moduli: Vec::new(),
            },
            previous_until: 0,
        }
    }

    /// The same contract with `previous`, read at `observed_at`, as its
    /// previous generation, swapped out when the current one was read.
    fn after(mut self, previous: Vec<B256>, observed_at: u64) -> Self {
        self.previous = Generation {
            observedAt: observed_at,
            moduli: previous,
        };
        self.previous_until = self.current.observedAt + PREVIOUS_GRACE.as_secs();
        self
    }

    /// The same contract on a list without `PREVIOUS_GRACE`, which trusts
    /// a previous-only key until its reading's lifetime ends.
    fn without_grace(mut self) -> Self {
        self.previous_until = self.previous.observedAt + READING_LIFETIME;
        self
    }

    /// The same contract as `issuer`'s roots.
    fn of(mut self, issuer: Issuer) -> Self {
        self.issuer = issuer;
        self
    }

    /// The same contract after a newer reading of the current set, which
    /// moves only `current.observedAt`.
    fn refreshed(mut self, observed_at: u64) -> Self {
        self.current.observedAt = observed_at;
        self
    }

    fn trusted_until(&self, modulus: &B256) -> u64 {
        if self.current.moduli.contains(modulus) {
            NOW + 4 * WEEK
        } else if self.previous.moduli.contains(modulus) {
            self.previous_until
        } else {
            0
        }
    }

    /// This contract's answers to a [`RootsContract::read`] of `google` at
    /// `NOW`.
    fn answers(&self, google: &[JwksKey]) -> Asserter {
        let asserter = Asserter::new();
        asserter.push_roots(self.issuer, NOW);
        for key in google {
            let expiry = U256::from(self.trusted_until(&key.modulus_hash));
            asserter.push_success(&Bytes::from(
                trustedHashExpiresAtCall::abi_encode_returns(&expiry),
            ));
        }
        let generations = currentKeysReturn {
            current: self.current.clone(),
            previous: self.previous.clone(),
        };
        asserter.push_success(&Bytes::from(currentKeysCall::abi_encode_returns(
            &generations,
        )));
        asserter
    }

    /// [`RootsContract::read`] of `google` against this contract at `NOW`.
    async fn read(&self, google: &[JwksKey]) -> RootsReading {
        let answers = self.answers(google);
        let provider = ProviderBuilder::new().connect_mocked_client(answers);
        self.read_through(&provider, google).await
    }

    /// The same read through `provider`.
    async fn read_through(
        &self,
        provider: &impl Provider,
        google: &[JwksKey],
    ) -> RootsReading {
        let live = LiveKeys {
            keys: google.to_vec(),
            entries: google.len(),
        };
        JwtRoots::new(Address::ZERO, provider)
            .read(self.issuer, &live, WEEK, at(NOW))
            .await
            .unwrap()
    }
}

/// A mocked endpoint that answers no read of a key's expiry before it holds
/// one for each key. It answers each by the hash asked for, and every other
/// call from `inner`.
#[derive(Clone)]
struct Gathering {
    inner: MockTransport,
    /// Each key's hash and the time it is trusted until.
    expiries: Vec<(B256, u64)>,
    keys: Arc<Barrier>,
}

impl Service<RequestPacket> for Gathering {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: RequestPacket) -> TransportFut<'static> {
        let asks_for = |hash: &B256| {
            let calldata =
                [&trustedHashExpiresAtCall::SELECTOR[..], hash.as_slice()].concat();
            let calldata = Bytes::from(calldata).to_string();
            request.requests().iter().any(|call| {
                call.params()
                    .is_some_and(|params| params.get().contains(&calldata))
            })
        };
        let Some((_, expiry)) = self.expiries.iter().find(|(hash, _)| asks_for(hash))
        else {
            return self.inner.call(request);
        };
        let answer = Asserter::new();
        answer.push_success(&Bytes::from(trustedHashExpiresAtCall::abi_encode_returns(
            &U256::from(*expiry),
        )));
        let keys = self.keys.clone();
        Box::pin(async move {
            keys.wait().await;
            MockTransport::new(answer).call(request).await
        })
    }
}

/// The node is asked for every key's expiry at once, and each verdict stands
/// beside its own kid, in the order the issuer lists the keys.
#[tokio::test]
async fn the_expiries_of_all_keys_are_read_side_by_side() {
    let keys = [key("k1", 1), key("k2", 2), key("k3", 3)];
    let left = [4 * WEEK, 2 * WEEK, 3 * WEEK];
    let hashes = keys.iter().map(|key| key.modulus_hash);
    let roots = Roots::new(hashes.clone().collect(), NOW);
    let endpoint = Gathering {
        // The expiries are not among its answers.
        inner: MockTransport::new(roots.answers(&[])),
        expiries: hashes.zip(left.map(|left| NOW + left)).collect(),
        keys: Arc::new(Barrier::new(keys.len())),
    };
    let client = ClientBuilder::default().transport(endpoint, true);
    let provider = ProviderBuilder::new().connect_client(client);
    let reading = timeout(
        Duration::from_secs(10),
        roots.read_through(&provider, &keys),
    )
    .await
    .expect("the node got every key's read before it answered one");
    let expected = ["k1", "k2", "k3"]
        .map(str::to_owned)
        .into_iter()
        .zip(left.map(|secs_left| KeyVerdict::Fresh { secs_left }));
    assert_eq!(reading.keys, expected.collect::<Vec<_>>());
}

/// Google dropped K2 and still publishes K1, both fresh on chain, and the
/// chain's reading is as old as the hold: the current generation's K2 is
/// what calls for the rotation.
#[tokio::test]
async fn a_current_key_google_dropped_needs_a_rotation_once_the_hold_passed() {
    let k1 = key("k1", 1);
    let k2 = key("k2", 2);
    let reading = Roots::new(
        vec![k1.modulus_hash, k2.modulus_hash],
        NOW - DROP_HOLD.as_secs(),
    )
    .read(slice::from_ref(&k1))
    .await;
    assert!(reading.needs_rotation(), "{reading:?}");
}

/// The same drop a second inside the hold: a backend that still lists K2
/// may have served the reading, so no rotation yet.
#[tokio::test]
async fn a_current_key_google_dropped_needs_no_rotation_inside_the_hold() {
    let k1 = key("k1", 1);
    let k2 = key("k2", 2);
    let reading = Roots::new(
        vec![k1.modulus_hash, k2.modulus_hash],
        NOW - DROP_HOLD.as_secs() + 1,
    )
    .read(slice::from_ref(&k1))
    .await;
    assert_eq!(reading.dropped, vec![k2.modulus_hash]);
    assert_eq!(reading.held_until, Some(NOW + 1));
    assert!(!reading.needs_rotation(), "{reading:?}");
}

/// The current generation is exactly Google's set, every key fresh.
#[tokio::test]
async fn a_current_generation_matching_google_needs_no_rotation() {
    let google = [key("k1", 1), key("k2", 2)];
    let current = google.iter().map(|key| key.modulus_hash).collect();
    let reading = Roots::new(current, NOW).read(&google).await;
    assert!(!reading.needs_rotation(), "{reading:?}");
}

/// The two-generation scenarios each issuer's roots run through.
trait Scenarios {
    /// This issuer publishes K1, K2 and K3; the chain swapped K1 for K3, so only
    /// the previous generation lists K1 and its trust is running out.
    /// The swap landed at `swapped_at` and the current set was last read at
    /// `read_at`.
    async fn restore_of_k1(self, swapped_at: u64, read_at: u64) -> RootsReading;

    /// This issuer dropped K2 and the hold has passed; the generation before the
    /// chain's reading was read at `previous_at`.
    async fn drop_after_two_rotations(self, previous_at: u64) -> RootsReading;
}

impl Scenarios for Issuer {
    async fn restore_of_k1(self, swapped_at: u64, read_at: u64) -> RootsReading {
        let [k1, k2, k3] = [key("k1", 1), key("k2", 2), key("k3", 3)];
        Roots::new(vec![k2.modulus_hash, k3.modulus_hash], swapped_at)
            .of(self)
            .after(
                vec![k1.modulus_hash, k2.modulus_hash],
                NOW - ROTATION_CAP.as_secs(),
            )
            .refreshed(read_at)
            .read(&[k1, k2, k3])
            .await
    }

    async fn drop_after_two_rotations(self, previous_at: u64) -> RootsReading {
        let [k1, k2, k3] = [key("k1", 1), key("k2", 2), key("k3", 3)];
        Roots::new(
            vec![k1.modulus_hash, k2.modulus_hash],
            NOW - DROP_HOLD.as_secs(),
        )
        .of(self)
        .after(vec![k3.modulus_hash], previous_at)
        .read(slice::from_ref(&k1))
        .await
    }
}

/// The swap is a second inside the hold: a backend that still lacks K1 may
/// have served the reading, so restoring K1 waits as a drop does.
#[tokio::test]
async fn a_restored_key_needs_no_rotation_inside_the_hold() {
    let swapped_at = NOW - DROP_HOLD.as_secs() + 1;
    for issuer in Issuer::ALL {
        let reading = issuer.restore_of_k1(swapped_at, swapped_at).await;
        assert_eq!(reading.restored, vec!["k1".to_string()], "{issuer}");
        assert_eq!(reading.restore_held_until, Some(NOW + 1), "{issuer}");
        assert!(!reading.needs_rotation(), "{issuer}: {reading:?}");
    }
}

/// The swap is as old as the hold: K1's running-out trust calls for the
/// rotation that restores it.
#[tokio::test]
async fn a_restored_key_needs_a_rotation_once_the_hold_passed() {
    let swapped_at = NOW - DROP_HOLD.as_secs();
    for issuer in Issuer::ALL {
        let reading = issuer.restore_of_k1(swapped_at, swapped_at).await;
        assert!(reading.needs_rotation(), "{issuer}: {reading:?}");
    }
}

/// Anyone may land a newer reading of the set without K1 a second ago:
/// the hold still runs from the swap, so K1 is restored when it ends.
#[tokio::test]
async fn a_refresh_after_the_swap_does_not_restart_the_restore_hold() {
    for issuer in Issuer::ALL {
        let reading = issuer
            .restore_of_k1(NOW - DROP_HOLD.as_secs(), NOW - 1)
            .await;
        assert_eq!(reading.restore_held_until, None, "{issuer}");
        assert!(reading.needs_rotation(), "{issuer}: {reading:?}");
    }
}

/// On a list without the grace K1's trust runs out with the previous
/// reading's lifetime, weeks after the swap: the hold runs from the
/// current reading instead, so K1 is restored once it is as old as the hold.
#[tokio::test]
async fn a_restored_key_on_a_list_without_the_grace_needs_a_rotation_once_the_hold_passed(
) {
    let [k1, k2, k3] = [key("k1", 1), key("k2", 2), key("k3", 3)];
    let reading = Roots::new(
        vec![k2.modulus_hash, k3.modulus_hash],
        NOW - DROP_HOLD.as_secs(),
    )
    .after(
        vec![k1.modulus_hash, k2.modulus_hash],
        NOW + WEEK - READING_LIFETIME,
    )
    .without_grace()
    .read(&[k1, k2, k3])
    .await;
    assert_eq!(reading.restored, vec!["k1".to_string()]);
    assert!(reading.needs_rotation(), "{reading:?}");
}

/// That generation is a second younger than the cap: two rotations
/// already landed inside it, so no third.
#[tokio::test]
async fn a_drop_needs_no_rotation_inside_the_cap() {
    for issuer in Issuer::ALL {
        let reading = issuer
            .drop_after_two_rotations(NOW - ROTATION_CAP.as_secs() + 1)
            .await;
        assert_eq!(reading.capped_until, Some(NOW + 1), "{issuer}");
        assert!(!reading.needs_rotation(), "{issuer}: {reading:?}");
    }
}

/// That generation was read half an hour before the hold: it may have
/// landed up to the freshness window later, inside the hold, so it still
/// caps.
#[tokio::test]
async fn a_reading_older_than_the_hold_still_caps_inside_the_freshness_window() {
    let reading = Issuer::Google
        .drop_after_two_rotations(NOW - DROP_HOLD.as_secs() - HOUR / 2)
        .await;
    assert!(reading.capped_until.is_some(), "{reading:?}");
    assert!(!reading.needs_rotation(), "{reading:?}");
}

/// The same drop once the cap has passed.
#[tokio::test]
async fn a_drop_needs_a_rotation_once_the_cap_passed() {
    for issuer in Issuer::ALL {
        let reading = issuer
            .drop_after_two_rotations(NOW - ROTATION_CAP.as_secs())
            .await;
        assert_eq!(reading.capped_until, None, "{issuer}");
        assert!(reading.needs_rotation(), "{issuer}: {reading:?}");
    }
}

/// Both halves of the record land in the corresponding ABI slot,
/// untouched: decode the encoded calldata back and compare. This is the
/// seam between the notary's wire format and the `rotate(bytes,bytes)`
/// ABI — the signature is over `attested_data`, so a byte moved here is
/// a rotation the Notary Service refuses.
#[test]
fn rotate_calldata_round_trips_through_the_abi() {
    let session = NotarizedSession {
        attested_data: (0..=255u8).cycle().take(700).collect(),
        notary_signature: vec![0xab; 65],
    };

    let calldata = session.rotate_calldata();
    assert_eq!(&calldata[..4], JwtRoots::rotateCall::SELECTOR);

    let decoded = JwtRoots::rotateCall::abi_decode(&calldata).unwrap();
    assert_eq!(
        decoded.attestedData.as_ref(),
        session.attested_data.as_slice()
    );
    assert_eq!(decoded.proof.as_ref(), session.notary_signature.as_slice());
}
