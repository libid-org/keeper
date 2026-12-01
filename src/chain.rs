//! On-chain reads and the rotation submission.
//!
//! The one target is `GoogleJwtRoots`. Trust is by MODULUS:
//! `trustedHashExpiresAt(modulusHash)` is what `GooglePlatformVerifier` reads
//! (the JWT circuit does not expose `kid`), so it is what the keeper reads
//! too. A rotation is `rotate(attestedData, proof)` — the notarized session
//! as the notary handed it over, nothing re-encoded — sent with the Notary
//! Fee attached: the contract forwards `msg.value` whole to the Notary
//! Service, which refuses anything but the exact fee.
//!
//! The contract keeps two generations of Google's key set (the latest
//! reading and the one before it) and exposes them as `currentKeys()`, with
//! `freshestObservedAt()` and `needsRotation()` beside them. `needsRotation()`
//! is NOT a substitute for the per-key verdicts: it is contract-side only (it
//! cannot see Google's live set, so a freshly published key does not trip it
//! while the current reading still has runway) and its 7-day runway is fixed
//! where `renewal_threshold_secs` is configurable — so the decision stays here.

use crate::jwks::NotarizedSession;
use alloy::{
    eips::BlockNumberOrTag,
    network::TransactionBuilder,
    primitives::{
        Address,
        Bytes,
        TxHash,
        B256,
        U256,
    },
    providers::Provider,
    rpc::types::TransactionRequest,
    sol_types::SolCall,
};
use anyhow::{
    bail,
    Context,
    Result,
};
use libid_contracts::bindings::ceremony::GoogleJwtRoots;

use crate::{
    config::{
        DROP_HOLD,
        PREVIOUS_GRACE,
        ROTATION_CAP,
    },
    decision::{
        hold_end,
        key_verdict,
        GoogleKey,
        KeyVerdict,
    },
};

/// The verdicts for one `GoogleJwtRoots`, one entry per live Google key.
#[derive(Debug, Clone)]
pub struct RootsReading {
    /// `(kid, verdict)` for every key Google currently publishes.
    pub keys: Vec<(String, KeyVerdict)>,
    /// Moduli in the contract's current generation that Google no longer
    /// publishes. A rotation moves them to `previous`, where they lose trust
    /// after its grace period instead of at the next renewal.
    pub dropped: Vec<B256>,
    /// The chain time the drop hold ends, while it holds: until then
    /// `dropped` calls for no rotation.
    pub held_until: Option<u64>,
    /// Kids of keys Google publishes that the contract's previous generation
    /// lists and its current one does not. Restoring one is a swap back,
    /// which waits for a hold like a drop.
    pub restored: Vec<String>,
    /// The chain time the restore hold ends, while it holds: until then
    /// `restored` calls for no rotation. It runs from the swap that moved
    /// the keys to `previous`, which a refresh of the current set, open to
    /// anyone, cannot move.
    pub restore_held_until: Option<u64>,
    /// The chain time the rotation cap ends, while it holds: until then
    /// nothing calls for a rotation.
    pub capped_until: Option<u64>,
}

impl RootsReading {
    /// True outside the rotation cap when any key justifies a rotation, a
    /// restored key's only once the restore hold has passed, or when Google
    /// dropped a key the current generation still lists and the drop hold
    /// has passed.
    pub fn needs_rotation(&self) -> bool {
        let restoring = self.restore_held_until.is_some();
        self.capped_until.is_none()
            && ((self.held_until.is_none() && !self.dropped.is_empty())
                || self.keys.iter().any(|(kid, v)| {
                    v.needs_rotation() && !(restoring && self.restored.contains(kid))
                }))
    }
}

/// The latest block timestamp — the clock the contract compares expiries
/// against, so decisions use it instead of the keeper host's wall clock.
pub async fn chain_now<P: Provider>(provider: &P) -> Result<u64> {
    let block = provider
        .get_block_by_number(BlockNumberOrTag::Latest)
        .await
        .context("fetching latest block")?
        .context("chain has no latest block")?;
    Ok(block.header.timestamp)
}

/// Read the trust state of the `GoogleJwtRoots` at `roots` for every live
/// Google key and classify it.
pub async fn read_roots<P: Provider>(
    provider: &P,
    roots: Address,
    google_keys: &[GoogleKey],
    now: u64,
    threshold: u64,
) -> Result<RootsReading> {
    let contract = GoogleJwtRoots::new(roots, provider);
    let mut keys = Vec::with_capacity(google_keys.len());
    let mut expiries = Vec::with_capacity(google_keys.len());
    for key in google_keys {
        let expiry = contract
            .trustedHashExpiresAt(key.modulus_hash)
            .call()
            .await
            .with_context(|| format!("trustedHashExpiresAt({}) failed", key.kid))?;
        let expiry = to_expiry(expiry);
        keys.push((key.kid.clone(), key_verdict(expiry, now, threshold)));
        expiries.push(expiry);
    }
    let generations = contract
        .currentKeys()
        .call()
        .await
        .context("currentKeys() failed")?;
    let (current, previous) = (generations.current, generations.previous);
    let restored: Vec<_> = google_keys
        .iter()
        .zip(&expiries)
        .filter(|(key, _)| {
            previous.moduli.contains(&key.modulus_hash)
                && !current.moduli.contains(&key.modulus_hash)
        })
        .collect();
    // A key only `previous` lists is trusted until `PREVIOUS_GRACE` after
    // the swap. A list without that grace trusts it far longer, and there
    // the current reading's time is the earlier.
    let swapped_at = restored
        .iter()
        .map(|(_, expiry)| expiry.unwrap_or(0).saturating_sub(PREVIOUS_GRACE.as_secs()))
        .min();
    let restore_held_until =
        swapped_at.and_then(|at| hold_end(at.min(current.observedAt), now, DROP_HOLD));
    let restored = restored
        .into_iter()
        .map(|(key, _)| key.kid.clone())
        .collect();
    let dropped = current
        .moduli
        .into_iter()
        .filter(|modulus| !google_keys.iter().any(|key| key.modulus_hash == *modulus))
        .collect();
    Ok(RootsReading {
        keys,
        dropped,
        held_until: hold_end(current.observedAt, now, DROP_HOLD),
        restored,
        restore_held_until,
        capped_until: hold_end(previous.observedAt, now, ROTATION_CAP),
    })
}

/// Collapse a U256 expiry to the `Option<u64>` the verdict works over. Zero
/// is the contract's "not trusted" sentinel; anything beyond u64 is treated
/// as far-future.
fn to_expiry(expiry: U256) -> Option<u64> {
    if expiry.is_zero() {
        None
    } else {
        Some(expiry.try_into().unwrap_or(u64::MAX))
    }
}

/// ABI-encode `rotate(attestedData, proof)` from a notarized session. The
/// record goes in as the notary encoded it: the signature is over exactly
/// those bytes, and the contract derives the notary key from the pair alone.
pub fn rotate_calldata(session: &NotarizedSession) -> Vec<u8> {
    GoogleJwtRoots::rotateCall {
        attestedData: Bytes::from(session.attested_data.clone()),
        proof: Bytes::from(session.notary_signature.clone()),
    }
    .abi_encode()
}

/// Submit `rotate(...)` to `roots` with the Notary Fee attached and wait for
/// the receipt. Returns the transaction hash and gas used; errors when the
/// transaction reverts.
///
/// The fee is quoted right before sending, not at read time: `rotate` takes
/// exactly `quoteRotation()` (the Notary Service's current `fee()`), so a fee
/// change between the decision and the submission would otherwise revert
/// with `WrongValue` after the MPC-TLS session was already paid for.
pub async fn submit_rotation<P: Provider>(
    provider: &P,
    roots: Address,
    calldata: Vec<u8>,
) -> Result<(TxHash, u64)> {
    let fee = GoogleJwtRoots::new(roots, provider)
        .quoteRotation()
        .call()
        .await
        .context("quoteRotation() failed")?;
    tracing::info!(contract = %roots, fee_wei = %fee, "rotate() costs the Notary Fee");
    let tx = TransactionRequest::default()
        .with_to(roots)
        .with_value(fee)
        .with_input(Bytes::from(calldata));
    let receipt = provider
        .send_transaction(tx)
        .await
        .context("rotate() send failed")?
        .get_receipt()
        .await
        .context("rotate() receipt failed")?;
    if !receipt.status() {
        bail!(
            "rotate() reverted on chain (tx {})",
            receipt.transaction_hash
        );
    }
    Ok((receipt.transaction_hash, receipt.gas_used))
}

#[cfg(test)]
mod tests {
    use std::slice;

    use alloy::{
        primitives::B256,
        providers::ProviderBuilder,
        transports::mock::Asserter,
    };
    use libid_contracts::bindings::ceremony::GoogleJwtRoots::{
        currentKeysCall,
        currentKeysReturn,
        trustedHashExpiresAtCall,
        Generation,
    };

    use super::*;

    const NOW: u64 = 1_700_000_000;
    const HOUR: u64 = 60 * 60;
    const WEEK: u64 = 7 * 24 * HOUR;
    /// `READING_LIFETIME()` of the lists deployed before `PREVIOUS_GRACE`.
    const READING_LIFETIME: u64 = 30 * 24 * HOUR;

    fn key(kid: &str, seed: u8) -> GoogleKey {
        GoogleKey {
            kid: kid.into(),
            modulus_hash: B256::repeat_byte(seed),
        }
    }

    /// A `GoogleJwtRoots` holding two generations: it trusts a current key
    /// for a month and a key only the previous generation lists until
    /// `PREVIOUS_GRACE` after the swap that moved it there.
    struct Roots {
        current: Generation,
        previous: Generation,
        previous_until: u64,
    }

    impl Roots {
        /// Lists `current`, read at `observed_at`, and no previous generation.
        fn new(current: Vec<B256>, observed_at: u64) -> Self {
            Self {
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

        /// `read_roots` of `google` against this contract at `NOW`.
        async fn read(&self, google: &[GoogleKey]) -> RootsReading {
            let asserter = Asserter::new();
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
            let provider = ProviderBuilder::new().connect_mocked_client(asserter);
            read_roots(&provider, Address::ZERO, google, NOW, WEEK)
                .await
                .unwrap()
        }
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

    /// Google publishes K1, K2 and K3; the chain swapped K1 for K3, so only
    /// the previous generation lists K1 and its trust is running out.
    /// The swap landed at `swapped_at` and the current set was last read at
    /// `read_at`.
    async fn restore_of_k1(swapped_at: u64, read_at: u64) -> RootsReading {
        let [k1, k2, k3] = [key("k1", 1), key("k2", 2), key("k3", 3)];
        Roots::new(vec![k2.modulus_hash, k3.modulus_hash], swapped_at)
            .after(
                vec![k1.modulus_hash, k2.modulus_hash],
                NOW - ROTATION_CAP.as_secs(),
            )
            .refreshed(read_at)
            .read(&[k1, k2, k3])
            .await
    }

    /// The swap is a second inside the hold: a backend that still lacks K1 may
    /// have served the reading, so restoring K1 waits as a drop does.
    #[tokio::test]
    async fn a_restored_key_needs_no_rotation_inside_the_hold() {
        let swapped_at = NOW - DROP_HOLD.as_secs() + 1;
        let reading = restore_of_k1(swapped_at, swapped_at).await;
        assert_eq!(reading.restored, vec!["k1".to_string()]);
        assert_eq!(reading.restore_held_until, Some(NOW + 1));
        assert!(!reading.needs_rotation(), "{reading:?}");
    }

    /// The swap is as old as the hold: K1's running-out trust calls for the
    /// rotation that restores it.
    #[tokio::test]
    async fn a_restored_key_needs_a_rotation_once_the_hold_passed() {
        let swapped_at = NOW - DROP_HOLD.as_secs();
        let reading = restore_of_k1(swapped_at, swapped_at).await;
        assert!(reading.needs_rotation(), "{reading:?}");
    }

    /// Anyone may land a newer reading of the set without K1 a second ago:
    /// the hold still runs from the swap, so K1 is restored when it ends.
    #[tokio::test]
    async fn a_refresh_after_the_swap_does_not_restart_the_restore_hold() {
        let reading = restore_of_k1(NOW - DROP_HOLD.as_secs(), NOW - 1).await;
        assert_eq!(reading.restore_held_until, None);
        assert!(reading.needs_rotation(), "{reading:?}");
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

    /// Google dropped K2 and the hold has passed; the generation before the
    /// chain's reading was read at `previous_at`.
    async fn drop_after_two_rotations(previous_at: u64) -> RootsReading {
        let [k1, k2, k3] = [key("k1", 1), key("k2", 2), key("k3", 3)];
        Roots::new(
            vec![k1.modulus_hash, k2.modulus_hash],
            NOW - DROP_HOLD.as_secs(),
        )
        .after(vec![k3.modulus_hash], previous_at)
        .read(slice::from_ref(&k1))
        .await
    }

    /// That generation is a second younger than the cap: two rotations
    /// already landed inside it, so no third.
    #[tokio::test]
    async fn a_drop_needs_no_rotation_inside_the_cap() {
        let reading = drop_after_two_rotations(NOW - ROTATION_CAP.as_secs() + 1).await;
        assert_eq!(reading.capped_until, Some(NOW + 1));
        assert!(!reading.needs_rotation(), "{reading:?}");
    }

    /// That generation was read half an hour before the hold: it may have
    /// landed up to the freshness window later, inside the hold, so it still
    /// caps.
    #[tokio::test]
    async fn a_reading_older_than_the_hold_still_caps_inside_the_freshness_window() {
        let reading =
            drop_after_two_rotations(NOW - DROP_HOLD.as_secs() - HOUR / 2).await;
        assert!(reading.capped_until.is_some(), "{reading:?}");
        assert!(!reading.needs_rotation(), "{reading:?}");
    }

    /// The same drop once the cap has passed.
    #[tokio::test]
    async fn a_drop_needs_a_rotation_once_the_cap_passed() {
        let reading = drop_after_two_rotations(NOW - ROTATION_CAP.as_secs()).await;
        assert_eq!(reading.capped_until, None);
        assert!(reading.needs_rotation(), "{reading:?}");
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

        let calldata = rotate_calldata(&session);
        assert_eq!(&calldata[..4], GoogleJwtRoots::rotateCall::SELECTOR);

        let decoded = GoogleJwtRoots::rotateCall::abi_decode(&calldata).unwrap();
        assert_eq!(
            decoded.attestedData.as_ref(),
            session.attested_data.as_slice()
        );
        assert_eq!(decoded.proof.as_ref(), session.notary_signature.as_slice());
    }
}
