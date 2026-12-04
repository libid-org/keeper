//! On-chain reads and the rotation submission.
//!
//! The targets are the roots contracts, `GoogleJwtRoots` and
//! `TelegramJwtRoots`. Both are `JwtRootsBase` with one ABI, so the
//! `GoogleJwtRoots` binding serves both. Trust is by MODULUS:
//! `trustedHashExpiresAt(modulusHash)` is what a Platform Verifier reads
//! (the JWT circuit does not expose `kid`), so it is what the keeper reads
//! too. A rotation is `rotate(attestedData, proof)` — the notarized session
//! as the notary handed it over, nothing re-encoded — sent with the Notary
//! Fee attached: the contract forwards `msg.value` whole to the Notary
//! Service, which refuses anything but the exact fee.
//!
//! The contract keeps two generations of the issuer's key set (the latest
//! reading and the one before it) and exposes them as `currentKeys()`, with
//! `freshestObservedAt()` and `needsRotation()` beside them. `needsRotation()`
//! is NOT a substitute for the per-key verdicts: it is contract-side only (it
//! cannot see the issuer's live set, so a freshly published key does not trip it
//! while the current reading still has runway) and its 7-day runway is fixed
//! where `renewal_threshold_secs` is configurable — so the decision stays here.

use std::time::Duration;

use crate::jwks::NotarizedSession;
use alloy::{
    eips::BlockNumberOrTag,
    network::TransactionBuilder,
    primitives::{
        keccak256,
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
// `JwtRootsBase`'s ABI, which `TelegramJwtRoots` shares.
use libid_contracts::bindings::ceremony::GoogleJwtRoots::{
    self as JwtRoots,
    GoogleJwtRootsInstance as JwtRootsInstance,
};

use crate::{
    config::{
        DROP_HOLD,
        PREVIOUS_GRACE,
        ROTATION_CAP,
    },
    decision::{
        hold_end,
        key_verdict,
        KeyVerdict,
        LiveKeys,
    },
    jwks::Issuer,
};

/// The verdicts for one roots contract, one entry per live issuer key.
#[derive(Debug, Clone)]
pub struct RootsReading {
    /// `(kid, verdict)` for every key the issuer currently publishes.
    pub keys: Vec<(String, KeyVerdict)>,
    /// Moduli in the contract's current generation that the issuer no longer
    /// publishes. A rotation moves them to `previous`, where they lose trust
    /// after its grace period instead of at the next renewal.
    pub dropped: Vec<B256>,
    /// The chain time the drop hold ends, while it holds: until then
    /// `dropped` calls for no rotation.
    pub held_until: Option<u64>,
    /// Kids of keys the issuer publishes that the contract's previous generation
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
    /// restored key's only once the restore hold has passed, or when the issuer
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

/// A provider's view of the chain's clock.
pub(crate) trait ChainClock {
    /// The latest block timestamp — the clock the contract compares expiries
    /// against, so decisions use it instead of the keeper host's wall clock.
    async fn chain_now(&self) -> Result<u64>;
}

impl<P: Provider> ChainClock for P {
    async fn chain_now(&self) -> Result<u64> {
        let block = self
            .get_block_by_number(BlockNumberOrTag::Latest)
            .await
            .context("fetching latest block")?
            .context("chain has no latest block")?;
        Ok(block.header.timestamp)
    }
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

/// The `rotate` call a notarized session makes.
pub trait RotateCalldata {
    /// ABI-encode `rotate(attestedData, proof)` from a notarized session. The
    /// record goes in as the notary encoded it: the signature is over exactly
    /// those bytes, and the contract derives the notary key from the pair alone.
    fn rotate_calldata(&self) -> Vec<u8>;
}

impl RotateCalldata for NotarizedSession {
    fn rotate_calldata(&self) -> Vec<u8> {
        JwtRoots::rotateCall {
            attestedData: Bytes::from(self.attested_data.clone()),
            proof: Bytes::from(self.notary_signature.clone()),
        }
        .abi_encode()
    }
}

/// How long [`RootsContract::submit_rotation`] waits for the receipt. A rotation that lands
/// later is read as trusted on the next tick.
const RECEIPT_TIMEOUT: Duration = Duration::from_secs(120);

/// A roots contract: its trust state, read, and its rotation, sent.
pub(crate) trait RootsContract {
    /// Read the trust state of this contract, `issuer`'s roots, for every
    /// live key of the issuer and classify it against the chain's clock. Fails
    /// when the contract would refuse any reading of `live`: it pins another host
    /// (`WrongAuthority`), or the issuer lists more than its `MAX_KEYS`.
    async fn read(
        &self,
        issuer: Issuer,
        live: &LiveKeys,
        threshold: u64,
    ) -> Result<RootsReading>;

    /// Submit `rotate(...)` to this contract with the Notary Fee attached and wait for
    /// the receipt, up to [`RECEIPT_TIMEOUT`]. Returns the transaction hash and
    /// gas used; errors when the transaction reverts.
    ///
    /// The fee is quoted right before sending, not at read time: `rotate` takes
    /// exactly `quoteRotation()` (the Notary Service's current `fee()`), so a fee
    /// change between the decision and the submission would otherwise revert
    /// with `WrongValue` after the MPC-TLS session was already paid for.
    async fn submit_rotation(&self, calldata: Vec<u8>) -> Result<(TxHash, u64)>;
}

impl<P: Provider> RootsContract for JwtRootsInstance<P> {
    async fn read(
        &self,
        issuer: Issuer,
        live: &LiveKeys,
        threshold: u64,
    ) -> Result<RootsReading> {
        let roots = *self.address();
        let authority = self
            .AUTHORITY()
            .call()
            .await
            .context("AUTHORITY() failed")?;
        if authority != keccak256(issuer.host()) {
            bail!(
                "{roots} is not {issuer}'s roots contract: it pins another host than {}",
                issuer.host()
            );
        }
        let max_keys = self.MAX_KEYS().call().await.context("MAX_KEYS() failed")?;
        if U256::from(live.entries) > max_keys {
            bail!(
                "{issuer} lists {} keys, more than the {max_keys} {roots} reads (TooManyKeys)",
                live.entries
            );
        }
        let now = self.provider().chain_now().await?;
        let mut keys = Vec::with_capacity(live.keys.len());
        let mut expiries = Vec::with_capacity(live.keys.len());
        for key in &live.keys {
            let expiry = self
                .trustedHashExpiresAt(key.modulus_hash)
                .call()
                .await
                .with_context(|| format!("trustedHashExpiresAt({}) failed", key.kid))?;
            let expiry = to_expiry(expiry);
            keys.push((key.kid.clone(), key_verdict(expiry, now, threshold)));
            expiries.push(expiry);
        }
        let generations = self
            .currentKeys()
            .call()
            .await
            .context("currentKeys() failed")?;
        let (current, previous) = (generations.current, generations.previous);
        let restored: Vec<_> = live
            .keys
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
            .map(|(_, expiry)| {
                expiry.unwrap_or(0).saturating_sub(PREVIOUS_GRACE.as_secs())
            })
            .min();
        let restore_held_until = swapped_at
            .and_then(|at| hold_end(at.min(current.observedAt), now, DROP_HOLD));
        let restored = restored
            .into_iter()
            .map(|(key, _)| key.kid.clone())
            .collect();
        let dropped = current
            .moduli
            .into_iter()
            .filter(|modulus| !live.keys.iter().any(|key| key.modulus_hash == *modulus))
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

    async fn submit_rotation(&self, calldata: Vec<u8>) -> Result<(TxHash, u64)> {
        let roots = *self.address();
        let fee = self
            .quoteRotation()
            .call()
            .await
            .context("quoteRotation() failed")?;
        tracing::info!(contract = %roots, fee_wei = %fee, "rotate() costs the Notary Fee");
        let tx = TransactionRequest::default()
            .with_to(roots)
            .with_value(fee)
            .with_input(Bytes::from(calldata));
        let receipt = self
            .provider()
            .send_transaction(tx)
            .await
            .context("rotate() send failed")?
            .with_timeout(Some(RECEIPT_TIMEOUT))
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
}

/// Answers for a mocked provider in the order [`RootsContract::read`] asks.
#[cfg(test)]
pub(crate) mod mock {
    use alloy::{
        rpc::types::Block,
        sol_types::SolValue,
        transports::mock::Asserter,
    };

    use super::*;

    /// A mocked provider's answers for a roots contract.
    pub(crate) trait RootsAnswers {
        /// Queues what [`RootsContract::read`] reads before the keys: a roots
        /// contract of `issuer` with `MAX_KEYS` 8, and a latest block at `now`.
        fn push_roots(&self, issuer: Issuer, now: u64);
    }

    impl RootsAnswers for Asserter {
        fn push_roots(&self, issuer: Issuer, now: u64) {
            self.push_success(&Bytes::from(keccak256(issuer.host()).abi_encode()));
            self.push_success(&Bytes::from(U256::from(8).abi_encode()));
            let mut block: Block = Block::default();
            block.header.inner.timestamp = now;
            self.push_success(&block);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::slice;

    use alloy::{
        primitives::{
            Address,
            B256,
        },
        providers::ProviderBuilder,
        sol_types::SolValue,
        transports::mock::Asserter,
    };
    use libid_contracts::bindings::ceremony::GoogleJwtRoots::{
        currentKeysCall,
        currentKeysReturn,
        trustedHashExpiresAtCall,
        Generation,
    };

    use super::{
        mock::RootsAnswers,
        *,
    };
    use crate::decision::JwksKey;

    /// A provider answering `eth_call`s from `answers`, in order.
    fn mocked(answers: &[Vec<u8>]) -> impl Provider {
        let asserter = Asserter::new();
        for answer in answers {
            asserter.push_success(&Bytes::from(answer.clone()));
        }
        ProviderBuilder::new().connect_mocked_client(asserter)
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
            .read(Issuer::Telegram, &live(1), 0)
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
            .read(Issuer::Telegram, &live(5), 0)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("TooManyKeys"), "{err:#}");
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

        /// [`RootsContract::read`] of `google` against this contract at `NOW`.
        async fn read(&self, google: &[JwksKey]) -> RootsReading {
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
            let provider = ProviderBuilder::new().connect_mocked_client(asserter);
            let live = LiveKeys {
                keys: google.to_vec(),
                entries: google.len(),
            };
            JwtRoots::new(Address::ZERO, &provider)
                .read(self.issuer, &live, WEEK)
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

    impl Issuer {
        /// This issuer publishes K1, K2 and K3; the chain swapped K1 for K3, so only
        /// the previous generation lists K1 and its trust is running out.
        /// The swap landed at `swapped_at` and the current set was last read at
        /// `read_at`.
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

        /// This issuer dropped K2 and the hold has passed; the generation before the
        /// chain's reading was read at `previous_at`.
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
}
