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

use std::time::{
    Duration,
    SystemTime,
    UNIX_EPOCH,
};

use crate::jwks::NotarizedSession;
use alloy::{
    eips::BlockNumberOrTag,
    network::TransactionBuilder,
    primitives::{
        keccak256,
        Address,
        Bytes,
        TxHash,
        B256,
        U256,
    },
    providers::{
        PendingTransactionError,
        Provider,
    },
    rpc::types::TransactionRequest,
    sol_types::SolCall,
    transports::{
        RpcError,
        TransportError,
        TransportResult,
    },
};
use anyhow::{
    bail,
    Context,
    Result,
};
use futures::future::try_join_all;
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
    /// The number of the block the verdicts, the key lists and the clock were
    /// read at.
    pub block: u64,
    /// `(kid, verdict)` for every key the issuer currently publishes.
    pub keys: Vec<(String, KeyVerdict)>,
    /// The renewal threshold, in seconds, the verdicts were made with.
    pub threshold: u64,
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
        self.capped_until.is_none()
            && ((self.held_until.is_none() && !self.dropped.is_empty())
                || self.unheld().any(KeyVerdict::needs_rotation))
    }

    /// True when a key the issuer publishes is not trusted, whatever holds, or
    /// when outside the rotation cap the renewal of one that no hold covers has
    /// been due for longer than [`DROP_HOLD`]. An early renewal and a dropped
    /// key can wait for a later tick: the contract still trusts every key the
    /// issuer publishes.
    pub fn is_overdue(&self) -> bool {
        self.untrusted().next().is_some()
            || (self.capped_until.is_none()
                && self
                    .unheld()
                    .any(|verdict| verdict.is_overdue(self.threshold, DROP_HOLD)))
    }

    /// Kids of the keys the issuer publishes that the contract does not trust:
    /// their sign-ins fail.
    pub fn untrusted(&self) -> impl Iterator<Item = &str> {
        self.keys
            .iter()
            .filter(|(_, verdict)| !verdict.is_trusted())
            .map(|(kid, _)| kid.as_str())
    }

    /// The verdicts on the keys the restore hold does not cover.
    fn unheld(&self) -> impl Iterator<Item = &KeyVerdict> {
        let restoring = self.restore_held_until.is_some();
        self.keys
            .iter()
            .filter(move |(kid, _)| !(restoring && self.restored.contains(kid)))
            .map(|(_, verdict)| verdict)
    }
}

/// A provider's view of the chain's clock.
///
/// Its future carries no `Send` bound: nothing awaits it across threads.
#[expect(
    async_fn_in_trait,
    reason = "nothing awaits its futures across threads"
)]
pub trait ChainClock {
    /// The latest block's number and timestamp — the clock the contract compares
    /// expiries against, so decisions use it instead of the keeper host's wall
    /// clock.
    async fn chain_now(&self) -> Result<(u64, u64)>;
}

impl<P: Provider> ChainClock for P {
    async fn chain_now(&self) -> Result<(u64, u64)> {
        let block = self
            .get_block_by_number(BlockNumberOrTag::Latest)
            .await
            .context("fetching latest block")?
            .context("chain has no latest block")?;
        Ok((block.header.number, block.header.timestamp))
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

/// The oldest latest block, by the host's clock, that a read trusts. Verdicts
/// compare expiries against that block, so on a node that stopped following its
/// chain no key would ever expire. The served chains average at most 13 s a
/// block, and the holds and the renewal threshold run for hours and days.
pub const MAX_BLOCK_AGE: Duration = Duration::from_secs(60 * 60);

/// How long [`RootsContract::submit_rotation`] waits for the receipt. A rotation that lands
/// later is read as trusted on the next tick.
const RECEIPT_TIMEOUT: Duration = Duration::from_secs(120);

/// The words of a node that keeps the transaction it has: go-ethereum and
/// Nethermind say `replacement transaction underpriced`, reth's pool
/// `insufficient gas price to replace existing transaction`, Monad `An existing
/// transaction had higher priority`.
const KEPT: [&str; 3] = ["underpriced", "replace", "existing transaction"];

/// The words of a node that holds the very transaction it was sent: go-ethereum
/// and reth say `already known`, Nethermind `AlreadyKnown`.
const KNOWN: [&str; 2] = ["already known", "alreadyknown"];

/// A rotation the node may hold or have mined, with no receipt to say which.
/// Until one does, another send of the same signer takes its nonce.
#[derive(Debug, thiserror::Error)]
pub enum Unconfirmed {
    /// The send got no answer.
    #[error("rotate() send got no answer")]
    Send(#[source] TransportError),
    /// The node holds this very transaction from an earlier send.
    #[error("the node holds this rotate() already, unmined")]
    Known(#[source] TransportError),
    /// The node took the transaction, and no receipt came.
    #[error("rotate() was sent as {0}, and its receipt failed")]
    Receipt(TxHash, #[source] PendingTransactionError),
}

/// A roots contract: its trust state, read, and its rotation, sent.
///
/// Its futures carry no `Send` bound: nothing awaits them across threads.
#[expect(
    async_fn_in_trait,
    reason = "nothing awaits its futures across threads"
)]
pub trait RootsContract {
    /// Read the trust state of this contract, `issuer`'s roots, for every
    /// live key of the issuer and classify it against the chain's clock. Fails
    /// when the contract would refuse any reading of `live`: it pins another host
    /// (`WrongAuthority`), or the issuer lists more than its `MAX_KEYS`. Fails
    /// too when the latest block is older than [`MAX_BLOCK_AGE`] at `host_now`.
    async fn read(
        &self,
        issuer: Issuer,
        live: &LiveKeys,
        threshold: u64,
        host_now: SystemTime,
    ) -> Result<RootsReading>;

    /// Submit `rotate(...)` to this contract with the Notary Fee attached and wait for
    /// the receipt, up to [`RECEIPT_TIMEOUT`]. Returns the transaction hash and
    /// gas used; errors when the transaction reverts.
    ///
    /// The fee is quoted right before sending, not at read time: `rotate` takes
    /// exactly `quoteRotation()` (the Notary Service's current `fee()`), so a fee
    /// change between the decision and the submission would otherwise revert
    /// with `WrongValue` after the MPC-TLS session was already paid for.
    ///
    /// The nonce is the number of transactions of `sender` that `block`, the
    /// one the rotation was decided at, holds. A rotation still pending has
    /// that nonce too, so this one replaces it, at a raised fee ([`Quote`]) of at
    /// most `cap` wei per gas; one that landed after `block` makes the send
    /// invalid. Either way one decision pays one fee.
    async fn submit_rotation(
        &self,
        calldata: Vec<u8>,
        sender: Address,
        block: u64,
        cap: U256,
    ) -> Result<(TxHash, u64)>;
}

impl<P: Provider> RootsContract for JwtRootsInstance<P> {
    async fn read(
        &self,
        issuer: Issuer,
        live: &LiveKeys,
        threshold: u64,
        host_now: SystemTime,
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
        let (block, now) = self.provider().chain_now().await?;
        let host_now = host_now
            .duration_since(UNIX_EPOCH)
            .context("the host's clock is before 1970")?;
        let age = host_now.as_secs().saturating_sub(now);
        if age > MAX_BLOCK_AGE.as_secs() {
            bail!(
                "the node's latest block is {age} s old, more than the {} s a read trusts",
                MAX_BLOCK_AGE.as_secs()
            );
        }
        let expiries = live.keys.iter().map(async |key| {
            self.trustedHashExpiresAt(key.modulus_hash)
                .block(block.into())
                .call()
                .await
                .map(to_expiry)
                .with_context(|| format!("trustedHashExpiresAt({}) failed", key.kid))
        });
        let expiries = try_join_all(expiries).await?;
        let keys = live
            .keys
            .iter()
            .zip(&expiries)
            .map(|(key, expiry)| (key.kid.clone(), key_verdict(*expiry, now, threshold)))
            .collect();
        let generations = self
            .currentKeys()
            .block(block.into())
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
            block,
            keys,
            threshold,
            dropped,
            held_until: hold_end(current.observedAt, now, DROP_HOLD),
            restored,
            restore_held_until,
            capped_until: hold_end(previous.observedAt, now, ROTATION_CAP),
        })
    }

    async fn submit_rotation(
        &self,
        calldata: Vec<u8>,
        sender: Address,
        block: u64,
        cap: U256,
    ) -> Result<(TxHash, u64)> {
        let roots = *self.address();
        let provider = self.provider();
        let fee = self
            .quoteRotation()
            .call()
            .await
            .context("quoteRotation() failed")?;
        let nonce = provider
            .get_transaction_count(sender)
            .number(block)
            .await
            .context("reading the gas signer's nonce")?;
        tracing::info!(contract = %roots, fee_wei = %fee, nonce, "rotate() costs the Notary Fee");
        let tx = TransactionRequest::default()
            .with_to(roots)
            .with_value(fee)
            .with_input(Bytes::from(calldata))
            .with_nonce(nonce);
        let cap = cap.saturating_to::<u128>();
        let mut raise = 1u128;
        let sent = loop {
            let mut tx = tx.clone();
            if raise > 1 {
                let quote = Quote::of(provider)
                    .await
                    .context("quoting the fee of a replacement")?;
                tx = quote.raised(raise, cap).fill(tx);
            }
            // The tip is at most the fee, so it reaches the cap last.
            let highest = tx.max_priority_fee_per_gas.or(tx.gas_price) == Some(cap);
            match provider.send_transaction(tx).await {
                Ok(sent) => break sent,
                Err(error) if error.is_transport_error() => {
                    bail!(Unconfirmed::Send(error));
                }
                Err(error) if error.says(&KNOWN) => bail!(Unconfirmed::Known(error)),
                Err(error) if error.says(&KEPT) && !highest => {
                    tracing::warn!(contract = %roots, nonce, %error, "an earlier transaction is pending; replacing it at a raised fee");
                    raise = raise.saturating_mul(2);
                }
                Err(error) => return Err(error).context("rotate() send failed"),
            }
        };
        let tx_hash = *sent.tx_hash();
        let receipt = sent
            .with_timeout(Some(RECEIPT_TIMEOUT))
            .get_receipt()
            .await
            .map_err(|error| Unconfirmed::Receipt(tx_hash, error))?;
        if !receipt.status() {
            bail!(
                "rotate() reverted on chain (tx {})",
                receipt.transaction_hash
            );
        }
        Ok((receipt.transaction_hash, receipt.gas_used))
    }
}

/// What a node asks per gas now. Nodes ask a replacement for a tenth more than
/// the fee and the tip of the transaction it replaces, which no call tells on
/// every chain: a send doubles the quote until the node takes it.
enum Quote {
    /// A chain with a base fee.
    Tipped { fee: u128, tip: u128 },
    /// A chain without one.
    Legacy(u128),
}

impl Quote {
    /// `provider`'s quote now.
    async fn of(provider: &impl Provider) -> TransportResult<Self> {
        match provider.estimate_eip1559_fees().await {
            Ok(quote) => Ok(Self::Tipped {
                fee: quote.max_fee_per_gas,
                tip: quote.max_priority_fee_per_gas,
            }),
            Err(RpcError::UnsupportedFeature(_)) => {
                Ok(Self::Legacy(provider.get_gas_price().await?))
            }
            Err(error) => Err(error),
        }
    }

    /// `times` this quote, at most `cap`. A quote of 0 counts as a wei, so it
    /// rises too.
    fn raised(self, times: u128, cap: u128) -> Self {
        let raise = |wei: u128| wei.max(1).saturating_mul(times).min(cap);
        match self {
            Self::Tipped { fee, tip } => Self::Tipped {
                fee: raise(fee),
                tip: raise(tip),
            },
            Self::Legacy(price) => Self::Legacy(raise(price)),
        }
    }

    /// `tx` paying it.
    fn fill(self, tx: TransactionRequest) -> TransactionRequest {
        match self {
            Self::Tipped { fee, tip } => tx
                .with_max_fee_per_gas(fee)
                .with_max_priority_fee_per_gas(tip),
            Self::Legacy(price) => tx.with_gas_price(price),
        }
    }
}

/// What a node's refusal of a send says of the transaction it has.
trait Refusal {
    /// True when the node refused with one of `words`.
    fn says(&self, words: &[&str]) -> bool;
}

impl Refusal for TransportError {
    fn says(&self, words: &[&str]) -> bool {
        self.as_error_resp().is_some_and(|refusal| {
            let said = refusal.message.to_lowercase();
            words.iter().any(|word| said.contains(word))
        })
    }
}

/// Answers for a mocked provider in the order [`RootsContract::read`] asks.
#[cfg(feature = "test-helpers")]
pub mod mock {
    use alloy::{
        primitives::{
            keccak256,
            Bytes,
            U256,
        },
        rpc::types::Block,
        sol_types::SolValue,
        transports::mock::Asserter,
    };

    use crate::jwks::Issuer;

    /// A mocked provider's answers for a roots contract.
    pub trait RootsAnswers {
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
