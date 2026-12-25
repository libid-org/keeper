//! The needs-rotation decision, as pure functions over plain data.
//!
//! The chain is read elsewhere ([`crate::chain`]); this module turns "what
//! the issuer publishes" plus "what the contract trusts until when" into a
//! verdict, so the logic is unit-testable without a node.

use std::{
    collections::BTreeSet,
    time::Duration,
};

use alloy::primitives::B256;
use anyhow::{
    bail,
    Context,
    Result,
};
use base64::{
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};
use libid_crypto::keccak256;
use num_bigint::BigUint;
use serde::Deserialize;

/// One RSA key from an issuer's live JWKS, with the hash the contract keys
/// trust by.
#[derive(Debug, Clone)]
pub struct JwksKey {
    /// Key id, as published. For logs and the status table; the contract
    /// keys nothing by it.
    pub kid: String,
    /// keccak of the 18×120-bit limb rendering of `n` — what
    /// `trustedHashExpiresAt` is keyed by and what the circuit exposes.
    pub modulus_hash: B256,
}

/// An issuer's live JWKS, as the roots contract would read it.
#[derive(Debug, Clone)]
pub struct LiveKeys {
    /// The keys the contract reads, in the issuer's order.
    pub keys: Vec<JwksKey>,
    /// Every entry, skipped ones included: what the contract counts against
    /// `MAX_KEYS`.
    pub entries: usize,
}

/// Wire shape of a JWKS, reduced to what the decision needs.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "test-helpers", derive(serde::Serialize))]
pub struct Jwks {
    /// Every entry, in the issuer's order.
    pub keys: Vec<Jwk>,
}

/// One JWK entry. Telegram lists EC and OKP keys beside its RSA one, which
/// carry no `n`.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "test-helpers", derive(serde::Serialize))]
pub struct Jwk {
    /// Key id.
    #[serde(default)]
    pub kid: Option<String>,
    /// Key type; the contract reads `RSA` keys and an entry without one.
    #[serde(default)]
    pub kty: Option<String>,
    /// RSA modulus, base64url.
    #[serde(default)]
    pub n: Option<String>,
    /// RSA exponent, base64url.
    #[serde(default)]
    pub e: Option<String>,
    /// Intended use; the contract reads `sig` keys and an entry without one.
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    /// Algorithm; the contract reads `RS256` keys and an entry without one.
    #[serde(default)]
    pub alg: Option<String>,
    /// Permitted operations; the contract reads a list naming `verify` and
    /// an entry without one.
    #[serde(default)]
    pub key_ops: Option<Vec<String>>,
}

impl Jwk {
    /// Whether the contract reads this entry as a key, as
    /// `JwtRootsBase._mayVerifyRs256` decides: each of `kty`, `use`, `alg` and
    /// `key_ops` is absent or allows an RS256 signature check.
    pub fn may_verify_rs256(&self) -> bool {
        let absent_or = |field: &Option<String>, expected: &str| {
            field.as_deref().is_none_or(|value| value == expected)
        };
        absent_or(&self.kty, "RSA")
            && absent_or(&self.key_use, "sig")
            && absent_or(&self.alg, "RS256")
            && self
                .key_ops
                .as_ref()
                .is_none_or(|ops| ops.iter().any(|op| op == "verify"))
    }
}

/// Parse a JWKS response body. Fails on what makes `JwtRootsBase` refuse
/// the whole reading, naming the contract's error; `MAX_KEYS` is the
/// contract's to state, so [`crate::chain::RootsContract::read`] checks `entries`.
/// JSON syntax the contract refuses (escapes, nesting) is not checked.
impl TryFrom<&[u8]> for LiveKeys {
    type Error = anyhow::Error;

    fn try_from(body: &[u8]) -> Result<Self> {
        let jwks: Jwks = serde_json::from_slice(body).context("parsing JWKS JSON")?;
        let mut keys: Vec<JwksKey> = Vec::with_capacity(jwks.keys.len());
        for jwk in &jwks.keys {
            if !jwk.may_verify_rs256() {
                continue;
            }
            let key = JwksKey::try_from(jwk)?;
            if keys.iter().any(|k| k.modulus_hash == key.modulus_hash) {
                bail!("key {} repeats a modulus (DuplicateKey)", key.kid);
            }
            keys.push(key);
        }
        if keys.is_empty() {
            bail!("the JWKS lists no RSA signing key (EmptyKeySet)");
        }
        Ok(LiveKeys {
            keys,
            entries: jwks.keys.len(),
        })
    }
}

/// One RSA key, refused where `_readKey` refuses it.
impl TryFrom<&Jwk> for JwksKey {
    type Error = anyhow::Error;

    fn try_from(jwk: &Jwk) -> Result<Self> {
        let (Some(kid), Some(n), Some(e)) = (&jwk.kid, &jwk.n, &jwk.e) else {
            bail!("an RSA key lacks `kid`, `n` or `e` (MissingMember)");
        };
        if e != "AQAB" {
            bail!("key {kid} has exponent {e}, not AQAB (WrongExponent)");
        }
        let modulus_hash = modulus_hash(n).with_context(|| format!("key {kid}"))?;
        Ok(JwksKey {
            kid: kid.clone(),
            modulus_hash,
        })
    }
}

/// keccak256 of the modulus rendered as 18 little-endian 120-bit limbs, each
/// as a 32-byte big-endian word — the exact value the contracts store and
/// the JWT circuit exposes.
///
/// Vendored from the monorepo's `dyaka-oidc-core::compute_modulus_hash`; an
/// upstream candidate for a shared libid-rs crate so the keeper, the circuits
/// and the backend can never drift apart.
pub fn modulus_hash(n_b64url: &str) -> Result<B256> {
    const NUM_LIMBS: usize = 18;
    /// The one modulus size the contract installs and the circuit verifies.
    const MODULUS_BYTES: usize = 256;
    let n_bytes = URL_SAFE_NO_PAD
        .decode(n_b64url)
        .context("modulus is not base64url")?;
    if n_bytes.len() != MODULUS_BYTES {
        bail!(
            "modulus is {} bytes, not the {MODULUS_BYTES} the contract accepts \
             (InvalidModulusLength)",
            n_bytes.len()
        );
    }
    let n = BigUint::from_bytes_be(&n_bytes);
    let mask = (BigUint::from(1u8) << 120u32) - BigUint::from(1u8);
    let mut buf = Vec::with_capacity(NUM_LIMBS * 32);
    for i in 0..NUM_LIMBS {
        let limb = (&n >> (120 * i)) & &mask;
        let mut word = [0u8; 32];
        let lb = limb.to_bytes_be();
        word[32 - lb.len()..].copy_from_slice(&lb);
        buf.extend_from_slice(&word);
    }
    Ok(B256::from(keccak256(&buf)))
}

/// The verdict for one issuer-published key on one contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyVerdict {
    /// The contract does not trust this key (never rotated in, or the kid
    /// now carries a different modulus).
    Untrusted,
    /// Trusted once, but the on-chain expiry has passed.
    Expired,
    /// Trusted, expiring within the renewal threshold.
    Expiring {
        /// Seconds until the on-chain expiry.
        secs_left: u64,
    },
    /// Trusted with comfortable margin.
    Fresh {
        /// Seconds until the on-chain expiry.
        secs_left: u64,
    },
}

impl KeyVerdict {
    /// True when this key alone justifies submitting a rotation.
    pub fn needs_rotation(&self) -> bool {
        !matches!(self, Self::Fresh { .. })
    }

    /// True while the contract trusts this key.
    pub fn is_trusted(&self) -> bool {
        !matches!(self, Self::Untrusted | Self::Expired)
    }

    /// True when the contract does not trust this key, or when its renewal
    /// has been due under `threshold` for longer than `grace`.
    pub fn is_overdue(&self, threshold: u64, grace: Duration) -> bool {
        match self {
            Self::Untrusted | Self::Expired => true,
            Self::Expiring { secs_left } => {
                threshold.saturating_sub(*secs_left) > grace.as_secs()
            }
            Self::Fresh { .. } => false,
        }
    }

    /// Stable label for logs and the status table.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Untrusted => "UNTRUSTED",
            Self::Expired => "EXPIRED",
            Self::Expiring { .. } => "EXPIRING",
            Self::Fresh { .. } => "fresh",
        }
    }
}

/// Classify one key. `trusted_until` is `None` when the contract does not
/// trust the key's current modulus at all, `Some(expiry)` otherwise. `now`
/// is CHAIN time (the latest block timestamp — the clock the contracts
/// compare expiries against), `threshold` the renewal window in seconds.
pub fn key_verdict(trusted_until: Option<u64>, now: u64, threshold: u64) -> KeyVerdict {
    match trusted_until {
        None | Some(0) => KeyVerdict::Untrusted,
        Some(expiry) if expiry <= now => KeyVerdict::Expired,
        Some(expiry) => {
            let secs_left = expiry - now;
            if secs_left <= threshold {
                KeyVerdict::Expiring { secs_left }
            } else {
                KeyVerdict::Fresh { secs_left }
            }
        }
    }
}

/// The chain time a hold ends, while it holds: `Some(end)` while a reading
/// made at `observed_at` is younger than `hold` at chain time `now`, and
/// `None` from then on.
pub fn hold_end(observed_at: u64, now: u64, hold: Duration) -> Option<u64> {
    let end = observed_at.saturating_add(hold.as_secs());
    (now < end).then_some(end)
}

impl LiveKeys {
    /// True when this set and `other` list the same moduli, in any order: the
    /// contract's own test for a reading of the set it holds.
    pub fn same_moduli(&self, other: &LiveKeys) -> bool {
        let set = |keys: &[JwksKey]| {
            keys.iter()
                .map(|key| key.modulus_hash)
                .collect::<BTreeSet<_>>()
        };
        set(&self.keys) == set(&other.keys)
    }
}
