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
    /// The RSA keys, in the issuer's order.
    pub keys: Vec<JwksKey>,
    /// Every entry, non-RSA ones included: what the contract counts against
    /// `MAX_KEYS`.
    pub entries: usize,
}

/// Wire shape of a JWKS, reduced to what the decision needs.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct Jwks {
    pub(crate) keys: Vec<Jwk>,
}

/// One JWK entry. Telegram lists EC and OKP keys beside its RSA one, which
/// carry no `n`.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct Jwk {
    #[serde(default)]
    pub(crate) kid: Option<String>,
    #[serde(default)]
    pub(crate) kty: Option<String>,
    #[serde(default)]
    pub(crate) n: Option<String>,
    #[serde(default)]
    pub(crate) e: Option<String>,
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
            if jwk.kty.as_deref().is_some_and(|kty| kty != "RSA") {
                continue;
            }
            let key = JwksKey::try_from(jwk)?;
            if keys.iter().any(|k| k.modulus_hash == key.modulus_hash) {
                bail!("key {} repeats a modulus (DuplicateKey)", key.kid);
            }
            keys.push(key);
        }
        if keys.is_empty() {
            bail!("the JWKS lists no RSA key (EmptyKeySet)");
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The vendored limb math is byte-identical to the origin implementation
    /// (the original monorepo's `oidc-core::compute_modulus_hash`): both the
    /// base64url input and the expected hash below were produced by running
    /// the original against a deterministic 256-byte modulus.
    #[test]
    fn modulus_hash_matches_origin_implementation() {
        let n_b64url = "BAsSGSAnLjU8Q0pRWF9mbXR7gomQl56lrLO6wcjP1t3k6_L5BQwTGiEoLzY9REtSWWBnbnV8g4qRmJ-mrbS7wsnQ197l7PP6Bg0UGyIpMDc-RUxTWmFob3Z9hIuSmaCnrrW8w8rR2N_m7fT7Bw4VHCMqMTg_Rk1UW2JpcHd-hYyTmqGor7a9xMvS2eDn7vUBCA8WHSQrMjlAR05VXGNqcXh_ho2Um6KpsLe-xczT2uHo7_YCCRAXHiUsMzpBSE9WXWRrcnmAh46VnKOqsbi_xs3U2-Lp8PcDChEYHyYtNDtCSVBXXmVsc3qBiI-WnaSrsrnAx87V3OPq8fgECxIZIA";
        let expected = "c5c1457ba4adf8bb84324e8595bf883639aa7ebd7aa7e7626a0b51f90e6838bc";
        assert_eq!(hex::encode(modulus_hash(n_b64url).unwrap()), expected);
    }

    /// A 2048-bit modulus in base64url, derived from `seed`: 256 bytes encode
    /// to exactly 342 characters, which is the only shape the contract installs.
    fn modulus(seed: u8) -> String {
        let bytes: Vec<u8> = (0..256u16)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) | 0x01)
            .collect();
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn parse_jwks_extracts_every_key() {
        let body = format!(
            r#"{{"keys":[
            {{"alg":"RS256","e":"AQAB","n":"{}","kty":"RSA","kid":"k1","use":"sig"}},
            {{"use":"sig","kty":"RSA","kid":"k2","alg":"RS256","n":"{}","e":"AQAB"}}
        ]}}"#,
            modulus(3),
            modulus(89)
        );
        let live = LiveKeys::try_from(body.as_bytes()).unwrap();
        assert_eq!(live.entries, 2);
        let keys = live.keys;
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].kid, "k1");
        assert_eq!(keys[1].kid, "k2");
        assert_ne!(keys[0].modulus_hash, keys[1].modulus_hash);
    }

    /// Google's real body (fetched 2026-09-03 with `curl --http1.1`):
    /// pretty-printed, two-space indent, LF newlines -- the shape the poll
    /// reads in production, not the compact form the other tests hand in.
    #[test]
    fn parse_jwks_reads_the_body_google_serves() {
        let body = include_bytes!("../tests/fixtures/certs.json");
        let keys = LiveKeys::try_from(&body[..]).unwrap().keys;
        assert_eq!(keys.len(), 2, "Google published two keys that day");
    }

    /// Telegram's real body (fetched 2026-11-06): one RSA key beside an
    /// ES256, an EdDSA and an ES256K key, which the contract skips.
    #[test]
    fn parse_jwks_keeps_only_telegrams_rsa_key() {
        let body = include_bytes!("../tests/fixtures/telegram-jwks.json");
        let live = LiveKeys::try_from(&body[..]).unwrap();
        assert_eq!(live.entries, 4, "the contract counts the skipped keys too");
        assert_eq!(live.keys.len(), 1);
        assert_eq!(live.keys[0].kid, "oidc-1");
    }

    /// The contract refuses the whole reading over one RSA key it cannot
    /// read, so the parse fails too, naming the contract's error.
    #[test]
    fn parse_jwks_refuses_what_the_contract_refuses() {
        let good = format!(r#"{{"kid":"k1","n":"{}","e":"AQAB"}}"#, modulus(5));
        let refused = [
            (
                r#"{"kid":"short","n":"AQAB","e":"AQAB"}"#.to_string(),
                "InvalidModulusLength",
            ),
            (
                format!(r#"{{"kid":"k2","n":"{}","e":"AAEAAQ"}}"#, modulus(7)),
                "WrongExponent",
            ),
            (
                format!(r#"{{"kid":"k2","n":"{}"}}"#, modulus(7)),
                "MissingMember",
            ),
            (
                r#"{"kty":"RSA","kid":"k2","e":"AQAB"}"#.to_string(),
                "MissingMember",
            ),
            (
                format!(r#"{{"kty":"RSA","n":"{}","e":"AQAB"}}"#, modulus(7)),
                "MissingMember",
            ),
            (good.replace("k1", "k2"), "DuplicateKey"),
        ];
        for (key, error) in refused {
            let body = format!(r#"{{"keys":[{good},{key}]}}"#);
            let err = LiveKeys::try_from(body.as_bytes()).unwrap_err();
            assert!(format!("{err:#}").contains(error), "{key}: {err:#}");
        }
    }

    /// The contract skips a non-RSA key unread, `kid` or not.
    #[test]
    fn parse_jwks_skips_non_rsa_keys_unread() {
        let rsa = format!(
            r#"{{"kty":"RSA","kid":"k1","n":"{}","e":"AQAB"}}"#,
            modulus(5)
        );
        let body =
            format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"AA"}},{rsa}]}}"#);
        let live = LiveKeys::try_from(body.as_bytes()).unwrap();
        assert_eq!((live.keys.len(), live.entries), (1, 2));
    }

    #[test]
    fn parse_jwks_refuses_a_set_with_no_rsa_key() {
        let err =
            LiveKeys::try_from(&br#"{"keys":[{"kty":"EC","kid":"a"}]}"#[..]).unwrap_err();
        assert!(err.to_string().contains("EmptyKeySet"), "{err:#}");
    }

    #[test]
    fn modulus_hash_rejects_a_modulus_that_is_not_2048_bits() {
        let err = modulus_hash("AQAB").unwrap_err();
        assert!(err.to_string().contains("3 bytes"), "{err:#}");
    }

    #[test]
    fn parse_jwks_rejects_empty_key_set() {
        assert!(LiveKeys::try_from(&br#"{"keys":[]}"#[..]).is_err());
    }

    // ── the needs-rotation matrix ──────────────────────────────────────────

    const NOW: u64 = 1_700_000_000;
    const WEEK: u64 = 7 * 24 * 60 * 60;

    /// New kid at the issuer, never rotated in: rotate.
    #[test]
    fn verdict_untrusted_when_chain_has_no_expiry() {
        let v = key_verdict(None, NOW, WEEK);
        assert_eq!(v, KeyVerdict::Untrusted);
        assert!(v.needs_rotation());
    }

    /// A zero expiry is the contracts' "not trusted" sentinel, not an epoch.
    #[test]
    fn verdict_untrusted_when_expiry_is_zero() {
        assert_eq!(key_verdict(Some(0), NOW, WEEK), KeyVerdict::Untrusted);
    }

    /// Expiry in the past: rotate.
    #[test]
    fn verdict_expired_when_expiry_passed() {
        let v = key_verdict(Some(NOW - 1), NOW, WEEK);
        assert_eq!(v, KeyVerdict::Expired);
        assert!(v.needs_rotation());
    }

    /// Expiry exactly now counts as expired (the contract comparison is
    /// `block.timestamp < expiry` for trust).
    #[test]
    fn verdict_expired_at_the_boundary() {
        assert_eq!(key_verdict(Some(NOW), NOW, WEEK), KeyVerdict::Expired);
    }

    /// Inside the renewal threshold: rotate early.
    #[test]
    fn verdict_expiring_inside_threshold() {
        let v = key_verdict(Some(NOW + WEEK - 1), NOW, WEEK);
        assert_eq!(
            v,
            KeyVerdict::Expiring {
                secs_left: WEEK - 1
            }
        );
        assert!(v.needs_rotation());
    }

    /// Exactly at the threshold still rotates — a tick later it would be
    /// inside, and rotation is idempotent.
    #[test]
    fn verdict_expiring_at_threshold_boundary() {
        assert!(key_verdict(Some(NOW + WEEK), NOW, WEEK).needs_rotation());
    }

    /// Comfortable margin: up-to-date, no rotation.
    #[test]
    fn verdict_fresh_beyond_threshold() {
        let v = key_verdict(Some(NOW + WEEK + 1), NOW, WEEK);
        assert_eq!(
            v,
            KeyVerdict::Fresh {
                secs_left: WEEK + 1
            }
        );
        assert!(!v.needs_rotation());
    }
}
