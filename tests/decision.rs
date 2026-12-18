//! Parsing an issuer's JWKS as the roots contract reads it, and the
//! per-key verdict that decides a rotation.

use base64::{
    engine::general_purpose::URL_SAFE_NO_PAD,
    Engine as _,
};
use keeper::decision::{
    key_verdict,
    modulus_hash,
    KeyVerdict,
    LiveKeys,
};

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
    let body = include_bytes!("fixtures/certs.json");
    let keys = LiveKeys::try_from(&body[..]).unwrap().keys;
    assert_eq!(keys.len(), 2, "Google published two keys that day");
}

/// Telegram's real body (fetched 2026-11-06): one RSA key beside an
/// ES256, an EdDSA and an ES256K key, which the contract skips.
#[test]
fn parse_jwks_keeps_only_telegrams_rsa_key() {
    let body = include_bytes!("fixtures/telegram-jwks.json");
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
    let body = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"AA"}},{rsa}]}}"#);
    let live = LiveKeys::try_from(body.as_bytes()).unwrap();
    assert_eq!((live.keys.len(), live.entries), (1, 2));
}

/// RSA keys that name another use, algorithm or operation, each with a
/// modulus that fails if read: the four keys of the contract's
/// `_keysForOtherUses`.
const KEYS_FOR_OTHER_USES: &str = concat!(
    r#"{"kty":"RSA","use":"enc","kid":"enc","n":"AAA+","e":"AQAB"},"#,
    r#"{"kty":"RSA","alg":"RSA-OAEP","kid":"oaep","n":"AAA+","e":"AQAB"},"#,
    r#"{"kty":"RSA","use":"sig","alg":"RS512","kid":"rs512","n":"AAA+","e":"AQAB"},"#,
    r#"{"kty":"RSA","alg":"RS256","key_ops":["encrypt","wrapKey"],"kid":"ops","n":"AAA+","e":"AQAB"}"#,
);

/// The contract skips, unread, a key for another use, algorithm or
/// operation, and reads one that leaves `use`, `alg` and `key_ops` out or
/// allows `verify`, as Telegram's RSA key does.
#[test]
fn parse_jwks_skips_keys_for_another_use_unread() {
    let others = format!(r#"{{"keys":[{KEYS_FOR_OTHER_USES}]}}"#);
    let err = LiveKeys::try_from(others.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("EmptyKeySet"), "{err:#}");

    let bare = format!(
        r#"{{"kty":"RSA","kid":"bare","n":"{}","e":"AQAB"}}"#,
        modulus(1)
    );
    let telegram = format!(
        r#"{{"alg":"RS256","e":"AQAB","ext":true,"key_ops":["verify"],"kty":"RSA","n":"{}","kid":"oidc-1"}}"#,
        modulus(2)
    );
    let body = format!(r#"{{"keys":[{KEYS_FOR_OTHER_USES},{bare},{telegram}]}}"#);
    let live = LiveKeys::try_from(body.as_bytes()).unwrap();
    let kids: Vec<&str> = live.keys.iter().map(|key| key.kid.as_str()).collect();
    assert_eq!((kids, live.entries), (vec!["bare", "oidc-1"], 6));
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
