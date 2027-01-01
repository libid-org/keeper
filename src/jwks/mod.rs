//! The JWKS reading: an issuer's OIDC signing keys, notarized like any other
//! session.
//!
//! The keeper points the same MPC-TLS machinery at an [`Issuer`]'s JWKS
//! endpoint and gets back the record every session gets -- a
//! [`NotarizedSession`] -- which it submits to that issuer's roots contract
//! (`GoogleJwtRoots`, `TelegramJwtRoots`). That contract authenticates the signature
//! through the Notary Service and reads the key set straight out of the
//! revealed transcript. The notary special-cases nothing here: it signs what it
//! observed, and which host it observed is in the record (`authorityId`), for
//! the contract to compare against the authority it pins.
//!
//! What makes the reading readable on chain is its [`layout`]: everything
//! revealed, nothing committed. The contract concatenates the revealed ranges
//! and parses request line, `Host` header, status line, framing and JSON out
//! of the result; a commitment anywhere in either direction is refused,
//! because a hidden range is where a second `Host` header or a decoy `"keys"`
//! member would live.
//!
//! The entry point is [`Issuer::notarize`]: it runs the MPC-TLS prover
//! against a live notary over any async socket and reads the record back.

/// The record as the notary hands it back: the platform-ceremonies
/// section 4.1 attested data and the notary's signature over it, and nothing
/// else. An alias of libid-transcript's wire struct, so the keeper and the
/// notary agree on the frame by construction.
pub type NotarizedSession = libid_transcript::AttestationWire;

/// A notarized reading and the JWKS body it reveals, decoded by the prover
/// from the same transcript the record covers whole.
#[derive(Debug, Clone)]
pub struct NotarizedJwks {
    /// The record `rotate` takes.
    pub session: NotarizedSession,
    /// The response body, headers stripped and framing decoded.
    pub body: Vec<u8>,
}

/// The OT extension a notary's tlsn sets a session up with. A prover and a
/// notary with different ones cannot set up a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ot {
    /// Upstream tlsn's: `libid-tlsn`.
    Kos,
    /// That of libid-org's tlsn fork: `libid-tlsn-softspoken`.
    SoftSpoken,
}

impl Ot {
    /// The other one.
    pub fn other(self) -> Self {
        match self {
            Self::Kos => Self::SoftSpoken,
            Self::SoftSpoken => Self::Kos,
        }
    }
}

/// Errors from building or obtaining a JWKS reading.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The reading could not be built: request construction.
    #[error("jwks: {detail}")]
    Jwks {
        /// Human-readable failure detail.
        detail: String,
    },
    /// The issuer compressed its reply, which the contract refuses. Telegram
    /// does so for some requests, so another session may come back plain.
    #[error("the issuer's reply carries a Content-Encoding")]
    Encoded,
    /// The notary did not set up the session, which one with another [`Ot`]
    /// never does.
    #[error("no session set up with {ot:?}: {detail}")]
    Setup {
        /// What the prover used.
        ot: Ot,
        /// Human-readable failure detail.
        detail: String,
    },
    /// MPC-TLS session driving failed after setup.
    #[error(transparent)]
    Tlsn(#[from] libid_tlsn::Error),
    /// MPC-TLS session driving failed after setup, over the fork.
    #[error(transparent)]
    TlsnSoftSpoken(#[from] libid_tlsn_softspoken::Error),
    /// Wire protocol / transcript range failure.
    #[error(transparent)]
    Transcript(#[from] libid_transcript::Error),
    /// Crypto primitive failure.
    #[error(transparent)]
    Crypto(#[from] libid_crypto::Error),
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, Error>;

pub mod prover;

use libid_tlsn::{
    Bytes,
    HttpBody,
    HttpRequest,
};
use libid_transcript::ceremony::Layout;

/// An OIDC issuer whose signing keys the keeper keeps trusted on chain.
///
/// Host and request line are copies of `CeremonyProfile.jwksHost` and
/// `jwksRequestLine`, which the roots contract pins byte for byte: the record
/// carries `keccak256` of the host as `authorityId`, and the contract also
/// requires the one `Host` header to name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issuer {
    /// `GoogleJwtRoots`, read by `google/v1`.
    Google,
    /// `TelegramJwtRoots`, read by `telegram/v1`.
    Telegram,
}

/// One issuer's constants.
struct Profile {
    /// Name for logs and the status table.
    name: &'static str,
    /// The TLS server name and `Host` value.
    host: &'static str,
    /// The request path.
    path: &'static str,
}

const GOOGLE: Profile = Profile {
    name: "google",
    host: "www.googleapis.com",
    path: "/oauth2/v3/certs",
};

const TELEGRAM: Profile = Profile {
    name: "telegram",
    host: "oauth.telegram.org",
    path: "/.well-known/jwks.json",
};

impl Issuer {
    /// Every issuer, in the order a tick serves them.
    pub const ALL: [Self; 2] = [Self::Google, Self::Telegram];

    fn profile(self) -> &'static Profile {
        match self {
            Self::Google => &GOOGLE,
            Self::Telegram => &TELEGRAM,
        }
    }

    /// The TLS server name and `Host` value.
    pub fn host(self) -> &'static str {
        self.profile().host
    }

    /// The request path.
    pub fn path(self) -> &'static str {
        self.profile().path
    }

    /// The URL both the poll and the notarized reading fetch.
    pub fn url(self) -> String {
        format!("https://{}{}", self.host(), self.path())
    }

    /// The request the reading sends.
    ///
    /// The URI is absolute because `prover_generic` derives the server to reach
    /// from it; on the wire the request-target is origin-form (`prover_generic`
    /// rewrites it before sending), so the transcript's first line is the one the
    /// contract pins. hyper writes header names in lowercase, in the order they
    /// were set, and adds none of its own to a bodiless `GET`, so the sent
    /// transcript is exactly:
    ///
    /// ```text
    /// GET <path> HTTP/1.1\r\n
    /// host: <host>\r\n
    /// connection: close\r\n
    /// accept: application/json\r\n
    /// user-agent: <user_agent>\r\n
    /// \r\n
    /// ```
    ///
    /// `connection: close` makes the server delimit the response, so the prover
    /// reads to EOF and the transcript ends where the body does.
    pub fn request(self, user_agent: &str) -> Result<HttpRequest<HttpBody<Bytes>>> {
        HttpRequest::builder()
            .method("GET")
            .uri(self.url())
            .header("Host", self.host())
            .header("Connection", "close")
            .header("Accept", "application/json")
            .header("User-Agent", user_agent)
            .body(HttpBody::new(Bytes::new()))
            .map_err(|e| Error::Jwks {
                detail: format!("request build: {e}"),
            })
    }
}

impl std::fmt::Display for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.profile().name)
    }
}

/// What the JWKS reading discloses: everything, in both directions.
///
/// One revealed range per direction covering the whole transcript, and no
/// commitment. A public key set has nothing to hide, and zero commitments is
/// what lets the contract read the transcript by concatenation safely: with
/// exact coverage and nothing committed, no cut can hide bytes between the
/// request line and the last key.
///
/// The JWKS session is not part of a ceremony, so it states its own layout
/// rather than calling `libid_transcript::ceremony`. The shape is the same --
/// the reveals are named and the commitments are their complement, here empty
/// -- so each direction tiles by construction, which is what the contract's
/// `requireExactCoverage` demands.
///
/// `None` when the reply's head carries a `Content-Encoding`: the contract
/// refuses any (`EncodedBody`), so the session stops before the notary signs.
pub fn layout(sent: &[u8], recv: &[u8]) -> Option<(Layout, Layout)> {
    if is_encoded(recv) {
        return None;
    }
    let whole = |bytes: &[u8]| Layout {
        reveal: std::iter::once(0..bytes.len()).collect(),
        commit: Vec::new(),
    };
    Some((whole(sent), whole(recv)))
}

/// Whether the response head names a `Content-Encoding`, in any case.
fn is_encoded(recv: &[u8]) -> bool {
    let head = recv
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(recv, |end| &recv[..end]);
    head.split(|&b| b == b'\n').any(|line| {
        line.len() >= 17 && line[..17].eq_ignore_ascii_case(b"content-encoding:")
    })
}
