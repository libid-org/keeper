//! Prover-side helpers for obtaining a [`NotarizedSession`] of the JWKS reading
//! from a running notary -- the pieces the keeper consumes.

use std::sync::atomic::{
    AtomicBool,
    Ordering,
};

use libid_transcript::read_msg;
use tokio::io::{
    AsyncRead,
    AsyncWrite,
};

use crate::jwks::{
    self,
    Error,
    Issuer,
    NotarizedJwks,
    NotarizedSession,
    Ot,
    Result,
};

/// What the reading calls itself. The keeper is the process the issuer sees,
/// and this prover is the keeper's; the version is this crate's, because the
/// prover ships in it. Nothing verifies the value -- the contract pins the
/// request line and the `Host` header, not the agent.
const USER_AGENT: &str = concat!("libid-keeper/", env!("CARGO_PKG_VERSION"));

/// One session of `$issuer`'s reading over `$socket`, driven by the crate
/// `$tlsn`: the JWKS body and the recovered socket. The two crates are one
/// source over two builds of tlsn, so their types differ and their items agree.
macro_rules! session {
    ($tlsn:ident, $issuer:expr, $socket:expr, $ot:expr) => {{
        let request = $issuer.request(USER_AGENT)?;
        let set_up = AtomicBool::new(false);
        let mut encoded = false;
        let result = $tlsn::prover_generic(
            $socket,
            request,
            |sent, recv| {
                jwks::layout(sent, recv).ok_or_else(|| {
                    encoded = true;
                    $tlsn::Error::MpcTlsFailed {
                        detail: "the reply carries a Content-Encoding".into(),
                    }
                })
            },
            // Setup is the first step a session reports.
            |_| set_up.store(true, Ordering::Relaxed),
        )
        .await;
        match result {
            Ok(result) => (result.response_body, result.recovered_io),
            Err(_) if encoded => return Err(Error::Encoded),
            Err(e) if !set_up.into_inner() => {
                return Err(Error::Setup {
                    ot: $ot,
                    detail: e.to_string(),
                })
            }
            Err(e) => return Err(e.into()),
        }
    }};
}

impl Issuer {
    /// Run the MPC-TLS prover for a JWKS reading of this issuer over `socket`
    /// (connected to a notary's TCP wire port) and read back the signed
    /// [`NotarizedSession`], with the JWKS body the session revealed. Fetches
    /// the issuer's JWKS jointly with the notary and reveals the whole
    /// transcript in both directions ([`jwks::layout`]): the contract reads the
    /// key set out of the record, so every byte of it must be there.
    ///
    /// The notary must set sessions up with `ot`; with another one the session
    /// ends with [`Error::Setup`], before the issuer is reached. An encoded
    /// reply ends it unsigned with [`Error::Encoded`].
    pub async fn notarize<T>(self, socket: T, ot: Ot) -> Result<NotarizedJwks>
    where
        T: AsyncWrite + AsyncRead + Send + Unpin + 'static,
    {
        let (body, mut io) = match ot {
            Ot::Kos => session!(libid_tlsn, self, socket, ot),
            Ot::SoftSpoken => session!(libid_tlsn_softspoken, self, socket, ot),
        };
        let session: NotarizedSession = read_msg(&mut io).await?;
        Ok(NotarizedJwks { session, body })
    }
}
