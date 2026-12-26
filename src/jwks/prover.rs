//! Prover-side helpers for obtaining a [`NotarizedSession`] of the JWKS reading
//! from a running notary -- the pieces the keeper consumes.

use libid_tlsn::{
    Error as TlsnError,
    ProverResult,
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
    Result,
};

/// What the reading calls itself. The keeper is the process the issuer sees,
/// and this prover is the keeper's; the version is this crate's, because the
/// prover ships in it. Nothing verifies the value -- the contract pins the
/// request line and the `Host` header, not the agent.
const USER_AGENT: &str = concat!("libid-keeper/", env!("CARGO_PKG_VERSION"));

impl Issuer {
    /// Run the MPC-TLS prover for a JWKS reading of this issuer over `socket`
    /// (connected to a notary's TCP wire port). Fetches the issuer's JWKS jointly
    /// with the notary and reveals the whole transcript in both directions
    /// ([`jwks::layout`]): the contract reads the key set out of the record, so
    /// every byte of it must be there.
    ///
    /// An encoded reply ends the session unsigned with [`Error::Encoded`].
    ///
    /// On success the notary has signed the session; read the
    /// [`NotarizedSession`] from the returned `recovered_io` (or use
    /// [`Issuer::notarize`], which does both).
    pub async fn prove<T>(self, socket: T) -> Result<ProverResult<T>>
    where
        T: AsyncWrite + AsyncRead + Send + Unpin + 'static,
    {
        let request = self.request(USER_AGENT)?;
        let mut encoded = false;
        let result = libid_tlsn::prover_generic(
            socket,
            request,
            |sent, recv| {
                jwks::layout(sent, recv).ok_or_else(|| {
                    encoded = true;
                    TlsnError::MpcTlsFailed {
                        detail: "the reply carries a Content-Encoding".into(),
                    }
                })
            },
            // Nobody waits on a JWKS rotation the way a user waits on a claim: the
            // keeper runs it on a timer and reads the result.
            |_| {},
        )
        .await;
        match result {
            Err(_) if encoded => Err(Error::Encoded),
            result => Ok(result?),
        }
    }

    /// Full prover round trip: run the MPC-TLS JWKS session against a notary and
    /// read back the signed [`NotarizedSession`] over the recovered socket, with
    /// the JWKS body the session revealed.
    pub async fn notarize<T>(self, socket: T) -> Result<NotarizedJwks>
    where
        T: AsyncWrite + AsyncRead + Send + Unpin + 'static,
    {
        let result = self.prove(socket).await?;
        let body = result.response_body;
        let mut io = result.recovered_io;
        let session: NotarizedSession = read_msg(&mut io).await?;
        Ok(NotarizedJwks { session, body })
    }
}
