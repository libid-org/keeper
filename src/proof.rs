//! Obtaining a [`NotarizedJwks`] — the notarized reading of an issuer's JWKS:
//! an MPC-TLS session against a running libid notary's TCP wire port, driven
//! by this crate's own prover-side helpers
//! ([`Issuer::notarize`]). What comes back is the
//! platform-ceremonies section 4.1 bytes and the notary's signature over
//! them — exactly what the roots contract's `rotate` takes — and the JWKS
//! body they reveal.

use std::time::Duration;

use crate::jwks::{
    self,
    Issuer,
    NotarizedJwks,
    Ot,
};
use anyhow::{
    bail,
    Context,
    Result,
};
use tokio::{
    net::TcpStream,
    time::timeout,
};

use crate::config::KeeperConfig;

/// Sessions to try per reading while the reply comes back encoded, which
/// Telegram does for some requests even unasked, a session runs out of time, or
/// the notary sets none up. A reading that fails all of them is left to the
/// next tick.
const ATTEMPTS: usize = 10;

/// How long one session may take, connect included. A reading takes about
/// 10 s in a debug build.
const SESSION_TIMEOUT: Duration = Duration::from_secs(30);

/// Where notarized readings come from.
#[derive(Debug, Clone)]
pub enum ProofSource {
    /// A libid notary's TCP wire port (`host:port`).
    Notary(String),
}

impl ProofSource {
    /// Derive the proof source from config; errors when `notary_url` is unset.
    pub fn from_config(config: &KeeperConfig) -> Result<Self> {
        if let Some(url) = &config.notary_url {
            let addr = url
                .strip_prefix("tcp://")
                .unwrap_or(url)
                .trim_end_matches('/');
            if addr.is_empty() || !addr.contains(':') {
                bail!("notary_url '{url}' is not tcp://host:port");
            }
            return Ok(Self::Notary(addr.to_string()));
        }
        bail!(
            "no proof source is configured — set notary_url (or use --dry-run to \
             only report)"
        );
    }

    /// Obtain one notarized reading of `issuer`'s JWKS, with the body it
    /// reveals, in a new session while the reply comes back encoded, a session
    /// times out or the notary sets none up. After a failed setup the next
    /// session uses the other [`Ot`]: the notary's is not known beforehand, and
    /// during its rollout each connection may reach either.
    pub async fn obtain(&self, issuer: Issuer) -> Result<NotarizedJwks> {
        let Self::Notary(addr) = self;
        let mut ot = Ot::Kos;
        for attempt in 1..=ATTEMPTS {
            tracing::info!(notary = %addr, issuer = %issuer, attempt, ?ot, "starting MPC-TLS JWKS notarization");
            match read_once(addr, issuer, ot, SESSION_TIMEOUT).await? {
                Attempt::Read(reading) => {
                    tracing::info!(
                        issuer = %issuer,
                        ?ot,
                        attested_bytes = reading.session.attested_data.len(),
                        "notary signed the JWKS reading"
                    );
                    return Ok(reading);
                }
                Attempt::Again => {}
                Attempt::NotSetUp => ot = ot.other(),
            }
        }
        bail!(
            "{issuer}'s reading failed {ATTEMPTS} times in a row: encoded, timed out \
             or not set up"
        )
    }
}

/// What one session came to.
#[derive(Debug)]
pub enum Attempt {
    /// The notary signed the reading.
    Read(NotarizedJwks),
    /// The reply came back encoded or the session ran out of time, which
    /// another session may not.
    Again,
    /// The notary did not set the session up, which it may with the other
    /// [`Ot`].
    NotSetUp,
}

/// One session, bounded by `deadline`.
pub async fn read_once(
    addr: &str,
    issuer: Issuer,
    ot: Ot,
    deadline: Duration,
) -> Result<Attempt> {
    let reading = async {
        let socket = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to notary at {addr}"))?;
        anyhow::Ok(issuer.notarize(socket, ot).await)
    };
    let Ok(connected) = timeout(deadline, reading).await else {
        tracing::warn!(issuer = %issuer, ?deadline, "session timed out, reading again");
        return Ok(Attempt::Again);
    };
    match connected? {
        Ok(reading) => Ok(Attempt::Read(reading)),
        Err(jwks::Error::Encoded) => {
            tracing::warn!(issuer = %issuer, "reply was encoded, reading again");
            Ok(Attempt::Again)
        }
        Err(e @ jwks::Error::Setup { .. }) => {
            // Each reading's first session with a SoftSpoken notary ends here.
            tracing::info!(issuer = %issuer, error = %e, "session not set up, trying the other OT");
            Ok(Attempt::NotSetUp)
        }
        Err(e) => Err(e).context("MPC-TLS JWKS notarization failed"),
    }
}
