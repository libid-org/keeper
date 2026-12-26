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
/// Telegram does for some requests even unasked, or a session runs out of
/// time. A reading that fails all of them is left to the next tick.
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
    /// reveals, in a new session while the reply comes back encoded or a
    /// session times out.
    pub async fn obtain(&self, issuer: Issuer) -> Result<NotarizedJwks> {
        let Self::Notary(addr) = self;
        for attempt in 1..=ATTEMPTS {
            tracing::info!(notary = %addr, issuer = %issuer, attempt, "starting MPC-TLS JWKS notarization");
            if let Some(reading) = read_once(addr, issuer, SESSION_TIMEOUT).await? {
                tracing::info!(
                    issuer = %issuer,
                    attested_bytes = reading.session.attested_data.len(),
                    "notary signed the JWKS reading"
                );
                return Ok(reading);
            }
        }
        bail!("{issuer}'s reading failed {ATTEMPTS} times in a row, encoded or timed out")
    }
}

/// One session, bounded by `deadline`. `None` when the reply came back
/// encoded or the session ran out of time, which another session may not.
pub async fn read_once(
    addr: &str,
    issuer: Issuer,
    deadline: Duration,
) -> Result<Option<NotarizedJwks>> {
    let reading = async {
        let socket = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to notary at {addr}"))?;
        anyhow::Ok(issuer.notarize(socket).await)
    };
    let Ok(connected) = timeout(deadline, reading).await else {
        tracing::warn!(issuer = %issuer, ?deadline, "session timed out, reading again");
        return Ok(None);
    };
    match connected? {
        Ok(reading) => Ok(Some(reading)),
        Err(jwks::Error::Encoded) => {
            tracing::warn!(issuer = %issuer, "reply was encoded, reading again");
            Ok(None)
        }
        Err(e) => Err(e).context("MPC-TLS JWKS notarization failed"),
    }
}
