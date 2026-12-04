//! The tick: poll → decide → (maybe) notarize → submit. Plus the read-only
//! status table.

use std::time::Duration;

use alloy::{
    primitives::{
        Address,
        U256,
    },
    providers::{
        Provider,
        ProviderBuilder,
    },
};
use anyhow::{
    bail,
    Context,
    Result,
};
use libid_contracts::bindings::ceremony::GoogleJwtRoots as JwtRoots;
use libid_signer::SignerSource;

use crate::{
    chain::{
        RootsContract,
        RootsReading,
        RotateCalldata,
    },
    config::{
        KeeperConfig,
        ResolvedNetwork,
    },
    decision::{
        KeyVerdict,
        LiveKeys,
    },
    jwks::{
        Issuer,
        NotarizedJwks,
    },
    proof::ProofSource,
};

/// What one tick did.
#[derive(Debug, Default)]
pub struct TickOutcome {
    /// Roots contracts read successfully, across issuers and networks.
    pub contracts_read: usize,
    /// Roots contracts that needed a rotation.
    pub rotations_needed: usize,
    /// Rotations submitted and confirmed.
    pub rotations_submitted: usize,
    /// Errors encountered (an erroring issuer or network never blocks the
    /// others).
    pub errors: usize,
    /// Networks whose gas signer holds less than the network's floor.
    pub under_floor: usize,
}

impl TickOutcome {
    /// True when everything the tick attempted succeeded and every gas
    /// signer holds its network's floor.
    pub fn is_success(&self) -> bool {
        self.errors == 0 && self.under_floor == 0
    }
}

/// How long the plain-HTTPS poll may take, and its connect.
const POLL_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

impl Issuer {
    /// Fetch this issuer's live JWKS over plain HTTPS. The poll and the proof must
    /// read the SAME endpoint, or the verdicts are about one key set and the
    /// submitted claims attest another: both fetch [`Issuer::url`], and a test in
    /// `jwks` holds the two together. reqwest decompresses what Telegram
    /// compresses.
    async fn fetch_keys(self) -> Result<LiveKeys> {
        let client = reqwest::Client::builder()
            .timeout(POLL_TIMEOUT)
            .connect_timeout(POLL_CONNECT_TIMEOUT)
            .build()
            .context("building the JWKS client")?;
        let body = client
            .get(self.url())
            .send()
            .await
            .with_context(|| format!("fetching {self}'s JWKS"))?
            .error_for_status()
            .with_context(|| format!("{self}'s JWKS endpoint answered an error"))?
            .bytes()
            .await
            .with_context(|| format!("reading {self}'s JWKS body"))?;
        LiveKeys::try_from(&body[..]).with_context(|| format!("{self}'s JWKS"))
    }
}

/// One roots contract: an issuer's, on one network.
struct Target<'a> {
    network: &'a ResolvedNetwork,
    issuer: Issuer,
    contract: Address,
}

impl Target<'_> {
    /// Read the contract's verdicts on `live`.
    async fn read(&self, config: &KeeperConfig, live: &LiveKeys) -> Result<RootsReading> {
        let provider = ProviderBuilder::new().connect_client(self.network.client()?);
        JwtRoots::new(self.contract, &provider)
            .read(self.issuer, live, config.renewal_threshold_secs)
            .await
            .with_context(|| format!("reading {}", self.contract))
    }

    /// Submit one rotation with the network's gas signer, which also pays
    /// the Notary Fee.
    async fn submit(&self, calldata: Vec<u8>) -> Result<()> {
        let network = self.network;
        let (wallet, sender) = network.payer().await?;
        let provider = ProviderBuilder::new()
            .wallet(wallet)
            .connect_client(network.client()?);
        tracing::info!(
            network = %network.name,
            contract = %self.contract,
            sender = %sender,
            "submitting rotate()"
        );
        let (tx_hash, gas_used) = JwtRoots::new(self.contract, &provider)
            .submit_rotation(calldata)
            .await?;
        tracing::info!(
            network = %network.name,
            contract = %self.contract,
            tx = %tx_hash,
            gas_used,
            "rotate() confirmed"
        );
        Ok(())
    }
}

/// The roots contracts `issuer` has across `networks`.
fn targets(networks: &[ResolvedNetwork], issuer: Issuer) -> Vec<Target<'_>> {
    networks
        .iter()
        .filter_map(|network| {
            network.roots(issuer).map(|contract| Target {
                network,
                issuer,
                contract,
            })
        })
        .collect()
}

/// What a tick reads and sends: an issuer's live set, each roots contract,
/// one notarized reading per issuer and the rotations.
trait Io {
    /// `issuer`'s live key set, over plain HTTPS.
    async fn poll(&self, issuer: Issuer) -> Result<LiveKeys>;
    /// One roots contract, classified against `live`.
    async fn read(&self, target: &Target<'_>, live: &LiveKeys) -> Result<RootsReading>;
    /// One notarized reading of the endpoint `poll` reads.
    async fn notarize(&self, issuer: Issuer) -> Result<NotarizedJwks>;
    /// One `rotate` on `target`, with the Notary Fee attached.
    async fn submit(&self, target: &Target<'_>, calldata: Vec<u8>) -> Result<()>;
    /// The balance of `network`'s gas signer.
    async fn balance(&self, network: &ResolvedNetwork) -> Result<U256>;

    /// One tick over these sources: every issuer's rotations, then each
    /// network's floor, so a low balance never stops a rotation it can still pay
    /// for.
    async fn tick(&self, networks: &[ResolvedNetwork], dry_run: bool) -> TickOutcome {
        let mut outcome = TickOutcome::default();
        for issuer in Issuer::ALL {
            let targets = targets(networks, issuer);
            if !targets.is_empty() {
                self.rotate(issuer, &targets, dry_run, &mut outcome).await;
            }
        }
        for network in networks {
            let Some(floor) = network.balance_floor else {
                continue;
            };
            match self.balance(network).await {
                Ok(balance) if balance < floor => {
                    tracing::error!(
                        network = %network.name,
                        %balance,
                        %floor,
                        "the gas signer's balance is under its floor"
                    );
                    outcome.under_floor += 1;
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        network = %network.name,
                        error = format_args!("{e:#}"),
                        "balance read failed"
                    );
                    outcome.errors += 1;
                }
            }
        }
        outcome
    }

    /// One issuer's rotations. Decisions come first for ALL its contracts, so a
    /// single notarized reading (obtained at most once per tick) serves every
    /// contract that needs it — the record is valid anywhere the notary is
    /// trusted, by design.
    async fn rotate(
        &self,
        issuer: Issuer,
        targets: &[Target<'_>],
        dry_run: bool,
        outcome: &mut TickOutcome,
    ) {
        let live = match self.poll(issuer).await {
            Ok(live) => live,
            Err(e) => {
                tracing::warn!(
                    issuer = %issuer,
                    error = format_args!("{e:#}"),
                    "issuer skipped: could not fetch its JWKS"
                );
                outcome.errors += 1;
                return;
            }
        };
        tracing::info!(
            issuer = %issuer,
            kids = ?live.keys.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(),
            "polled the live JWKS"
        );

        // ── decide ──────────────────────────────────────────────────────────────
        let mut needy: Vec<&Target> = Vec::new();
        for target in targets {
            let (network, contract) = (&target.network.name, target.contract);
            match self.read(target, &live).await {
                Ok(reading) => {
                    outcome.contracts_read += 1;
                    for modulus in &reading.dropped {
                        match reading.held_until {
                            Some(held_until) => tracing::info!(
                                network = %network,
                                issuer = %issuer,
                                contract = %contract,
                                modulus = %modulus,
                                held_until,
                                "the issuer no longer publishes this current key; its rotation is held"
                            ),
                            None => tracing::info!(
                                network = %network,
                                issuer = %issuer,
                                contract = %contract,
                                modulus = %modulus,
                                "rotation required: the issuer no longer publishes this current key"
                            ),
                        }
                    }
                    if let Some(held_until) = reading.restore_held_until {
                        for kid in &reading.restored {
                            tracing::info!(
                                network = %network,
                                issuer = %issuer,
                                contract = %contract,
                                kid = %kid,
                                held_until,
                                "the issuer publishes this previous key again; its restore is held"
                            );
                        }
                    }
                    if let Some(capped_until) = reading.capped_until {
                        tracing::info!(
                            network = %network,
                            issuer = %issuer,
                            contract = %contract,
                            capped_until,
                            "two readings inside the cap; no rotation until it ends"
                        );
                    }
                    if reading.needs_rotation() {
                        outcome.rotations_needed += 1;
                        for (kid, verdict) in &reading.keys {
                            tracing::info!(
                                network = %network,
                                issuer = %issuer,
                                contract = %contract,
                                kid = %kid,
                                verdict = verdict.label(),
                                "rotation required"
                            );
                        }
                        needy.push(target);
                    } else {
                        tracing::info!(
                            network = %network,
                            issuer = %issuer,
                            contract = %contract,
                            "up-to-date, no rotation needed"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(network = %network, issuer = %issuer, error = format_args!("{e:#}"), "network read failed");
                    outcome.errors += 1;
                }
            }
        }

        if needy.is_empty() {
            return;
        }
        if dry_run {
            tracing::info!(
                issuer = %issuer,
                networks = needy.len(),
                "dry run: rotations needed but not submitted"
            );
            return;
        }

        // ── notarize once ───────────────────────────────────────────────────────
        let reading = match self.notarize(issuer).await {
            Ok(reading) => reading,
            Err(e) => {
                tracing::warn!(
                    issuer = %issuer,
                    error = format_args!("{e:#}"),
                    "notarized JWKS reading failed"
                );
                outcome.errors += 1;
                return;
            }
        };
        // While the issuer's backends disagree, the poll and the session can see
        // two sets. A rotation is paid only with a reading of the set it was
        // decided on: a restore read from the lagging backend would refresh the
        // dropped set and leave the restored key where it was, at a fee per tick.
        match LiveKeys::try_from(&reading.body[..]) {
            Ok(notarized) if notarized.same_moduli(&live) => {}
            Ok(notarized) => {
                tracing::warn!(
                    issuer = %issuer,
                    polled = ?live.keys.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(),
                    notarized = ?notarized.keys.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(),
                    "the notarized reading lists another key set than the poll; submitting nothing this tick"
                );
                return;
            }
            Err(e) => {
                tracing::warn!(
                    issuer = %issuer,
                    error = format_args!("{e:#}"),
                    "the notarized JWKS body does not parse; submitting nothing this tick"
                );
                outcome.errors += 1;
                return;
            }
        }
        let calldata = reading.session.rotate_calldata();

        // ── submit ──────────────────────────────────────────────────────────────
        for target in needy {
            match self.submit(target, calldata.clone()).await {
                Ok(()) => outcome.rotations_submitted += 1,
                Err(e) => {
                    tracing::warn!(
                        network = %target.network.name,
                        contract = %target.contract,
                        error = format_args!("{e:#}"),
                        "rotation submission failed"
                    );
                    outcome.errors += 1;
                }
            }
        }
    }
}

/// Each issuer's endpoint, each network's RPC and the configured notary.
struct Live<'a> {
    config: &'a KeeperConfig,
}

impl Io for Live<'_> {
    async fn poll(&self, issuer: Issuer) -> Result<LiveKeys> {
        issuer.fetch_keys().await
    }

    async fn read(&self, target: &Target<'_>, live: &LiveKeys) -> Result<RootsReading> {
        target.read(self.config, live).await
    }

    async fn notarize(&self, issuer: Issuer) -> Result<NotarizedJwks> {
        ProofSource::from_config(self.config)?.obtain(issuer).await
    }

    async fn submit(&self, target: &Target<'_>, calldata: Vec<u8>) -> Result<()> {
        target.submit(calldata).await
    }

    async fn balance(&self, network: &ResolvedNetwork) -> Result<U256> {
        let (_, payer) = network.payer().await?;
        let provider = ProviderBuilder::new().connect_client(network.client()?);
        provider
            .get_balance(payer)
            .await
            .with_context(|| format!("reading the balance of {payer}"))
    }
}

/// A loaded keeper.toml: its settings and the networks they resolve to.
#[derive(Debug)]
pub struct Keeper {
    /// The settings.
    pub config: KeeperConfig,
    /// Every configured network, resolved.
    pub networks: Vec<ResolvedNetwork>,
}

impl Keeper {
    /// Refuse to start a submitting keeper (`run` / `once` without `--dry-run`)
    /// on a config that can only fail later. A missing proof source or gas
    /// signer surfaces only when a rotation is due, which may be weeks after the
    /// deployment went "healthy" — so a deployment learns about it now, at
    /// startup, with the same message it would otherwise meet in a warning at
    /// 3am. Nothing here touches the network: signer specs are classified by
    /// shape, so a KMS id passes without credentials.
    pub fn check_can_submit(&self) -> Result<()> {
        ProofSource::from_config(&self.config)?;
        for network in &self.networks {
            let spec = network.signer.as_deref().with_context(|| {
                format!(
                    "network '{}' has no gas signer — set `signer` at the top level or \
                     on the network entry (or use --dry-run to only report)",
                    network.name
                )
            })?;
            SignerSource::from_spec(spec).map_err(|e| {
                anyhow::anyhow!("network '{}' gas signer spec: {e}", network.name)
            })?;
        }
        Ok(())
    }

    /// One pass over every issuer and network.
    pub async fn tick(&self, dry_run: bool) -> TickOutcome {
        Live {
            config: &self.config,
        }
        .tick(&self.networks, dry_run)
        .await
    }

    /// The read-only status table: per issuer and network, every live kid with
    /// its on-chain verdict. Returns an error when any read fails; a stale chain
    /// is NOT an error (that is what the keeper is for).
    pub async fn status(&self) -> Result<()> {
        println!(
            "{:<10} {:<16} {:<46} {:<12} verdict",
            "issuer", "network", "kid", "expires-in"
        );
        let mut failures = 0usize;
        for issuer in Issuer::ALL {
            let targets = targets(&self.networks, issuer);
            if targets.is_empty() {
                continue;
            }
            let live = match issuer.fetch_keys().await {
                Ok(live) => live,
                Err(e) => {
                    failures += 1;
                    println!("{:<10} JWKS fetch failed: {e:#}", issuer);
                    continue;
                }
            };
            for target in targets {
                let (network, contract) = (target.network, target.contract);
                match target.read(&self.config, &live).await {
                    Ok(reading) => {
                        for (kid, verdict) in &reading.keys {
                            let left = match verdict {
                                KeyVerdict::Fresh { secs_left }
                                | KeyVerdict::Expiring { secs_left } => {
                                    human_secs(*secs_left)
                                }
                                KeyVerdict::Expired => "expired".into(),
                                KeyVerdict::Untrusted => "-".into(),
                            };
                            println!(
                                "{:<10} {:<16} {:<46} {:<12} {}",
                                issuer,
                                network.name,
                                kid,
                                left,
                                verdict.label()
                            );
                        }
                        for modulus in &reading.dropped {
                            match reading.held_until {
                                Some(held_until) => println!(
                                    "{:<10} {:<16} {modulus} dropped by the issuer, rotation held until {held_until}",
                                    issuer, network.name
                                ),
                                None => println!(
                                    "{:<10} {:<16} {modulus} dropped by the issuer",
                                    issuer, network.name
                                ),
                            }
                        }
                        if let Some(held_until) = reading.restore_held_until {
                            for kid in &reading.restored {
                                println!(
                                    "{:<10} {:<16} {kid} published again, restore held until {held_until}",
                                    issuer, network.name
                                );
                            }
                        }
                        if let Some(capped_until) = reading.capped_until {
                            println!(
                                "{:<10} {:<16} two readings inside the cap, none until {capped_until}",
                                issuer, network.name
                            );
                        }
                        println!(
                            "{:<10} {:<16} {} => {}",
                            issuer,
                            network.name,
                            contract,
                            if reading.needs_rotation() {
                                "NEEDS ROTATION"
                            } else {
                                "up-to-date"
                            }
                        );
                    }
                    Err(e) => {
                        failures += 1;
                        println!(
                            "{:<10} {:<16} read failed: {e:#}",
                            issuer, network.name
                        );
                    }
                }
            }
        }
        if failures > 0 {
            bail!("{failures} read(s) failed");
        }
        Ok(())
    }
}

/// `86400` → `1d0h`, for the status table.
fn human_secs(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    if days > 0 {
        format!("{days}d{hours}h")
    } else {
        let mins = (secs % 3_600) / 60;
        format!("{hours}h{mins}m")
    }
}

#[cfg(test)]
mod floor;
#[cfg(test)]
mod issuers;
#[cfg(test)]
mod rotation_bound;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// The API key in [`network`]'s endpoint, which nothing listens on.
    const KEY: &str = "fake-api-key";

    fn network(signer: Option<&str>) -> ResolvedNetwork {
        ResolvedNetwork {
            name: "n".into(),
            rpc_url: format!("http://127.0.0.1:1/v2/{KEY}").parse().unwrap(),
            rpc_timeout: Duration::from_secs(10),
            signer: signer.map(str::to_string),
            google_jwt_roots: Some(Address::ZERO),
            telegram_jwt_roots: None,
            balance_floor: None,
        }
    }

    fn config(notary_url: Option<&str>) -> KeeperConfig {
        KeeperConfig {
            notary_url: notary_url.map(str::to_string),
            ..toml::from_str("").unwrap()
        }
    }

    #[test]
    fn submitting_needs_a_proof_source() {
        let keeper = Keeper {
            config: config(None),
            networks: vec![network(Some(&"ab".repeat(32)))],
        };
        let err = keeper.check_can_submit().unwrap_err();
        assert!(err.to_string().contains("notary_url"), "{err:#}");
    }

    #[test]
    fn submitting_needs_a_gas_signer_on_every_network() {
        let keeper = Keeper {
            config: config(Some("tcp://127.0.0.1:7047")),
            networks: vec![network(Some(&"ab".repeat(32))), network(None)],
        };
        let err = keeper.check_can_submit().unwrap_err();
        assert!(err.to_string().contains("no gas signer"), "{err:#}");
    }

    #[test]
    fn a_malformed_signer_spec_is_refused_up_front() {
        let keeper = Keeper {
            config: config(Some("tcp://127.0.0.1:7047")),
            networks: vec![network(Some("0xabc"))],
        };
        let err = keeper.check_can_submit().unwrap_err();
        assert!(err.to_string().contains("gas signer spec"), "{err:#}");
    }

    #[test]
    fn a_notary_and_a_signer_per_network_pass() {
        let keeper = Keeper {
            config: config(Some("tcp://127.0.0.1:7047")),
            networks: vec![
                network(Some(&"ab".repeat(32))),
                network(Some("alias/keeper-gas")),
            ],
        };
        keeper.check_can_submit().unwrap();
    }

    #[tokio::test]
    async fn a_failed_read_names_no_endpoint() {
        let network = network(None);
        let target = Target {
            network: &network,
            issuer: Issuer::Google,
            contract: Address::ZERO,
        };
        let live = LiveKeys {
            keys: Vec::new(),
            entries: 0,
        };
        let error = target.read(&config(None), &live).await.unwrap_err();
        let message = format!("{error:#} {error:?}");
        assert!(message.contains("error sending request"), "{message}");
        assert!(!message.contains(KEY), "{message}");
    }

    #[tokio::test]
    async fn a_failed_submission_names_no_endpoint() {
        let network = network(Some(&"ab".repeat(32)));
        let target = Target {
            network: &network,
            issuer: Issuer::Google,
            contract: Address::ZERO,
        };
        let error = target.submit(Vec::new()).await.unwrap_err();
        let message = format!("{error:#} {error:?}");
        assert!(message.contains("quoteRotation() failed"), "{message}");
        assert!(message.contains("error sending request"), "{message}");
        assert!(!message.contains(KEY), "{message}");
    }
}
