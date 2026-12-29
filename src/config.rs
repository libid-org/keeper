//! `keeper.toml`: schema, parsing, and network resolution.
//!
//! A network is configured either INLINE (`name` + `rpc_url` + contract
//! addresses) or BY REFERENCE to a chain-configurations network file
//! (`network_file = "networks/eden-testnet.toml"`). That repo is the source of
//! truth for deployed contract addresses; the keeper reads only the fields it
//! needs and ignores the rest, so additions over there do not break a keeper.
//! Renames do, so the keeper accepts both spellings of Google's roots:
//! `[contracts].google_jwt_roots` (0.10 and later) and
//! `[identity].identity_jwks_roots` (before it). Telegram's are
//! `[contracts].telegram_jwt_roots`.
//!
//! A real network's file names no endpoint: where its node listens is a
//! secret of the environment that reaches it, so the entry sets `rpc_url`
//! beside `network_file`. A file that names one (local-dev, its compose
//! service) is the default, and the entry's `rpc_url` wins over it.

use std::{
    collections::HashSet,
    fmt,
    path::{
        Path,
        PathBuf,
    },
    time::Duration,
};

use alloy::{
    network::EthereumWallet,
    primitives::{
        Address,
        U256,
    },
    providers::{
        Provider,
        ProviderBuilder,
    },
    rpc::client::RpcClient,
};
use anyhow::{
    bail,
    Context,
    Result,
};
use libid_signer::{
    SignerError,
    SignerSource,
};
use serde::Deserialize;
use tokio::sync::OnceCell;
use toml::de;

use crate::{
    fee::{
        CappedSigner,
        FeeCap,
    },
    jwks::Issuer,
    rpc::RpcUrl,
    run::Keeper,
};

/// Default RPC timeout: a node answers a read in well under a second, so a
/// call still unanswered after half a minute is stuck.
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Default poll interval: once an hour. Google rotates roughly weekly and
/// a reading is trusted for 30 days, so an hour is comfortably tight.
const DEFAULT_POLL_INTERVAL_SECS: u64 = 60 * 60;

/// Default renewal threshold: rotate when a trusted key expires within seven
/// days. Matches the rotation listener this keeper replaces.
const DEFAULT_RENEWAL_THRESHOLD_SECS: u64 = 7 * 24 * 60 * 60;

/// How old the chain's reading must be before a key the issuer dropped calls
/// for a rotation. An issuer's backends can disagree on the set for a while;
/// the hold caps the drops a disagreement can buy at one per this many seconds.
pub const DROP_HOLD: Duration = Duration::from_secs(6 * 60 * 60);

/// How long a roots contract (`JwtRootsBase`) trusts a key only its previous
/// generation lists, from the rotation that moved it there: the contract's
/// `PREVIOUS_GRACE`.
pub const PREVIOUS_GRACE: Duration = Duration::from_secs(2 * 60 * 60);

/// How old the generation before the chain's reading must be before the
/// keeper pays for another rotation, so a disagreement between an issuer's
/// backends buys at most two readings per hold. 7 h is `DROP_HOLD` plus
/// the contract's 1 h `FRESHNESS_WINDOW`, the most a reading can land after
/// it was made.
pub const ROTATION_CAP: Duration = Duration::from_secs(7 * 60 * 60);

/// The parsed `keeper.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeeperConfig {
    /// TCP address of the libid notary's wire port, `tcp://host:port`
    /// (`host:port` is accepted too). Required to SUBMIT rotations; `status`
    /// and `--dry-run` work without it.
    #[serde(default)]
    pub notary_url: Option<String>,
    /// Seconds between ticks in `run` mode.
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    /// Rotate when a trusted key's on-chain expiry is within this many
    /// seconds.
    #[serde(default = "default_renewal_threshold")]
    pub renewal_threshold_secs: u64,
    /// How long one JSON-RPC call, and the connect under it, may go
    /// unanswered before it fails (`"30s"`, `"2m"`).
    #[serde(default = "default_rpc_timeout", with = "humantime_serde")]
    pub rpc_timeout: Duration,
    /// Default gas signer spec for every network: a 64-char hex private key
    /// (with or without `0x`) or an AWS KMS id/alias/ARN. Classified by
    /// shape via `libid_signer::SignerSource::from_spec`.
    /// The key is read once: a KMS alias moved to another key counts from the
    /// next start, and until then every rotation fails to sign.
    #[serde(default)]
    pub signer: Option<String>,
    /// The networks to keep fresh.
    #[serde(default)]
    pub networks: Vec<NetworkEntry>,
}

fn default_poll_interval() -> u64 {
    DEFAULT_POLL_INTERVAL_SECS
}

fn default_renewal_threshold() -> u64 {
    DEFAULT_RENEWAL_THRESHOLD_SECS
}

fn default_rpc_timeout() -> Duration {
    DEFAULT_RPC_TIMEOUT
}

/// One `[[networks]]` entry, before resolution. Either inline or by
/// reference — the two shapes share optional fields, so resolution (not
/// serde) enforces the split and produces readable errors.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEntry {
    /// Inline: network name (used in logs and the status table).
    #[serde(default)]
    pub name: Option<String>,
    /// JSON-RPC endpoint. Inline: required. By reference: required where the
    /// file names none, and the one used where the file names its own.
    #[serde(default)]
    pub rpc_url: Option<String>,
    /// Inline: address of the `GoogleJwtRoots` proxy.
    #[serde(default)]
    pub google_jwt_roots: Option<String>,
    /// Inline: address of the `TelegramJwtRoots` proxy.
    #[serde(default)]
    pub telegram_jwt_roots: Option<String>,
    /// By reference: path to a chain-configurations network file, relative
    /// to the keeper.toml that names it. Mutually exclusive with `name` and
    /// the roots addresses — the file is the source of truth for them.
    #[serde(default)]
    pub network_file: Option<PathBuf>,
    /// Per-network gas signer spec, overriding the global `signer`, and
    /// read once as that one is: a moved KMS alias counts from the next start.
    #[serde(default)]
    pub signer: Option<String>,
    /// The signer's balance, in wei, under which a tick fails once its work
    /// is done (`"28600000000000000"`). A string: TOML integers stop at
    /// 2^63, under some native tokens' floors.
    #[serde(default)]
    pub balance_floor: Option<U256>,
    /// The most wei per gas a send on this network may pay
    /// (`"20000000000"`), held against the fee the node's quote fills in.
    /// Required to submit rotations; `status` and `--dry-run` work without it.
    #[serde(default)]
    pub max_fee_per_gas: Option<U256>,
}

/// A network after resolution: its roots contracts known, their addresses
/// parsed.
///
/// One roots contract per issuer: `GoogleJwtRoots` and `TelegramJwtRoots`,
/// the signing keys the `google/v1` and `telegram/v1` Platform Verifiers
/// trust, each verifying a rotation through the Notary Service. A network
/// has at least one.
#[derive(Debug, Clone)]
pub struct ResolvedNetwork {
    /// Network name.
    pub name: String,
    /// JSON-RPC endpoint.
    pub rpc_url: RpcUrl,
    /// How long one call to `rpc_url` may go unanswered.
    pub rpc_timeout: Duration,
    /// The gas signer (per-network override, else the global default).
    pub signer: Option<GasSigner>,
    /// The `GoogleJwtRoots` proxy on this network.
    pub google_jwt_roots: Option<Address>,
    /// The `TelegramJwtRoots` proxy on this network.
    pub telegram_jwt_roots: Option<Address>,
    /// The signer's balance, in wei, under which a tick fails.
    pub balance_floor: Option<U256>,
    /// The most wei per gas a send on this network may pay.
    pub max_fee_per_gas: Option<U256>,
}

/// The gas signer of one network: its spec, and its wallet once that is built.
#[derive(Clone)]
pub struct GasSigner {
    spec: String,
    /// The wallet and its address. For a KMS key a build asks AWS for the public key.
    payer: OnceCell<(EthereumWallet, Address)>,
}

impl fmt::Debug for GasSigner {
    // The spec may be a private key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("GasSigner").field(&self.source()).finish()
    }
}

impl From<String> for GasSigner {
    fn from(spec: String) -> Self {
        Self {
            spec,
            payer: OnceCell::new(),
        }
    }
}

impl GasSigner {
    /// What the spec names, by its shape alone.
    pub fn source(&self) -> Result<SignerSource, SignerError> {
        SignerSource::from_spec(&self.spec)
    }

    /// Its wallet and address, built by the first call that succeeds.
    async fn payer(&self) -> Result<&(EthereumWallet, Address)> {
        let build = async || {
            let source = self
                .source()
                .map_err(|e| anyhow::anyhow!("gas signer spec: {e}"))?;
            source
                .build_wallet(None)
                .await
                .map_err(|e| anyhow::anyhow!("gas signer build: {e}"))
        };
        self.payer.get_or_try_init(build).await
    }
}

/// A TOML document that does not parse, placed by line and column without the
/// source line toml's own display quotes: a keeper.toml holds endpoint URLs
/// and may hold a private key.
#[derive(Debug, thiserror::Error)]
enum TomlError {
    /// An error toml placed in the document.
    #[error("line {line}, column {column}: {message}")]
    At {
        line: usize,
        column: usize,
        message: String,
    },
    /// An error toml did not place.
    #[error("{0}")]
    Unplaced(String),
}

impl TomlError {
    /// The error `toml` reported on `text`, without the source line it quotes.
    fn of(text: &str, error: &de::Error) -> Self {
        let message = error.message().to_owned();
        let Some(span) = error.span() else {
            return Self::Unplaced(message);
        };
        let before = text.get(..span.start).unwrap_or(text);
        Self::At {
            line: before.matches('\n').count() + 1,
            column: before
                .rsplit('\n')
                .next()
                .unwrap_or_default()
                .chars()
                .count()
                + 1,
            message,
        }
    }
}

impl KeeperConfig {
    /// Load and validate a keeper.toml. `path`'s parent directory anchors
    /// relative `network_file` references.
    pub fn load(path: &Path) -> Result<Keeper> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let config: Self = toml::from_str(&text)
            .map_err(|error| TomlError::of(&text, &error))
            .with_context(|| format!("parsing {}", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        let networks = config.resolve_networks(base)?;
        Ok(Keeper { config, networks })
    }

    /// Resolve every `[[networks]]` entry against `base` (the directory the
    /// keeper.toml lives in).
    pub fn resolve_networks(&self, base: &Path) -> Result<Vec<ResolvedNetwork>> {
        if self.networks.is_empty() {
            bail!("no [[networks]] configured");
        }
        let mut out = Vec::with_capacity(self.networks.len());
        let mut seen = HashSet::new();
        for entry in &self.networks {
            let resolved =
                entry.resolve(base, self.signer.as_deref(), self.rpc_timeout)?;
            if !seen.insert(resolved.name.clone()) {
                bail!("duplicate network name '{}'", resolved.name);
            }
            for issuer in Issuer::ALL {
                if resolved.roots(issuer).is_none() {
                    tracing::warn!(
                        network = %resolved.name,
                        issuer = %issuer,
                        "the network names no roots contract for this issuer; its keys are not kept there"
                    );
                }
            }
            out.push(resolved);
        }
        Ok(out)
    }
}

impl NetworkEntry {
    fn resolve(
        &self,
        base: &Path,
        global_signer: Option<&str>,
        rpc_timeout: Duration,
    ) -> Result<ResolvedNetwork> {
        let signer = self
            .signer
            .clone()
            .or_else(|| global_signer.map(str::to_string));
        let resolved = match &self.network_file {
            Some(file) => {
                if self.name.is_some()
                    || self.google_jwt_roots.is_some()
                    || self.telegram_jwt_roots.is_some()
                {
                    bail!(
                        "network entry referencing '{}' also sets `name` or a roots \
                         address — the chain-configurations file is the source of \
                         truth for them; only `rpc_url`, `signer`, \
                         `balance_floor` and `max_fee_per_gas` may accompany \
                         `network_file`",
                        file.display()
                    );
                }
                let path = if file.is_absolute() {
                    file.clone()
                } else {
                    base.join(file)
                };
                let parsed = NetworkFile::load(&path)?;
                let rpc_url = self
                    .rpc_url
                    .as_deref()
                    .or_else(|| parsed.network.rpc_url())
                    .with_context(|| {
                        format!(
                            "network '{}' has no endpoint: {} names no `rpc_url`, as a \
                             real network's file does not, and its entry sets none — \
                             set `rpc_url` beside `network_file`",
                            parsed.network.name,
                            path.display()
                        )
                    })?
                    .to_string();
                (
                    parsed.network.name,
                    rpc_url,
                    parsed.google_jwt_roots,
                    parsed.telegram_jwt_roots,
                )
            }
            None => {
                let name = self
                    .name
                    .clone()
                    .context("inline network entry is missing `name`")?;
                let rpc_url = self.rpc_url.clone().with_context(|| {
                    format!("inline network '{name}' is missing `rpc_url`")
                })?;
                let google = parse_roots(
                    self.google_jwt_roots.as_deref(),
                    "google_jwt_roots",
                    &name,
                )?;
                let telegram = parse_roots(
                    self.telegram_jwt_roots.as_deref(),
                    "telegram_jwt_roots",
                    &name,
                )?;
                (name, rpc_url, google, telegram)
            }
        };
        let (name, rpc_url, google_jwt_roots, telegram_jwt_roots) = resolved;
        let rpc_url: RpcUrl = rpc_url
            .parse()
            .with_context(|| format!("network '{name}': invalid rpc_url"))?;
        if google_jwt_roots.is_none() && telegram_jwt_roots.is_none() {
            bail!(
                "network '{name}' names no JWKS contract (set google_jwt_roots or \
                 telegram_jwt_roots, or reference a network file with one deployed)"
            );
        }
        if self.balance_floor.is_some() && signer.is_none() {
            bail!("network '{name}' sets `balance_floor` but no gas signer whose balance it bounds");
        }
        Ok(ResolvedNetwork {
            name,
            rpc_url,
            rpc_timeout,
            signer: signer.map(GasSigner::from),
            google_jwt_roots,
            telegram_jwt_roots,
            balance_floor: self.balance_floor,
            max_fee_per_gas: self.max_fee_per_gas,
        })
    }
}

impl ResolvedNetwork {
    /// `issuer`'s roots contract on this network, if one is deployed.
    pub fn roots(&self, issuer: Issuer) -> Option<Address> {
        match issuer {
            Issuer::Google => self.google_jwt_roots,
            Issuer::Telegram => self.telegram_jwt_roots,
        }
    }

    /// The cap on what this network's sends pay per gas.
    pub fn fee_cap(&self) -> Result<FeeCap> {
        let wei = self.max_fee_per_gas.with_context(|| {
            format!(
                "network '{}' has no `max_fee_per_gas` — set the most wei per gas its \
                 rotations may pay (or use --dry-run to only report)",
                self.name
            )
        })?;
        Ok(FeeCap {
            network: self.name.clone(),
            wei,
        })
    }

    /// A provider that sends through `client`, signing with `wallet` only what
    /// this network's [`FeeCap`] allows.
    pub fn sender(
        &self,
        wallet: EthereumWallet,
        client: RpcClient,
    ) -> Result<impl Provider + use<>> {
        Ok(ProviderBuilder::new()
            .filler(CappedSigner::new(wallet, self.fee_cap()?))
            .connect_client(client))
    }

    /// A client for this network's endpoint, bounded by its `rpc_timeout`.
    pub fn client(&self) -> reqwest::Result<RpcClient> {
        self.rpc_url.client(self.rpc_timeout)
    }

    /// The gas signer's wallet and address: it pays the gas and the Notary
    /// Fee of every rotation on this network. Built once, and again only after
    /// a failure.
    pub async fn payer(&self) -> Result<&(EthereumWallet, Address)> {
        let signer = self.signer.as_ref().with_context(|| {
            format!("network '{}' has no gas signer configured", self.name)
        })?;
        signer.payer().await
    }
}

/// Parse a roots address, which may be absent or empty ("" means "not
/// deployed" in the chain-configurations convention).
fn parse_roots(
    value: Option<&str>,
    field: &str,
    network: &str,
) -> Result<Option<Address>> {
    let Some(raw) = value else { return Ok(None) };
    if raw.is_empty() {
        return Ok(None);
    }
    let address = raw.parse().with_context(|| {
        format!("network '{network}': invalid {field} address '{raw}'")
    })?;
    Ok(Some(address))
}

// ── chain-configurations network files ──────────────────────────────────────
// A LENIENT mirror of libid-org/chain-configurations' network-file schema (see
// bin/libid-deploy/src/config.rs there): only the fields the keeper consumes
// are declared and unknown fields are ignored. That repo remains the source of
// truth for what is deployed where.
//
// Leniency does not extend to renames, and there has been one: the address
// moved from `[identity].identity_jwks_roots` to `[contracts].google_jwt_roots`
// in chain-configurations 0.10, which also dropped `[identity]` entirely. Both
// spellings are read, newest first, so one keeper serves files from either era.

/// The subset of a chain-configurations network file the keeper reads.
#[derive(Debug, Clone, Deserialize)]
struct NetworkFile {
    network: NetworkFileNetwork,
    /// `[contracts]` — chain-configurations 0.10 and later.
    #[serde(default)]
    contracts: Option<NetworkFileContracts>,
    /// `[identity]` — pre-0.10 files only.
    #[serde(default)]
    identity: Option<NetworkFileIdentity>,
}

/// `[network]`.
#[derive(Debug, Clone, Deserialize)]
struct NetworkFileNetwork {
    name: String,
    /// Present only where the endpoint is no secret: local-dev names its
    /// compose service.
    #[serde(default)]
    rpc_url: Option<String>,
}

impl NetworkFileNetwork {
    /// The endpoint the file names, if it names one: an absent or empty
    /// `rpc_url` is none, as libid-deploy reads it.
    fn rpc_url(&self) -> Option<&str> {
        self.rpc_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
    }
}

/// `[contracts]` — absent section = nothing deployed on that network yet.
#[derive(Debug, Clone, Deserialize)]
struct NetworkFileContracts {
    #[serde(default)]
    google_jwt_roots: Option<String>,
    #[serde(default)]
    telegram_jwt_roots: Option<String>,
}

/// `[identity]`, pre-0.10 only — absent section = identity stack not wanted.
#[derive(Debug, Clone, Deserialize)]
struct NetworkFileIdentity {
    #[serde(default)]
    identity_jwks_roots: Option<String>,
}

/// A network file plus the addresses extracted from it (`None` where the
/// file records no deployed contract).
struct ParsedNetworkFile {
    network: NetworkFileNetwork,
    google_jwt_roots: Option<Address>,
    telegram_jwt_roots: Option<Address>,
}

impl NetworkFile {
    fn load(path: &Path) -> Result<ParsedNetworkFile> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading network file {}", path.display()))?;
        let parsed: Self = toml::from_str(&text)
            .map_err(|error| TomlError::of(&text, &error))
            .with_context(|| format!("parsing network file {}", path.display()))?;
        // 0.10+ first, then the pre-0.10 spelling.
        let raw = parsed
            .contracts
            .as_ref()
            .and_then(|c| c.google_jwt_roots.as_deref())
            .or_else(|| {
                parsed
                    .identity
                    .as_ref()
                    .and_then(|i| i.identity_jwks_roots.as_deref())
            });
        let name = &parsed.network.name;
        let google_jwt_roots = parse_roots(raw, "google_jwt_roots", name)?;
        let telegram_jwt_roots = parse_roots(
            parsed
                .contracts
                .as_ref()
                .and_then(|c| c.telegram_jwt_roots.as_deref()),
            "telegram_jwt_roots",
            name,
        )?;
        Ok(ParsedNetworkFile {
            network: parsed.network,
            google_jwt_roots,
            telegram_jwt_roots,
        })
    }
}
