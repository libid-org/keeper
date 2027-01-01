//! The whole loop for real: running notaries, the contract stack
//! `libid-deploy` lays down on anvil, each issuer's live JWKS, and one
//! genuine MPC-TLS rotation per issuer and notary.
//!
//! The only test that drives a rotation: the keeper's prover runs a real
//! session against each issuer whose roots contract the network file names,
//! through a notary it does not share a crate with, reads the signed record
//! back off the wire, and the roots contract accepts it. It is `#[ignore]`d
//! because it needs two things a plain `cargo test` does not have -- the
//! stack in `compose.yaml` and network to the issuers -- so CI runs it in a
//! job of its own.
//!
//! # Running it
//!
//! ```sh
//! docker compose up -d --wait --build
//! cargo test --test e2e_real -- --ignored --nocapture
//! docker compose down                                # a fresh chain per run
//! ```
//!
//! # The stack under test
//!
//! `e2e/local-dev.toml` is chain-configurations' published network file,
//! byte for byte (the compose build proves it). The keeper reads it the way a
//! deployment's `keeper.toml` does, through `network_file` with the endpoint
//! in the entry's `rpc_url`: the network and the `GoogleJwtRoots` address are
//! whatever the keeper's own parser resolves from the file, and everything
//! this test drives comes from that resolution. Nothing here extracts an
//! address by other means. The file names the chain by its compose service
//! name, which resolves only inside the stack's network, so the entry names
//! the port compose publishes on the host.
//!
//! * `KEEPER_E2E_NETWORK_FILE=<path>` -- drive another network file. Its
//!   stack must be fresh (the test asserts a FIRST rotation), its Notary
//!   Service must trust the key the notary signs with, and Anvil's dev key
//!   #0 must be funded on its chain, since that key pays gas and the fee.
//! * `KEEPER_E2E_RPC_URL=<url>` -- that chain's endpoint. Defaults to
//!   `http://127.0.0.1:8545`, where compose publishes the stack's anvil.
//! * `KEEPER_E2E_NOTARY=host:port` -- another notary, alone. Defaults to
//!   `127.0.0.1:7047` and `127.0.0.1:7048`, where compose publishes the
//!   stack's: one sets sessions up with KOS, one with SoftSpoken.
//! * `KEEPER_E2E_NOTARY_ADDRESS=0x…` -- the trusted notary address, when the
//!   notary signs with a key other than Anvil's dev key #1.
//! * `KEEPER_E2E_CAPTURE=<path>` -- also write the record the keeper
//!   obtained -- attested data, signature, the address the signature
//!   recovers to and the notary's `createdAt` -- as JSON, which is how a
//!   contract test gets a fixture the first issuer actually served.

use std::path::{
    Path,
    PathBuf,
};

use alloy::{
    primitives::{
        Address,
        Bytes,
        U256,
    },
    providers::{
        Provider,
        ProviderBuilder,
    },
};
use keeper::{
    config::KeeperConfig,
    decision::LiveKeys,
    jwks::Issuer,
    proof::ProofSource,
};
// `JwtRootsBase`'s ABI, which `TelegramJwtRoots` shares.
use libid_contracts::bindings::ceremony::{
    GoogleJwtRoots,
    NotaryService,
};
use libid_crypto::{
    hex_to_signing_key,
    recover_eth_claim,
    EthPublicKey,
};
use libid_signer::SignerSource;
use serde::{
    Deserialize,
    Serialize,
};

/// Anvil's dev key #0 -- pays gas and the Notary Fee.
const GAS_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// Anvil's dev key #1 -- the key the notary under test is expected to sign
/// with, so the deployed `NotaryService` trusts it.
const NOTARY_KEY: &str =
    "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
/// Where compose publishes the stack's anvil.
const DEFAULT_RPC_URL: &str = "http://127.0.0.1:8545";
/// Where compose publishes the stack's notaries: KOS, then SoftSpoken.
const DEFAULT_NOTARIES: [&str; 2] = ["127.0.0.1:7047", "127.0.0.1:7048"];

fn write_keeper_toml(dir: &Path, contents: &str) -> PathBuf {
    let path = dir.join("keeper.toml");
    std::fs::write(&path, contents).unwrap();
    path
}

/// The network file this run drives: `KEEPER_E2E_NETWORK_FILE`, or the
/// published local-dev file the compose stack is deployed from.
fn network_file_under_test() -> PathBuf {
    std::env::var_os("KEEPER_E2E_NETWORK_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("e2e/local-dev.toml")
        })
}

/// The chain's endpoint, from `KEEPER_E2E_RPC_URL`, else the stack's anvil.
fn rpc_url_under_test() -> String {
    std::env::var("KEEPER_E2E_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string())
}

/// The notaries this run talks to: `KEEPER_E2E_NOTARY`, else the stack's.
fn notaries_under_test() -> Vec<String> {
    std::env::var("KEEPER_E2E_NOTARY").map_or_else(
        |_| DEFAULT_NOTARIES.map(String::from).to_vec(),
        |notary| vec![notary],
    )
}

/// The address the deployed `NotaryService` trusts: Anvil #1 by default, or
/// `KEEPER_E2E_NOTARY_ADDRESS` when the notary signs with another key.
fn trusted_notary_address() -> Address {
    env_address("KEEPER_E2E_NOTARY_ADDRESS").unwrap_or_else(|| {
        Address::from(
            hex_to_signing_key(NOTARY_KEY)
                .unwrap()
                .verifying_key()
                .eth_address(),
        )
    })
}

/// The `0x…` address in `var`, when it is set. A malformed one is a usage
/// error, not a reason to fall back to a default nobody asked for.
fn env_address(var: &str) -> Option<Address> {
    std::env::var(var)
        .ok()
        .map(|hex| hex.parse().unwrap_or_else(|e| panic!("{var}: {e}")))
}

/// What the network file declares and the keeper does not read: the Notary
/// Service the roots contract must verify through, and the fee land in.
/// Read here only to hold the deployed stack to its own declaration.
#[derive(Deserialize)]
struct DeclaredStack {
    contracts: DeclaredContracts,
}

#[derive(Deserialize)]
struct DeclaredContracts {
    notary_service: Address,
}

/// The record `KEEPER_E2E_CAPTURE` names a file for: what a contract test
/// needs to verify it, and when and from where it was read.
#[derive(Serialize)]
struct CapturedRecord {
    attested_data: Bytes,
    /// Unix seconds.
    captured_at: u64,
    /// The notary's stamp, in unix seconds.
    created_at: u64,
    endpoint: String,
    notary: Address,
    notary_signature: Bytes,
}

/// The notary's `createdAt`: bytes 32..40 of the platform-ceremonies
/// section 4.1 record, big-endian, right after the 32-byte authority id.
fn created_at(attested_data: &[u8]) -> u64 {
    u64::from_be_bytes(attested_data[32..40].try_into().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the compose stack (docker compose up -d --wait) and network to Google"]
async fn keeper_rotates_the_roots_through_each_real_notary() {
    let chain =
        ProviderBuilder::new().connect_http(rpc_url_under_test().parse().unwrap());
    for notary in notaries_under_test() {
        // Each notary's rotations are the chain's first.
        let fresh: U256 = chain.raw_request("evm_snapshot".into(), ()).await.unwrap();
        rotate_through(&notary).await;
        let reverted: bool = chain
            .raw_request("evm_revert".into(), (fresh,))
            .await
            .unwrap();
        assert!(
            reverted,
            "the chain goes back to before {notary}'s rotations"
        );
    }
}

/// One keeper's rotations through the notary at `notary_addr`, on a chain that
/// saw none.
async fn rotate_through(notary_addr: &str) {
    let trusted = trusted_notary_address();
    let network_file = network_file_under_test();
    let rpc_url = rpc_url_under_test();

    // The keeper's view of the stack: the network file, by reference, and
    // the endpoint beside it, the way a deployment's keeper.toml names a
    // network. The keeper's cheap poll reads Google's live endpoint, and its
    // proof source is the notary over the wire. The resolved network -- its
    // chain and its roots contract -- is what the rest of this test drives,
    // so the parser is under test, not bypassed.
    let dir = tempfile::tempdir().unwrap();
    let path = write_keeper_toml(
        dir.path(),
        &format!(
            "signer = \"{GAS_KEY}\"\n\
             notary_url = \"tcp://{notary_addr}\"\n\
             [[networks]]\n\
             network_file = \"{}\"\n\
             rpc_url = \"{rpc_url}\"\n\
             max_fee_per_gas = \"100000000000\"\n",
            network_file.display()
        ),
    );
    let keeper = KeeperConfig::load(&path).unwrap();
    let [network] = keeper.networks.as_slice() else {
        panic!(
            "one network file resolves to one network, got {:?}",
            keeper.networks
        );
    };
    // Every issuer whose roots the file names; each gets its first rotation.
    let issuers: Vec<(Issuer, Address)> = Issuer::ALL
        .into_iter()
        .filter_map(|issuer| network.roots(issuer).map(|roots| (issuer, roots)))
        .collect();
    assert!(
        !issuers.is_empty(),
        "the network file names no roots contract"
    );
    let declared: DeclaredStack =
        toml::from_str(&std::fs::read_to_string(&network_file).unwrap()).unwrap();
    let notary_service = declared.contracts.notary_service;

    let (wallet, _) = SignerSource::from_spec(GAS_KEY)
        .unwrap()
        .build_wallet(None)
        .await
        .unwrap();
    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_client(network.client().unwrap());

    // The keys the chain must end up trusting: each issuer's live set, read
    // the same way the keeper's poll reads it. (An issuer rotating between
    // this fetch and the notarized session would fail the per-key assertions
    // below; that window is seconds wide.)
    let mut live = Vec::new();
    for &(issuer, _) in &issuers {
        let body = reqwest::get(issuer.url())
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let keys = LiveKeys::try_from(&body[..]).unwrap().keys;
        assert!(!keys.is_empty(), "{} publishes at least one key", issuer);
        live.push(keys);
    }

    // Optionally capture a record first: one extra MPC-TLS session, and the
    // signature is checked to recover to the trusted notary before writing.
    if let Ok(out) = std::env::var("KEEPER_E2E_CAPTURE") {
        let (issuer, _) = issuers[0];
        let session = ProofSource::from_config(&keeper.config)
            .unwrap()
            .obtain(issuer)
            .await
            .expect("real notarized session")
            .session;
        let created_at = created_at(&session.attested_data);
        let digest = libid_crypto::keccak256(&session.attested_data);
        let recovered = Address::from(
            recover_eth_claim(&session.notary_signature, &digest)
                .unwrap()
                .eth_address(),
        );
        assert_eq!(
            recovered, trusted,
            "the captured record must be the notary's"
        );
        let record = CapturedRecord {
            attested_data: session.attested_data.into(),
            captured_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            created_at,
            endpoint: issuer.url(),
            notary: recovered,
            notary_signature: session.notary_signature.into(),
        };
        std::fs::write(&out, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    }

    let mut fee = U256::ZERO;
    for &(issuer, jwt_roots) in &issuers {
        let roots = GoogleJwtRoots::new(jwt_roots, &provider);
        // The two ways a deployed stack can be wrong for this keeper: the fee
        // would land in a service the roots contract does not verify through,
        // or the notary's signature would recover to a key the service does
        // not trust.
        assert_eq!(
            roots.notaryService().call().await.unwrap(),
            notary_service,
            "{}'s roots contract verifies through a Notary Service other than \
             the one the network file declares",
            issuer
        );
        // What the rotations cost, as the chain states it.
        fee += roots.quoteRotation().call().await.unwrap();
    }
    assert!(
        NotaryService::new(notary_service, &provider)
            .isTrustedNotary(trusted)
            .call()
            .await
            .unwrap(),
        "the Notary Service does not trust {trusted}, the address the \
         notary's signature recovers to"
    );
    let service_balance_before = provider.get_balance(notary_service).await.unwrap();

    // ── dry run: rotation needed, nothing submitted, no session ─────────────
    let outcome = keeper.tick(true).await;
    assert_eq!(outcome.contracts_read, issuers.len());
    assert_eq!(outcome.rotations_needed, issuers.len());
    assert_eq!(outcome.rotations_submitted, 0);
    assert_eq!(outcome.errors, 0);

    // ── the real tick: one MPC-TLS session per issuer through the notary, one
    // rotation and one fee each ──────────────────────────────────────────────
    let outcome = keeper.tick(false).await;
    assert_eq!(outcome.errors, 0, "the real session or the rotation failed");
    assert_eq!(outcome.rotations_submitted, issuers.len());
    assert!(outcome.is_success());
    for (&(issuer, jwt_roots), keys) in issuers.iter().zip(&live) {
        let roots = GoogleJwtRoots::new(jwt_roots, &provider);
        for key in keys {
            let expiry = roots
                .trustedHashExpiresAt(key.modulus_hash)
                .call()
                .await
                .unwrap();
            assert!(
                expiry > U256::ZERO,
                "{} modulus of {} not trusted",
                issuer,
                key.kid
            );
        }
        let generations = roots.currentKeys().call().await.unwrap();
        assert_eq!(generations.current.moduli.len(), keys.len());
        assert!(generations.previous.moduli.is_empty());
        assert!(!roots.needsRotation().call().await.unwrap());
    }
    let service_balance_after = provider.get_balance(notary_service).await.unwrap();
    assert_eq!(service_balance_after - service_balance_before, fee);

    // ── steady state: nothing to do, nothing paid ───────────────────────────
    let outcome = keeper.tick(false).await;
    assert_eq!(outcome.rotations_needed, 0);
    assert_eq!(outcome.rotations_submitted, 0);
    assert_eq!(outcome.errors, 0);
    assert_eq!(
        provider.get_balance(notary_service).await.unwrap(),
        service_balance_after
    );
}
