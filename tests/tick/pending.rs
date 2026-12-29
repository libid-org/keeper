//! A rotation that is still pending, or lands late, against a node that keeps
//! one transaction for each nonce and answers no receipt: one decision pays one
//! fee.

use std::{
    future::ready,
    sync::{
        Arc,
        Mutex,
    },
    task::{
        Context,
        Poll,
    },
    time::{
        Duration,
        SystemTime,
    },
};

use alloy::{
    consensus::{
        Transaction,
        TxEnvelope,
    },
    eips::{
        BlockId,
        Decodable2718,
    },
    primitives::{
        keccak256,
        Address,
        Bytes,
        U256,
    },
    rpc::{
        client::RpcClient,
        json_rpc::{
            ErrorPayload,
            RequestPacket,
            Response,
            ResponsePacket,
            ResponsePayload,
            SerializedRequest,
        },
        types::{
            Block,
            FeeHistory,
            TransactionRequest,
        },
    },
    sol_types::{
        SolCall,
        SolValue,
    },
    transports::{
        TransportError,
        TransportFut,
    },
};
use anyhow::Result;
use libid_contracts::bindings::ceremony::GoogleJwtRoots::{
    self as JwtRoots,
    currentKeysCall,
    currentKeysReturn,
    trustedHashExpiresAtCall,
    AUTHORITYCall,
    Generation,
    MAX_KEYSCall,
};
use libid_signer::SignerSource;
use serde::{
    de::DeserializeOwned,
    Serialize,
};
use serde_json::value::to_raw_value;
use tower::Service;

use keeper::{
    chain::{
        RootsContract,
        Unconfirmed,
    },
    config::ResolvedNetwork,
    decision::LiveKeys,
    jwks::Issuer,
};

use crate::rotation_bound::body;

/// The block a rotation is decided at, with none of the signer's transactions.
const DECIDED: u64 = 10;
/// The node's base fee at first. It fills as twice the base fee and the tip.
const BASE_FEE: u128 = 1_000_000_000;
/// The most wei per gas a send may pay.
const CAP: u128 = 20 * BASE_FEE;

/// What a node asks per gas.
#[derive(Clone, Copy)]
enum Asks {
    /// This base fee and this tip.
    Tipped { base: u128, tip: u128 },
    /// This gas price: its blocks carry no base fee.
    Legacy(u128),
}

/// What a node holds of one signer.
struct Chain {
    /// What it asks for a transaction now.
    asks: Asks,
    /// Transactions mined after [`DECIDED`].
    mined: u64,
    /// The pending transaction.
    pending: Option<TxEnvelope>,
    /// Blocks the contract's reads and the nonce were asked at.
    asked_at: Vec<BlockId>,
}

/// A JSON-RPC node with one signer's transactions, which never mines by itself.
#[derive(Clone)]
struct Node(Arc<Mutex<Chain>>);

impl Default for Node {
    fn default() -> Self {
        Self::asking(Asks::Tipped {
            base: BASE_FEE,
            tip: 1,
        })
    }
}

impl TxFees for TxEnvelope {
    fn tip(&self) -> u128 {
        self.max_priority_fee_per_gas()
            .unwrap_or_else(|| self.max_fee_per_gas())
    }
}

/// What a transaction pays above the base fee.
trait TxFees {
    /// Its tip; the whole gas price of one without.
    fn tip(&self) -> u128;
}

/// What the node answers a request.
type Answer = ResponsePayload;

trait Params {
    /// The request's parameters as `T`.
    fn params_as<T: DeserializeOwned>(&self) -> T;
}

impl Params for SerializedRequest {
    fn params_as<T: DeserializeOwned>(&self) -> T {
        serde_json::from_str(self.params().unwrap().get()).unwrap()
    }
}

impl Node {
    /// A node that asks `asks`.
    fn asking(asks: Asks) -> Self {
        Self(Arc::new(Mutex::new(Chain {
            asks,
            mined: 0,
            pending: None,
            asked_at: Vec::new(),
        })))
    }

    /// Asks `asks` from now on.
    fn turns_to(&self, asks: Asks) {
        self.0.lock().unwrap().asks = asks;
    }

    /// The fee and the tip of the pending transaction.
    fn pending(&self) -> (u128, u128) {
        let chain = self.0.lock().unwrap();
        let held = chain.pending.as_ref().unwrap();
        assert_eq!(held.nonce(), 0);
        (held.max_fee_per_gas(), held.tip())
    }

    fn success(answer: impl Serialize) -> Answer {
        Answer::Success(to_raw_value(&answer).unwrap())
    }

    fn refusal(words: &'static str) -> Answer {
        Answer::Failure(ErrorPayload {
            code: -32000,
            message: words.into(),
            data: None,
        })
    }

    fn answer(&self, request: &SerializedRequest) -> Answer {
        let mut chain = self.0.lock().unwrap();
        match request.method() {
            "eth_chainId" => Self::success("0x1"),
            "eth_blockNumber" => Self::success("0xa"),
            "eth_estimateGas" => Self::success("0x186a0"),
            "eth_feeHistory" => {
                let (base, tip) = match chain.asks {
                    Asks::Tipped { base, tip } => (base, tip),
                    Asks::Legacy(_) => (0, 0),
                };
                Self::success(FeeHistory {
                    base_fee_per_gas: vec![base, base],
                    gas_used_ratio: vec![0.5],
                    reward: Some(vec![vec![tip]]),
                    ..FeeHistory::default()
                })
            }
            "eth_gasPrice" => match chain.asks {
                Asks::Legacy(price) => Self::success(U256::from(price)),
                Asks::Tipped { .. } => panic!("the quote has a base fee"),
            },
            "eth_getBlockByNumber" => {
                let mut block: Block = Block::default();
                block.header.inner.number = DECIDED;
                block.header.inner.timestamp = 1_700_000_000;
                Self::success(block)
            }
            "eth_getTransactionReceipt" => Self::refusal("no receipts today"),
            "eth_getTransactionCount" => {
                let (_, at): (Address, BlockId) = request.params_as();
                chain.asked_at.push(at);
                let held = u64::from(chain.pending.is_some());
                Self::success(U256::from(match at {
                    BlockId::Number(number) if number.is_pending() => chain.mined + held,
                    BlockId::Number(number) if number.is_latest() => chain.mined,
                    _ => 0,
                }))
            }
            "eth_call" => {
                let (call, at): (TransactionRequest, BlockId) = request.params_as();
                let data = call.input.into_input().unwrap();
                let selector: [u8; 4] = data[..4].try_into().unwrap();
                let none = Generation {
                    observedAt: 0,
                    moduli: Vec::new(),
                };
                let answer = match selector {
                    AUTHORITYCall::SELECTOR => {
                        keccak256(Issuer::Google.host()).abi_encode()
                    }
                    MAX_KEYSCall::SELECTOR => U256::from(8).abi_encode(),
                    trustedHashExpiresAtCall::SELECTOR => {
                        chain.asked_at.push(at);
                        U256::ZERO.abi_encode()
                    }
                    currentKeysCall::SELECTOR => {
                        chain.asked_at.push(at);
                        currentKeysCall::abi_encode_returns(&currentKeysReturn {
                            current: none.clone(),
                            previous: none,
                        })
                    }
                    _ => U256::from(1).abi_encode(),
                };
                Self::success(Bytes::from(answer))
            }
            "eth_sendRawTransaction" => {
                let (raw,): (Bytes,) = request.params_as();
                let sent = TxEnvelope::decode_2718(&mut &raw[..]).unwrap();
                if sent.nonce() < chain.mined {
                    return Self::refusal("nonce too low");
                }
                if let Some(held) = &chain.pending {
                    if held.tx_hash() == sent.tx_hash() {
                        return Self::refusal("already known");
                    }
                    // go-ethereum asks a replacement for a tenth more of both,
                    // and at least a wei.
                    let raised = |now: u128, was: u128| now > was && now >= was * 11 / 10;
                    if !raised(sent.max_fee_per_gas(), held.max_fee_per_gas())
                        || !raised(sent.tip(), held.tip())
                    {
                        return Self::refusal("replacement transaction underpriced");
                    }
                }
                let hash = *sent.tx_hash();
                chain.pending = Some(sent);
                Self::success(hash)
            }
            method => panic!("the node was asked {method}"),
        }
    }

    /// `network`'s sender through this node, submitting one rotation decided at
    /// [`DECIDED`].
    async fn rotate(&self, calldata: &[u8]) -> Result<()> {
        let network = network();
        let (wallet, sender) = network.payer().await?;
        let client = RpcClient::new(self.clone(), true);
        let provider = network.sender(wallet.clone(), client)?;
        JwtRoots::new(Address::ZERO, &provider)
            .submit_rotation(calldata.to_vec(), *sender, DECIDED, U256::from(CAP))
            .await?;
        Ok(())
    }
}

impl Service<RequestPacket> for Node {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, packet: RequestPacket) -> Self::Future {
        let RequestPacket::Single(request) = packet else {
            panic!("the keeper sends no batches");
        };
        let payload = self.answer(&request);
        let id = request.id().clone();
        Box::pin(ready(Ok(ResponsePacket::Single(Response { id, payload }))))
    }
}

fn network() -> ResolvedNetwork {
    ResolvedNetwork {
        max_fee_per_gas: Some(U256::from(CAP)),
        ..crate::network(Some(&"ab".repeat(32)))
    }
}

/// Two ticks while the first rotation is pending: the second replaces it, so one
/// transaction is left to land. It pays twice the quote, or as often doubled as
/// the pending one asks for, and the cap where that is less.
#[tokio::test]
async fn a_pending_rotation_is_replaced_not_joined() {
    let tipped = |base, tip| Asks::Tipped { base, tip };
    let legacy = Asks::Legacy;
    let cases = [
        (
            tipped(BASE_FEE, 1),
            tipped(BASE_FEE, 1),
            (4 * BASE_FEE + 2, 2),
        ),
        // Twice the quote is above the cap, and a tenth more is not.
        (tipped(6 * BASE_FEE, 1), tipped(6 * BASE_FEE, 1), (CAP, 2)),
        // The fee went up and the tip down: the fee is at the cap before the tip
        // is a tenth above the pending one.
        (
            tipped(4 * BASE_FEE, 100),
            tipped(9 * BASE_FEE, 1),
            (CAP, 128),
        ),
        // Sent while the fee was twenty times today's.
        (
            tipped(6 * BASE_FEE, 1),
            tipped(3 * BASE_FEE / 10, 1),
            (32 * (6 * BASE_FEE / 10 + 1), 32),
        ),
        // A chain on which nobody tips.
        (
            tipped(BASE_FEE, 0),
            tipped(BASE_FEE, 0),
            (4 * BASE_FEE + 2, 2),
        ),
        (
            legacy(BASE_FEE),
            legacy(BASE_FEE),
            (2 * BASE_FEE, 2 * BASE_FEE),
        ),
        // A chain on which gas is free.
        (legacy(0), legacy(0), (2, 2)),
    ];
    for (first, then, paid) in cases {
        let node = Node::asking(first);
        for (asks, calldata) in [(first, b"one"), (then, b"two")] {
            node.turns_to(asks);
            let error = node.rotate(calldata).await.unwrap_err();
            assert!(error.is::<Unconfirmed>(), "{error:#}");
        }
        assert_eq!(node.pending(), paid);
    }
}

/// The pending rotation pays the cap already: the send ends, and it stays.
#[tokio::test]
async fn a_pending_rotation_at_the_cap_is_left() {
    let node = Node::asking(Asks::Legacy(CAP));
    node.rotate(b"one").await.unwrap_err();
    node.turns_to(Asks::Legacy(BASE_FEE));
    let error = node.rotate(b"two").await.unwrap_err();
    assert!(format!("{error:#}").contains("underpriced"), "{error:#}");
    assert_eq!(node.pending(), (CAP, CAP));
}

/// The same rotation sent again, as after a restart: the node holds it, so it is
/// not raised, and the tick knows it unconfirmed, which holds the other issuer's.
#[tokio::test]
async fn a_rotation_the_node_holds_already_is_unconfirmed() {
    let node = Node::default();
    node.rotate(b"one").await.unwrap_err();
    let held = node.pending();
    let error = node.rotate(b"one").await.unwrap_err();
    assert!(
        matches!(error.downcast_ref(), Some(Unconfirmed::Known(_))),
        "{error:#}"
    );
    assert_eq!(node.pending(), held);
}

/// A rotation of an earlier tick lands after the block this one was decided at:
/// the send is invalid, and no second fee is paid.
#[tokio::test]
async fn a_rotation_decided_before_another_landed_is_refused() {
    let node = Node::default();
    node.0.lock().unwrap().mined = 1;
    let error = node.rotate(b"one").await.unwrap_err();
    assert!(format!("{error:#}").contains("nonce too low"), "{error:#}");
    assert!(!error.is::<Unconfirmed>(), "{error:#}");
    assert!(node.0.lock().unwrap().pending.is_none());
}

/// The expiries, the key lists and the nonce are read at the block whose time
/// the verdicts use.
#[tokio::test]
async fn a_decision_is_read_at_one_block() {
    let node = Node::default();
    let client = RpcClient::new(node.clone(), true);
    let (wallet, _) = SignerSource::from_spec(&"ab".repeat(32))
        .unwrap()
        .build_wallet(None)
        .await
        .unwrap();
    let provider = network().sender(wallet, client).unwrap();
    let live = LiveKeys::try_from(&body(&[1, 2])[..]).unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let reading = JwtRoots::new(Address::ZERO, &provider)
        .read(Issuer::Google, &live, 1, at)
        .await
        .unwrap();
    assert_eq!(reading.block, DECIDED);
    node.rotate(b"one").await.unwrap_err();
    let asked = node.0.lock().unwrap().asked_at.clone();
    assert_eq!(asked, [BlockId::number(DECIDED); 4]);
}
