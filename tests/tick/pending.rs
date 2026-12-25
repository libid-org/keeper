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
/// The node's quote: a base fee and no tip, which fills as twice the base fee
/// and a wei.
const BASE_FEE: u128 = 1_000_000_000;

/// What a node holds of one signer.
#[derive(Default)]
struct Chain {
    /// Transactions mined after [`DECIDED`].
    mined: u64,
    /// The pending transaction.
    pending: Option<TxEnvelope>,
    /// Blocks the contract's reads and the nonce were asked at.
    asked_at: Vec<BlockId>,
}

/// A JSON-RPC node with one signer's transactions, which never mines by itself.
#[derive(Clone, Default)]
struct Node(Arc<Mutex<Chain>>);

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
    fn success(answer: impl Serialize) -> Answer {
        Answer::Success(serde_json::value::to_raw_value(&answer).unwrap())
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
            "eth_feeHistory" => Self::success(FeeHistory {
                base_fee_per_gas: vec![BASE_FEE, BASE_FEE],
                gas_used_ratio: vec![0.5],
                ..FeeHistory::default()
            }),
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
                // The tenth go-ethereum asks a replacement for.
                let bar = match &chain.pending {
                    Some(held) if held.nonce() == sent.nonce() => {
                        held.max_fee_per_gas() * 11 / 10
                    }
                    _ => 0,
                };
                if sent.max_fee_per_gas() < bar {
                    return Self::refusal("replacement transaction underpriced");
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
    async fn rotate(&self) -> Result<()> {
        let network = network();
        let (wallet, sender) = network.payer().await?;
        let client = RpcClient::new(self.clone(), true);
        let provider = network.sender(wallet, client)?;
        JwtRoots::new(Address::ZERO, &provider)
            .submit_rotation(Vec::new(), sender, DECIDED)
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
        max_fee_per_gas: Some(U256::from(20 * BASE_FEE)),
        ..crate::network(Some(&"ab".repeat(32)))
    }
}

/// Two ticks while the first rotation is pending: the second replaces it at a
/// raised fee, so one transaction is left to land.
#[tokio::test]
async fn a_pending_rotation_is_replaced_not_joined() {
    let node = Node::default();
    for fee in [2 * BASE_FEE + 1, 4 * BASE_FEE + 2] {
        let error = node.rotate().await.unwrap_err();
        assert!(error.is::<Unconfirmed>(), "{error:#}");
        let chain = node.0.lock().unwrap();
        let pending = chain.pending.as_ref().unwrap();
        assert_eq!(pending.nonce(), 0);
        assert_eq!(pending.max_fee_per_gas(), fee);
        drop(chain);
    }
}

/// A rotation of an earlier tick lands after the block this one was decided at:
/// the send is invalid, and no second fee is paid.
#[tokio::test]
async fn a_rotation_decided_before_another_landed_is_refused() {
    let node = Node::default();
    node.0.lock().unwrap().mined = 1;
    let error = node.rotate().await.unwrap_err();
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
    node.rotate().await.unwrap_err();
    let asked = node.0.lock().unwrap().asked_at.clone();
    assert_eq!(asked, [BlockId::number(DECIDED); 4]);
}
