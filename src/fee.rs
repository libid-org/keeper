//! The most a network's sends pay per gas.
//!
//! [`CappedSigner`] is the gas signer's filler: it signs a request only once
//! alloy's fee fillers have filled it and its fee per gas is at most the
//! network's `max_fee_per_gas`. A request above the cap, or one carrying no
//! fee at all, fails before it is signed, so nothing is broadcast.

use alloy::{
    network::{
        Ethereum,
        EthereumWallet,
    },
    primitives::U256,
    providers::{
        fillers::{
            FillerControlFlow,
            TxFiller,
            WalletFiller,
        },
        Provider,
        SendableTx,
    },
    rpc::types::TransactionRequest,
    transports::{
        RpcError,
        TransportResult,
    },
};

/// A network's `max_fee_per_gas`: the most wei per gas its sends may pay.
#[derive(Debug, Clone)]
pub struct FeeCap {
    /// The network the cap bounds, named in a refusal.
    pub network: String,
    /// Wei per gas.
    pub wei: U256,
}

/// A filled request the cap refuses.
#[derive(Debug, thiserror::Error)]
pub enum FeeRefused {
    /// The filled fee per gas is above the cap.
    #[error(
        "network '{network}': the filled fee of {fee} wei per gas is above its \
         max_fee_per_gas of {cap} wei"
    )]
    AboveCap {
        network: String,
        cap: U256,
        fee: U256,
    },
    /// The request carries neither `max_fee_per_gas` nor `gas_price`.
    #[error(
        "network '{network}': the filled request carries neither max_fee_per_gas nor \
         gas_price, so its fee cannot be held to the cap"
    )]
    NoFee { network: String },
}

impl FeeCap {
    /// Refuse `tx` when its fee per gas is above the cap or absent. A 1559
    /// request's priority fee is bounded by its max fee, so the max fee is
    /// the one checked.
    pub fn check(&self, tx: &TransactionRequest) -> Result<(), FeeRefused> {
        let Some(fee) = tx.max_fee_per_gas.max(tx.gas_price) else {
            return Err(FeeRefused::NoFee {
                network: self.network.clone(),
            });
        };
        let fee = U256::from(fee);
        if fee > self.wei {
            return Err(FeeRefused::AboveCap {
                network: self.network.clone(),
                cap: self.wei,
                fee,
            });
        }
        Ok(())
    }
}

/// The gas signer, signing only what its [`FeeCap`] allows. It is ready when
/// the wallet is, after every other filler has filled the request.
#[derive(Debug, Clone)]
pub struct CappedSigner {
    wallet: WalletFiller<EthereumWallet>,
    cap: FeeCap,
}

impl CappedSigner {
    /// `wallet` signing under `cap`.
    pub fn new(wallet: EthereumWallet, cap: FeeCap) -> Self {
        Self {
            wallet: WalletFiller::new(wallet),
            cap,
        }
    }
}

impl TxFiller<Ethereum> for CappedSigner {
    type Fillable = ();

    fn status(&self, tx: &TransactionRequest) -> FillerControlFlow {
        TxFiller::<Ethereum>::status(&self.wallet, tx)
    }

    fn fill_sync(&self, tx: &mut SendableTx<Ethereum>) {
        self.wallet.fill_sync(tx);
    }

    async fn prepare<P: Provider<Ethereum>>(
        &self,
        provider: &P,
        tx: &TransactionRequest,
    ) -> TransportResult<Self::Fillable> {
        self.wallet.prepare(provider, tx).await
    }

    async fn fill(
        &self,
        fillable: Self::Fillable,
        tx: SendableTx<Ethereum>,
    ) -> TransportResult<SendableTx<Ethereum>> {
        if let Some(request) = tx.as_builder() {
            self.cap.check(request).map_err(RpcError::local_usage)?;
        }
        self.wallet.fill(fillable, tx).await
    }
}

/// A node's fee quotes, in the order a fill asks for them.
#[cfg(feature = "test-helpers")]
pub mod mock {
    use alloy::{
        rpc::types::{
            Block,
            FeeHistory,
        },
        transports::mock::Asserter,
    };

    /// Answers for the fee fillers of a mocked provider.
    pub trait FeeAnswers {
        /// Queues a 1559 quote: a latest base fee of `base_fee` and no rewards,
        /// which alloy's default estimator fills as `2 * base_fee + 1`.
        fn quote_1559(&self, base_fee: u128);
        /// Queues a legacy quote: a latest block carrying no base fee, then a
        /// gas price of `gas_price`.
        fn quote_legacy(&self, gas_price: u128);
    }

    impl FeeAnswers for Asserter {
        fn quote_1559(&self, base_fee: u128) {
            self.push_success(&FeeHistory {
                base_fee_per_gas: vec![base_fee, base_fee],
                gas_used_ratio: vec![0.5],
                ..FeeHistory::default()
            });
        }

        fn quote_legacy(&self, gas_price: u128) {
            self.push_success(&FeeHistory {
                base_fee_per_gas: vec![0, 0],
                gas_used_ratio: vec![0.5],
                ..FeeHistory::default()
            });
            self.push_success(&Block::<()>::default());
            self.push_success(&format!("{gas_price:#x}"));
        }
    }
}
