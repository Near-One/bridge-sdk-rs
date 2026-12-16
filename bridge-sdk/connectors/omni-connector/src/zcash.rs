use crate::{CryptoHash, OmniConnector, TransactionOptions};

use bitcoin::{OutPoint, TxOut};
use bridge_connector_common::result::{BridgeSdkError, Result};

use bitcoin::hashes::Hash;
use near_bridge_client::btc::{ChainSpecificData, VUTXO};
use omni_types::ChainKind;
use orchard::circuit::OrchardCircuitVersion;
use sha2::Digest;
use std::str::FromStr;
use std::sync::OnceLock;
use utxo_utils::address::Network;
use utxo_utils::InputPoint;
use zcash_primitives::transaction::components::orchard::bundle_version_for_branch;
use zcash_primitives::transaction::fees::{fixed, zip317};
use zcash_primitives::transaction::sighash::{PrecomputedSighashData, SignableInput};
use zcash_primitives::transaction::{EffectsOnly, TransactionData, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::value::{ZatBalance, Zatoshis};
use zcash_rand::rand_core::UnwrapErr;
use zcash_rand::rngs::SysRng;
use zcash_transparent::address::TransparentAddress;

static ORCHARD_PROVING_KEY_POST_NU6_2: OnceLock<orchard::circuit::ProvingKey> = OnceLock::new();
static ORCHARD_PROVING_KEY_POST_NU6_3: OnceLock<orchard::circuit::ProvingKey> = OnceLock::new();

static ORCHARD_VERIFYING_KEY_POST_NU6_2: OnceLock<orchard::circuit::VerifyingKey> = OnceLock::new();
static ORCHARD_VERIFYING_KEY_POST_NU6_3: OnceLock<orchard::circuit::VerifyingKey> = OnceLock::new();

/// Returns the cached Orchard proving key for the given circuit version.
/// Key generation takes several seconds, so each version is built at most
/// once per process.
fn orchard_proving_key(
    circuit_version: OrchardCircuitVersion,
) -> Result<&'static orchard::circuit::ProvingKey> {
    match circuit_version {
        OrchardCircuitVersion::InsecurePreNu6_2 => Err(BridgeSdkError::ZCashOrchardBundleError(
            "refusing to build proofs with the insecure pre-NU6.2 Orchard circuit".to_string(),
        )),
        OrchardCircuitVersion::FixedPostNu6_2 => Ok(ORCHARD_PROVING_KEY_POST_NU6_2
            .get_or_init(|| orchard::circuit::ProvingKey::build(circuit_version))),
        OrchardCircuitVersion::PostNu6_3 => Ok(ORCHARD_PROVING_KEY_POST_NU6_3
            .get_or_init(|| orchard::circuit::ProvingKey::build(circuit_version))),
    }
}

/// Returns the cached Orchard verifying key for the given circuit version.
fn orchard_verifying_key(
    circuit_version: OrchardCircuitVersion,
) -> Result<&'static orchard::circuit::VerifyingKey> {
    match circuit_version {
        OrchardCircuitVersion::InsecurePreNu6_2 => Err(BridgeSdkError::ZCashOrchardBundleError(
            "refusing to validate proofs against the insecure pre-NU6.2 Orchard circuit"
                .to_string(),
        )),
        OrchardCircuitVersion::FixedPostNu6_2 => Ok(ORCHARD_VERIFYING_KEY_POST_NU6_2
            .get_or_init(|| orchard::circuit::VerifyingKey::build(circuit_version))),
        OrchardCircuitVersion::PostNu6_3 => Ok(ORCHARD_VERIFYING_KEY_POST_NU6_3
            .get_or_init(|| orchard::circuit::VerifyingKey::build(circuit_version))),
    }
}

/// The shielded pool a withdrawal output must enter, together with the
/// transaction version that carries it, as mandated by the consensus branch
/// at the target height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShieldedPool {
    /// The legacy Orchard pool, carried by V5 transactions (branches up to
    /// Nu6.2).
    Orchard,
    /// The Ironwood pool, carried by V6 transactions (Nu6.3 onward, including
    /// NU7 and NU8, which keep the V6 format). The
    /// NU6.3 turnstile closes the legacy Orchard pool for cross-address
    /// outputs, so shielded withdrawals must enter the Ironwood pool.
    Ironwood,
}

impl ShieldedPool {
    fn for_branch(branch_id: BranchId) -> Self {
        match TxVersion::suggested_for_branch(branch_id) {
            TxVersion::V6 => ShieldedPool::Ironwood,
            _ => ShieldedPool::Orchard,
        }
    }

    fn tx_version(self) -> TxVersion {
        match self {
            ShieldedPool::Orchard => TxVersion::V5,
            ShieldedPool::Ironwood => TxVersion::V6,
        }
    }

    fn value_pool(self) -> orchard::ValuePool {
        match self {
            ShieldedPool::Orchard => orchard::ValuePool::Orchard,
            ShieldedPool::Ironwood => orchard::ValuePool::Ironwood,
        }
    }
}

/// Returns the shielded pool and the Orchard circuit version mandated by the
/// consensus branch active at the given height (the legacy Orchard pool with
/// the `FixedPostNu6_2` circuit before NU6.3; the Ironwood pool with the
/// `PostNu6_3` circuit from the NU6.3 activation — height 3,428,143 on
/// mainnet, 4,134,000 on testnet — through NU7 and NU8).
fn shielded_pool_and_circuit(
    params: &zcash_protocol::consensus::Network,
    height: BlockHeight,
) -> Result<(ShieldedPool, OrchardCircuitVersion)> {
    let branch_id = BranchId::for_height(params, height);
    let pool = ShieldedPool::for_branch(branch_id);
    let circuit_version = bundle_version_for_branch(branch_id, pool.value_pool())
        .map(|bundle_version| bundle_version.circuit_version())
        .ok_or_else(|| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Shielded pool {pool:?} is not active in consensus branch {branch_id:?}"
            ))
        })?;
    Ok((pool, circuit_version))
}

fn to_block_height(height: u64) -> BlockHeight {
    BlockHeight::from_u32(height.try_into().unwrap_or(u32::MAX))
}

enum OrchardFee {
    /// Whatever the transparent change leaves unspent (the contract's gas
    /// fee), which must cover at least the standard ZIP 317 fee.
    Zip317,
    /// Exact fee in zatoshis, with no transparent change (refunds).
    Fixed(u64),
}

fn extract_orchard_recipient(recipient: &str) -> Result<orchard::Address> {
    utxo_utils::extract_orchard_address(recipient)
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Error on extract Orchard Address: {err}"
            ))
        })?
        .into_option()
        .ok_or_else(|| {
            BridgeSdkError::ZCashOrchardBundleError(
                "Recipient has no Orchard receiver (use a transparent refund instead)".to_string(),
            )
        })
}

fn parse_memo_bytes(memo: Option<String>) -> Result<MemoBytes> {
    match memo {
        Some(m) => Memo::from_str(&m).map(MemoBytes::from).map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Invalid memo (max 512 bytes): {err:?}"
            ))
        }),
        None => Ok(MemoBytes::empty()),
    }
}

impl OmniConnector {
    /// Returns the Zcash consensus parameters matching the configured bridge
    /// network. The activation heights (and thus the consensus branch ID used
    /// in sighashes) differ between mainnet and testnet.
    fn zcash_params(&self) -> Result<zcash_protocol::consensus::Network> {
        Ok(match self.network()? {
            Network::Mainnet => zcash_protocol::consensus::Network::MainNetwork,
            Network::Testnet => zcash_protocol::consensus::Network::TestNetwork,
        })
    }

    async fn get_builder_with_transparent(
        &self,
        current_height: u64,
        input_points: Vec<InputPoint>,
        tx_out_change: Option<&TxOut>,
        expiry_height: BlockHeight,
    ) -> Result<
        zcash_primitives::transaction::builder::Builder<zcash_protocol::consensus::Network, ()>,
    > {
        let near_bridge_client = self.near_bridge_client().map_err(|err| {
            BridgeSdkError::ConfigError(format!("Near bridge client is not initialized: {err}"))
        })?;

        let params = self.zcash_params()?;
        let target_height = to_block_height(current_height);
        let (pool, _) = shielded_pool_and_circuit(&params, target_height)?;

        let mut builder = zcash_primitives::transaction::builder::Builder::new(
            params,
            target_height,
            zcash_primitives::transaction::builder::BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                // Unpadded: the withdrawal shape is public anyway (transparent
                // inputs, public value balance), and a single-action bundle is
                // what `utxo_utils::get_gas_fee` prices in (+1 ZIP-317 action).
                orchard_padding: zcash_primitives::transaction::builder::BundlePadding::UNPADDED,
                ironwood_padding: zcash_primitives::transaction::builder::BundlePadding::UNPADDED,
            },
        )
        .with_expiry_height(expiry_height);

        // Pin the transaction version explicitly: V5 up to Nu6.2, V6 from
        // NU6.3 onward (the Ironwood bundle only exists in the V6 format).
        builder
            .propose_version::<std::convert::Infallible>(pool.tx_version())
            .map_err(|err| {
                BridgeSdkError::ZCashOrchardBundleError(format!(
                    "Failed to propose {:?} transaction version: {err:?}",
                    pool.tx_version()
                ))
            })?;

        for input in &input_points {
            let pk_raw = near_bridge_client
                .get_pk_for_utxo(ChainKind::Zcash, input.utxo.clone())
                .await?;

            let transparent_pubkey =
                zcash_secp256k1::PublicKey::from_str(&pk_raw).map_err(|err| {
                    BridgeSdkError::ZCashOrchardBundleError(format!(
                        "Invalid secp256k1 public key for UTXO: {err}"
                    ))
                })?;

            let utxo = zcash_transparent::bundle::OutPoint::new(
                input.out_point.txid.to_byte_array(),
                input.out_point.vout,
            );

            let pk_bytes = transparent_pubkey.serialize();
            let sha = sha2::Sha256::digest(pk_bytes);
            let rip = ripemd::Ripemd160::digest(sha);

            let mut h160 = [0u8; 20];
            h160.copy_from_slice(&rip);

            let coin = zcash_transparent::bundle::TxOut::new(
                zcash_protocol::value::Zatoshis::const_from_u64(input.utxo.balance),
                TransparentAddress::PublicKeyHash(h160).script().into(),
            );

            builder
                .add_transparent_p2pkh_input(transparent_pubkey, utxo, coin)
                .map_err(|err| {
                    BridgeSdkError::ZCashOrchardBundleError(format!(
                        "Failed to add transparent input for UTXO: {err}"
                    ))
                })?;
        }

        if let Some(tx_out_change) = tx_out_change {
            let script_bytes = tx_out_change.clone().script_pubkey.into_bytes();

            let h160_change: [u8; 20] = script_bytes[3..23].try_into().map_err(|_| {
                BridgeSdkError::InvalidArgument(
                    "Failed to convert change output hash160 to [u8; 20]".to_string(),
                )
            })?;

            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash(h160_change),
                    zcash_protocol::value::Zatoshis::const_from_u64(tx_out_change.value.to_sat()),
                )
                .map_err(|err| {
                    BridgeSdkError::ZCashOrchardBundleError(format!(
                        "Failed to add transparent change output: {err}"
                    ))
                })?;
        }

        Ok(builder)
    }

    /// Creates an Orchard bundle for a shielded Zcash withdrawal (no memo).
    ///
    /// Returns a tuple of (`bundle_bytes`, `expiry_height`).
    /// The `bundle_bytes` can be passed to the contract as `chain_specific_data`.
    ///
    /// To attach a memo, use [`get_orchard_raw_with_memo`].
    pub async fn get_orchard_raw(
        &self,
        recipient: String,
        amount: u64,
        input_points: Vec<InputPoint>,
        tx_out_change: Option<&TxOut>,
    ) -> Result<(Vec<u8>, u32)> {
        self.get_orchard_raw_with_memo(recipient, amount, input_points, tx_out_change, None)
            .await
    }

    /// Creates an Orchard bundle for a shielded Zcash withdrawal with an optional memo.
    ///
    /// Returns a tuple of (`bundle_bytes`, `expiry_height`).
    /// The `bundle_bytes` can be passed to the contract as `chain_specific_data`.
    ///
    /// If `memo` is provided, it is included in the shielded output as a
    /// Zcash memo (up to 512 bytes). The recipient can decrypt it with their
    /// incoming viewing key; the sender cannot recover it (OVK is zeroed).
    pub async fn get_orchard_raw_with_memo(
        &self,
        recipient: String,
        amount: u64,
        input_points: Vec<InputPoint>,
        tx_out_change: Option<&TxOut>,
        memo: Option<String>,
    ) -> Result<(Vec<u8>, u32)> {
        let recipient = extract_orchard_recipient(&recipient)?;

        let current_height = self
            .utxo_bridge_client(ChainKind::Zcash)?
            .get_current_height()
            .await?;
        let expiry_height = self.withdraw_expiry_height(current_height).await?;

        let memo_bytes = parse_memo_bytes(memo)?;

        let res = self
            .build_orchard_bundle(
                recipient,
                amount,
                input_points,
                tx_out_change,
                memo_bytes,
                current_height,
                expiry_height,
                OrchardFee::Zip317,
            )
            .await?;

        Ok((res, expiry_height.into()))
    }

    /// Expiry height for a withdrawal bundle built at `current_height`: the middle of
    /// the `[gap, 2 * gap]` window the connector accepts above its last block height.
    async fn withdraw_expiry_height(&self, current_height: u64) -> Result<BlockHeight> {
        let expiry_delta = self
            .near_bridge_client()?
            .get_expiry_height_gap(ChainKind::Zcash)
            .await?;
        Ok(to_block_height(current_height) + expiry_delta + expiry_delta / 2)
    }

    /// `expiry_height` and `fee` must match the transaction the contract will
    /// reconstruct and broadcast — the Orchard binding signature covers both.
    #[allow(clippy::too_many_arguments)]
    async fn build_orchard_bundle(
        &self,
        recipient: orchard::Address,
        amount: u64,
        input_points: Vec<InputPoint>,
        tx_out_change: Option<&TxOut>,
        memo_bytes: MemoBytes,
        current_height: u64,
        expiry_height: BlockHeight,
        fee: OrchardFee,
    ) -> Result<Vec<u8>> {
        let builder = self
            .get_builder_with_transparent(
                current_height,
                input_points,
                tx_out_change,
                expiry_height,
            )
            .await?;

        build_shielded_bundle(builder, recipient, amount, memo_bytes, fee)
    }

    /// Build the `ChainSpecificData` (Orchard bundle) for a shielded Zcash refund
    /// identified by its UTXO storage key (`{tx_id}@{vout}`). The bundle pays
    /// `amount − gas_fee` to the request's `refund_address`, with no transparent
    /// change and `expiry_height = 0` — matching the transaction the contract
    /// reconstructs in `execute_refund`.
    pub async fn build_refund_chain_specific_data(
        &self,
        utxo_storage_key: &str,
    ) -> Result<ChainSpecificData> {
        let near_bridge_client = self.near_bridge_client()?;

        let refund_request = near_bridge_client
            .get_refund_request(ChainKind::Zcash, utxo_storage_key)
            .await?;

        let gas_fee = u64::try_from(refund_request.gas_fee).map_err(|_| {
            BridgeSdkError::InvalidArgument("Refund gas_fee overflows u64".to_string())
        })?;
        let amount = u64::try_from(refund_request.amount).map_err(|_| {
            BridgeSdkError::InvalidArgument("Refund amount overflows u64".to_string())
        })?;
        let refund_amount = amount.checked_sub(gas_fee).ok_or_else(|| {
            BridgeSdkError::InvalidArgument("Deposit amount too small to cover gas fee".to_string())
        })?;
        if refund_amount == 0 {
            return Err(BridgeSdkError::InvalidArgument(
                "Refund amount is zero after gas fee".to_string(),
            ));
        }

        // Matches the contract's key-derivation path: sha256(deposit_msg_json).
        let path = hex::encode(sha2::Sha256::digest(
            refund_request.deposit_msg_json.as_bytes(),
        ));

        let (txid, _) = parse_utxo_path(utxo_storage_key)?;
        let vout = u32::try_from(refund_request.vout).map_err(|_| {
            BridgeSdkError::InvalidArgument("Refund vout overflows u32".to_string())
        })?;

        let input_point = InputPoint {
            out_point: OutPoint { txid, vout },
            utxo: utxo_utils::UTXO {
                path,
                tx_bytes: refund_request.tx_bytes.0.clone(),
                vout,
                balance: amount,
            },
        };

        let recipient = extract_orchard_recipient(&refund_request.refund_address)?;

        let current_height = self
            .utxo_bridge_client(ChainKind::Zcash)?
            .get_current_height()
            .await?;

        let bundle_bytes = self
            .build_orchard_bundle(
                recipient,
                refund_amount,
                vec![input_point],
                None,
                MemoBytes::empty(),
                current_height,
                BlockHeight::from_u32(0),
                OrchardFee::Fixed(gas_fee),
            )
            .await?;

        Ok(ChainSpecificData {
            orchard_bundle_bytes: bundle_bytes.into(),
            expiry_height: 0,
        })
    }

    /// Builds the `chain_specific_data` for an RBF of a pending Zcash withdrawal.
    ///
    /// The connector only lets a Zcash RBF bump the expiry height: the transparent
    /// outputs, the Orchard output (recipient and amount) and therefore the fee must
    /// stay as in the original transaction. It does not carry the original Orchard
    /// bundle over, so a shielded withdrawal needs a fresh bundle built for the new
    /// expiry height; its recipient, amount and memo are recovered from the original
    /// signed transaction with the bridge's all-zero OVK.
    ///
    /// Returns `None` for a transparent withdrawal: the connector then picks the new
    /// expiry height itself.
    pub async fn build_zcash_rbf_chain_specific_data(
        &self,
        btc_tx_hash: &str,
    ) -> Result<Option<ChainSpecificData>> {
        let near_bridge_client = self.near_bridge_client()?;
        let pending_info = near_bridge_client
            .get_btc_pending_info(ChainKind::Zcash, btc_tx_hash.to_string())
            .await?;

        let tx_bytes = pending_info.tx_bytes_with_sign.as_ref().ok_or_else(|| {
            BridgeSdkError::InvalidArgument(format!(
                "Pending Zcash transaction {btc_tx_hash} is not signed yet"
            ))
        })?;
        let Some(original) = recover_shielded_withdrawal(tx_bytes)? else {
            return Ok(None);
        };

        // `utxo.path` is the key-derivation path, not "txid@vout", and the pending
        // info does not keep the UTXO keys, so the outpoints come from the original
        // transaction, whose inputs follow the order of `vutxos`.
        if original.prevouts.len() != pending_info.vutxos.len() {
            return Err(BridgeSdkError::ZCashOrchardBundleError(format!(
                "Pending transaction spends {} transparent inputs, but the pending info has {} UTXOs",
                original.prevouts.len(),
                pending_info.vutxos.len()
            )));
        }
        let input_points = pending_info
            .vutxos
            .iter()
            .zip(&original.prevouts)
            .map(|(vutxo, out_point)| {
                let VUTXO::Current(utxo) = vutxo;
                if out_point.vout != utxo.vout {
                    return Err(BridgeSdkError::ZCashOrchardBundleError(format!(
                        "Input {out_point} of the pending transaction does not match \
                         the pending UTXO with vout {}",
                        utxo.vout
                    )));
                }
                Ok(InputPoint {
                    out_point: *out_point,
                    utxo: utxo_utils::UTXO {
                        path: utxo.path.clone(),
                        tx_bytes: utxo.tx_bytes.clone(),
                        vout: utxo.vout,
                        balance: utxo.balance,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let gas_fee = u64::try_from(pending_info.gas_fee).map_err(|_| {
            BridgeSdkError::InvalidArgument("Pending gas_fee overflows u64".to_string())
        })?;

        let current_height = self
            .utxo_bridge_client(ChainKind::Zcash)?
            .get_current_height()
            .await?;
        // The connector rejects an RBF that does not raise the expiry height.
        let expiry_height = self
            .withdraw_expiry_height(current_height)
            .await?
            .max(original.expiry_height + 1);
        // Fail here rather than in the connector's callback, which keeps the deposit.
        let gap = near_bridge_client
            .get_expiry_height_gap(ChainKind::Zcash)
            .await?;
        let max_expiry_height = to_block_height(current_height) + gap.saturating_mul(2);
        if expiry_height > max_expiry_height {
            return Err(BridgeSdkError::InvalidArgument(format!(
                "New expiry height {expiry_height} is above {max_expiry_height} \
                 (current height + 2 * gap); wait for more Zcash blocks"
            )));
        }

        let bundle_bytes = self
            .build_orchard_bundle(
                original.recipient,
                original.amount,
                input_points,
                original.tx_out_change.as_ref(),
                original.memo,
                current_height,
                expiry_height,
                OrchardFee::Fixed(gas_fee),
            )
            .await?;

        Ok(Some(ChainSpecificData {
            orchard_bundle_bytes: bundle_bytes.into(),
            expiry_height: expiry_height.into(),
        }))
    }

    /// RBFs a pending Zcash withdrawal by bumping its expiry height, keeping the fee,
    /// the outputs and (for a shielded withdrawal) the Orchard recipient, amount and
    /// memo. Use it when the original transaction expired before it was mined.
    pub async fn near_zcash_rbf_bump_expiry(
        &self,
        btc_tx_hash: String,
        transaction_options: TransactionOptions,
    ) -> Result<CryptoHash> {
        let chain_specific_data = self
            .build_zcash_rbf_chain_specific_data(&btc_tx_hash)
            .await?;

        self.near_bridge_client()?
            .btc_rbf_increase_gas_fee(
                ChainKind::Zcash,
                btc_tx_hash,
                // Empty output keeps the original transparent outputs.
                vec![],
                chain_specific_data,
                transaction_options,
            )
            .await
    }
}

/// Adds the withdrawal output to `builder` (which already holds the
/// transparent inputs and change), proves and binds the shielded bundle, and
/// returns its serialized form.
fn build_shielded_bundle(
    mut builder: zcash_primitives::transaction::builder::Builder<
        zcash_protocol::consensus::Network,
        (),
    >,
    recipient: orchard::Address,
    amount: u64,
    memo_bytes: MemoBytes,
    fee: OrchardFee,
) -> Result<Vec<u8>> {
    let rng = UnwrapErr(SysRng);

    let (pool, circuit_version) =
        shielded_pool_and_circuit(builder.params(), builder.target_height())?;

    // From NU6.3 the legacy Orchard pool is closed for cross-address
    // outputs (turnstile), so the withdrawal output goes to the Ironwood
    // pool instead; the recipient address stays the same.
    match pool {
        ShieldedPool::Orchard => builder.add_orchard_output::<zip317::FeeRule>(
            Some(orchard::keys::OutgoingViewingKey::from([0u8; 32])),
            recipient,
            zcash_protocol::value::Zatoshis::const_from_u64(amount),
            memo_bytes,
        ),
        ShieldedPool::Ironwood => builder.add_ironwood_output::<zip317::FeeRule>(
            Some(orchard::keys::OutgoingViewingKey::from([0u8; 32])),
            recipient,
            zcash_protocol::value::Zatoshis::const_from_u64(amount),
            memo_bytes,
        ),
    }
    .map_err(|err| {
        BridgeSdkError::ZCashOrchardBundleError(format!("Error on add {pool:?} output: {err:?}"))
    })?;

    // The builder rejects any surplus over the fee rule, so build with a
    // fixed fee equal to everything the outputs leave unspent. For a
    // standard withdrawal that is the contract's gas fee, which must cover
    // at least the ZIP 317 conventional fee.
    let fee = match fee {
        OrchardFee::Zip317 => {
            let inputs_value = builder
                .transparent_inputs()
                .iter()
                .try_fold(0u64, |sum, input| {
                    sum.checked_add(input.coin().value().into())
                });
            let outputs_value = builder
                .transparent_outputs()
                .iter()
                .try_fold(0u64, |sum, output| sum.checked_add(output.value().into()));
            let implied_fee = inputs_value
                .zip(outputs_value)
                .and_then(|(inputs, outputs)| inputs.checked_sub(outputs))
                .and_then(|value| value.checked_sub(amount))
                .ok_or_else(|| {
                    BridgeSdkError::ZCashOrchardBundleError(
                        "Transparent inputs do not cover the withdrawal amount and outputs"
                            .to_string(),
                    )
                })?;
            let min_fee = builder
                .get_fee(&zip317::FeeRule::standard())
                .map_err(|err| {
                    BridgeSdkError::ZCashOrchardBundleError(format!(
                        "Error on compute ZIP 317 fee: {err:?}"
                    ))
                })?;
            if implied_fee < u64::from(min_fee) {
                return Err(BridgeSdkError::ZCashOrchardBundleError(format!(
                    "Fee {implied_fee} is below the ZIP 317 fee {}",
                    u64::from(min_fee)
                )));
            }
            implied_fee
        }
        OrchardFee::Fixed(fee) => fee,
    };

    let mut pczt_parts = builder
        .build_for_pczt(
            rng,
            &fixed::FeeRule::non_standard(Zatoshis::const_from_u64(fee)),
        )
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!("Error on build PCZT: {err}"))
        })?
        .pczt_parts;

    if pczt_parts.version != pool.tx_version() {
        return Err(BridgeSdkError::ZCashOrchardBundleError(format!(
            "Invalid transaction version: expected {:?}, got {:?}",
            pool.tx_version(),
            pczt_parts.version
        )));
    }

    if pczt_parts.lock_time != 0 {
        return Err(BridgeSdkError::ZCashOrchardBundleError(format!(
            "Invalid transaction lock_time: expected 0, got {}",
            pczt_parts.lock_time
        )));
    }

    let mut shielded_bundle = match pool {
        ShieldedPool::Orchard => pczt_parts.orchard.take(),
        ShieldedPool::Ironwood => pczt_parts.ironwood.take(),
    }
    .ok_or_else(|| {
        BridgeSdkError::ZCashOrchardBundleError(format!("Missing {pool:?} bundle in PCZT"))
    })?;

    let sighash = shielded_sighash(&pczt_parts, pool, &shielded_bundle)?;

    // Sign the dummy spends that pad the bundle's actions.
    shielded_bundle
        .finalize_io(sighash, UnwrapErr(SysRng))
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Error on finalize {pool:?} IO: {err:?}"
            ))
        })?;

    shielded_bundle
        .create_proof(orchard_proving_key(circuit_version)?, UnwrapErr(SysRng))
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Error on create {pool:?} proof: {err:?}"
            ))
        })?;

    let bundle = shielded_bundle
        .extract::<ZatBalance>()
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Error on extract {pool:?} bundle: {err:?}"
            ))
        })?
        .ok_or_else(|| BridgeSdkError::ZCashOrchardBundleError(format!("Empty {pool:?} bundle")))?
        .apply_binding_signature(sighash, UnwrapErr(SysRng))
        .ok_or_else(|| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Error on apply {pool:?} binding signature"
            ))
        })?;

    validate_shielded_bundle(&bundle, sighash, circuit_version)?;

    let mut res = Vec::new();
    match pool {
        ShieldedPool::Orchard => {
            zcash_primitives::transaction::components::orchard::write_v5_bundle(
                Some(&bundle),
                &mut res,
            )
        }
        ShieldedPool::Ironwood => {
            zcash_primitives::transaction::components::orchard::write_v6_bundle(
                Some(&bundle),
                &mut res,
            )
        }
    }
    .map_err(|err| {
        BridgeSdkError::ZCashOrchardBundleError(format!("Error on write {pool:?} bundle: {err}"))
    })?;

    Ok(res)
}

/// Computes the shielded signature hash of the transaction described by
/// `pczt_parts`, with `shielded_bundle` as its `pool` bundle. The sighash
/// commits to the transparent inputs' previous outputs, which the PCZT
/// transparent bundle carries.
fn shielded_sighash<P: zcash_protocol::consensus::Parameters>(
    pczt_parts: &zcash_primitives::transaction::builder::PcztParts<P>,
    pool: ShieldedPool,
    shielded_bundle: &orchard::pczt::Bundle,
) -> Result<[u8; 32]> {
    let (transparent_effects, signing_context) = match &pczt_parts.transparent {
        Some(transparent) => (
            transparent.extract_effects().map_err(|err| {
                BridgeSdkError::ZCashOrchardBundleError(format!(
                    "Error on extract transparent effects: {err:?}"
                ))
            })?,
            transparent.signing_context(),
        ),
        None => (
            None,
            zcash_transparent::sighash::TransparentSigningContext::new(Vec::new(), Vec::new()),
        ),
    };

    // V5 signatures commit to the Orchard anchor; from V6 the anchor is
    // authorizing data, so it is left out of the effects (as the PCZT IO
    // Finalizer does).
    let shielded_effects = shielded_bundle
        .extract_effects::<ZatBalance>()
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Error on extract {pool:?} effects: {err:?}"
            ))
        })?
        .map(|bundle| {
            bundle.map_authorization_with_anchor(
                &mut (),
                |_, anchor| match pool {
                    ShieldedPool::Orchard => anchor,
                    ShieldedPool::Ironwood => None,
                },
                |_, _, sig| sig,
                |_, auth| auth,
            )
        });

    let tx_data: TransactionData<EffectsOnly> = match pool {
        ShieldedPool::Orchard => TransactionData::from_parts(
            TxVersion::V5,
            pczt_parts.consensus_branch_id,
            pczt_parts.lock_time,
            pczt_parts.expiry_height,
            transparent_effects,
            None,
            None,
            shielded_effects,
        )
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Error on assemble transaction effects: {err}"
            ))
        })?,
        ShieldedPool::Ironwood => TransactionData::from_parts_v6(
            pczt_parts.consensus_branch_id,
            pczt_parts.lock_time,
            pczt_parts.expiry_height,
            transparent_effects,
            None,
            None,
            shielded_effects,
        ),
    };

    let sighash_data =
        PrecomputedSighashData::new_zip244_with_context(tx_data, &(), &signing_context).map_err(
            |err| {
                BridgeSdkError::ZCashOrchardBundleError(format!(
                    "Failed to compute transaction digests: {err:?}"
                ))
            },
        )?;

    Ok(*sighash_data
        .signature_hash(&SignableInput::Shielded)
        .map_err(|err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Failed to compute shielded sighash: {err}"
            ))
        })?
        .as_ref())
}

/// Verifies the shielded bundle's proof, spend authorization signatures and
/// binding signature against `sighash`.
fn validate_shielded_bundle(
    bundle: &orchard::Bundle<orchard::bundle::Authorized, ZatBalance>,
    sighash: [u8; 32],
    circuit_version: OrchardCircuitVersion,
) -> Result<()> {
    let verifying_key = orchard_verifying_key(circuit_version)?;

    bundle.verify_proof(verifying_key).map_err(|err| {
        BridgeSdkError::ZCashOrchardBundleError(format!("Orchard proof verification failed: {err}"))
    })?;

    let mut validator = orchard::bundle::BatchValidator::new(verifying_key);
    validator.add_bundle(bundle, sighash).map_err(|err| {
        BridgeSdkError::ZCashOrchardBundleError(format!(
            "Failed to add Orchard bundle to batch validator: {err:?}"
        ))
    })?;

    if !validator.validate(UnwrapErr(SysRng)) {
        return Err(BridgeSdkError::ZCashOrchardBundleError(
            "Batch Orchard validation failed".to_string(),
        ));
    }

    Ok(())
}

/// What an RBF of a shielded withdrawal must keep from the original transaction.
#[derive(Debug)]
struct ShieldedWithdrawal {
    recipient: orchard::Address,
    amount: u64,
    memo: MemoBytes,
    tx_out_change: Option<TxOut>,
    expiry_height: BlockHeight,
    /// Transparent inputs spent by the original transaction, in wire order.
    prevouts: Vec<OutPoint>,
}

/// Recovers the shielded output of a signed withdrawal transaction with the
/// bridge's all-zero OVK. Returns `None` for a transparent withdrawal.
fn recover_shielded_withdrawal(tx_bytes: &[u8]) -> Result<Option<ShieldedWithdrawal>> {
    // V5/V6 transactions carry their own consensus branch id; the argument is
    // only used for older formats.
    let tx = zcash_primitives::transaction::Transaction::read(tx_bytes, BranchId::Nu5).map_err(
        |err| {
            BridgeSdkError::ZCashOrchardBundleError(format!(
                "Failed to parse pending Zcash transaction: {err}"
            ))
        },
    )?;

    let Some(bundle) = tx.ironwood_bundle().or_else(|| tx.orchard_bundle()) else {
        return Ok(None);
    };

    // Bundles are built unpadded and the connector rejects any other action count,
    // so the withdrawal output is always action 0.
    let actions = bundle.actions().len();
    if actions != 1 {
        return Err(BridgeSdkError::ZCashOrchardBundleError(format!(
            "Expected 1 Orchard action in the pending transaction, got {actions}"
        )));
    }

    let (note, recipient, memo) = bundle
        .recover_output_with_ovk(0, &orchard::keys::OutgoingViewingKey::from([0u8; 32]))
        .ok_or_else(|| {
            BridgeSdkError::ZCashOrchardBundleError(
                "Failed to recover the Orchard output of the pending transaction".to_string(),
            )
        })?;
    let memo = MemoBytes::from_bytes(&memo).map_err(|err| {
        BridgeSdkError::ZCashOrchardBundleError(format!(
            "Invalid memo in the pending transaction: {err:?}"
        ))
    })?;

    // The bundle builder supports a single transparent (change) output, which is
    // also all the SDK puts into a shielded withdrawal.
    let tx_out_change = match tx
        .transparent_bundle()
        .map(|bundle| bundle.vout())
        .unwrap_or_default()
    {
        [] => None,
        [out] => Some(TxOut {
            value: bitcoin::Amount::from_sat(out.value().into_u64()),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(out.script_pubkey().0 .0.clone()),
        }),
        outs => {
            return Err(BridgeSdkError::ZCashOrchardBundleError(format!(
                "Expected at most one transparent output in a shielded withdrawal, got {}",
                outs.len()
            )))
        }
    };

    Ok(Some(ShieldedWithdrawal {
        recipient,
        amount: note.value().inner(),
        memo,
        tx_out_change,
        expiry_height: tx.expiry_height(),
        prevouts: tx
            .transparent_bundle()
            .map(|bundle| {
                bundle
                    .vin()
                    .iter()
                    .map(|txin| OutPoint {
                        txid: bitcoin::Txid::from_byte_array(*txin.prevout().hash()),
                        vout: txin.prevout().n(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }))
}

/// Parses a UTXO path string (format: "txid@vout") into txid and vout components.
fn parse_utxo_path(path: &str) -> Result<(bitcoin::Txid, u32)> {
    let parts: Vec<&str> = path.split('@').collect();
    let txid_str = parts.first().ok_or_else(|| {
        BridgeSdkError::InvalidArgument(format!("Invalid UTXO path format: {path}"))
    })?;
    let vout: u32 = parts.get(1).and_then(|s| s.parse().ok()).ok_or_else(|| {
        BridgeSdkError::InvalidArgument(format!("Invalid vout in UTXO path: {path}"))
    })?;
    let txid = bitcoin::Txid::from_str(txid_str)
        .map_err(|e| BridgeSdkError::InvalidArgument(format!("Invalid txid in UTXO path: {e}")))?;
    Ok((txid, vout))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a V6 (Ironwood) withdrawal the way `build_orchard_bundle` does:
    /// one transparent input, an optional change output and a single unpadded
    /// Ironwood output with the all-zero OVK. `padding` lets a test add dummy
    /// actions.
    fn build_ironwood_withdrawal(
        recipient: orchard::Address,
        amount: u64,
        change: Option<u64>,
        memo: MemoBytes,
        expiry_height: u32,
        padding: zcash_primitives::transaction::builder::BundlePadding,
    ) -> Vec<u8> {
        const FEE: u64 = 20_000;
        let (tx_bytes, _) = build_test_transaction(
            zcash_protocol::consensus::Network::TestNetwork,
            BlockHeight::from_u32(4_700_000),
            BlockHeight::from_u32(expiry_height),
            amount + change.unwrap_or(0) + FEE,
            change.unwrap_or(0),
            padding,
            recipient,
            amount,
            memo,
            OrchardFee::Fixed(FEE),
        );
        tx_bytes
    }

    /// The RBF keeps the recipient, amount, memo, change and (as the lower bound
    /// for the new one) the expiry height of the original Ironwood withdrawal.
    #[test]
    fn test_recover_shielded_withdrawal_ironwood() {
        let recipient = test_recipient();
        let memo = MemoBytes::from(Memo::from_str("rbf memo").unwrap());
        let tx_bytes = build_ironwood_withdrawal(
            recipient,
            50_000,
            Some(30_000),
            memo.clone(),
            4_700_100,
            zcash_primitives::transaction::builder::BundlePadding::UNPADDED,
        );

        let recovered = recover_shielded_withdrawal(&tx_bytes).unwrap().unwrap();

        assert_eq!(recovered.recipient, recipient);
        assert_eq!(recovered.amount, 50_000);
        assert_eq!(recovered.memo, memo);
        assert_eq!(recovered.expiry_height, BlockHeight::from_u32(4_700_100));
        let change = recovered.tx_out_change.unwrap();
        assert_eq!(change.value.to_sat(), 30_000);
        // P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
        let expected_script = [&[0x76, 0xa9, 0x14][..], &[3u8; 20], &[0x88, 0xac]].concat();
        assert_eq!(change.script_pubkey.as_bytes(), expected_script.as_slice());
        assert_eq!(
            recovered.prevouts,
            vec![OutPoint {
                txid: bitcoin::Txid::from_byte_array([9u8; 32]),
                vout: 1,
            }]
        );
    }

    #[test]
    fn test_recover_shielded_withdrawal_without_change() {
        let tx_bytes = build_ironwood_withdrawal(
            test_recipient(),
            50_000,
            None,
            MemoBytes::empty(),
            4_700_100,
            zcash_primitives::transaction::builder::BundlePadding::UNPADDED,
        );

        let recovered = recover_shielded_withdrawal(&tx_bytes).unwrap().unwrap();

        assert_eq!(recovered.amount, 50_000);
        assert_eq!(recovered.memo, MemoBytes::empty());
        assert!(recovered.tx_out_change.is_none());
    }

    #[test]
    fn test_recover_shielded_withdrawal_rejects_padded_bundle() {
        let tx_bytes = build_ironwood_withdrawal(
            test_recipient(),
            50_000,
            Some(30_000),
            MemoBytes::empty(),
            4_700_100,
            zcash_primitives::transaction::builder::BundlePadding::DEFAULT,
        );

        let err = recover_shielded_withdrawal(&tx_bytes).unwrap_err();

        assert!(
            err.to_string().contains("Expected 1 Orchard action"),
            "{err}"
        );
    }

    /// Tests that the Orchard proving and verifying keys can be initialized.
    /// This is important because key generation is expensive and lazy-loaded.
    #[test]
    fn test_orchard_keys_init() {
        // Initialize proving key (this is expensive, ~few seconds)
        let _pk = orchard_proving_key(OrchardCircuitVersion::PostNu6_3).unwrap();

        // Initialize verifying key
        let _vk = orchard_verifying_key(OrchardCircuitVersion::PostNu6_3).unwrap();

        // Keys should be cached after first access
        assert!(ORCHARD_PROVING_KEY_POST_NU6_3.get().is_some());
        assert!(ORCHARD_VERIFYING_KEY_POST_NU6_3.get().is_some());

        // The insecure historical circuit must never be used.
        assert!(orchard_proving_key(OrchardCircuitVersion::InsecurePreNu6_2).is_err());
        assert!(orchard_verifying_key(OrchardCircuitVersion::InsecurePreNu6_2).is_err());
    }

    /// The consensus branch (and thus the target shielded pool, transaction
    /// version and Orchard circuit version) must follow the configured
    /// network: NU6.3 activates at height 3,428,143 on mainnet and 4,134,000
    /// on testnet, NU8 at 3,685,000 on mainnet and 4,726,000 on testnet.
    #[test]
    fn test_shielded_pool_and_circuit_by_network() {
        use zcash_protocol::consensus::Network;

        assert_eq!(
            shielded_pool_and_circuit(&Network::MainNetwork, BlockHeight::from_u32(3_428_142))
                .unwrap(),
            (ShieldedPool::Orchard, OrchardCircuitVersion::FixedPostNu6_2)
        );
        assert_eq!(
            shielded_pool_and_circuit(&Network::MainNetwork, BlockHeight::from_u32(3_428_143))
                .unwrap(),
            (ShieldedPool::Ironwood, OrchardCircuitVersion::PostNu6_3)
        );
        assert_eq!(
            shielded_pool_and_circuit(&Network::TestNetwork, BlockHeight::from_u32(4_133_999))
                .unwrap(),
            (ShieldedPool::Orchard, OrchardCircuitVersion::FixedPostNu6_2)
        );
        assert_eq!(
            shielded_pool_and_circuit(&Network::TestNetwork, BlockHeight::from_u32(4_134_000))
                .unwrap(),
            (ShieldedPool::Ironwood, OrchardCircuitVersion::PostNu6_3)
        );
        for (params, nu8_height) in [
            (Network::MainNetwork, 3_685_000),
            (Network::TestNetwork, 4_726_000),
        ] {
            let height = BlockHeight::from_u32(nu8_height);
            assert_eq!(BranchId::for_height(&params, height), BranchId::Nu8);
            assert_eq!(
                shielded_pool_and_circuit(&params, height).unwrap(),
                (ShieldedPool::Ironwood, OrchardCircuitVersion::PostNu6_3)
            );
        }
        assert_eq!(ShieldedPool::Orchard.tx_version(), TxVersion::V5);
        assert_eq!(ShieldedPool::Ironwood.tx_version(), TxVersion::V6);
    }

    /// A builder holding one P2PKH input worth `input_value` and, if
    /// `change_value` is non-zero, a P2PKH change output — the shape
    /// `get_builder_with_transparent` produces.
    fn test_builder(
        params: zcash_protocol::consensus::Network,
        height: BlockHeight,
        expiry_height: BlockHeight,
        input_value: u64,
        change_value: u64,
        padding: zcash_primitives::transaction::builder::BundlePadding,
    ) -> zcash_primitives::transaction::builder::Builder<zcash_protocol::consensus::Network, ()>
    {
        let (pool, _) = shielded_pool_and_circuit(&params, height).unwrap();
        let mut builder = zcash_primitives::transaction::builder::Builder::new(
            params,
            height,
            zcash_primitives::transaction::builder::BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: Some(orchard::Anchor::empty_tree()),
                orchard_padding: padding,
                ironwood_padding: padding,
            },
        )
        .with_expiry_height(expiry_height);
        builder
            .propose_version::<std::convert::Infallible>(pool.tx_version())
            .unwrap();

        let sk = zcash_secp256k1::SecretKey::from_secret_bytes([3u8; 32]).unwrap();
        let pk = zcash_secp256k1::PublicKey::from_secret_key(&sk);
        let h160: [u8; 20] = ripemd::Ripemd160::digest(sha2::Sha256::digest(pk.serialize())).into();
        builder
            .add_transparent_p2pkh_input(
                pk,
                zcash_transparent::bundle::OutPoint::new([9u8; 32], 1),
                zcash_transparent::bundle::TxOut::new(
                    Zatoshis::const_from_u64(input_value),
                    TransparentAddress::PublicKeyHash(h160).script().into(),
                ),
            )
            .unwrap();
        if change_value > 0 {
            builder
                .add_transparent_output(
                    &TransparentAddress::PublicKeyHash([3; 20]),
                    Zatoshis::const_from_u64(change_value),
                )
                .unwrap();
        }
        builder
    }

    fn test_recipient() -> orchard::Address {
        orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([7; 32]).unwrap(),
        )
        .address_at(0u32, orchard::keys::Scope::External)
    }

    /// Builds the shielded bundle the SDK hands to the contract with
    /// `build_shielded_bundle`, then assembles the full transaction the
    /// contract would broadcast (with the transparent inputs still unsigned).
    /// Returns the serialized transaction and the previous outputs its
    /// sighash commits to.
    #[allow(clippy::too_many_arguments)]
    fn build_test_transaction(
        params: zcash_protocol::consensus::Network,
        height: BlockHeight,
        expiry_height: BlockHeight,
        input_value: u64,
        change_value: u64,
        padding: zcash_primitives::transaction::builder::BundlePadding,
        recipient: orchard::Address,
        amount: u64,
        memo: MemoBytes,
        fee: OrchardFee,
    ) -> (
        Vec<u8>,
        zcash_transparent::sighash::TransparentSigningContext<Zatoshis>,
    ) {
        let (pool, _) = shielded_pool_and_circuit(&params, height).unwrap();
        let builder = test_builder(
            params,
            height,
            expiry_height,
            input_value,
            change_value,
            padding,
        );
        let signing_context = zcash_transparent::sighash::TransparentSigningContext::new(
            builder
                .transparent_inputs()
                .iter()
                .map(|input| (input.outpoint().clone(), input.coin().clone()))
                .collect(),
            Vec::new(),
        );
        let transparent_bundle = zcash_transparent::bundle::Bundle::from_parts(
            builder
                .transparent_inputs()
                .iter()
                .map(|input| {
                    zcash_transparent::bundle::TxIn::from_parts(
                        input.outpoint().clone(),
                        zcash_transparent::address::Script::default(),
                        u32::MAX,
                    )
                })
                .collect(),
            builder.transparent_outputs().to_vec(),
            Vec::new(),
            Vec::new(),
            zcash_transparent::bundle::Authorized,
        );

        let bundle_bytes = build_shielded_bundle(builder, recipient, amount, memo, fee).unwrap();

        let branch_id = BranchId::for_height(&params, height);
        let bundle = match pool {
            ShieldedPool::Orchard => {
                zcash_primitives::transaction::components::orchard::read_v5_bundle(
                    &bundle_bytes[..],
                    branch_id,
                )
            }
            ShieldedPool::Ironwood => {
                zcash_primitives::transaction::components::orchard::read_v6_bundle(
                    &bundle_bytes[..],
                    branch_id,
                    pool.value_pool(),
                )
            }
        }
        .unwrap()
        .unwrap();
        assert_eq!(
            i64::from(*bundle.value_balance()),
            -i64::try_from(amount).unwrap()
        );

        let tx_data = match pool {
            ShieldedPool::Orchard => {
                TransactionData::<zcash_primitives::transaction::Authorized>::from_parts(
                    TxVersion::V5,
                    branch_id,
                    0,
                    expiry_height,
                    Some(transparent_bundle),
                    None,
                    None,
                    Some(bundle),
                )
                .unwrap()
            }
            ShieldedPool::Ironwood => TransactionData::from_parts_v6(
                branch_id,
                0,
                expiry_height,
                Some(transparent_bundle),
                None,
                None,
                Some(bundle),
            ),
        };
        let mut tx_bytes = Vec::new();
        tx_data.freeze().unwrap().write(&mut tx_bytes).unwrap();
        (tx_bytes, signing_context)
    }

    /// Round-trips the transaction from `build_test_transaction` through the
    /// wire format and checks its shielded bundle against the sighash computed
    /// from that transaction — independently of the SDK's own sighash path.
    fn assert_bundle_valid_in_transaction(
        params: zcash_protocol::consensus::Network,
        height: BlockHeight,
        expiry_height: BlockHeight,
        input_value: u64,
        change_value: u64,
        amount: u64,
        fee: OrchardFee,
    ) {
        let (pool, circuit_version) = shielded_pool_and_circuit(&params, height).unwrap();
        let (tx_bytes, signing_context) = build_test_transaction(
            params,
            height,
            expiry_height,
            input_value,
            change_value,
            zcash_primitives::transaction::builder::BundlePadding::UNPADDED,
            test_recipient(),
            amount,
            MemoBytes::empty(),
            fee,
        );

        let tx = zcash_primitives::transaction::Transaction::read(
            &tx_bytes[..],
            BranchId::for_height(&params, height),
        )
        .unwrap();
        assert_eq!(tx.version(), pool.tx_version());
        assert_eq!(tx.expiry_height(), expiry_height);

        let sighash_data =
            PrecomputedSighashData::new_zip244_with_context(tx.into_data(), &(), &signing_context)
                .unwrap();
        let sighash: [u8; 32] = *sighash_data
            .signature_hash(&SignableInput::Shielded)
            .unwrap()
            .as_ref();
        let bundle = match pool {
            ShieldedPool::Orchard => sighash_data.tx().orchard_bundle(),
            ShieldedPool::Ironwood => sighash_data.tx().ironwood_bundle(),
        }
        .unwrap();
        validate_shielded_bundle(bundle, sighash, circuit_version).unwrap();
    }

    /// NU8 (testnet): a withdrawal whose gas fee exceeds the ZIP 317 fee goes
    /// to the Ironwood pool in a V6 transaction under the NU8 branch ID.
    #[test]
    fn test_build_shielded_bundle_nu8_withdrawal() {
        let height = BlockHeight::from_u32(4_726_100);
        assert_eq!(
            u32::from(BranchId::for_height(
                &zcash_protocol::consensus::Network::TestNetwork,
                height
            )),
            0x42e1_3092
        );
        assert_bundle_valid_in_transaction(
            zcash_protocol::consensus::Network::TestNetwork,
            height,
            height + 100,
            100_000,
            40_000,
            50_000,
            OrchardFee::Zip317,
        );
    }

    /// NU8 (mainnet): a refund with a fixed fee, no change and no expiry.
    #[test]
    fn test_build_shielded_bundle_nu8_refund() {
        assert_bundle_valid_in_transaction(
            zcash_protocol::consensus::Network::MainNetwork,
            BlockHeight::from_u32(3_685_100),
            BlockHeight::from_u32(0),
            100_000,
            0,
            90_000,
            OrchardFee::Fixed(10_000),
        );
    }

    /// A withdrawal whose outputs leave less than the ZIP 317 fee is rejected.
    #[test]
    fn test_build_shielded_bundle_rejects_fee_below_zip317() {
        let height = BlockHeight::from_u32(4_726_100);
        let builder = test_builder(
            zcash_protocol::consensus::Network::TestNetwork,
            height,
            height + 100,
            100_000,
            49_999,
            zcash_primitives::transaction::builder::BundlePadding::UNPADDED,
        );
        assert!(build_shielded_bundle(
            builder,
            test_recipient(),
            50_000,
            MemoBytes::empty(),
            OrchardFee::Zip317
        )
        .is_err());
    }

    #[test]
    fn test_parse_utxo_path_valid() {
        let path = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@0";
        let result = parse_utxo_path(path);
        assert!(result.is_ok());
        let (txid, vout) = result.unwrap();
        assert_eq!(vout, 0);
        // txid.to_string() returns the same hex as input (bitcoin crate handles display)
        assert_eq!(
            txid.to_string(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn test_parse_utxo_path_with_vout() {
        let path = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@42";
        let result = parse_utxo_path(path);
        assert!(result.is_ok());
        let (_, vout) = result.unwrap();
        assert_eq!(vout, 42);
    }

    #[test]
    fn test_parse_utxo_path_invalid_no_separator() {
        let path = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let result = parse_utxo_path(path);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_utxo_path_invalid_txid() {
        let path = "not_a_valid_txid@0";
        let result = parse_utxo_path(path);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_utxo_path_invalid_vout() {
        let path = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef@notanumber";
        let result = parse_utxo_path(path);
        assert!(result.is_err());
    }

    /// `Memo::from_str` accepts a short text payload, pads with zeros when it is
    /// encoded, and `Memo::try_from` round-trips it back to the original UTF-8
    /// string. This is the path `get_orchard_raw_with_memo` uses to embed a memo
    /// in the shielded output, so the round-trip proves the bytes survive encoding.
    #[test]
    fn test_memo_bytes_short_text_round_trip() {
        let memo_text = "swap-id-test-001";
        let memo_bytes = Memo::from_str(memo_text).unwrap().encode();

        // Raw layout: input bytes, then zero padding to 512.
        let arr = memo_bytes.as_array();
        assert_eq!(&arr[..memo_text.len()], memo_text.as_bytes());
        assert!(arr[memo_text.len()..].iter().all(|&b| b == 0));

        // ZIP-302 round-trip: the recipient parses this back as a text memo.
        let memo = zcash_protocol::memo::Memo::try_from(&memo_bytes).unwrap();
        let zcash_protocol::memo::Memo::Text(text) = memo else {
            panic!("expected Memo::Text, got {memo:?}");
        };
        let s: String = text.into();
        assert_eq!(s, memo_text);
    }

    /// Boundary: a 512-byte memo is exactly the Zcash limit and must be accepted.
    #[test]
    fn test_memo_bytes_max_length_accepted() {
        let memo = "x".repeat(512);
        let memo_bytes = Memo::from_str(&memo).unwrap().encode();
        assert_eq!(&memo_bytes.as_array()[..], memo.as_bytes());
    }

    /// Boundary: 513 bytes must fail with `Error::TooLong`. This is the validation
    /// `get_orchard_raw_with_memo` relies on to reject oversized memos at the SDK
    /// boundary.
    #[test]
    fn test_memo_bytes_oversize_rejected() {
        let memo = "x".repeat(513);
        assert!(Memo::from_str(&memo).is_err());
    }

    /// `Memo::from_str("")` uses the same empty-memo sentinel as `MemoBytes::empty`.
    /// This keeps `Some("")` and `None` aligned with the crate's canonical text
    /// memo API instead of emitting an all-zero empty text memo.
    #[test]
    fn test_empty_string_encodes_as_no_memo() {
        let none_memo = MemoBytes::empty();
        let empty_string = Memo::from_str("").unwrap().encode();

        assert_eq!(none_memo.as_array()[0], 0xF6);
        assert_eq!(empty_string.as_array()[0], 0xF6);
        assert_eq!(none_memo, empty_string);

        let parsed_none = zcash_protocol::memo::Memo::try_from(&none_memo).unwrap();
        let parsed_empty_string = zcash_protocol::memo::Memo::try_from(&empty_string).unwrap();
        assert!(matches!(parsed_none, zcash_protocol::memo::Memo::Empty));
        assert!(matches!(
            parsed_empty_string,
            zcash_protocol::memo::Memo::Empty
        ));
    }
}
