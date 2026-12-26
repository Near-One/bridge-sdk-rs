pub mod address;
pub mod anchor_fill;

pub use anchor_fill::choose_utxos_anchor_fill;

use crate::address::UTXOAddress;
use address::Network;
use bitcoin::consensus::deserialize;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction as BtcTransaction, TxOut, Txid};
use k256::elliptic_curve::subtle::CtOption;
use omni_types::ChainKind;
use serde_with::{serde_as, DisplayFromStr};
use std::collections::HashMap;
use zcash_address::unified;
use zcash_address::unified::Container;
use zcash_address::unified::Encoding;
use zcash_primitives::transaction::fees::{
    transparent::InputSize,
    zip317::{FeeRule, P2PKH_STANDARD_OUTPUT_SIZE},
    FeeRule as _,
};
use zcash_protocol::consensus::{BlockHeight, MainNetwork};
use zcash_transparent::bundle::pq::OUTPUT_BYTES as PQ_OUTPUT_BYTES;

#[serde_as]
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct UTXO {
    pub path: String,
    pub tx_bytes: Vec<u8>,
    pub vout: u32,
    #[serde_as(as = "DisplayFromStr")]
    pub balance: u64,
}

#[serde_as]
#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct InputPoint {
    pub utxo: UTXO,
    pub out_point: OutPoint,
}

pub fn utxo_to_out_points(utxos: Vec<(String, UTXO)>) -> Result<Vec<OutPoint>, String> {
    utxos
        .into_iter()
        .map(|(txid, utxo)| {
            let txid_str = txid
                .split('@')
                .next()
                .ok_or_else(|| format!("Invalid txid format: {txid}"))?;

            let parsed_txid = txid_str.parse().map_err(|e| {
                format!("Failed to parse txid '{txid_str}' into bitcoin::Txid: {e}")
            })?;

            Ok(OutPoint::new(parsed_txid, utxo.vout))
        })
        .collect()
}

pub fn utxo_to_input_points(utxos: Vec<(String, UTXO)>) -> Result<Vec<InputPoint>, String> {
    let outputs = utxo_to_out_points(utxos.clone())?;
    Ok(utxos
        .into_iter()
        .zip(outputs)
        .map(|((_, utxo), out_point)| InputPoint { utxo, out_point })
        .collect())
}

/// Virtual size in vbytes of the fixed part of a `SegWit` transaction: version,
/// input and output counts, lock time and the `SegWit` marker, rounded up.
const BTC_TX_OVERHEAD_VSIZE: u64 = 12;

/// Virtual size in vbytes of a P2WPKH input. Every bridge UTXO is P2WPKH.
const BTC_P2WPKH_INPUT_VSIZE: u64 = 68;

/// Size in bytes of a P2WPKH output. The bridge's change address is P2WPKH.
const BTC_P2WPKH_OUTPUT_SIZE: u64 = 31;

/// Flat amount in satoshis that every Bitcoin fee adds on top of the fee rate.
const BTC_FEE_MARGIN: u64 = 141;

/// Returns the network fee of a transaction with `num_input` inputs and
/// `num_output` outputs that pay the bridge's change address.
///
/// - Bitcoin: see [`btc_gas_fee`]. `fee_rate` is in satoshis per 1,024 vbytes.
/// - Zcash: see [`zcash_gas_fee`]. `orchard` adds one Orchard action, and
///   `fee_rate` is ignored.
pub fn get_gas_fee(
    chain: ChainKind,
    num_input: u64,
    num_output: u64,
    fee_rate: u64,
    orchard: bool,
) -> u64 {
    if chain == ChainKind::Zcash {
        zcash_gas_fee(
            num_input,
            to_usize(num_output).saturating_mul(P2PKH_STANDARD_OUTPUT_SIZE),
            usize::from(orchard),
        )
    } else {
        btc_gas_fee(
            num_input,
            num_output.saturating_mul(BTC_P2WPKH_OUTPUT_SIZE),
            fee_rate,
        )
    }
}

/// Returns the Bitcoin network fee of a transaction with `num_input` P2WPKH
/// inputs and outputs of `output_size` bytes in total, at `fee_rate` satoshis
/// per 1,024 vbytes, plus a flat [`BTC_FEE_MARGIN`].
///
/// The bridge API's `/api/v3/btc/fee-rate` serves the rate in this unit
/// (sat/vB times 1,024) and prices its own fee quotes with the same formula,
/// so change the unit in both places together.
fn btc_gas_fee(num_input: u64, output_size: u64, fee_rate: u64) -> u64 {
    let vsize = BTC_TX_OVERHEAD_VSIZE
        .saturating_add(num_input.saturating_mul(BTC_P2WPKH_INPUT_VSIZE))
        .saturating_add(output_size);
    (fee_rate.saturating_mul(vsize) / 1024).saturating_add(BTC_FEE_MARGIN)
}

/// Returns the fee that the Zcash connector requires of a transaction with
/// `num_input` P2PKH inputs, transparent outputs of `transparent_output_size`
/// bytes in total and `shielded_action_count` Orchard (or Ironwood) actions.
///
/// This mirrors the connector's `zip317_min_fee`: the standard ZIP 317 rule at
/// height 0 on mainnet. At height 0 the rule charges 5,000 zatoshis per logical
/// action, with at least 2 actions, and counts 150 bytes per legacy input, on
/// every network. Do not pass the real height: from ZIP 2009 on, the rule
/// charges 1,000 zatoshis per action, less than the connector requires, and the
/// connector would reject the withdrawal.
///
/// Returns `u64::MAX` if the fee overflows, so that no budget covers it.
pub fn zcash_gas_fee(
    num_input: u64,
    transparent_output_size: usize,
    shielded_action_count: usize,
) -> u64 {
    FeeRule::standard()
        .fee_required(
            &MainNetwork,
            BlockHeight::from_u32(0),
            std::iter::repeat_n(InputSize::STANDARD_P2PKH, to_usize(num_input)),
            // ZIP 317 only uses the total size of the transparent outputs.
            [transparent_output_size],
            0,
            0,
            shielded_action_count,
            0,
        )
        .map_or(u64::MAX, u64::from)
}

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// The output that pays the recipient of a withdrawal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientOutput {
    /// A transparent output (P2PKH, P2SH, `SegWit` or Taproot) of
    /// `output_size` bytes: the value, the script length and the script.
    Transparent { output_size: usize },
    /// A Zcash Orchard output, in the shielded bundle of `chain_specific_data`.
    Orchard,
    /// A Zcash post-quantum P2SH (Bonsai, ZIP 273) output. The withdrawal names
    /// it with a PQ output script (see [`address::PQ_OUTPUT_SCRIPT_PREFIX`]).
    ZcashPq,
}

impl RecipientOutput {
    /// A transparent output that pays `script_pubkey`.
    pub fn transparent(script_pubkey: ScriptBuf) -> Self {
        Self::Transparent {
            output_size: TxOut {
                value: Amount::ZERO,
                script_pubkey,
            }
            .size(),
        }
    }

    /// Returns the output that pays `address` on `chain`. `orchard` tells
    /// whether the withdrawal pays a Zcash address through its Orchard receiver
    /// (see `OmniConnector::get_orchard_mode`).
    pub fn for_address(
        chain: ChainKind,
        address: &str,
        orchard: bool,
        network: Network,
    ) -> Result<Self, String> {
        if orchard {
            return Ok(Self::Orchard);
        }
        if chain == ChainKind::Zcash && contains_pq_address(address)? {
            return Ok(Self::ZcashPq);
        }
        let script_pubkey = UTXOAddress::parse(address, chain, network)?.script_pubkey()?;
        Ok(Self::transparent(script_pubkey))
    }
}

/// Returns the network fee of a withdrawal with `num_input` inputs, a recipient
/// output of kind `recipient` and `num_change` change outputs.
pub fn get_withdraw_gas_fee(
    chain: ChainKind,
    num_input: u64,
    num_change: u64,
    fee_rate: u64,
    recipient: RecipientOutput,
) -> u64 {
    if chain == ChainKind::Zcash {
        let change_size = to_usize(num_change).saturating_mul(P2PKH_STANDARD_OUTPUT_SIZE);
        return match recipient {
            RecipientOutput::Transparent { output_size } => {
                zcash_gas_fee(num_input, output_size.saturating_add(change_size), 0)
            }
            // The recipient is the only action of the Orchard bundle, and
            // `get_tx_outs_orchard` merges the change into one output.
            RecipientOutput::Orchard => zcash_gas_fee(
                num_input,
                P2PKH_STANDARD_OUTPUT_SIZE * usize::from(num_change > 0),
                1,
            ),
            RecipientOutput::ZcashPq => {
                zcash_gas_fee(num_input, PQ_OUTPUT_BYTES.saturating_add(change_size), 0)
            }
        };
    }

    let recipient_size = match recipient {
        RecipientOutput::Transparent { output_size } => {
            u64::try_from(output_size).unwrap_or(u64::MAX)
        }
        // Orchard and post-quantum outputs exist only on Zcash.
        RecipientOutput::Orchard | RecipientOutput::ZcashPq => BTC_P2WPKH_OUTPUT_SIZE,
    };
    btc_gas_fee(
        num_input,
        recipient_size.saturating_add(num_change.saturating_mul(BTC_P2WPKH_OUTPUT_SIZE)),
        fee_rate,
    )
}

#[allow(clippy::implicit_hasher)]
pub fn choose_utxos(
    amount: u128,
    utxos: HashMap<String, UTXO>,
) -> Result<(Vec<(String, UTXO)>, u128), String> {
    let mut utxo_list: Vec<(String, UTXO)> = utxos.into_iter().collect();
    utxo_list.sort_by_key(|b| std::cmp::Reverse(b.1.balance));

    let mut selected = Vec::new();
    let mut utxos_balance = 0;

    for utxo in utxo_list {
        utxos_balance += u128::from(utxo.1.balance);
        selected.push(utxo);

        if utxos_balance >= amount {
            break;
        }
    }

    Ok((selected, utxos_balance))
}

/// Greedy largest-first to determine the minimum number of inputs `n` needed to cover
/// `target = net_amount + change_num(n) * min_change_amount`. Returns `(n, target)`.
fn determine_optimal_n(
    net_amount: u128,
    min_change_amount: u128,
    change_num: impl Fn(usize) -> usize,
    utxos: &HashMap<String, UTXO>,
    max_input_num: usize,
) -> Result<(usize, u128), String> {
    let mut sorted_desc: Vec<&UTXO> = utxos.values().collect();
    sorted_desc.sort_by_key(|b| std::cmp::Reverse(b.balance));

    let mut sum: u128 = 0;
    let mut n: usize = 0;
    for u in sorted_desc {
        sum = sum.saturating_add(u128::from(u.balance));
        n += 1;
        let target = min_change_amount
            .checked_mul(change_num(n) as u128)
            .and_then(|change| change.checked_add(net_amount))
            .ok_or_else(|| "target overflow".to_string())?;
        if sum >= target {
            if n > max_input_num {
                return Err(format!(
                    "Need {n} inputs to cover target, exceeds max_input_num {max_input_num}"
                ));
            }
            return Ok((n, target));
        }
    }
    Err("UTXO pool cannot cover target".to_string())
}

/// Randomized iterative selection.
/// At each step picks a random UTXO from those whose balance satisfies
/// `balance * n_remaining >= remaining`
/// (equivalent to `balance >= remaining / n_remaining` but avoids integer-division loss).
fn choose_random_iterative<R: rand::Rng>(
    initial_target: u128,
    n_inputs: usize,
    utxos: HashMap<String, UTXO>,
    rng: &mut R,
) -> Result<Vec<(String, UTXO)>, String> {
    let mut pool: Vec<(String, UTXO)> = utxos.into_iter().collect();
    let mut selected: Vec<(String, UTXO)> = Vec::with_capacity(n_inputs);
    let mut remaining: u128 = initial_target;
    let mut n_remaining: usize = n_inputs;

    while remaining > 0 && n_remaining > 0 {
        let n_u128 = n_remaining as u128;
        let candidate_indices: Vec<usize> = pool
            .iter()
            .enumerate()
            .filter(|(_, (_, u))| u128::from(u.balance).saturating_mul(n_u128) >= remaining)
            .map(|(i, _)| i)
            .collect();

        if candidate_indices.is_empty() {
            return Err("No UTXO satisfies the per-step threshold".to_string());
        }

        let pick_idx = candidate_indices[rng.gen_range(0..candidate_indices.len())];
        let picked = pool.swap_remove(pick_idx);
        let picked_balance = u128::from(picked.1.balance);
        selected.push(picked);

        remaining = remaining.saturating_sub(picked_balance);
        n_remaining -= 1;
    }

    if remaining > 0 {
        return Err("Could not cover target within determined N inputs".to_string());
    }

    Ok(selected)
}

/// Result of UTXO selection. The caller constructs the PSBT outputs as:
/// - target_btc_address: `net_amount - gas_fee - user_payment`
/// - change_address: one TxOut per element of `change_amounts`
///
/// The protocol mining fee is implicitly `gas_fee` (i.e. `inputs - outputs == gas_fee`).
#[derive(Clone, Debug)]
pub struct UtxoSelection {
    pub selected: Vec<(String, UTXO)>,
    /// Extra amount the user pays beyond `gas_fee`. Non-zero only when dust-padding
    /// was applied: equals `min_change_amount - new_change`. The user receives less
    /// by this amount; the difference lands in the change-output (back to the pool).
    pub user_payment: u128,
    /// Sizes of change outputs. Possible cases:
    /// - empty: absorption (no change output, sum_inputs == net_amount exactly)
    /// - single: standard or padded change
    /// - multiple: split change (size constraint or passive management LOW zone)
    pub change_amounts: Vec<u128>,
}

/// Contract parameters relevant to withdraw UTXO selection. Mirrors a subset of
/// `Config` from the satoshi-bridge contract.
#[derive(Clone, Debug)]
pub struct WithdrawSelectionParams {
    pub min_change_amount: u128,
    pub max_change_amount: u128,
    pub max_withdrawal_input_number: usize,
    pub max_change_number: usize,
    /// Below this a withdrawal tries to split its change (LOW zone). May be a local
    /// preference, see [`WithdrawSelectionOverrides::split_below`].
    pub passive_management_lower_limit: u32,
    /// The limit the contract itself enforces; never overridden. At or above it the
    /// split is optional.
    pub contract_passive_management_lower_limit: u32,
    pub passive_management_upper_limit: u32,
    pub active_management_upper_limit: u32,
}

#[derive(Clone, Debug, Default)]
pub struct WithdrawSelectionOverrides {
    /// Replaces `active_management_upper_limit`: above this the withdraw path
    /// switches from the random selector to the consolidating anchor-fill one.
    pub algorithm_switch_threshold: Option<u32>,
    /// Replaces `passive_management_lower_limit`: below this a withdrawal
    /// splits change into more outputs than it consumes inputs. If no such
    /// split exists and the contract does not require one, the withdrawal
    /// falls back to the regular selection.
    pub split_below: Option<u32>,
    /// Replaces `passive_management_upper_limit`: above this a withdrawal
    /// consumes more inputs than it creates change outputs.
    pub merge_above: Option<u32>,
}

impl WithdrawSelectionOverrides {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.algorithm_switch_threshold.is_none()
            && self.split_below.is_none()
            && self.merge_above.is_none()
    }

    pub fn apply_to(&self, params: &mut WithdrawSelectionParams) {
        if let Some(threshold) = self.algorithm_switch_threshold {
            params.active_management_upper_limit = threshold;
        }
        if let Some(limit) = self.split_below {
            params.passive_management_lower_limit = limit;
        }
        if let Some(limit) = self.merge_above {
            params.passive_management_upper_limit = limit;
        }
    }
}

/// Splits `change` into `n` outputs each strictly less than `max_per_piece`
/// and at least `min_change_amount`. Returns Err if no valid split exists
/// within `max_change_number`.
pub(crate) fn split_change(
    change: u128,
    min_change_amount: u128,
    max_per_piece: u128,
    max_change_number: usize,
) -> Result<Vec<u128>, String> {
    if max_per_piece == 0 {
        return Err("Cannot split change: max_per_piece is zero".to_string());
    }
    let num_pieces_u128 = change.div_ceil(max_per_piece);
    let num_pieces: usize = num_pieces_u128
        .try_into()
        .map_err(|_| "num_pieces overflow".to_string())?;
    if num_pieces > max_change_number {
        return Err(format!(
            "Change {change} requires {num_pieces} pieces, exceeds max_change_number {max_change_number}"
        ));
    }
    let avg = change / num_pieces_u128;
    if avg < min_change_amount {
        return Err(format!(
            "Cannot split change {change} into {num_pieces} pieces of at least {min_change_amount} (avg {avg})"
        ));
    }
    let remainder: usize = (change % num_pieces_u128)
        .try_into()
        .expect("remainder fits in usize when num_pieces fits");
    let mut amounts = vec![avg; num_pieces];
    for amount in amounts.iter_mut().take(remainder) {
        *amount += 1;
    }
    Ok(amounts)
}

/// Validates the random selection against contract rules and applies repair if needed.
///
/// Iteratively drops the smallest selected UTXO while `change >= min_input`. After
/// each drop, evaluates the result:
/// - `change == 0` → absorption (no change output).
/// - `0 < change < min_change_amount` → pad change up to `min_change_amount`,
///   user pays the gap.
/// - `min_change_amount <= change < min_input` → standard. Single change output if
///   it fits under `max_change_amount` (or input_num == 1 where the contract doesn't
///   enforce that bound); otherwise split change into multiple outputs.
/// - `change >= min_input` → drop again.
///
/// Returns `Err` if dropping reduces sum below `net_amount`, selection becomes
/// empty, or change cannot be split within `max_change_number`.
fn validate_and_repair(
    mut selected: Vec<(String, UTXO)>,
    net_amount: u128,
    min_change_amount: u128,
    max_change_amount: u128,
    max_change_number: usize,
) -> Result<UtxoSelection, String> {
    loop {
        if selected.is_empty() {
            return Err("Selection became empty during repair".to_string());
        }

        let sum: u128 = selected.iter().map(|(_, u)| u128::from(u.balance)).sum();

        let change = sum
            .checked_sub(net_amount)
            .ok_or_else(|| "Selection no longer covers net_amount after dropping".to_string())?;

        // Absorption: sum equals net_amount exactly, no change output.
        if change == 0 {
            return Ok(UtxoSelection {
                selected,
                user_payment: 0,
                change_amounts: vec![],
            });
        }

        let min_input: u128 = selected
            .iter()
            .map(|(_, u)| u128::from(u.balance))
            .min()
            .expect("non-empty");

        // Dust zone: pad change up to min_change_amount; user covers the gap.
        // Only valid if `min_change_amount < min_input` (contract requires
        // each change-output to be strictly less than every input).
        if change < min_change_amount {
            if min_change_amount < min_input {
                let user_payment = min_change_amount - change;
                return Ok(UtxoSelection {
                    selected,
                    user_payment,
                    change_amounts: vec![min_change_amount],
                });
            }
            // Padding would create a change-output >= min_input. Drop and retry.
            let min_idx = selected
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, u))| u.balance)
                .map(|(i, _)| i)
                .expect("non-empty");
            selected.swap_remove(min_idx);
            continue;
        }

        // change >= min_change_amount. Standard valid if change < min_input.
        if change < min_input {
            // Decide whether to split. The contract's `change < max_change_amount`
            // rule applies only when `input_num > change_num`. With single input,
            // a single change output always sidesteps it.
            let num_inputs = selected.len();
            let need_split = num_inputs > 1 && change >= max_change_amount;

            let change_amounts = if need_split {
                let max_per_piece = std::cmp::min(max_change_amount, min_input).saturating_sub(1);
                split_change(change, min_change_amount, max_per_piece, max_change_number)?
            } else {
                vec![change]
            };

            return Ok(UtxoSelection {
                selected,
                user_payment: 0,
                change_amounts,
            });
        }

        // change >= min_input → drop the smallest UTXO and retry.
        let min_idx = selected
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, u))| u.balance)
            .map(|(i, _)| i)
            .expect("non-empty");
        selected.swap_remove(min_idx);
    }
}

/// Splits the change into `inputs + 1` outputs, each in `[min_change_amount, min_input)`,
/// dropping the smallest input while that is impossible. Never fails if `selected` covers
/// `net_amount + (inputs + 1) * min_change_amount`: a drop keeps that true, and a single
/// input always splits.
fn split_low_zone_change(
    mut selected: Vec<(String, UTXO)>,
    net_amount: u128,
    min_change_amount: u128,
) -> Result<UtxoSelection, String> {
    loop {
        selected.sort_by_key(|(_, u)| std::cmp::Reverse(u.balance));
        let min_input = selected.last().map_or(0, |(_, u)| u128::from(u.balance));
        let sum: u128 = selected.iter().map(|(_, u)| u128::from(u.balance)).sum();
        let change = sum
            .checked_sub(net_amount)
            .ok_or_else(|| "Selection no longer covers net_amount after dropping".to_string())?;

        let max_per_piece = min_input.saturating_sub(1);
        match split_into_n_pieces(change, min_change_amount, max_per_piece, selected.len() + 1) {
            Ok(change_amounts) => {
                return Ok(UtxoSelection {
                    selected,
                    user_payment: 0,
                    change_amounts,
                })
            }
            Err(e) if selected.len() <= 1 => return Err(e),
            Err(_) => selected.pop(),
        };
    }
}

/// HIGH zone (`pool_size > passive_upper`) requires `input_num > change_num`.
/// No automatic adjustment — returns `Err` if violated. No-op in the healthy zone.
fn enforce_high_zone(
    selection: UtxoSelection,
    pool_size: u32,
    params: &WithdrawSelectionParams,
) -> Result<UtxoSelection, String> {
    let input_num = selection.selected.len();
    let change_num = selection.change_amounts.len();

    if pool_size > params.passive_management_upper_limit && input_num <= change_num {
        return Err(format!(
            "Passive management HIGH zone violation: input_num ({input_num}) <= \
             change_num ({change_num}); pool needs to be consolidated via active management first"
        ));
    }

    Ok(selection)
}

/// Splits `total` into exactly `num_pieces` pieces, each in `[min_per_piece, max_per_piece]`.
fn split_into_n_pieces(
    total: u128,
    min_per_piece: u128,
    max_per_piece: u128,
    num_pieces: usize,
) -> Result<Vec<u128>, String> {
    if num_pieces == 0 {
        return Err("num_pieces must be positive".to_string());
    }
    if max_per_piece == 0 {
        return Err("max_per_piece is zero".to_string());
    }
    let n_u128 = num_pieces as u128;
    let avg = total / n_u128;
    let remainder_u128 = total % n_u128;
    let remainder: usize = remainder_u128
        .try_into()
        .expect("remainder < num_pieces fits in usize");
    let max_piece = if remainder > 0 { avg + 1 } else { avg };

    if avg < min_per_piece {
        return Err(format!(
            "Cannot split {total} into {num_pieces} pieces of at least {min_per_piece} (avg = {avg})"
        ));
    }
    if max_piece > max_per_piece {
        return Err(format!(
            "Cannot split {total} into {num_pieces} pieces of at most {max_per_piece} (max piece = {max_piece})"
        ));
    }
    let mut amounts = vec![avg; num_pieces];
    for amount in amounts.iter_mut().take(remainder) {
        *amount += 1;
    }
    Ok(amounts)
}

/// Picks UTXOs to cover `net_amount` such that the resulting change is at least
/// `min_change_amount` (avoiding the dust-zone where change ∈ (0, min_change_amount)).
///
/// LOW zone (`pool_size < passive_management_lower_limit`) splits the change into
/// `inputs + 1` outputs. If no selection allows that, it is an `Err` when the contract
/// requires the split, otherwise the algorithm below applies.
///
/// Algorithm:
/// 0. If `pool_size > passive_management_upper_limit` (HIGH zone), filter out UTXOs
///    with `balance > net_amount`. This forces multi-input or 1-input absorption,
///    both of which trivially satisfy `input_num > change_num` (the HIGH zone rule).
///    Single-input + 1-change is impossible after this filter.
/// 1. Greedy largest-first determines the minimum number of inputs N
///    needed to cover `net_amount + min_change_amount`.
/// 2. Randomized iterative pick: at each step, the candidate pool is UTXOs
///    with `balance >= remaining / n_remaining` (compared via multiplication
///    to avoid integer-division loss). One candidate is picked uniformly at random.
/// 3. Validation and repair: while `change >= min_input`, drop the smallest selected
///    UTXO and re-evaluate. Terminates with absorption / padding / standard / split
///    change output, or `Err` if no valid configuration is reachable
///    (see `validate_and_repair`).
/// 4. In HIGH zone, fails if `input_num <= change_num`.
#[allow(clippy::implicit_hasher)]
pub fn choose_utxos_random<R: rand::Rng>(
    net_amount: u128,
    utxos: HashMap<String, UTXO>,
    pool_size: u32,
    params: &WithdrawSelectionParams,
    rng: &mut R,
) -> Result<UtxoSelection, String> {
    let min_change = params.min_change_amount;

    if pool_size < params.passive_management_lower_limit {
        let max_inputs = std::cmp::min(
            params.max_withdrawal_input_number,
            params.max_change_number.saturating_sub(1),
        );
        match determine_optimal_n(net_amount, min_change, |n| n + 1, &utxos, max_inputs) {
            Ok((n, target)) => {
                let selected = choose_random_iterative(target, n, utxos, rng)?;
                return split_low_zone_change(selected, net_amount, min_change);
            }
            Err(e) if pool_size < params.contract_passive_management_lower_limit => {
                return Err(format!("LOW zone: {e}"));
            }
            Err(_) => {} // The split is only a local preference.
        }
    }

    // HIGH zone: drop UTXOs that alone would push us into single-input territory.
    // We keep UTXOs with balance <= net_amount (absorption-friendly threshold).
    let utxos = if pool_size > params.passive_management_upper_limit {
        utxos
            .into_iter()
            .filter(|(_, u)| u128::from(u.balance) <= net_amount)
            .collect()
    } else {
        utxos
    };

    let max_inputs = params.max_withdrawal_input_number;
    let (n, target) = determine_optimal_n(net_amount, min_change, |_| 1, &utxos, max_inputs)?;
    let selected = choose_random_iterative(target, n, utxos, rng)?;
    let selection = validate_and_repair(
        selected,
        net_amount,
        params.min_change_amount,
        params.max_change_amount,
        params.max_change_number,
    )?;
    enforce_high_zone(selection, pool_size, params)
}

/// Maximum number of `choose_utxos_random` attempts inside
/// [`choose_utxos_random_no_payment`] before giving up.
pub const MAX_NO_PAYMENT_RETRIES: usize = 10;

/// Wrapper around [`choose_utxos_random`] that rejects selections where the user has to
/// pay anything beyond the gas fee (i.e. `user_payment > 0`, dust-zone padding). Retries
/// up to [`MAX_NO_PAYMENT_RETRIES`] times with fresh random rolls, whether an attempt
/// failed or landed in the dust zone; returns the first selection with
/// `user_payment == 0`, or the error of the last attempt.
#[allow(clippy::implicit_hasher)]
pub fn choose_utxos_random_no_payment<R: rand::Rng>(
    net_amount: u128,
    utxos: HashMap<String, UTXO>,
    pool_size: u32,
    params: &WithdrawSelectionParams,
    rng: &mut R,
) -> Result<UtxoSelection, String> {
    let mut last_err = String::new();
    for _ in 0..MAX_NO_PAYMENT_RETRIES {
        match choose_utxos_random(net_amount, utxos.clone(), pool_size, params, rng) {
            Ok(selection) if selection.user_payment == 0 => return Ok(selection),
            Ok(selection) => {
                last_err = format!(
                    "Failed to find UTXO selection without user_payment after \
                     {MAX_NO_PAYMENT_RETRIES} attempts (last attempt required user_payment={})",
                    selection.user_payment
                );
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Which UTXO a [`ActiveManagementPlan::Split`] consumes.
#[derive(Clone, Debug)]
pub enum SplitInput {
    Largest,
    Smallest,
    /// Keyed as `"{txid}@{vout}"`.
    Utxo(String),
}

impl std::str::FromStr for SplitInput {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "largest" => Ok(Self::Largest),
            "smallest" => Ok(Self::Smallest),
            key => {
                let (txid, vout) = key.split_once('@').ok_or_else(|| {
                    format!("expected 'largest', 'smallest' or a 'txid@vout' key, got '{key}'")
                })?;
                let txid: Txid = txid
                    .parse()
                    .map_err(|e| format!("Invalid txid '{txid}' in '{key}': {e}"))?;
                let vout: u32 = vout
                    .parse()
                    .map_err(|e| format!("Invalid vout '{vout}' in '{key}': {e}"))?;

                Ok(Self::Utxo(format!("{txid}@{vout}")))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum ActiveManagementPlan {
    Merge {
        input_number: usize,
        prefer_largest: bool,
        /// Skip any UTXO larger than this
        per_utxo_cap: Option<u128>,
        /// Skip any UTXO that would push the merged total to this or above,
        /// keeping the single output a valid change piece for the contract.
        max_total: Option<u128>,
    },
    Split {
        output_number: usize,
        input: SplitInput,
    },
}

/// Builds the inputs and outputs for an active UTXO-management transaction
/// from an explicit [`ActiveManagementPlan`].
#[allow(clippy::implicit_hasher)]
#[allow(clippy::too_many_arguments)]
pub fn plan_active_management(
    utxos: &HashMap<String, UTXO>,
    plan: &ActiveManagementPlan,
    fee_rate: u64,
    change_address: &str,
    min_deposit_amount: u64,
    chain: ChainKind,
    network: Network,
) -> Result<(Vec<OutPoint>, Vec<TxOut>), String> {
    let mut sorted: Vec<(&String, &UTXO)> = utxos.iter().collect();
    sorted.sort_by(|(left_key, left), (right_key, right)| {
        left.balance
            .cmp(&right.balance)
            .then_with(|| left_key.cmp(right_key))
    });

    match *plan {
        ActiveManagementPlan::Merge {
            input_number,
            prefer_largest,
            per_utxo_cap,
            max_total,
        } => merge(
            &sorted,
            input_number,
            prefer_largest,
            per_utxo_cap,
            max_total,
            fee_rate,
            change_address,
            chain,
            network,
        ),
        ActiveManagementPlan::Split {
            output_number,
            ref input,
        } => split(
            &sorted,
            utxos,
            output_number,
            input,
            fee_rate,
            change_address,
            min_deposit_amount,
            chain,
            network,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn merge(
    sorted: &[(&String, &UTXO)],
    input_number: usize,
    prefer_largest: bool,
    per_utxo_cap: Option<u128>,
    max_total: Option<u128>,
    fee_rate: u64,
    change_address: &str,
    chain: ChainKind,
    network: Network,
) -> Result<(Vec<OutPoint>, Vec<TxOut>), String> {
    if input_number < 2 {
        return Err(format!(
            "Merge needs at least 2 inputs to shrink the pool (got input_number={input_number})"
        ));
    }

    let mut selected: Vec<(String, UTXO)> = Vec::with_capacity(input_number);
    let mut total: u64 = 0;
    let mut skipped_by_cap = 0usize;

    let walk: Box<dyn Iterator<Item = &(&String, &UTXO)>> = if prefer_largest {
        Box::new(sorted.iter().rev())
    } else {
        Box::new(sorted.iter())
    };

    for (key, utxo) in walk {
        if selected.len() == input_number {
            break;
        }
        let balance = u128::from(utxo.balance);
        if per_utxo_cap.is_some_and(|cap| balance > cap) {
            skipped_by_cap += 1;
            continue;
        }
        let next_total = u128::from(total)
            .checked_add(balance)
            .ok_or_else(|| "Merged total overflows u128".to_string())?;
        if max_total.is_some_and(|cap| next_total >= cap) {
            skipped_by_cap += 1;
            continue;
        }
        total = total
            .checked_add(utxo.balance)
            .ok_or_else(|| "Merged total overflows u64".to_string())?;
        selected.push(((*key).clone(), (*utxo).clone()));
    }

    if selected.len() < input_number {
        return Err(format!(
            "Merge asked for {input_number} inputs but only {} of the {} pool UTXOs are eligible \
             ({skipped_by_cap} excluded by per_utxo_cap/max_total)",
            selected.len(),
            sorted.len()
        ));
    }

    let num_inputs = u64::try_from(selected.len())
        .map_err(|e| format!("Error on convert usize into u64: {e}"))?;
    let gas_fee = get_gas_fee(chain, num_inputs, 1, fee_rate, false);
    let amount = total
        .checked_sub(gas_fee)
        .ok_or_else(|| format!("Merged total {total} does not cover the mining fee {gas_fee}"))?;
    if amount == 0 {
        return Err(format!(
            "Merged total {total} leaves nothing after the mining fee {gas_fee}"
        ));
    }

    let out_points = utxo_to_out_points(selected)?;
    let tx_outs = get_tx_outs_utxo_management(change_address, 1, amount, chain, network)?;

    Ok((out_points, tx_outs))
}

#[allow(clippy::too_many_arguments)]
fn split(
    sorted: &[(&String, &UTXO)],
    utxos: &HashMap<String, UTXO>,
    output_number: usize,
    input: &SplitInput,
    fee_rate: u64,
    change_address: &str,
    min_deposit_amount: u64,
    chain: ChainKind,
    network: Network,
) -> Result<(Vec<OutPoint>, Vec<TxOut>), String> {
    if output_number < 2 {
        return Err(format!(
            "Split needs at least 2 outputs to grow the pool (got output_number={output_number})"
        ));
    }
    if min_deposit_amount == 0 {
        return Err("min_deposit_amount must be positive".to_string());
    }

    let (key, utxo) = match input {
        SplitInput::Largest => sorted
            .last()
            .map(|(k, u)| ((*k).clone(), (*u).clone()))
            .ok_or_else(|| "UTXO pool is empty".to_string())?,
        SplitInput::Smallest => sorted
            .first()
            .map(|(k, u)| ((*k).clone(), (*u).clone()))
            .ok_or_else(|| "UTXO pool is empty".to_string())?,
        SplitInput::Utxo(key) => utxos
            .get(key)
            .map(|u| (key.clone(), u.clone()))
            .ok_or_else(|| format!("UTXO '{key}' is not in the pool"))?,
    };

    let mut outputs = u64::try_from(output_number)
        .map_err(|e| format!("Error on convert usize into u64: {e}"))?;

    let (outputs, amount) = loop {
        if outputs < 2 {
            return Err(format!(
                "Cannot split UTXO '{key}' holding {} sat into at least 2 outputs of \
                 {min_deposit_amount} sat at fee rate {fee_rate}",
                utxo.balance
            ));
        }
        let gas_fee = get_gas_fee(chain, 1, outputs, fee_rate, false);
        if let Some(amount) = utxo.balance.checked_sub(gas_fee) {
            if amount / outputs >= min_deposit_amount {
                break (outputs, amount);
            }
        }
        outputs -= 1;
    };

    let out_points = utxo_to_out_points(vec![(key, utxo)])?;
    let tx_outs = get_tx_outs_utxo_management(change_address, outputs, amount, chain, network)?;

    Ok((out_points, tx_outs))
}

pub fn get_tx_outs_multi(
    target_btc_address: &str,
    target_amount: u64,
    change_address: &str,
    change_amounts: &[u64],
    chain: ChainKind,
    network: Network,
) -> Result<Vec<TxOut>, String> {
    let btc_recipient_address = UTXOAddress::parse(target_btc_address, chain, network)
        .map_err(|e| format!("Invalid target UTXO address '{target_btc_address}': {e}"))?;
    let btc_recipient_script_pubkey = btc_recipient_address.script_pubkey().map_err(|e| {
        format!("Failed to get script_pubkey for target UTXO address '{target_btc_address}': {e}")
    })?;

    let mut res = vec![TxOut {
        value: Amount::from_sat(target_amount),
        script_pubkey: btc_recipient_script_pubkey,
    }];

    if !change_amounts.is_empty() {
        let change_address_parsed = UTXOAddress::parse(change_address, chain, network)
            .map_err(|e| format!("Invalid change UTXO address '{change_address}': {e}"))?;
        let change_script_pubkey = change_address_parsed.script_pubkey().map_err(|e| {
            format!("Failed to get script_pubkey for change UTXO address '{change_address}': {e}")
        })?;
        for &amt in change_amounts {
            res.push(TxOut {
                value: Amount::from_sat(amt),
                script_pubkey: change_script_pubkey.clone(),
            });
        }
    }

    Ok(res)
}

/// Builds `tx_outs` for an Orchard-shielded Zcash recipient. The recipient
/// receives funds via the Orchard bundle (carried in `chain_specific_data`),
/// not via a transparent output, so `tx_outs[0]` is only an amount sentinel
/// for downstream code and its `script_pubkey` is intentionally empty.
/// Change uses the transparent `change_address`.
///
/// The Orchard tx builder accepts a single optional transparent change
/// (`get_orchard_raw`'s `tx_out_change: Option<&TxOut>`), and the orchard
/// fee model assumes one transparent output. UTXO selection may legitimately
/// produce multiple change pieces (passive management LOW zone splits change
/// into `input_num + 1` pieces); they are aggregated into one output here
/// rather than silently dropped or hard-failed.
pub fn get_tx_outs_orchard(
    target_amount: u64,
    change_address: &str,
    change_amounts: &[u64],
    chain: ChainKind,
    network: Network,
) -> Result<Vec<TxOut>, String> {
    let total_change: u64 = change_amounts
        .iter()
        .try_fold(0u64, |acc, &x| acc.checked_add(x))
        .ok_or_else(|| "Orchard change amount sum overflows u64".to_string())?;

    let mut res = vec![TxOut {
        value: Amount::from_sat(target_amount),
        script_pubkey: ScriptBuf::new(),
    }];

    if total_change > 0 {
        let change_address_parsed = UTXOAddress::parse(change_address, chain, network)
            .map_err(|e| format!("Invalid change UTXO address '{change_address}': {e}"))?;
        let change_script_pubkey = change_address_parsed.script_pubkey().map_err(|e| {
            format!("Failed to get script_pubkey for change UTXO address '{change_address}': {e}")
        })?;
        // The Orchard tx builder (`get_builder_with_transparent` in zcash.rs)
        // hard-codes `TransparentAddress::PublicKeyHash` and extracts the hash
        // from a P2PKH script layout (`script[3..23]`). A non-P2PKH change
        // script would yield a malformed transparent output and lose the
        // change. Reject here so the failure is loud and local.
        if !change_script_pubkey.is_p2pkh() {
            return Err(format!(
                "Orchard mode requires a P2PKH transparent change address; \
                 '{change_address}' produced a non-P2PKH script"
            ));
        }
        res.push(TxOut {
            value: Amount::from_sat(total_change),
            script_pubkey: change_script_pubkey,
        });
    }

    Ok(res)
}

pub fn get_tx_outs(
    target_btc_address: &str,
    amount: u64,
    change_address: &str,
    change_amount: u64,
    chain: ChainKind,
    network: Network,
) -> Result<Vec<TxOut>, String> {
    let btc_recipient_address = UTXOAddress::parse(target_btc_address, chain, network)
        .map_err(|e| format!("Invalid target UTXO address '{target_btc_address}': {e}"))?;
    let btc_recipient_script_pubkey = btc_recipient_address.script_pubkey().map_err(|e| {
        format!("Failed to get script_pubkey for target UTXO address '{target_btc_address}': {e}")
    })?;

    let mut res = vec![TxOut {
        value: Amount::from_sat(amount),
        script_pubkey: btc_recipient_script_pubkey,
    }];

    if change_amount > 0 {
        let change_address = UTXOAddress::parse(change_address, chain, network)
            .map_err(|e| format!("Invalid change UTXO address '{change_address}': {e}"))?;
        let change_script_pubkey = change_address.script_pubkey().map_err(|e| {
            format!("Failed to get script_pubkey for change UTXO address '{change_address}': {e}")
        })?;
        res.push(TxOut {
            value: Amount::from_sat(change_amount),
            script_pubkey: change_script_pubkey,
        });
    }

    Ok(res)
}

pub fn get_tx_outs_script_pubkey(
    btc_recipient_script_pubkey: ScriptBuf,
    amount: u64,
    change_script_pubkey: ScriptBuf,
    change_amount: u64,
) -> Vec<TxOut> {
    let mut res = vec![TxOut {
        value: Amount::from_sat(amount),
        script_pubkey: btc_recipient_script_pubkey,
    }];

    if change_amount > 0 {
        res.push(TxOut {
            value: Amount::from_sat(change_amount),
            script_pubkey: change_script_pubkey,
        });
    }

    res
}
pub fn bytes_to_btc_transaction(tx_bytes: &[u8]) -> BtcTransaction {
    deserialize(tx_bytes).expect("Deserialization tx_bytes failed")
}

pub fn get_tx_outs_utxo_management(
    change_address: &str,
    output_amount: u64,
    amount: u64,
    chain: ChainKind,
    network: Network,
) -> Result<Vec<TxOut>, String> {
    let change_address = UTXOAddress::parse(change_address, chain, network)
        .map_err(|e| format!("Invalid change UTXO address '{change_address}': {e}"))?;
    let change_script_pubkey = change_address.script_pubkey().map_err(|e| {
        format!("Failed to get script_pubkey for change UTXO address '{change_address}': {e}")
    })?;

    if output_amount == 0 {
        return Err("output_amount must be positive".to_string());
    }

    let one_amount = amount / output_amount;
    let mut res = vec![TxOut {
        value: Amount::from_sat(amount - one_amount * (output_amount - 1)),
        script_pubkey: change_script_pubkey.clone(),
    }];

    for _ in 0..output_amount - 1 {
        res.push(TxOut {
            value: Amount::from_sat(one_amount),
            script_pubkey: change_script_pubkey.clone(),
        });
    }

    Ok(res)
}

pub fn extract_orchard_address(uaddress: &str) -> Result<CtOption<orchard::Address>, String> {
    let (_, _, ua) = unified::Address::decode(uaddress)
        .map_err(|err| format!("Invalid unified address {err}"))?;
    let mut parsed_address = None;
    for receiver in ua.items() {
        if let unified::Receiver::Orchard(orchard_receiver) = receiver {
            parsed_address = Some(orchard_receiver);
        }
    }
    Ok(orchard::Address::from_raw_address_bytes(
        &parsed_address.ok_or_else(|| "No orchard address found in unified address".to_string())?,
    ))
}

pub fn contains_orchard_address(address: &str) -> Result<bool, String> {
    Ok(zcash_address_receivers(address)?.has_orchard)
}

/// Whether the Zcash `address` has a P2PKH or P2SH receiver. A post-quantum
/// receiver does not count; see [`contains_pq_address`].
pub fn contains_transparent_address(address: &str) -> Result<bool, String> {
    Ok(zcash_address_receivers(address)?.has_transparent)
}

/// Whether the Zcash `address` is a Unified Address with a post-quantum P2SH
/// (ZIP 273) receiver.
pub fn contains_pq_address(address: &str) -> Result<bool, String> {
    Ok(zcash_address_receivers(address)?.has_pq)
}

struct ZcashAddressReceivers {
    has_orchard: bool,
    has_transparent: bool,
    has_pq: bool,
}

impl zcash_address::TryFromAddress for ZcashAddressReceivers {
    type Error = &'static str;

    fn try_from_transparent_p2pkh(
        _net: zcash_protocol::consensus::NetworkType,
        _data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self {
            has_orchard: false,
            has_transparent: true,
            has_pq: false,
        })
    }

    fn try_from_transparent_p2sh(
        _net: zcash_protocol::consensus::NetworkType,
        _data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self {
            has_orchard: false,
            has_transparent: true,
            has_pq: false,
        })
    }

    fn try_from_tex(
        _net: zcash_protocol::consensus::NetworkType,
        _data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        Ok(Self {
            has_orchard: false,
            has_transparent: true,
            has_pq: false,
        })
    }

    fn try_from_unified(
        _net: zcash_protocol::consensus::NetworkType,
        data: unified::Address,
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        let mut has_orchard = false;
        let mut has_transparent = false;
        let mut has_pq = false;
        for receiver in data.items() {
            match receiver {
                unified::Receiver::Orchard(_) => has_orchard = true,
                unified::Receiver::P2pkh(_) | unified::Receiver::P2sh(_) => {
                    has_transparent = true;
                }
                unified::Receiver::PqP2sh(_) => has_pq = true,
                _ => {}
            }
        }
        Ok(Self {
            has_orchard,
            has_transparent,
            has_pq,
        })
    }
}

fn zcash_address_receivers(address: &str) -> Result<ZcashAddressReceivers, String> {
    let parsed = zcash_address::ZcashAddress::try_from_encoded(address)
        .map_err(|err| format!("Invalid Zcash address: {err}"))?;
    parsed
        .convert::<ZcashAddressReceivers>()
        .map_err(|err| format!("Unsupported Zcash address: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::base58;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    // Transparent P2PKH (`t1...`) mainnet address from the reported bug.
    const TRANSPARENT_P2PKH_MAINNET: &str = "t1Yuiss7kdrddAkaAQjtHctsZPG3uKj4f2o";

    // Encodes a fresh Zcash mainnet P2SH (`t3...`) address from a 20-byte
    // script hash so the test does not depend on a specific live address.
    fn synthetic_t3_mainnet(script_hash: [u8; 20]) -> String {
        let mut prefixed = Vec::with_capacity(22);
        prefixed.extend_from_slice(&[0x1C, 0xBD]);
        prefixed.extend_from_slice(&script_hash);
        base58::encode_check(&prefixed)
    }

    // Orchard-only unified mainnet address from the reported bug. It contains
    // no transparent receiver, so `UTXOAddress::script_pubkey()` cannot derive
    // a transparent script for it.
    const ORCHARD_ONLY_UNIFIED_MAINNET: &str = "u15a97e324mckwx89t0ucxytpd7v3pfzey7daldrk4mwu3u55ej39f6v7myqjxw0e098hnhyp0tvfgfnxj8swt22rl4f77a8wrg9zjynh9dwj20lf232h7yzfr0v53l2s824l22l63xwlxyypnxkx9qq7dd249pj565q7490fey5czu2pm";

    /// Testnet `tutest` address with one Bonsai receiver (commitment `0x5a` x 32).
    const BONSAI_ONLY_TESTNET: &str = "tutest1tl5hjynp4f4xnuu46qrg6mk5vd8n9aq2ghusycfzasxpp3eztuqllnanlm8nqquga6ezyd0j7vly0d0cjchsr4qy";

    fn orchard_and_bonsai_testnet() -> String {
        use zcash_address::unified::{Encoding, PqP2shReceiver, PqScheme, Receiver, Revision};
        use zcash_address::ToAddress;
        let items = vec![
            unified::Uitem::Data(Receiver::Orchard([0x22; 43])),
            unified::Uitem::Data(Receiver::PqP2sh(PqP2shReceiver::from_parts(
                PqScheme::BONSAI,
                [0x33; 32],
            ))),
        ];
        let ua = unified::Address::try_from_items(Revision::R2, items).unwrap();
        zcash_address::ZcashAddress::from_unified(zcash_protocol::consensus::NetworkType::Test, ua)
            .encode()
    }

    #[test]
    fn bonsai_only_address_classification() {
        assert_eq!(contains_pq_address(BONSAI_ONLY_TESTNET), Ok(true));
        assert_eq!(contains_transparent_address(BONSAI_ONLY_TESTNET), Ok(false));
        assert_eq!(contains_orchard_address(BONSAI_ONLY_TESTNET), Ok(false));
    }

    #[test]
    fn orchard_and_bonsai_address_classification() {
        let address = orchard_and_bonsai_testnet();
        assert_eq!(contains_pq_address(&address), Ok(true));
        assert_eq!(contains_transparent_address(&address), Ok(false));
        assert_eq!(contains_orchard_address(&address), Ok(true));
    }

    #[test]
    fn legacy_addresses_have_no_pq_receiver() {
        assert_eq!(contains_pq_address(TRANSPARENT_P2PKH_MAINNET), Ok(false));
        assert_eq!(contains_pq_address(ORCHARD_ONLY_UNIFIED_MAINNET), Ok(false));
    }

    #[test]
    fn recipient_output_for_address() {
        let testnet = Network::Testnet;
        assert_eq!(
            RecipientOutput::for_address(ChainKind::Zcash, BONSAI_ONLY_TESTNET, false, testnet),
            Ok(RecipientOutput::ZcashPq)
        );
        let orchard_and_bonsai = orchard_and_bonsai_testnet();
        assert_eq!(
            RecipientOutput::for_address(ChainKind::Zcash, &orchard_and_bonsai, true, testnet),
            Ok(RecipientOutput::Orchard)
        );
        assert_eq!(
            RecipientOutput::for_address(ChainKind::Zcash, &orchard_and_bonsai, false, testnet),
            Ok(RecipientOutput::ZcashPq)
        );
    }

    #[test]
    fn get_tx_outs_multi_pays_bonsai_recipient_with_pq_output_script() {
        let mut change_address = vec![0x1D, 0x25];
        change_address.extend_from_slice(&[0x44; 20]);
        let change_address = base58::encode_check(&change_address);
        let outs = get_tx_outs_multi(
            BONSAI_ONLY_TESTNET,
            100_000,
            &change_address,
            &[50_000],
            ChainKind::Zcash,
            Network::Testnet,
        )
        .unwrap();

        assert_eq!(outs.len(), 2);
        let mut expected = vec![0x04, 0x21, 0x01];
        expected.extend_from_slice(&[0x5a; 32]);
        assert_eq!(outs[0].script_pubkey.as_bytes(), expected.as_slice());
        assert_eq!(outs[0].value.to_sat(), 100_000);
        assert!(outs[1].script_pubkey.is_p2pkh());
    }

    /// Recipient outputs of each size the fee tests use.
    const P2PKH: RecipientOutput = RecipientOutput::Transparent { output_size: 34 };
    const P2SH: RecipientOutput = RecipientOutput::Transparent { output_size: 32 };
    const P2WPKH: RecipientOutput = RecipientOutput::Transparent { output_size: 31 };
    const P2TR: RecipientOutput = RecipientOutput::Transparent { output_size: 43 };

    /// Fees the Zcash connector requires: 5,000 zatoshis per ZIP 317 logical
    /// action, at least 2 actions. Output actions are the total output size over
    /// 34 bytes, rounded up; an Orchard action adds one.
    #[test]
    fn zcash_withdraw_gas_fee_matches_connector_min_fee() {
        let zcash = ChainKind::Zcash;
        let cases = [
            // (inputs, change outputs, recipient, fee)
            // 1 action, raised to the 2 grace actions.
            (1, 0, P2PKH, 10_000),
            (1, 0, P2SH, 10_000),
            (1, 1, P2PKH, 10_000),
            (3, 1, P2PKH, 15_000),
            // P2SH (32) + 2 x P2PKH (34) = 100 bytes: 3 actions.
            (1, 2, P2SH, 15_000),
            // PQ (42) alone: 2 actions; with one change (76 bytes): 3 actions.
            (1, 0, RecipientOutput::ZcashPq, 10_000),
            (1, 1, RecipientOutput::ZcashPq, 15_000),
            (2, 2, RecipientOutput::ZcashPq, 20_000),
            // Orchard: max(inputs, merged change) + 1 action.
            (1, 0, RecipientOutput::Orchard, 10_000),
            (1, 1, RecipientOutput::Orchard, 10_000),
            (3, 2, RecipientOutput::Orchard, 20_000),
        ];
        for (num_input, num_change, recipient, fee) in cases {
            assert_eq!(
                get_withdraw_gas_fee(zcash, num_input, num_change, 0, recipient),
                fee,
                "in={num_input} change={num_change} recipient={recipient:?}"
            );
        }

        // Active management: a merge into one output and a split of one input.
        assert_eq!(get_gas_fee(zcash, 25, 1, 0, false), 125_000);
        assert_eq!(get_gas_fee(zcash, 1, 10, 0, false), 50_000);
        assert_eq!(get_gas_fee(zcash, 1, 1, 0, false), 10_000);
    }

    #[test]
    fn btc_gas_fee_reads_fee_rate_per_1024_vbytes() {
        // 10 sat/vB. 12 + 68 + 2 x 31 = 142 vB, plus the 141 sat margin.
        let fee_rate = 10 * 1024;
        assert_eq!(get_gas_fee(ChainKind::Btc, 1, 2, fee_rate, false), 1_561);
        assert_eq!(
            get_withdraw_gas_fee(ChainKind::Btc, 1, 1, fee_rate, P2WPKH),
            1_561
        );
        // A Taproot recipient output is 43 bytes: 154 vB.
        assert_eq!(
            get_withdraw_gas_fee(ChainKind::Btc, 1, 1, fee_rate, P2TR),
            1_681
        );
    }

    #[test]
    fn withdraw_gas_fee_matches_get_gas_fee_for_standard_outputs() {
        for num_input in 1..=4u64 {
            for num_change in 0..=2u64 {
                assert_eq!(
                    get_withdraw_gas_fee(ChainKind::Btc, num_input, num_change, 2_000, P2WPKH),
                    get_gas_fee(ChainKind::Btc, num_input, 1 + num_change, 2_000, false)
                );
                assert_eq!(
                    get_withdraw_gas_fee(ChainKind::Zcash, num_input, num_change, 0, P2PKH),
                    get_gas_fee(ChainKind::Zcash, num_input, 1 + num_change, 0, false)
                );
                assert_eq!(
                    get_withdraw_gas_fee(
                        ChainKind::Zcash,
                        num_input,
                        num_change,
                        0,
                        RecipientOutput::Orchard
                    ),
                    get_gas_fee(ChainKind::Zcash, num_input, 1, 0, true)
                );
            }
        }
    }

    #[test]
    fn recipient_output_has_the_size_of_the_address_script() {
        let cases = [
            (
                ChainKind::Btc,
                "bc1qtgjgs0vz4ffaez59y64vytjp6034rpezgyh8jt",
                P2WPKH,
            ),
            (
                ChainKind::Btc,
                "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                P2TR,
            ),
            (ChainKind::Zcash, TRANSPARENT_P2PKH_MAINNET, P2PKH),
        ];
        for (chain, address, expected) in cases {
            assert_eq!(
                RecipientOutput::for_address(chain, address, false, Network::Mainnet),
                Ok(expected),
                "{address}"
            );
        }
        let t3 = synthetic_t3_mainnet([7; 20]);
        assert_eq!(
            RecipientOutput::for_address(ChainKind::Zcash, &t3, false, Network::Mainnet),
            Ok(P2SH)
        );
    }

    #[test]
    fn transparent_p2pkh_address_has_no_orchard() {
        assert_eq!(
            contains_orchard_address(TRANSPARENT_P2PKH_MAINNET),
            Ok(false)
        );
    }

    #[test]
    fn transparent_p2pkh_address_is_transparent() {
        assert_eq!(
            contains_transparent_address(TRANSPARENT_P2PKH_MAINNET),
            Ok(true)
        );
    }

    #[test]
    fn invalid_address_returns_error() {
        assert!(contains_orchard_address("not-a-zcash-address").is_err());
        assert!(contains_transparent_address("not-a-zcash-address").is_err());
    }

    fn tex_mainnet_from_t1(t1: &str) -> String {
        use zcash_address::ToAddress;
        let data = base58::decode_check(t1).unwrap();
        let hash: [u8; 20] = data[2..].try_into().unwrap();
        zcash_address::ZcashAddress::from_tex(zcash_protocol::consensus::NetworkType::Main, hash)
            .encode()
    }

    #[test]
    fn tex_address_is_transparent_without_orchard() {
        let tex = tex_mainnet_from_t1(TRANSPARENT_P2PKH_MAINNET);
        assert_eq!(contains_transparent_address(&tex), Ok(true));
        assert_eq!(contains_orchard_address(&tex), Ok(false));
    }

    #[test]
    fn orchard_only_unified_address_classification() {
        assert_eq!(
            contains_orchard_address(ORCHARD_ONLY_UNIFIED_MAINNET),
            Ok(true)
        );
        assert_eq!(
            contains_transparent_address(ORCHARD_ONLY_UNIFIED_MAINNET),
            Ok(false)
        );
    }

    #[test]
    fn get_tx_outs_orchard_uses_empty_script_for_recipient() {
        let change_address = "t1Yuiss7kdrddAkaAQjtHctsZPG3uKj4f2o";
        let outs = get_tx_outs_orchard(
            100_000,
            change_address,
            &[50_000],
            ChainKind::Zcash,
            Network::Mainnet,
        )
        .expect("orchard tx_outs build succeeds for orchard-only recipient");

        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].value.to_sat(), 100_000);
        assert!(outs[0].script_pubkey.is_empty());
        assert_eq!(outs[1].value.to_sat(), 50_000);
        assert!(!outs[1].script_pubkey.is_empty());
    }

    #[test]
    fn get_tx_outs_orchard_no_change_returns_single_out() {
        let outs = get_tx_outs_orchard(
            100_000,
            "t1Yuiss7kdrddAkaAQjtHctsZPG3uKj4f2o",
            &[],
            ChainKind::Zcash,
            Network::Mainnet,
        )
        .expect("orchard tx_outs build succeeds without change");

        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].value.to_sat(), 100_000);
        assert!(outs[0].script_pubkey.is_empty());
    }

    #[test]
    fn get_tx_outs_orchard_aggregates_multi_change() {
        let outs = get_tx_outs_orchard(
            100_000,
            "t1Yuiss7kdrddAkaAQjtHctsZPG3uKj4f2o",
            &[20_000, 30_000, 7_000],
            ChainKind::Zcash,
            Network::Mainnet,
        )
        .expect("orchard tx_outs build aggregates multi-change");
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].value.to_sat(), 100_000);
        assert!(outs[0].script_pubkey.is_empty());
        assert_eq!(outs[1].value.to_sat(), 57_000);
        assert!(!outs[1].script_pubkey.is_empty());
    }

    #[test]
    fn get_tx_outs_orchard_rejects_change_amount_overflow() {
        let err = get_tx_outs_orchard(
            100_000,
            "t1Yuiss7kdrddAkaAQjtHctsZPG3uKj4f2o",
            &[u64::MAX, 1],
            ChainKind::Zcash,
            Network::Mainnet,
        )
        .expect_err("orchard tx_outs must reject u64 overflow on change sum");
        assert!(err.contains("overflows"), "unexpected error: {err}");
    }

    #[test]
    fn zcash_t3_mainnet_parses_as_p2sh() {
        let script_hash = [0x42u8; 20];
        let t3 = synthetic_t3_mainnet(script_hash);
        let parsed = UTXOAddress::parse(&t3, ChainKind::Zcash, Network::Mainnet)
            .expect("Zcash P2SH (t3) must parse");

        let script = parsed.script_pubkey().expect("t3 must yield a script");
        assert!(script.is_p2sh(), "expected P2SH script, got: {script:?}");
        assert_eq!(&script.as_bytes()[2..22], &script_hash);
        assert_eq!(parsed.to_string(), t3, "t3 address must roundtrip");
    }

    #[test]
    fn zcash_t3_classified_as_transparent() {
        let t3 = synthetic_t3_mainnet([0u8; 20]);
        assert_eq!(contains_orchard_address(&t3), Ok(false));
        assert_eq!(contains_transparent_address(&t3), Ok(true));
    }

    #[test]
    fn get_tx_outs_orchard_rejects_p2sh_change_address() {
        let t3 = synthetic_t3_mainnet([0u8; 20]);
        let err = get_tx_outs_orchard(100_000, &t3, &[50_000], ChainKind::Zcash, Network::Mainnet)
            .expect_err("orchard mode must reject P2SH change addresses");
        assert!(
            err.contains("requires a P2PKH transparent change address"),
            "expected non-P2PKH change rejection, got: {err}"
        );
    }

    #[test]
    fn get_tx_outs_supports_p2sh_recipient() {
        let t3 = synthetic_t3_mainnet([0x42u8; 20]);
        let outs = get_tx_outs(
            &t3,
            100_000,
            "t1Yuiss7kdrddAkaAQjtHctsZPG3uKj4f2o",
            50_000,
            ChainKind::Zcash,
            Network::Mainnet,
        )
        .expect("tx_outs build succeeds for P2SH recipient");

        assert_eq!(outs.len(), 2);
        assert!(outs[0].script_pubkey.is_p2sh());
        assert!(outs[1].script_pubkey.is_p2pkh());
    }

    // The active-management tests run on Zcash, whose fee is
    // `5000 * max(num_input, num_output)` (see `get_gas_fee`).

    const ZCASH_CHANGE_ADDRESS: &str = TRANSPARENT_P2PKH_MAINNET;

    fn mk_utxo(idx: usize, balance: u64) -> (String, UTXO) {
        (
            format!("{idx:064x}@0"),
            UTXO {
                path: format!("m/0/{idx}"),
                tx_bytes: vec![],
                vout: 0,
                balance,
            },
        )
    }

    fn management_pool() -> HashMap<String, UTXO> {
        [10_000, 20_000, 30_000, 100_000]
            .into_iter()
            .enumerate()
            .map(|(i, balance)| mk_utxo(i, balance))
            .collect()
    }

    fn run_plan_with_min(
        pool: &HashMap<String, UTXO>,
        plan: &ActiveManagementPlan,
        min_deposit_amount: u64,
    ) -> Result<(Vec<OutPoint>, Vec<TxOut>), String> {
        plan_active_management(
            pool,
            plan,
            0,
            ZCASH_CHANGE_ADDRESS,
            min_deposit_amount,
            ChainKind::Zcash,
            Network::Mainnet,
        )
    }

    /// Floor of 1 sat: the plan is then driven purely by the requested counts,
    /// which keeps the merge cases and the even-split cases readable.
    fn run_plan(
        pool: &HashMap<String, UTXO>,
        plan: &ActiveManagementPlan,
    ) -> Result<(Vec<OutPoint>, Vec<TxOut>), String> {
        run_plan_with_min(pool, plan, 1)
    }

    fn balances(pool: &HashMap<String, UTXO>, out_points: &[OutPoint]) -> Vec<u64> {
        out_points
            .iter()
            .map(|op| pool[&format!("{}@{}", op.txid, op.vout)].balance)
            .collect()
    }

    fn merge_plan(input_number: usize, prefer_largest: bool) -> ActiveManagementPlan {
        ActiveManagementPlan::Merge {
            input_number,
            prefer_largest,
            per_utxo_cap: None,
            max_total: None,
        }
    }

    #[test]
    fn merge_consumes_smallest_utxos_into_one_output() {
        let pool = management_pool();
        let (out_points, tx_outs) = run_plan(&pool, &merge_plan(3, false)).unwrap();

        assert_eq!(balances(&pool, &out_points), vec![10_000, 20_000, 30_000]);
        assert_eq!(tx_outs.len(), 1);
        // 60_000 in, fee = 5000 * max(3, 1).
        assert_eq!(tx_outs[0].value.to_sat(), 60_000 - 15_000);
    }

    #[test]
    fn merge_prefer_largest_walks_from_the_other_end() {
        let pool = management_pool();
        let (out_points, tx_outs) = run_plan(&pool, &merge_plan(2, true)).unwrap();

        assert_eq!(balances(&pool, &out_points), vec![100_000, 30_000]);
        assert_eq!(tx_outs[0].value.to_sat(), 130_000 - 10_000);
    }

    #[test]
    fn merge_skips_utxos_above_per_utxo_cap() {
        let pool = management_pool();
        let plan = ActiveManagementPlan::Merge {
            input_number: 2,
            prefer_largest: true,
            per_utxo_cap: Some(25_000),
            max_total: None,
        };
        let (out_points, _) = run_plan(&pool, &plan).unwrap();

        // 100k and 30k are over the cap, so the largest-first walk lands on 20k and 10k.
        assert_eq!(balances(&pool, &out_points), vec![20_000, 10_000]);
    }

    #[test]
    fn merge_skips_utxos_that_would_breach_max_total() {
        let pool = management_pool();
        let plan = ActiveManagementPlan::Merge {
            input_number: 2,
            prefer_largest: false,
            per_utxo_cap: None,
            max_total: Some(35_000),
        };
        let (out_points, _) = run_plan(&pool, &plan).unwrap();

        // 10k + 20k = 30k fits; adding 30k or 100k would reach the cap.
        assert_eq!(balances(&pool, &out_points), vec![10_000, 20_000]);
    }

    #[test]
    fn merge_reports_how_many_utxos_were_eligible() {
        let pool = management_pool();
        let plan = ActiveManagementPlan::Merge {
            input_number: 3,
            prefer_largest: false,
            per_utxo_cap: Some(25_000),
            max_total: None,
        };
        let err = run_plan(&pool, &plan).unwrap_err();

        assert!(err.contains("only 2"), "{err}");
        assert!(err.contains("2 excluded"), "{err}");
    }

    #[test]
    fn merge_needs_at_least_two_inputs() {
        let pool = management_pool();
        assert!(run_plan(&pool, &merge_plan(1, false))
            .unwrap_err()
            .contains("at least 2 inputs"));
    }

    #[test]
    fn merge_rejects_a_total_below_the_fee() {
        let pool: HashMap<String, UTXO> = [1, 2]
            .into_iter()
            .enumerate()
            .map(|(i, b)| mk_utxo(i, b))
            .collect();
        // fee = 5000 * max(2, 1) = 10_000 against a 3 sat total.
        assert!(run_plan(&pool, &merge_plan(2, false))
            .unwrap_err()
            .contains("does not cover the mining fee"));
    }

    #[test]
    fn split_breaks_the_largest_utxo_into_even_pieces() {
        let pool = management_pool();
        let plan = ActiveManagementPlan::Split {
            output_number: 4,
            input: SplitInput::Largest,
        };
        let (out_points, tx_outs) = run_plan(&pool, &plan).unwrap();

        assert_eq!(balances(&pool, &out_points), vec![100_000]);
        // fee = 5000 * max(1, 4) = 20_000, so 80_000 across 4 outputs.
        assert_eq!(
            tx_outs.iter().map(|o| o.value.to_sat()).collect::<Vec<_>>(),
            vec![20_000; 4]
        );
    }

    #[test]
    fn split_can_target_the_smallest_or_a_named_utxo() {
        // The default pool's smallest UTXO is exactly the two-output fee, so use
        // a pool where either end survives it.
        let pool: HashMap<String, UTXO> = [30_000, 100_000]
            .into_iter()
            .enumerate()
            .map(|(i, balance)| mk_utxo(i, balance))
            .collect();

        let plan = ActiveManagementPlan::Split {
            output_number: 2,
            input: SplitInput::Smallest,
        };
        let (out_points, tx_outs) = run_plan(&pool, &plan).unwrap();
        assert_eq!(balances(&pool, &out_points), vec![30_000]);
        assert_eq!(
            tx_outs.iter().map(|o| o.value.to_sat()).collect::<Vec<_>>(),
            vec![10_000; 2]
        );

        let plan = ActiveManagementPlan::Split {
            output_number: 2,
            input: SplitInput::Utxo(mk_utxo(1, 0).0),
        };
        let (out_points, _) = run_plan(&pool, &plan).unwrap();
        assert_eq!(balances(&pool, &out_points), vec![100_000]);
    }

    #[test]
    fn largest_and_smallest_break_ties_on_the_utxo_key() {
        // Three UTXOs at the same balance: the pick must not depend on
        // `HashMap` iteration order, which varies between processes.
        let pool: HashMap<String, UTXO> = (0..3).map(|i| mk_utxo(i, 1_025_000)).collect();

        let pick = |input: SplitInput| {
            let plan = ActiveManagementPlan::Split {
                output_number: 2,
                input,
            };
            let (out_points, _) = run_plan(&pool, &plan).unwrap();
            format!("{}@{}", out_points[0].txid, out_points[0].vout)
        };

        let mut keys: Vec<&String> = pool.keys().collect();
        keys.sort();
        assert_eq!(&pick(SplitInput::Smallest), *keys.first().unwrap());
        assert_eq!(&pick(SplitInput::Largest), *keys.last().unwrap());

        // Repeat runs in the same process still agree, and so must runs in a
        // fresh process, which is what the ordering guarantees.
        assert_eq!(pick(SplitInput::Largest), pick(SplitInput::Largest));
    }

    #[test]
    fn split_rejects_an_unknown_utxo_key() {
        let pool = management_pool();
        let plan = ActiveManagementPlan::Split {
            output_number: 2,
            input: SplitInput::Utxo("deadbeef@1".to_owned()),
        };
        assert!(run_plan(&pool, &plan)
            .unwrap_err()
            .contains("is not in the pool"));
    }

    #[test]
    fn split_needs_at_least_two_outputs() {
        let pool = management_pool();
        let plan = ActiveManagementPlan::Split {
            output_number: 1,
            input: SplitInput::Largest,
        };
        assert!(run_plan(&pool, &plan)
            .unwrap_err()
            .contains("at least 2 outputs"));
    }

    #[test]
    fn split_shrinks_output_number_to_keep_pieces_above_min_deposit() {
        // 100k at a 10k floor: 4 outputs cost 20k fee and leave 20k pieces, but
        // at a 30k floor only 2 outputs clear it (10k fee, 45k pieces).
        let pool: HashMap<String, UTXO> = std::iter::once(mk_utxo(0, 100_000)).collect();
        let plan = ActiveManagementPlan::Split {
            output_number: 4,
            input: SplitInput::Largest,
        };

        let (_, tx_outs) = run_plan_with_min(&pool, &plan, 10_000).unwrap();
        assert_eq!(tx_outs.len(), 4);

        let (_, tx_outs) = run_plan_with_min(&pool, &plan, 30_000).unwrap();
        assert_eq!(tx_outs.len(), 2);
        assert_eq!(
            tx_outs.iter().map(|o| o.value.to_sat()).collect::<Vec<_>>(),
            vec![45_000; 2]
        );
    }

    #[test]
    fn split_rejects_a_balance_too_small_for_two_pieces() {
        let pool: HashMap<String, UTXO> = std::iter::once(mk_utxo(0, 20_001)).collect();
        let plan = ActiveManagementPlan::Split {
            output_number: 4,
            input: SplitInput::Largest,
        };
        // Down at 2 outputs the fee is 10_000, leaving 10_001 for pieces of
        // 5_000 — below a 20_000 floor, so no shape works.
        let err = run_plan_with_min(&pool, &plan, 20_000).unwrap_err();
        assert!(err.contains("at least 2 outputs"), "{err}");
    }

    #[test]
    fn split_rejects_a_zero_min_deposit_amount() {
        let pool = management_pool();
        let plan = ActiveManagementPlan::Split {
            output_number: 2,
            input: SplitInput::Largest,
        };
        let err = run_plan_with_min(&pool, &plan, 0).unwrap_err();
        assert!(err.contains("min_deposit_amount must be positive"), "{err}");
    }

    #[test]
    fn get_tx_outs_utxo_management_rejects_zero_outputs() {
        let err = get_tx_outs_utxo_management(
            ZCASH_CHANGE_ADDRESS,
            0,
            100_000,
            ChainKind::Zcash,
            Network::Mainnet,
        )
        .expect_err("zero outputs must not divide by zero");
        assert!(err.contains("output_amount must be positive"), "{err}");
    }

    /// PR-318 shape check on Bitcoin, whose fee actually depends on `fee_rate`
    /// and on the output count: outputs plus fee must equal the spent input,
    /// and no piece may fall below the floor.
    #[test]
    fn split_conserves_value_and_clears_the_floor_on_bitcoin() {
        const BTC_CHANGE_ADDRESS: &str = "bc1qtgjgs0vz4ffaez59y64vytjp6034rpezgyh8jt";
        const FEE_RATE: u64 = 5;
        const MIN_DEPOSIT: u64 = 5_000;

        let pool: HashMap<String, UTXO> = [100_000, 500_000, 2_000_000]
            .into_iter()
            .enumerate()
            .map(|(i, balance)| mk_utxo(i, balance))
            .collect();

        let (out_points, tx_outs) = plan_active_management(
            &pool,
            &ActiveManagementPlan::Split {
                output_number: 10,
                input: SplitInput::Largest,
            },
            FEE_RATE,
            BTC_CHANGE_ADDRESS,
            MIN_DEPOSIT,
            ChainKind::Btc,
            Network::Mainnet,
        )
        .unwrap();

        assert_eq!(balances(&pool, &out_points), vec![2_000_000]);

        let out_number = u64::try_from(tx_outs.len()).unwrap();
        let fee = get_gas_fee(ChainKind::Btc, 1, out_number, FEE_RATE, false);
        let out_total: u64 = tx_outs.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(out_total + fee, 2_000_000);

        for out in &tx_outs {
            assert!(out.value.to_sat() >= MIN_DEPOSIT, "{:?}", out.value);
        }
    }

    #[test]
    fn split_input_parses_the_named_ends() {
        assert!(matches!("largest".parse(), Ok(SplitInput::Largest)));
        assert!(matches!("smallest".parse(), Ok(SplitInput::Smallest)));
    }

    #[test]
    fn split_input_canonicalises_a_utxo_key() {
        let key = format!("{:064x}@7", 1);
        assert!(matches!(key.parse::<SplitInput>(), Ok(SplitInput::Utxo(k)) if k == key));

        let sloppy = format!("{:064X}@007", 1);
        assert!(matches!(sloppy.parse::<SplitInput>(), Ok(SplitInput::Utxo(k)) if k == key));
    }

    #[test]
    fn split_input_rejects_malformed_utxo_keys() {
        let txid = format!("{:064x}", 1);
        for value in [
            "deadbeef@1",
            "largest@0",
            &txid,
            &format!("{txid}@"),
            &format!("{txid}@x"),
            &format!("{txid}@-1"),
            &format!("{txid}@0@0"),
        ] {
            assert!(
                value.parse::<SplitInput>().is_err(),
                "'{value}' should not parse"
            );
        }
    }

    fn contract_params() -> WithdrawSelectionParams {
        WithdrawSelectionParams {
            min_change_amount: 537,
            max_change_amount: 2_500_000_000,
            max_withdrawal_input_number: 23,
            max_change_number: 10,
            passive_management_lower_limit: 10,
            contract_passive_management_lower_limit: 10,
            passive_management_upper_limit: 6000,
            active_management_upper_limit: 4000,
        }
    }

    #[test]
    fn empty_overrides_leave_the_contract_values_alone() {
        let overrides = WithdrawSelectionOverrides::default();
        assert!(overrides.is_empty());

        let mut params = contract_params();
        overrides.apply_to(&mut params);

        assert_eq!(params.active_management_upper_limit, 4000);
        assert_eq!(params.passive_management_lower_limit, 10);
        assert_eq!(params.passive_management_upper_limit, 6000);
    }

    #[test]
    fn overrides_replace_only_the_fields_that_are_set() {
        let overrides = WithdrawSelectionOverrides {
            algorithm_switch_threshold: Some(500),
            ..Default::default()
        };
        assert!(!overrides.is_empty());

        let mut params = contract_params();
        overrides.apply_to(&mut params);

        assert_eq!(params.active_management_upper_limit, 500);
        assert_eq!(params.passive_management_lower_limit, 10);
        assert_eq!(params.passive_management_upper_limit, 6000);
        assert_eq!(params.max_withdrawal_input_number, 23);
        assert_eq!(params.min_change_amount, 537);
    }

    #[test]
    fn overrides_can_replace_every_threshold() {
        let overrides = WithdrawSelectionOverrides {
            algorithm_switch_threshold: Some(500),
            split_below: Some(50),
            merge_above: Some(800),
        };

        let mut params = contract_params();
        overrides.apply_to(&mut params);

        assert_eq!(params.active_management_upper_limit, 500);
        assert_eq!(params.passive_management_lower_limit, 50);
        assert_eq!(params.contract_passive_management_lower_limit, 10);
        assert_eq!(params.passive_management_upper_limit, 800);
    }

    /// Mainnet BTC params with the relayer's `split_below = 1000`.
    fn low_zone_params(contract_lower_limit: u32) -> WithdrawSelectionParams {
        WithdrawSelectionParams {
            passive_management_lower_limit: 1000,
            contract_passive_management_lower_limit: contract_lower_limit,
            ..contract_params()
        }
    }

    fn pool(balances: &[u64]) -> HashMap<String, UTXO> {
        balances
            .iter()
            .enumerate()
            .map(|(i, &balance)| {
                let utxo = UTXO {
                    path: String::new(),
                    tx_bytes: vec![],
                    vout: 0,
                    balance,
                };
                (format!("{i:064x}@0"), utxo)
            })
            .collect()
    }

    fn select(
        net_amount: u128,
        balances: &[u64],
        params: &WithdrawSelectionParams,
        seed: u64,
    ) -> Result<UtxoSelection, String> {
        choose_utxos_random_no_payment(
            net_amount,
            pool(balances),
            balances.len() as u32,
            params,
            &mut StdRng::seed_from_u64(seed),
        )
    }

    /// The checks of `check_withdraw_psbt_valid` in the satoshi-bridge contract.
    fn assert_contract_accepts(
        selection: &UtxoSelection,
        net_amount: u128,
        pool_size: u32,
        params: &WithdrawSelectionParams,
    ) {
        let inputs: Vec<u128> = selection
            .selected
            .iter()
            .map(|(_, u)| u128::from(u.balance))
            .collect();
        let changes = &selection.change_amounts;
        let min_input = *inputs.iter().min().expect("at least one input");

        assert_eq!(selection.user_payment, 0);
        assert_eq!(
            inputs.iter().sum::<u128>() - changes.iter().sum::<u128>(),
            net_amount
        );
        assert!(inputs.len() <= params.max_withdrawal_input_number);
        assert!(changes.len() <= params.max_change_number);
        for &change in changes {
            assert!(change >= params.min_change_amount, "{selection:?}");
            assert!(change < min_input, "{selection:?}");
            if inputs.len() > changes.len() {
                assert!(change < params.max_change_amount, "{selection:?}");
            }
        }
        if pool_size < params.contract_passive_management_lower_limit {
            assert!(inputs.len() < changes.len(), "{selection:?}");
        } else if pool_size > params.passive_management_upper_limit {
            assert!(inputs.len() > changes.len(), "{selection:?}");
        }
    }

    #[test]
    fn low_zone_keeps_the_second_input_when_its_change_can_be_split() {
        for seed in 0..100 {
            let selection =
                select(999_900, &[1_000_000, 900_000], &low_zone_params(0), seed).unwrap();
            assert_eq!(selection.selected.len(), 2);
            assert_eq!(selection.change_amounts, vec![300_034, 300_033, 300_033]);
        }
    }

    #[test]
    fn low_zone_falls_back_only_when_the_contract_allows_it() {
        let selection = select(999_000, &[1_000_000], &low_zone_params(0), 0).unwrap();
        assert_eq!(selection.selected.len(), 1);
        assert_eq!(selection.change_amounts, vec![1000]);

        // The contract's limit is exclusive: a pool of exactly that size may fall back.
        assert!(select(999_000, &[1_000_000], &low_zone_params(1), 0).is_ok());

        let err = select(999_000, &[1_000_000], &low_zone_params(1000), 0).unwrap_err();
        assert!(err.contains("LOW zone"), "{err}");
    }

    #[test]
    fn low_zone_never_picks_an_input_too_small_to_split() {
        let mut balances = vec![5_000_000; 9];
        balances.push(1_000_000);

        for contract_lower_limit in [0, 1000] {
            let params = low_zone_params(contract_lower_limit);
            for seed in 0..1000 {
                let selection = select(999_000, &balances, &params, seed).unwrap();
                assert_contract_accepts(&selection, 999_000, 10, &params);
                assert_eq!(selection.change_amounts, vec![2_000_500, 2_000_500]);
            }
        }
    }

    #[test]
    fn no_payment_retries_after_a_failed_attempt() {
        // 6000 + 6000 leaves 2000 of change, which one output under 1000 cannot hold;
        // 6000 + 4600 leaves 600, which it can.
        let mut balances = vec![4_600; 10];
        balances.extend([6_000, 6_000]);
        let params = WithdrawSelectionParams {
            max_change_amount: 1_000,
            max_change_number: 1,
            passive_management_lower_limit: 0,
            contract_passive_management_lower_limit: 0,
            ..contract_params()
        };

        let mut failed_first_attempts = 0;
        for seed in 0..200 {
            let first_attempt = choose_utxos_random(
                10_000,
                pool(&balances),
                12,
                &params,
                &mut StdRng::seed_from_u64(seed),
            );
            failed_first_attempts += u32::from(first_attempt.is_err());

            let selection = select(10_000, &balances, &params, seed).unwrap();
            assert_eq!(selection.change_amounts, vec![600]);
        }
        assert!(failed_first_attempts > 0);
    }

    #[test]
    fn random_pools_satisfy_the_contract() {
        let mut rng = StdRng::seed_from_u64(42);
        for contract_lower_limit in [0, 1000] {
            let params = low_zone_params(contract_lower_limit);
            let mut selected = 0;
            for seed in 0..5_000 {
                let pool_size = rng.gen_range(1..=20);
                let balances: Vec<u64> = (0..pool_size)
                    .map(|_| {
                        let max = 10u64.pow(rng.gen_range(3..=7));
                        rng.gen_range(1..=max)
                    })
                    .collect();
                let net_amount = u128::from(rng.gen_range(1..=balances.iter().sum::<u64>()));

                if let Ok(selection) = select(net_amount, &balances, &params, seed) {
                    assert_contract_accepts(&selection, net_amount, pool_size, &params);
                    selected += 1;
                }
            }
            assert!(selected > 2_500, "only {selected} selections succeeded");
        }
    }
}
