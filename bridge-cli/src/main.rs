use clap::{Args, Parser, ValueEnum};
use omni_connector_command::OmniConnectorSubCommand;
use serde::Deserialize;
use std::{env, fs::File, io::BufReader};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::{field::MakeExt, fmt::format, EnvFilter, FmtSubscriber};

mod defaults;
mod fee;
mod omni_connector_command;

#[derive(Args, Debug, Clone, Deserialize, Default)]
struct CliConfig {
    #[arg(long)]
    near_rpc: Option<String>,
    #[arg(long)]
    near_signer: Option<String>,
    #[arg(long)]
    near_private_key: Option<String>,
    #[arg(
        long,
        help = "NEAR signer public key; required with --dry-run for offline/hardware-wallet signing"
    )]
    near_public_key: Option<String>,
    #[arg(
        long,
        help = "Build and print the unsigned transaction (base64) instead of signing and broadcasting it. Supported for NEAR and SVM (Solana/Fogo) commands; errors on commands that submit to other chains"
    )]
    #[serde(default)]
    dry_run: bool,
    #[arg(long)]
    near_token_locker_id: Option<String>,
    #[arg(long)]
    near_mpc_omni_prover_id: Option<String>,
    #[arg(
        long,
        help = "Sputnik DAO account that holds the DAO role on the bridge"
    )]
    near_dao_account_id: Option<String>,
    #[arg(long)]
    eth_light_client_id: Option<String>,
    #[arg(long)]
    btc_light_client_id: Option<String>,
    #[arg(long)]
    zcash_light_client_id: Option<String>,
    #[arg(long)]
    bridge_indexer_api_url: Option<String>,

    #[arg(long)]
    eth_rpc: Option<String>,
    #[arg(long)]
    eth_private_key: Option<String>,
    #[arg(long)]
    eth_bridge_token_factory_address: Option<String>,

    #[arg(long)]
    base_rpc: Option<String>,
    #[arg(long)]
    base_private_key: Option<String>,
    #[arg(long)]
    base_bridge_token_factory_address: Option<String>,
    #[arg(long)]
    base_wormhole_address: Option<String>,

    #[arg(long)]
    arb_rpc: Option<String>,
    #[arg(long)]
    arb_private_key: Option<String>,
    #[arg(long)]
    arb_bridge_token_factory_address: Option<String>,
    #[arg(long)]
    arb_wormhole_address: Option<String>,

    #[arg(long)]
    bnb_rpc: Option<String>,
    #[arg(long)]
    bnb_private_key: Option<String>,
    #[arg(long)]
    bnb_bridge_token_factory_address: Option<String>,
    #[arg(long)]
    bnb_wormhole_address: Option<String>,

    #[arg(long)]
    pol_rpc: Option<String>,
    #[arg(long)]
    pol_private_key: Option<String>,
    #[arg(long)]
    pol_bridge_token_factory_address: Option<String>,
    #[arg(long)]
    pol_wormhole_address: Option<String>,

    #[arg(long)]
    hyperevm_rpc: Option<String>,
    #[arg(long)]
    hyperevm_private_key: Option<String>,
    #[arg(long)]
    hyperevm_bridge_token_factory_address: Option<String>,
    #[arg(long)]
    hyperevm_wormhole_address: Option<String>,

    #[arg(long)]
    hypercore_api: Option<String>,
    #[arg(long)]
    hypercore_signature_chain_id: Option<String>,

    #[arg(long)]
    abs_rpc: Option<String>,
    #[arg(long)]
    abs_private_key: Option<String>,
    #[arg(long)]
    abs_bridge_token_factory_address: Option<String>,

    #[arg(long)]
    avax_rpc: Option<String>,
    #[arg(long)]
    avax_private_key: Option<String>,
    #[arg(long)]
    avax_bridge_token_factory_address: Option<String>,

    #[arg(long)]
    solana_rpc: Option<String>,
    #[arg(long)]
    solana_bridge_address: Option<String>,
    #[arg(long)]
    solana_wormhole_address: Option<String>,
    #[arg(long)]
    solana_wormhole_post_message_shim_program_id: Option<String>,
    #[arg(long)]
    solana_keypair: Option<String>,
    #[arg(
        long,
        help = "Solana fee-payer public key (base58); required with --dry-run for offline signing of Solana transactions"
    )]
    solana_public_key: Option<String>,

    #[arg(long)]
    fogo_rpc: Option<String>,
    #[arg(long)]
    fogo_bridge_address: Option<String>,
    #[arg(long)]
    fogo_wormhole_address: Option<String>,
    #[arg(long)]
    fogo_wormhole_post_message_shim_program_id: Option<String>,
    #[arg(long)]
    fogo_keypair: Option<String>,
    #[arg(
        long,
        help = "Fogo fee-payer public key (base58); required with --dry-run for offline signing of Fogo transactions"
    )]
    fogo_public_key: Option<String>,

    #[arg(long)]
    wormhole_api: Option<String>,

    #[arg(long)]
    btc_endpoint: Option<String>,
    #[arg(long)]
    btc_api_key: Option<String>,
    #[arg(long)]
    btc_basic_auth: Option<String>,
    #[arg(long)]
    btc_connector: Option<String>,
    #[arg(long)]
    btc: Option<String>,
    #[arg(long)]
    satoshi_relayer: Option<String>,

    #[arg(long)]
    zcash_endpoint: Option<String>,
    #[arg(long)]
    zcash_api_key: Option<String>,
    #[arg(long)]
    zcash_basic_auth: Option<String>,
    #[arg(long)]
    zcash_connector: Option<String>,
    #[arg(long)]
    zcash: Option<String>,
    #[arg(long)]
    enable_orchard: Option<bool>,

    #[arg(
        long,
        help = "BTC pool size above which withdrawals switch from the random selector to the consolidating anchor-fill selector (default: the contract's active_management_upper_limit)"
    )]
    btc_utxo_algorithm_switch_threshold: Option<u32>,
    #[arg(
        long,
        help = "BTC pool size below which a withdrawal splits its change into more outputs than it consumes inputs, growing the pool; skipped if no such split exists and the contract does not require it (default: the contract's passive_management_lower_limit)"
    )]
    btc_utxo_split_below: Option<u32>,
    #[arg(
        long,
        help = "BTC pool size above which a withdrawal must consume more inputs than it creates change outputs, shrinking the pool (default: the contract's passive_management_upper_limit)"
    )]
    btc_utxo_merge_above: Option<u32>,

    #[arg(
        long,
        help = "Zcash pool size above which withdrawals switch from the random selector to the consolidating anchor-fill selector (default: the contract's active_management_upper_limit)"
    )]
    zcash_utxo_algorithm_switch_threshold: Option<u32>,
    #[arg(
        long,
        help = "Zcash pool size below which a withdrawal splits its change into more outputs than it consumes inputs, growing the pool; skipped if no such split exists and the contract does not require it (default: the contract's passive_management_lower_limit)"
    )]
    zcash_utxo_split_below: Option<u32>,
    #[arg(
        long,
        help = "Zcash pool size above which a withdrawal must consume more inputs than it creates change outputs, shrinking the pool (default: the contract's passive_management_upper_limit)"
    )]
    zcash_utxo_merge_above: Option<u32>,

    #[arg(long)]
    starknet_rpc: Option<String>,
    #[arg(long)]
    starknet_private_key: Option<String>,
    #[arg(long)]
    starknet_account_address: Option<String>,
    #[arg(long)]
    starknet_bridge_address: Option<String>,
    #[arg(long)]
    starknet_chain_id: Option<String>,

    #[arg(long)]
    aptos_rpc: Option<String>,
    #[arg(long)]
    aptos_private_key: Option<String>,
    #[arg(long)]
    aptos_account_address: Option<String>,
    #[arg(long)]
    aptos_bridge_address: Option<String>,

    #[arg(long)]
    config: Option<String>,
}

impl CliConfig {
    fn or(self, other: Self) -> Self {
        Self {
            near_rpc: self.near_rpc.or(other.near_rpc),
            near_signer: self.near_signer.or(other.near_signer),
            near_private_key: self.near_private_key.or(other.near_private_key),
            near_public_key: self.near_public_key.or(other.near_public_key),
            dry_run: self.dry_run || other.dry_run,
            near_token_locker_id: self.near_token_locker_id.or(other.near_token_locker_id),
            near_mpc_omni_prover_id: self
                .near_mpc_omni_prover_id
                .or(other.near_mpc_omni_prover_id),
            near_dao_account_id: self.near_dao_account_id.or(other.near_dao_account_id),
            eth_light_client_id: self.eth_light_client_id.or(other.eth_light_client_id),
            btc_light_client_id: self.btc_light_client_id.or(other.btc_light_client_id),
            zcash_light_client_id: self.zcash_light_client_id.or(other.zcash_light_client_id),
            bridge_indexer_api_url: self.bridge_indexer_api_url.or(other.bridge_indexer_api_url),

            eth_rpc: self.eth_rpc.or(other.eth_rpc),
            eth_private_key: self.eth_private_key.or(other.eth_private_key),
            eth_bridge_token_factory_address: self
                .eth_bridge_token_factory_address
                .or(other.eth_bridge_token_factory_address),

            base_rpc: self.base_rpc.or(other.base_rpc),
            base_private_key: self.base_private_key.or(other.base_private_key),
            base_bridge_token_factory_address: self
                .base_bridge_token_factory_address
                .or(other.base_bridge_token_factory_address),
            base_wormhole_address: self.base_wormhole_address.or(other.base_wormhole_address),

            arb_rpc: self.arb_rpc.or(other.arb_rpc),
            arb_private_key: self.arb_private_key.or(other.arb_private_key),
            arb_bridge_token_factory_address: self
                .arb_bridge_token_factory_address
                .or(other.arb_bridge_token_factory_address),
            arb_wormhole_address: self.arb_wormhole_address.or(other.arb_wormhole_address),

            bnb_rpc: self.bnb_rpc.or(other.bnb_rpc),
            bnb_private_key: self.bnb_private_key.or(other.bnb_private_key),
            bnb_bridge_token_factory_address: self
                .bnb_bridge_token_factory_address
                .or(other.bnb_bridge_token_factory_address),
            bnb_wormhole_address: self.bnb_wormhole_address.or(other.bnb_wormhole_address),

            pol_rpc: self.pol_rpc.or(other.pol_rpc),
            pol_private_key: self.pol_private_key.or(other.pol_private_key),
            pol_bridge_token_factory_address: self
                .pol_bridge_token_factory_address
                .or(other.pol_bridge_token_factory_address),
            pol_wormhole_address: self.pol_wormhole_address.or(other.pol_wormhole_address),

            hyperevm_rpc: self.hyperevm_rpc.or(other.hyperevm_rpc),
            hyperevm_private_key: self.hyperevm_private_key.or(other.hyperevm_private_key),
            hyperevm_bridge_token_factory_address: self
                .hyperevm_bridge_token_factory_address
                .or(other.hyperevm_bridge_token_factory_address),
            hyperevm_wormhole_address: self
                .hyperevm_wormhole_address
                .or(other.hyperevm_wormhole_address),

            hypercore_api: self.hypercore_api.or(other.hypercore_api),
            hypercore_signature_chain_id: self
                .hypercore_signature_chain_id
                .or(other.hypercore_signature_chain_id),

            abs_rpc: self.abs_rpc.or(other.abs_rpc),
            abs_private_key: self.abs_private_key.or(other.abs_private_key),
            abs_bridge_token_factory_address: self
                .abs_bridge_token_factory_address
                .or(other.abs_bridge_token_factory_address),
            avax_rpc: self.avax_rpc.or(other.avax_rpc),
            avax_private_key: self.avax_private_key.or(other.avax_private_key),
            avax_bridge_token_factory_address: self
                .avax_bridge_token_factory_address
                .or(other.avax_bridge_token_factory_address),

            solana_rpc: self.solana_rpc.or(other.solana_rpc),
            solana_bridge_address: self.solana_bridge_address.or(other.solana_bridge_address),
            solana_wormhole_address: self
                .solana_wormhole_address
                .or(other.solana_wormhole_address),
            solana_wormhole_post_message_shim_program_id: self
                .solana_wormhole_post_message_shim_program_id
                .or(other.solana_wormhole_post_message_shim_program_id),
            solana_keypair: self.solana_keypair.or(other.solana_keypair),
            solana_public_key: self.solana_public_key.or(other.solana_public_key),

            fogo_rpc: self.fogo_rpc.or(other.fogo_rpc),
            fogo_bridge_address: self.fogo_bridge_address.or(other.fogo_bridge_address),
            fogo_wormhole_address: self.fogo_wormhole_address.or(other.fogo_wormhole_address),
            fogo_wormhole_post_message_shim_program_id: self
                .fogo_wormhole_post_message_shim_program_id
                .or(other.fogo_wormhole_post_message_shim_program_id),
            fogo_keypair: self.fogo_keypair.or(other.fogo_keypair),
            fogo_public_key: self.fogo_public_key.or(other.fogo_public_key),

            wormhole_api: self.wormhole_api.or(other.wormhole_api),

            btc_endpoint: self.btc_endpoint.or(other.btc_endpoint),
            btc_api_key: self.btc_api_key.or(other.btc_api_key),
            btc_basic_auth: self.btc_basic_auth.or(other.btc_basic_auth),
            btc_connector: self.btc_connector.or(other.btc_connector),
            btc: self.btc.or(other.btc),
            satoshi_relayer: self.satoshi_relayer.or(other.satoshi_relayer),

            zcash_endpoint: self.zcash_endpoint.or(other.zcash_endpoint),
            zcash_api_key: self.zcash_api_key.or(other.zcash_api_key),
            zcash_basic_auth: self.zcash_basic_auth.or(other.zcash_basic_auth),
            zcash_connector: self.zcash_connector.or(other.zcash_connector),
            zcash: self.zcash.or(other.zcash),
            enable_orchard: self.enable_orchard.or(other.enable_orchard),

            btc_utxo_algorithm_switch_threshold: self
                .btc_utxo_algorithm_switch_threshold
                .or(other.btc_utxo_algorithm_switch_threshold),
            btc_utxo_split_below: self.btc_utxo_split_below.or(other.btc_utxo_split_below),
            btc_utxo_merge_above: self.btc_utxo_merge_above.or(other.btc_utxo_merge_above),
            zcash_utxo_algorithm_switch_threshold: self
                .zcash_utxo_algorithm_switch_threshold
                .or(other.zcash_utxo_algorithm_switch_threshold),
            zcash_utxo_split_below: self.zcash_utxo_split_below.or(other.zcash_utxo_split_below),
            zcash_utxo_merge_above: self.zcash_utxo_merge_above.or(other.zcash_utxo_merge_above),

            starknet_rpc: self.starknet_rpc.or(other.starknet_rpc),
            starknet_private_key: self.starknet_private_key.or(other.starknet_private_key),
            starknet_account_address: self
                .starknet_account_address
                .or(other.starknet_account_address),
            starknet_bridge_address: self
                .starknet_bridge_address
                .or(other.starknet_bridge_address),
            starknet_chain_id: self.starknet_chain_id.or(other.starknet_chain_id),

            aptos_rpc: self.aptos_rpc.or(other.aptos_rpc),
            aptos_private_key: self.aptos_private_key.or(other.aptos_private_key),
            aptos_account_address: self.aptos_account_address.or(other.aptos_account_address),
            aptos_bridge_address: self.aptos_bridge_address.or(other.aptos_bridge_address),

            config: self.config.or(other.config),
        }
    }
}

fn env_u32(name: &str) -> Option<u32> {
    let raw = env::var(name).ok()?;
    match raw.parse() {
        Ok(value) => Some(value),
        Err(err) => {
            eprintln!("Ignoring {name}: '{raw}' is not a valid u32 ({err})");
            None
        }
    }
}

fn env_config() -> CliConfig {
    CliConfig {
        near_rpc: env::var("NEAR_RPC").ok(),
        near_signer: env::var("NEAR_SIGNER").ok(),
        near_private_key: env::var("NEAR_PRIVATE_KEY").ok(),
        near_public_key: env::var("NEAR_PUBLIC_KEY").ok(),
        dry_run: env::var("DRY_RUN").is_ok_and(|s| s == "true"),
        near_token_locker_id: env::var("TOKEN_LOCKER_ID").ok(),
        near_mpc_omni_prover_id: env::var("MPC_OMNI_PROVER_ID").ok(),
        near_dao_account_id: env::var("NEAR_DAO_ACCOUNT_ID").ok(),
        eth_light_client_id: env::var("ETH_LIGHT_CLIENT_ID").ok(),
        btc_light_client_id: env::var("BTC_LIGHT_CLIENT_ID").ok(),
        zcash_light_client_id: env::var("ZCASH_LIGHT_CLIENT_ID").ok(),
        bridge_indexer_api_url: env::var("BRIDGE_INDEXER_API_URL").ok(),

        eth_rpc: env::var("ETH_RPC").ok(),
        eth_private_key: env::var("ETH_PRIVATE_KEY").ok(),
        eth_bridge_token_factory_address: env::var("ETH_BRIDGE_TOKEN_FACTORY_ADDRESS").ok(),

        base_rpc: env::var("BASE_RPC").ok(),
        base_private_key: env::var("BASE_PRIVATE_KEY").ok(),
        base_bridge_token_factory_address: env::var("BASE_BRIDGE_TOKEN_FACTORY_ADDRESS").ok(),
        base_wormhole_address: env::var("BASE_WORMHOLE_ADDRESS").ok(),

        arb_rpc: env::var("ARB_RPC").ok(),
        arb_private_key: env::var("ARB_PRIVATE_KEY").ok(),
        arb_bridge_token_factory_address: env::var("ARB_BRIDGE_TOKEN_FACTORY_ADDRESS").ok(),
        arb_wormhole_address: env::var("ARB_WORMHOLE_ADDRESS").ok(),

        bnb_rpc: env::var("BNB_RPC").ok(),
        bnb_private_key: env::var("BNB_PRIVATE_KEY").ok(),
        bnb_bridge_token_factory_address: env::var("BNB_BRIDGE_TOKEN_FACTORY_ADDRESS").ok(),
        bnb_wormhole_address: env::var("BNB_WORMHOLE_ADDRESS").ok(),

        pol_rpc: env::var("POL_RPC").ok(),
        pol_private_key: env::var("POL_PRIVATE_KEY").ok(),
        pol_bridge_token_factory_address: env::var("POL_BRIDGE_TOKEN_FACTORY_ADDRESS").ok(),
        pol_wormhole_address: env::var("POL_WORMHOLE_ADDRESS").ok(),

        hyperevm_rpc: env::var("HYPEREVM_RPC").ok(),
        hyperevm_private_key: env::var("HYPEREVM_PRIVATE_KEY").ok(),
        hyperevm_bridge_token_factory_address: env::var("HYPEREVM_BRIDGE_TOKEN_FACTORY_ADDRESS")
            .ok(),
        hyperevm_wormhole_address: env::var("HYPEREVM_WORMHOLE_ADDRESS").ok(),

        hypercore_api: env::var("HYPERCORE_API").ok(),
        hypercore_signature_chain_id: env::var("HYPERCORE_SIGNATURE_CHAIN_ID").ok(),

        abs_rpc: env::var("ABS_RPC").ok(),
        abs_private_key: env::var("ABS_PRIVATE_KEY").ok(),
        abs_bridge_token_factory_address: env::var("ABS_BRIDGE_TOKEN_FACTORY_ADDRESS").ok(),
        avax_rpc: env::var("AVAX_RPC").ok(),
        avax_private_key: env::var("AVAX_PRIVATE_KEY").ok(),
        avax_bridge_token_factory_address: env::var("AVAX_BRIDGE_TOKEN_FACTORY_ADDRESS").ok(),

        solana_rpc: env::var("SOLANA_RPC").ok(),
        solana_bridge_address: env::var("SOLANA_BRIDGE_ADDRESS").ok(),
        solana_wormhole_address: env::var("SOLANA_WORMHOLE_ADDRESS").ok(),
        solana_wormhole_post_message_shim_program_id: env::var(
            "SOLANA_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID",
        )
        .ok(),
        solana_keypair: env::var("SOLANA_KEYPAIR").ok(),
        solana_public_key: env::var("SOLANA_PUBLIC_KEY").ok(),

        fogo_rpc: env::var("FOGO_RPC").ok(),
        fogo_bridge_address: env::var("FOGO_BRIDGE_ADDRESS").ok(),
        fogo_wormhole_address: env::var("FOGO_WORMHOLE_ADDRESS").ok(),
        fogo_wormhole_post_message_shim_program_id: env::var(
            "FOGO_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID",
        )
        .ok(),
        fogo_keypair: env::var("FOGO_KEYPAIR").ok(),
        fogo_public_key: env::var("FOGO_PUBLIC_KEY").ok(),

        wormhole_api: env::var("WORMHOLE_API").ok(),

        btc_endpoint: env::var("BTC_ENDPOINT").ok(),
        btc_api_key: env::var("BTC_API_KEY").ok(),
        btc_basic_auth: env::var("BTC_BASIC_AUTH").ok(),
        btc_connector: env::var("BTC_CONNECTOR").ok(),
        btc: env::var("BTC").ok(),
        satoshi_relayer: env::var("SATOSHI_RELAYER").ok(),

        zcash_endpoint: env::var("ZCASH_ENDPOINT").ok(),
        zcash_api_key: env::var("ZCASH_API_KEY").ok(),
        zcash_basic_auth: env::var("ZCASH_BASIC_AUTH").ok(),
        zcash_connector: env::var("ZCASH_CONNECTOR").ok(),
        zcash: env::var("ZCASH").ok(),
        enable_orchard: env::var("ENABLE_ORCHARD").ok().map(|s| s == "true"),

        btc_utxo_algorithm_switch_threshold: env_u32("BTC_UTXO_ALGORITHM_SWITCH_THRESHOLD"),
        btc_utxo_split_below: env_u32("BTC_UTXO_SPLIT_BELOW"),
        btc_utxo_merge_above: env_u32("BTC_UTXO_MERGE_ABOVE"),
        zcash_utxo_algorithm_switch_threshold: env_u32("ZCASH_UTXO_ALGORITHM_SWITCH_THRESHOLD"),
        zcash_utxo_split_below: env_u32("ZCASH_UTXO_SPLIT_BELOW"),
        zcash_utxo_merge_above: env_u32("ZCASH_UTXO_MERGE_ABOVE"),

        starknet_rpc: env::var("STARKNET_RPC").ok(),
        starknet_private_key: env::var("STARKNET_PRIVATE_KEY").ok(),
        starknet_account_address: env::var("STARKNET_ACCOUNT_ADDRESS").ok(),
        starknet_bridge_address: env::var("STARKNET_BRIDGE_ADDRESS").ok(),
        starknet_chain_id: env::var("STARKNET_CHAIN_ID").ok(),

        aptos_rpc: env::var("APTOS_RPC").ok(),
        aptos_private_key: env::var("APTOS_PRIVATE_KEY").ok(),
        aptos_account_address: env::var("APTOS_ACCOUNT_ADDRESS").ok(),
        aptos_bridge_address: env::var("APTOS_BRIDGE_ADDRESS").ok(),

        config: None,
    }
}

#[allow(clippy::too_many_lines)]
fn default_config(network: Network) -> CliConfig {
    match network {
        Network::Mainnet => CliConfig {
            near_rpc: Some(defaults::NEAR_RPC_MAINNET.to_owned()),
            near_signer: None,
            near_private_key: None,
            near_public_key: None,
            dry_run: false,
            near_token_locker_id: Some(defaults::NEAR_TOKEN_LOCKER_ID_MAINNET.to_owned()),
            near_mpc_omni_prover_id: Some(defaults::NEAR_MPC_OMNI_PROVER_ID_MAINNET.to_owned()),
            near_dao_account_id: Some(defaults::NEAR_DAO_ACCOUNT_ID_MAINNET.to_owned()),
            eth_light_client_id: Some(defaults::ETH_LIGHT_CLIENT_ID_MAINNET.to_owned()),
            btc_light_client_id: Some(defaults::BTC_LIGHT_CLIENT_ID_MAINNET.to_owned()),
            zcash_light_client_id: Some(defaults::ZCASH_LIGHT_CLIENT_ID_MAINNET.to_owned()),
            bridge_indexer_api_url: Some(defaults::BRIDGE_INDEXER_API_MAINNET.to_owned()),

            eth_rpc: Some(defaults::ETH_RPC_MAINNET.to_owned()),
            eth_private_key: None,
            eth_bridge_token_factory_address: Some(
                defaults::ETH_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),

            base_rpc: Some(defaults::BASE_RPC_MAINNET.to_owned()),
            base_private_key: None,
            base_bridge_token_factory_address: Some(
                defaults::BASE_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),
            base_wormhole_address: Some(defaults::BASE_WORMHOLE_ADDRESS_MAINNET.to_owned()),

            arb_rpc: Some(defaults::ARB_RPC_MAINNET.to_owned()),
            arb_private_key: None,
            arb_bridge_token_factory_address: Some(
                defaults::ARB_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),
            arb_wormhole_address: Some(defaults::ARB_WORMHOLE_ADDRESS_MAINNET.to_owned()),

            bnb_rpc: Some(defaults::BNB_RPC_MAINNET.to_owned()),
            bnb_private_key: None,
            bnb_bridge_token_factory_address: Some(
                defaults::BNB_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),
            bnb_wormhole_address: Some(defaults::BNB_WORMHOLE_ADDRESS_MAINNET.to_owned()),

            pol_rpc: Some(defaults::POL_RPC_MAINNET.to_owned()),
            pol_private_key: None,
            pol_bridge_token_factory_address: Some(
                defaults::POL_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),
            pol_wormhole_address: Some(defaults::POL_WORMHOLE_ADDRESS_MAINNET.to_owned()),

            hyperevm_rpc: Some(defaults::HYPEREVM_RPC_MAINNET.to_owned()),
            hyperevm_private_key: None,
            hyperevm_bridge_token_factory_address: Some(
                defaults::HYPEREVM_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),
            hyperevm_wormhole_address: Some(defaults::HYPEREVM_WORMHOLE_ADDRESS_MAINNET.to_owned()),

            hypercore_api: Some(defaults::HYPERCORE_API_MAINNET.to_owned()),
            hypercore_signature_chain_id: Some(
                defaults::HYPERCORE_SIGNATURE_CHAIN_ID_MAINNET.to_owned(),
            ),

            abs_rpc: Some(defaults::ABS_RPC_MAINNET.to_owned()),
            abs_private_key: None,
            abs_bridge_token_factory_address: Some(
                defaults::ABS_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),

            avax_rpc: Some(defaults::AVAX_RPC_MAINNET.to_owned()),
            avax_private_key: None,
            avax_bridge_token_factory_address: Some(
                defaults::AVAX_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),

            solana_rpc: Some(defaults::SOLANA_RPC_MAINNET.to_owned()),
            solana_bridge_address: Some(defaults::SOLANA_BRIDGE_ADDRESS_MAINNET.to_owned()),
            solana_wormhole_address: Some(defaults::SOLANA_WORMHOLE_ADDRESS_MAINNET.to_owned()),
            solana_wormhole_post_message_shim_program_id: Some(
                defaults::SOLANA_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID_MAINNET.to_owned(),
            ),
            solana_keypair: None,
            solana_public_key: None,

            fogo_rpc: Some(defaults::FOGO_RPC_MAINNET.to_owned()),
            fogo_bridge_address: Some(defaults::FOGO_BRIDGE_ADDRESS_MAINNET.to_owned()),
            fogo_wormhole_address: Some(defaults::FOGO_WORMHOLE_ADDRESS_MAINNET.to_owned()),
            fogo_wormhole_post_message_shim_program_id: Some(
                defaults::FOGO_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID_MAINNET.to_owned(),
            ),
            fogo_keypair: None,
            fogo_public_key: None,

            wormhole_api: Some(defaults::WORMHOLE_API_MAINNET.to_owned()),
            btc_endpoint: Some(defaults::BTC_ENDPOINT_MAINNET.to_owned()),
            btc_api_key: None,
            btc_basic_auth: None,
            btc_connector: Some(defaults::BTC_CONNECTOR_MAINNET.to_owned()),
            btc: Some(defaults::BTC_MAINNET.to_owned()),
            satoshi_relayer: Some(defaults::SATOSHI_RELAYER_MAINNET.to_owned()),

            zcash_endpoint: Some(defaults::ZCASH_ENDPOINT_MAINNET.to_owned()),
            zcash_api_key: None,
            zcash_basic_auth: None,
            zcash_connector: Some(defaults::ZCASH_CONNECTOR_MAINNET.to_owned()),
            zcash: Some(defaults::ZCASH_MAINNET.to_owned()),
            enable_orchard: Some(defaults::ENABLE_ORCHARD_BUNDLE_MAINNET),

            btc_utxo_algorithm_switch_threshold:
                defaults::BTC_UTXO_ALGORITHM_SWITCH_THRESHOLD_MAINNET,
            btc_utxo_split_below: defaults::BTC_UTXO_SPLIT_BELOW_MAINNET,
            btc_utxo_merge_above: defaults::BTC_UTXO_MERGE_ABOVE_MAINNET,
            zcash_utxo_algorithm_switch_threshold:
                defaults::ZCASH_UTXO_ALGORITHM_SWITCH_THRESHOLD_MAINNET,
            zcash_utxo_split_below: defaults::ZCASH_UTXO_SPLIT_BELOW_MAINNET,
            zcash_utxo_merge_above: defaults::ZCASH_UTXO_MERGE_ABOVE_MAINNET,

            starknet_rpc: Some(defaults::STARKNET_RPC_MAINNET.to_owned()),
            starknet_private_key: None,
            starknet_account_address: None,
            starknet_bridge_address: Some(
                defaults::STARKNET_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),
            starknet_chain_id: Some(defaults::STARKNET_CHAIN_ID_MAINNET.to_owned()),

            aptos_rpc: Some(defaults::APTOS_RPC_MAINNET.to_owned()),
            aptos_private_key: None,
            aptos_account_address: None,
            aptos_bridge_address: Some(
                defaults::APTOS_BRIDGE_TOKEN_FACTORY_ADDRESS_MAINNET.to_owned(),
            ),

            config: None,
        },
        Network::Testnet => CliConfig {
            near_rpc: Some(defaults::NEAR_RPC_TESTNET.to_owned()),
            near_signer: None,
            near_private_key: None,
            near_public_key: None,
            dry_run: false,
            near_token_locker_id: Some(defaults::NEAR_TOKEN_LOCKER_ID_TESTNET.to_owned()),
            near_mpc_omni_prover_id: Some(defaults::NEAR_MPC_OMNI_PROVER_ID_TESTNET.to_owned()),
            near_dao_account_id: None,
            eth_light_client_id: Some(defaults::ETH_LIGHT_CLIENT_ID_TESTNET.to_owned()),
            btc_light_client_id: Some(defaults::BTC_LIGHT_CLIENT_ID_TESTNET.to_owned()),
            zcash_light_client_id: Some(defaults::ZCASH_LIGHT_CLIENT_ID_TESTNET.to_owned()),
            bridge_indexer_api_url: Some(defaults::BRIDGE_INDEXER_API_TESTNET.to_owned()),

            eth_rpc: Some(defaults::ETH_RPC_TESTNET.to_owned()),
            eth_private_key: None,
            eth_bridge_token_factory_address: Some(
                defaults::ETH_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),

            base_rpc: Some(defaults::BASE_RPC_TESTNET.to_owned()),
            base_private_key: None,
            base_bridge_token_factory_address: Some(
                defaults::BASE_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),
            base_wormhole_address: Some(defaults::BASE_WORMHOLE_ADDRESS_TESTNET.to_owned()),

            arb_rpc: Some(defaults::ARB_RPC_TESTNET.to_owned()),
            arb_private_key: None,
            arb_bridge_token_factory_address: Some(
                defaults::ARB_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),
            arb_wormhole_address: Some(defaults::ARB_WORMHOLE_ADDRESS_TESTNET.to_owned()),

            bnb_rpc: Some(defaults::BNB_RPC_TESTNET.to_owned()),
            bnb_private_key: None,
            bnb_bridge_token_factory_address: Some(
                defaults::BNB_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),
            bnb_wormhole_address: Some(defaults::BNB_WORMHOLE_ADDRESS_TESTNET.to_owned()),

            pol_rpc: Some(defaults::POL_RPC_TESTNET.to_owned()),
            pol_private_key: None,
            pol_bridge_token_factory_address: Some(
                defaults::POL_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),
            pol_wormhole_address: Some(defaults::POL_WORMHOLE_ADDRESS_TESTNET.to_owned()),

            hyperevm_rpc: Some(defaults::HYPEREVM_RPC_TESTNET.to_owned()),
            hyperevm_private_key: None,
            hyperevm_bridge_token_factory_address: Some(
                defaults::HYPEREVM_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),
            hyperevm_wormhole_address: Some(defaults::HYPEREVM_WORMHOLE_ADDRESS_TESTNET.to_owned()),

            hypercore_api: Some(defaults::HYPERCORE_API_TESTNET.to_owned()),
            hypercore_signature_chain_id: Some(
                defaults::HYPERCORE_SIGNATURE_CHAIN_ID_TESTNET.to_owned(),
            ),

            abs_rpc: Some(defaults::ABS_RPC_TESTNET.to_owned()),
            abs_private_key: None,
            abs_bridge_token_factory_address: Some(
                defaults::ABS_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),

            avax_rpc: Some(defaults::AVAX_RPC_TESTNET.to_owned()),
            avax_private_key: None,
            avax_bridge_token_factory_address: Some(
                defaults::AVAX_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),

            solana_rpc: Some(defaults::SOLANA_RPC_TESTNET.to_owned()),
            solana_bridge_address: Some(defaults::SOLANA_BRIDGE_ADDRESS_TESTNET.to_owned()),
            solana_wormhole_address: Some(defaults::SOLANA_WORMHOLE_ADDRESS_TESTNET.to_owned()),
            solana_wormhole_post_message_shim_program_id: Some(
                defaults::SOLANA_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID_TESTNET.to_owned(),
            ),
            solana_keypair: None,
            solana_public_key: None,

            fogo_rpc: Some(defaults::FOGO_RPC_TESTNET.to_owned()),
            // fogo_bridge_address: Some(defaults::FOGO_BRIDGE_ADDRESS_TESTNET.to_owned()),
            fogo_bridge_address: None,
            fogo_wormhole_address: Some(defaults::FOGO_WORMHOLE_ADDRESS_TESTNET.to_owned()),
            fogo_wormhole_post_message_shim_program_id: Some(
                defaults::FOGO_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID_TESTNET.to_owned(),
            ),
            fogo_keypair: None,
            fogo_public_key: None,

            wormhole_api: Some(defaults::WORMHOLE_API_TESTNET.to_owned()),
            btc_endpoint: Some(defaults::BTC_ENDPOINT_TESTNET.to_owned()),
            btc_api_key: None,
            btc_basic_auth: None,
            btc_connector: Some(defaults::BTC_CONNECTOR_TESTNET.to_owned()),
            btc: Some(defaults::BTC_TESTNET.to_owned()),
            satoshi_relayer: Some(defaults::SATOSHI_RELAYER_TESTNET.to_owned()),

            zcash_endpoint: Some(defaults::ZCASH_ENDPOINT_TESTNET.to_owned()),
            zcash_api_key: None,
            zcash_basic_auth: None,
            zcash_connector: Some(defaults::ZCASH_CONNECTOR_TESTNET.to_owned()),
            zcash: Some(defaults::ZCASH_TESTNET.to_owned()),
            enable_orchard: Some(defaults::ENABLE_ORCHARD_BUNDLE_TESTNET),

            btc_utxo_algorithm_switch_threshold:
                defaults::BTC_UTXO_ALGORITHM_SWITCH_THRESHOLD_TESTNET,
            btc_utxo_split_below: defaults::BTC_UTXO_SPLIT_BELOW_TESTNET,
            btc_utxo_merge_above: defaults::BTC_UTXO_MERGE_ABOVE_TESTNET,
            zcash_utxo_algorithm_switch_threshold:
                defaults::ZCASH_UTXO_ALGORITHM_SWITCH_THRESHOLD_TESTNET,
            zcash_utxo_split_below: defaults::ZCASH_UTXO_SPLIT_BELOW_TESTNET,
            zcash_utxo_merge_above: defaults::ZCASH_UTXO_MERGE_ABOVE_TESTNET,

            starknet_rpc: Some(defaults::STARKNET_RPC_TESTNET.to_owned()),
            starknet_private_key: None,
            starknet_account_address: None,
            starknet_bridge_address: Some(
                defaults::STARKNET_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),
            starknet_chain_id: Some(defaults::STARKNET_CHAIN_ID_TESTNET.to_owned()),

            aptos_rpc: Some(defaults::APTOS_RPC_TESTNET.to_owned()),
            aptos_private_key: None,
            aptos_account_address: None,
            aptos_bridge_address: Some(
                defaults::APTOS_BRIDGE_TOKEN_FACTORY_ADDRESS_TESTNET.to_owned(),
            ),

            config: None,
        },
        Network::Devnet => CliConfig {
            near_rpc: Some(defaults::NEAR_RPC_DEVNET.to_owned()),
            near_signer: None,
            near_private_key: None,
            near_public_key: None,
            dry_run: false,
            near_token_locker_id: Some(defaults::NEAR_TOKEN_LOCKER_ID_DEVNET.to_owned()),
            near_mpc_omni_prover_id: Some(defaults::NEAR_MPC_OMNI_PROVER_ID_DEVNET.to_owned()),
            near_dao_account_id: None,
            eth_light_client_id: Some(defaults::ETH_LIGHT_CLIENT_ID_DEVNET.to_owned()),
            btc_light_client_id: Some(defaults::BTC_LIGHT_CLIENT_ID_DEVNET.to_owned()),
            zcash_light_client_id: Some(defaults::ZCASH_LIGHT_CLIENT_ID_DEVNET.to_owned()),
            bridge_indexer_api_url: Some(defaults::BRIDGE_INDEXER_API_DEVNET.to_owned()),

            eth_rpc: Some(defaults::ETH_RPC_DEVNET.to_owned()),
            eth_private_key: None,
            eth_bridge_token_factory_address: Some(
                defaults::ETH_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),

            base_rpc: Some(defaults::BASE_RPC_DEVNET.to_owned()),
            base_private_key: None,
            base_bridge_token_factory_address: Some(
                defaults::BASE_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),
            base_wormhole_address: Some(defaults::BASE_WORMHOLE_ADDRESS_DEVNET.to_owned()),

            arb_rpc: Some(defaults::ARB_RPC_DEVNET.to_owned()),
            arb_private_key: None,
            arb_bridge_token_factory_address: Some(
                defaults::ARB_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),
            arb_wormhole_address: Some(defaults::ARB_WORMHOLE_ADDRESS_DEVNET.to_owned()),

            bnb_rpc: Some(defaults::BNB_RPC_DEVNET.to_owned()),
            bnb_private_key: None,
            bnb_bridge_token_factory_address: Some(
                defaults::BNB_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),
            bnb_wormhole_address: Some(defaults::BNB_WORMHOLE_ADDRESS_DEVNET.to_owned()),

            pol_rpc: Some(defaults::POL_RPC_DEVNET.to_owned()),
            pol_private_key: None,
            pol_bridge_token_factory_address: Some(
                defaults::POL_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),
            pol_wormhole_address: Some(defaults::POL_WORMHOLE_ADDRESS_DEVNET.to_owned()),

            hyperevm_rpc: Some(defaults::HYPEREVM_RPC_DEVNET.to_owned()),
            hyperevm_private_key: None,
            hyperevm_bridge_token_factory_address: Some(
                defaults::HYPEREVM_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),
            hyperevm_wormhole_address: Some(defaults::HYPEREVM_WORMHOLE_ADDRESS_DEVNET.to_owned()),

            hypercore_api: Some(defaults::HYPERCORE_API_DEVNET.to_owned()),
            hypercore_signature_chain_id: Some(
                defaults::HYPERCORE_SIGNATURE_CHAIN_ID_DEVNET.to_owned(),
            ),

            abs_rpc: Some(defaults::ABS_RPC_DEVNET.to_owned()),
            abs_private_key: None,
            abs_bridge_token_factory_address: Some(
                defaults::ABS_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),

            avax_rpc: Some(defaults::AVAX_RPC_DEVNET.to_owned()),
            avax_private_key: None,
            avax_bridge_token_factory_address: Some(
                defaults::AVAX_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),

            solana_rpc: Some(defaults::SOLANA_RPC_DEVNET.to_owned()),
            solana_bridge_address: Some(defaults::SOLANA_BRIDGE_ADDRESS_DEVNET.to_owned()),
            solana_wormhole_address: Some(defaults::SOLANA_WORMHOLE_ADDRESS_DEVNET.to_owned()),
            solana_wormhole_post_message_shim_program_id: Some(
                defaults::SOLANA_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID_DEVNET.to_owned(),
            ),
            solana_keypair: None,
            solana_public_key: None,

            fogo_rpc: Some(defaults::FOGO_RPC_DEVNET.to_owned()),
            // fogo_bridge_address: Some(defaults::FOGO_BRIDGE_ADDRESS_DEVNET.to_owned()),
            fogo_bridge_address: None,
            fogo_wormhole_address: Some(defaults::FOGO_WORMHOLE_ADDRESS_DEVNET.to_owned()),
            fogo_wormhole_post_message_shim_program_id: Some(
                defaults::FOGO_WORMHOLE_POST_MESSAGE_SHIM_PROGRAM_ID_DEVNET.to_owned(),
            ),
            fogo_keypair: None,
            fogo_public_key: None,

            wormhole_api: Some(defaults::WORMHOLE_API_DEVNET.to_owned()),
            btc_endpoint: Some(defaults::BTC_ENDPOINT_DEVNET.to_owned()),
            btc_api_key: None,
            btc_basic_auth: None,
            btc_connector: Some(defaults::BTC_CONNECTOR_DEVNET.to_owned()),
            btc: Some(defaults::BTC_DEVNET.to_owned()),
            satoshi_relayer: Some(defaults::SATOSHI_RELAYER_DEVNET.to_owned()),

            zcash_endpoint: Some(defaults::ZCASH_ENDPOINT_DEVNET.to_owned()),
            zcash_api_key: None,
            zcash_basic_auth: None,
            zcash_connector: Some(defaults::ZCASH_CONNECTOR_DEVNET.to_owned()),
            zcash: Some(defaults::ZCASH_DEVNET.to_owned()),
            enable_orchard: Some(defaults::ENABLE_ORCHARD_BUNDLE_DEVNET),

            btc_utxo_algorithm_switch_threshold:
                defaults::BTC_UTXO_ALGORITHM_SWITCH_THRESHOLD_DEVNET,
            btc_utxo_split_below: defaults::BTC_UTXO_SPLIT_BELOW_DEVNET,
            btc_utxo_merge_above: defaults::BTC_UTXO_MERGE_ABOVE_DEVNET,
            zcash_utxo_algorithm_switch_threshold:
                defaults::ZCASH_UTXO_ALGORITHM_SWITCH_THRESHOLD_DEVNET,
            zcash_utxo_split_below: defaults::ZCASH_UTXO_SPLIT_BELOW_DEVNET,
            zcash_utxo_merge_above: defaults::ZCASH_UTXO_MERGE_ABOVE_DEVNET,

            starknet_rpc: Some(defaults::STARKNET_RPC_DEVNET.to_owned()),
            starknet_private_key: None,
            starknet_account_address: None,
            starknet_bridge_address: Some(
                defaults::STARKNET_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),
            starknet_chain_id: Some(defaults::STARKNET_CHAIN_ID_DEVNET.to_owned()),

            aptos_rpc: Some(defaults::APTOS_RPC_DEVNET.to_owned()),
            aptos_private_key: None,
            aptos_account_address: None,
            aptos_bridge_address: Some(
                defaults::APTOS_BRIDGE_TOKEN_FACTORY_ADDRESS_DEVNET.to_owned(),
            ),

            config: None,
        },
    }
}

fn file_config(path: &str) -> CliConfig {
    let file = File::open(path).expect("Unable to open config file");
    let reader = BufReader::new(file);

    serde_json::from_reader(reader).expect("Unable to parse config file")
}

fn combined_config(cli_config: CliConfig, network: Network) -> CliConfig {
    let file_config = cli_config
        .config
        .as_ref()
        .map_or_else(CliConfig::default, |path| file_config(path));

    cli_config
        .or(env_config())
        .or(file_config)
        .or(default_config(network))
}

#[derive(ValueEnum, Copy, Clone, Debug)]
enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

#[derive(Parser, Debug)]
#[clap(version)]
struct Arguments {
    network: Network,
    #[command(subcommand)]
    cmd: OmniConnectorSubCommand,
}

#[tokio::main]
async fn main() {
    init_logger();
    dotenv::dotenv().ok();

    let args = Arguments::parse();
    omni_connector_command::match_subcommand(args.cmd, args.network).await;
}

fn init_logger() {
    let field_formatter = format::debug_fn(|writer, field, value| match field.name() {
        "message" => write!(writer, "{value:?}"),
        _ => write!(writer, "{field}={value:?}"),
    })
    .display_messages()
    .delimited("\n");

    let env_filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();
    let env_filter = env_filter
        .add_directive("nep141_connector=debug".parse().unwrap())
        .add_directive("eth_connector=debug".parse().unwrap());

    let subscriber = FmtSubscriber::builder()
        .with_env_filter(env_filter)
        .with_file(false)
        .with_target(false)
        .with_line_number(false)
        .with_level(false)
        .fmt_fields(field_formatter)
        .finish();

    tracing::subscriber::set_global_default(subscriber).expect("setting default subscriber failed");
}
