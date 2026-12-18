use bitcoin::bech32::Hrp;
use bitcoin::hashes::Hash;
use bitcoin::{base58, bech32, PubkeyHash, ScriptHash, WitnessProgram, WitnessVersion};
use omni_types::ChainKind;
use std::fmt;
use zcash_address;
use zcash_address::unified::{Container, PqP2shReceiver, PqScheme, Receiver};
use zcash_address::{ConversionError, ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

/// Prefix of the output "script" that names a post-quantum (Bonsai, ZIP 273)
/// recipient in a withdrawal: the ZIP 316 typed encoding of a Unified
/// Address's PQ P2SH receiver, i.e. typecode `0x04`, length 33, then the scheme
/// byte and the 32-byte commitment. It is never a valid legacy output script;
/// the Zcash connector turns it into a v7 PQ output.
pub const PQ_OUTPUT_SCRIPT_PREFIX: [u8; 2] = [0x04, 0x21];

/// Length of a PQ output script: the prefix, the scheme byte and the commitment.
pub const PQ_OUTPUT_SCRIPT_LEN: usize = 35;

/// Returns the PQ output script (see [`PQ_OUTPUT_SCRIPT_PREFIX`]) that pays
/// `receiver`. The Zcash connector only builds Bonsai outputs, so any other
/// scheme is an error.
pub fn pq_output_script(receiver: &PqP2shReceiver) -> Result<bitcoin::ScriptBuf, String> {
    if receiver.scheme() != PqScheme::BONSAI {
        return Err(format!(
            "Unsupported post-quantum scheme {}: only Bonsai ({}) receivers are supported",
            receiver.scheme().to_u8(),
            PqScheme::BONSAI.to_u8()
        ));
    }
    let mut script = Vec::with_capacity(PQ_OUTPUT_SCRIPT_LEN);
    script.extend_from_slice(&PQ_OUTPUT_SCRIPT_PREFIX);
    script.extend_from_slice(&receiver.to_bytes());
    Ok(bitcoin::ScriptBuf::from_bytes(script))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
}

impl From<Network> for NetworkType {
    fn from(network: Network) -> Self {
        match network {
            Network::Mainnet => NetworkType::Main,
            Network::Testnet => NetworkType::Test,
        }
    }
}

impl TryFrom<NetworkType> for Network {
    type Error = &'static str;
    fn try_from(value: NetworkType) -> Result<Self, Self::Error> {
        match value {
            NetworkType::Main => Ok(Network::Mainnet),
            NetworkType::Test => Ok(Network::Testnet),
            NetworkType::Regtest => Err("Regtest network not supported"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UTXOAddress {
    P2pkh {
        hash: PubkeyHash,
        chain: ChainKind,
        network: Network,
    },
    P2sh {
        hash: ScriptHash,
        chain: ChainKind,
        network: Network,
    },
    Segwit {
        program: WitnessProgram,
        chain: ChainKind,
        network: Network,
    },
    Unified {
        address: zcash_address::unified::Address,
        chain: ChainKind,
        network: Network,
    },
    Tex {
        hash: PubkeyHash,
        chain: ChainKind,
        network: Network,
    },
}

impl zcash_address::TryFromAddress for UTXOAddress {
    type Error = &'static str;
    fn try_from_transparent_p2pkh(
        net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        let (chain, network) = match net {
            NetworkType::Main => (ChainKind::Zcash, Network::Mainnet),
            NetworkType::Test => (ChainKind::Zcash, Network::Testnet),
            NetworkType::Regtest => {
                return Err("Regtest network not supported".into());
            }
        };

        Ok(Self::P2pkh {
            hash: PubkeyHash::from_slice(&data[..])
                .map_err(|_e| "Invalid pubkey hash for Zcash address")?,
            chain,
            network,
        })
    }

    fn try_from_transparent_p2sh(
        net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        let (chain, network) = match net {
            NetworkType::Main => (ChainKind::Zcash, Network::Mainnet),
            NetworkType::Test => (ChainKind::Zcash, Network::Testnet),
            NetworkType::Regtest => {
                return Err("Regtest network not supported".into());
            }
        };

        Ok(Self::P2sh {
            hash: ScriptHash::from_slice(&data[..])
                .map_err(|_e| "Invalid script hash for Zcash address")?,
            chain,
            network,
        })
    }

    fn try_from_tex(
        net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, zcash_address::ConversionError<Self::Error>> {
        let (chain, network) = match net {
            NetworkType::Main => (ChainKind::Zcash, Network::Mainnet),
            NetworkType::Test => (ChainKind::Zcash, Network::Testnet),
            NetworkType::Regtest => {
                return Err("Regtest network not supported".into());
            }
        };

        Ok(Self::Tex {
            hash: PubkeyHash::from_slice(&data[..])
                .map_err(|_e| "Invalid pubkey hash for Zcash TEX address")?,
            chain,
            network,
        })
    }

    fn try_from_unified(
        net: NetworkType,
        data: zcash_address::unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        let (chain, network) = match net {
            NetworkType::Main => (ChainKind::Zcash, Network::Mainnet),
            NetworkType::Test => (ChainKind::Zcash, Network::Testnet),
            NetworkType::Regtest => {
                return Err("Regtest network not supported".into());
            }
        };

        Ok(Self::Unified {
            address: data,
            chain,
            network,
        })
    }
}

impl UTXOAddress {
    /// Parse an address string + chain into `AddressInner`
    pub fn parse(address: &str, chain: ChainKind, network: Network) -> Result<Self, String> {
        if chain == ChainKind::Zcash {
            let addr = ZcashAddress::try_from_encoded(address)
                .map_err(|e| format!("Error on parsing ZCash Address: {e}"))?;

            return Ok(addr
                .convert_if_network::<Self>(network.into())
                .map_err(|_e| "Failed to convert Zcash address network")?);
        }

        if let Some(hrp) = get_segwit_hrp(chain, network) {
            if let Ok((decoded_hrp, witness_version, data)) = bech32::segwit::decode(address) {
                let expected_hrp = Hrp::parse(hrp).expect("static HRP must be valid");
                if decoded_hrp != expected_hrp {
                    return Err(format!(
                        "Bech32 HRP mismatch: expected '{hrp}', got '{decoded_hrp}'"
                    ));
                }

                let version =
                    WitnessVersion::try_from(witness_version).map_err(|err| format!("{err:?}"))?;
                let program = WitnessProgram::new(version, &data)
                    .expect("bech32 guarantees valid program length for witness");

                return Ok(UTXOAddress::Segwit {
                    program,
                    chain,
                    network,
                });
            }
        }

        let data = bitcoin::base58::decode_check(address)
            .map_err(|e| format!("Base58 decode error: {e}"))?;

        let prefix = get_pubkey_address_prefix(chain, network);
        if data.starts_with(&prefix) {
            let hash = PubkeyHash::from_slice(&data[prefix.len()..])
                .map_err(|e| format!("Invalid pubkey hash: {e}"))?;
            return Ok(UTXOAddress::P2pkh {
                hash,
                chain,
                network,
            });
        }

        let prefix = get_script_address_prefix(chain, network);
        if data.starts_with(&prefix) {
            let hash = ScriptHash::from_slice(&data[prefix.len()..])
                .map_err(|e| format!("Invalid script hash: {e}"))?;
            return Ok(UTXOAddress::P2sh {
                hash,
                chain,
                network,
            });
        }

        Err("Unknown address format or unsupported chain".to_string())
    }

    /// Return the scriptPubKey corresponding to this address.
    ///
    /// For a Unified Address with a post-quantum (Bonsai) receiver this is the
    /// PQ output script (see [`PQ_OUTPUT_SCRIPT_PREFIX`]). ZIP 316 forbids a PQ
    /// receiver next to a P2PKH or P2SH receiver, so an address has at most one
    /// of them.
    pub fn script_pubkey(&self) -> Result<bitcoin::ScriptBuf, String> {
        match self {
            UTXOAddress::P2pkh { hash, .. } | UTXOAddress::Tex { hash, .. } => {
                Ok(bitcoin::ScriptBuf::new_p2pkh(hash))
            }
            UTXOAddress::P2sh { hash, .. } => Ok(bitcoin::ScriptBuf::new_p2sh(hash)),
            UTXOAddress::Segwit { program, .. } => {
                Ok(bitcoin::ScriptBuf::new_witness_program(program))
            }
            UTXOAddress::Unified { address, .. } => {
                let receiver_list = address.items();
                for receiver in receiver_list {
                    match receiver {
                        Receiver::P2pkh(data) => {
                            return Ok(bitcoin::ScriptBuf::new_p2pkh(
                                &PubkeyHash::from_slice(&data[..])
                                    .map_err(|e| format!("Failed to create pubkey hash: {e}"))?,
                            ));
                        }
                        Receiver::P2sh(data) => {
                            return Ok(bitcoin::ScriptBuf::new_p2sh(
                                &ScriptHash::from_slice(&data[..])
                                    .map_err(|e| format!("Failed to create script hash: {e}"))?,
                            ));
                        }
                        Receiver::PqP2sh(receiver) => return pq_output_script(&receiver),
                        _ => {}
                    }
                }

                Err("No receiver found in address".to_string())
            }
        }
    }

    pub fn from_pubkey(
        chain: ChainKind,
        network: Network,
        pubkey: bitcoin::PublicKey,
    ) -> Result<Self, String> {
        let pubkey_hash = pubkey.pubkey_hash();

        if let Some(_hrp) = get_segwit_hrp(chain, network) {
            // Chain supports Bech32 SegWit
            let wp = WitnessProgram::p2wpkh(
                &pubkey
                    .try_into()
                    .map_err(|e| format!("Failed to convert pubkey: {e}"))?,
            );
            Ok(UTXOAddress::Segwit {
                program: wp,
                chain,
                network,
            })
        } else {
            // Legacy P2PKH
            Ok(UTXOAddress::P2pkh {
                hash: pubkey_hash,
                chain,
                network,
            })
        }
    }

    pub fn from_script(
        script: &bitcoin::Script,
        chain: ChainKind,
        network: Network,
    ) -> Option<Self> {
        // Try P2PKH
        if script.is_p2pkh() {
            let hash = bitcoin::PubkeyHash::from_slice(&script.as_bytes()[3..23]).ok()?;
            return Some(UTXOAddress::P2pkh {
                hash,
                chain,
                network,
            });
        }

        // Try P2SH
        if script.is_p2sh() {
            let hash = bitcoin::ScriptHash::from_slice(&script.as_bytes()[2..22]).ok()?;
            return Some(UTXOAddress::P2sh {
                hash,
                chain,
                network,
            });
        }

        if script.is_witness_program() {
            let opcode = script
                .first_opcode()
                .expect("is_witness_program guarantees len > 4");

            let version = WitnessVersion::try_from(opcode).ok()?;
            let program = WitnessProgram::new(version, &script.as_bytes()[2..]).ok()?;
            return Some(UTXOAddress::Segwit {
                program,
                chain,
                network,
            });
        }

        None
    }
}

/// Formats bech32 as upper case if alternate formatting is chosen (`{:#}`).
impl fmt::Display for UTXOAddress {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        use UTXOAddress::{P2pkh, P2sh, Segwit, Tex, Unified};
        match self {
            P2pkh {
                hash,
                chain,
                network,
            } => {
                let prefix = get_pubkey_address_prefix(*chain, *network);
                let mut prefixed = Vec::with_capacity(20 + prefix.len());
                prefixed.extend(prefix);
                prefixed.extend(&hash[..]);
                base58::encode_check_to_fmt(fmt, &prefixed[..])
            }
            P2sh {
                hash,
                chain,
                network,
            } => {
                let prefix = get_script_address_prefix(*chain, *network);
                let mut prefixed = Vec::with_capacity(20 + prefix.len());
                prefixed.extend(prefix);
                prefixed.extend(&hash[..]);
                base58::encode_check_to_fmt(fmt, &prefixed[..])
            }
            Segwit {
                program,
                chain,
                network,
            } => {
                let hrp = Hrp::parse(get_segwit_hrp(*chain, *network).expect("Unsupported chain"))
                    .expect("Invalid HRP");
                let version = program.version().to_fe();
                let program = program.program().as_ref();

                if fmt.alternate() {
                    bech32::segwit::encode_upper_to_fmt_unchecked(fmt, hrp, version, program)
                } else {
                    bech32::segwit::encode_lower_to_fmt_unchecked(fmt, hrp, version, program)
                }
            }
            Unified {
                address, network, ..
            } => {
                let str_address =
                    ZcashAddress::from_unified((*network).into(), address.clone()).encode();
                write!(fmt, "{str_address}")
            }
            Tex { hash, network, .. } => {
                let str_address =
                    ZcashAddress::from_tex((*network).into(), hash.to_byte_array()).encode();
                write!(fmt, "{str_address}")
            }
        }
    }
}

pub fn get_segwit_hrp(chain: ChainKind, network: Network) -> Option<&'static str> {
    #[allow(clippy::match_same_arms)]
    match (chain, network) {
        // Bitcoin (Bech32 - BIP173)
        (ChainKind::Btc, Network::Mainnet) => Some("bc"),
        (ChainKind::Btc, Network::Testnet) => Some("tb"),

        // TODO: Uncomment when Litecoin support is added
        // Litecoin (Bech32)
        // (ChainKind::Ltc, Network::Mainnet) => Some("ltc"),
        // (ChainKind::Ltc, Network::Testnet) => Some("tltc"),

        // Zcash (Bech32m) support unified addresses with hrp but not segwit
        (ChainKind::Zcash, _) => None,

        // TODO: Uncomment when Dogecoin support is added
        // Dogecoin (no native Bech32 support yet)
        // (ChainKind::Doge, _) => None,
        _ => unimplemented!("Unsupported chain or network"),
    }
}

/// Returns the P2PKH (pubkey) address prefix as a Vec<u8>
fn get_pubkey_address_prefix(chain: ChainKind, network: Network) -> Vec<u8> {
    #[allow(clippy::match_same_arms)]
    match (chain, network) {
        // Bitcoin
        (ChainKind::Btc, Network::Mainnet) => vec![0x00], // "1"
        (ChainKind::Btc, Network::Testnet) => vec![0x6F], // "m" or "n"

        // TODO: Uncomment when Litecoin support is added
        // Litecoin
        // (ChainKind::Ltc, Network::Mainnet) => vec![0x30], // "L"
        // (ChainKind::Ltc, Network::Testnet) => vec![0x6F],

        // Zcash
        (ChainKind::Zcash, Network::Mainnet) => vec![0x1C, 0xB8], // "t1"
        (ChainKind::Zcash, Network::Testnet) => vec![0x1D, 0x25], // "tm"

        // TODO: Uncomment when Dogecoin support is added
        // Dogecoin
        // (ChainKind::Doge, Network::Mainnet) => vec![0x1E], // "D"
        // (ChainKind::Doge, Network::Testnet) => vec![0x71], // "n"
        _ => unimplemented!("Unsupported chain or network"),
    }
}

/// Returns the P2SH (script) address prefix as a Vec<u8>
fn get_script_address_prefix(chain: ChainKind, network: Network) -> Vec<u8> {
    #[allow(clippy::match_same_arms)]
    match (chain, network) {
        // Bitcoin
        (ChainKind::Btc, Network::Mainnet) => vec![0x05], // "3"
        (ChainKind::Btc, Network::Testnet) => vec![0xC4], // "2"

        // TODO: Uncomment when Litecoin support is added
        // Litecoin
        // (ChainKind::Ltc, Network::Mainnet) => vec![0x32], // "M" (was "3")
        // (ChainKind::Ltc, Network::Testnet) => vec![0x3A],

        // Zcash
        (ChainKind::Zcash, Network::Mainnet) => vec![0x1C, 0xBD], // "t3"
        (ChainKind::Zcash, Network::Testnet) => vec![0x1C, 0xBA], // "t2"

        // TODO: Uncomment when Dogecoin support is added
        // Dogecoin
        // (ChainKind::Doge, Network::Mainnet) => vec![0x16], // "9"
        // (ChainKind::Doge, Network::Testnet) => vec![0xC4], // same as Bitcoin testnet
        _ => unimplemented!("Unsupported chain or network"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_zcash_tex_address_as_p2pkh_script() {
        let hash = [0x11u8; 20];
        let tex = ZcashAddress::from_tex(NetworkType::Main, hash).encode();

        let parsed = UTXOAddress::parse(&tex, ChainKind::Zcash, Network::Mainnet)
            .expect("TEX address must parse");

        let expected_script =
            bitcoin::ScriptBuf::new_p2pkh(&PubkeyHash::from_slice(&hash).unwrap());
        assert_eq!(parsed.script_pubkey().unwrap(), expected_script);
        assert_eq!(parsed.to_string(), tex);
    }

    #[test]
    fn parse_zcash_tex_address_rejects_wrong_network() {
        let tex = ZcashAddress::from_tex(NetworkType::Main, [0x11u8; 20]).encode();
        assert!(UTXOAddress::parse(&tex, ChainKind::Zcash, Network::Testnet).is_err());
    }

    #[test]
    fn tex_and_t1_addresses_share_script_pubkey() {
        let hash = [0x42u8; 20];
        let tex = ZcashAddress::from_tex(NetworkType::Main, hash).encode();
        let t1 = ZcashAddress::from_transparent_p2pkh(NetworkType::Main, hash).encode();

        let tex_script = UTXOAddress::parse(&tex, ChainKind::Zcash, Network::Mainnet)
            .unwrap()
            .script_pubkey()
            .unwrap();
        let t1_script = UTXOAddress::parse(&t1, ChainKind::Zcash, Network::Mainnet)
            .unwrap()
            .script_pubkey()
            .unwrap();

        assert_eq!(tex_script, t1_script);
    }

    /// Testnet Revision 2 (`tutest`) address with one Bonsai receiver whose
    /// commitment is `0x5a` repeated 32 times.
    const BONSAI_ONLY_TESTNET: &str = "tutest1tl5hjynp4f4xnuu46qrg6mk5vd8n9aq2ghusycfzasxpp3eztuqllnanlm8nqquga6ezyd0j7vly0d0cjchsr4qy";

    fn encode_r2_address(network: NetworkType, receivers: Vec<Receiver>) -> String {
        use zcash_address::unified::{Encoding, Revision, Uitem};
        let items = receivers.into_iter().map(Uitem::Data).collect();
        let ua = zcash_address::unified::Address::try_from_items(Revision::R2, items)
            .expect("valid Revision 2 address");
        ZcashAddress::from_unified(network, ua).encode()
    }

    fn bonsai_receiver(commitment: [u8; 32]) -> Receiver {
        Receiver::PqP2sh(PqP2shReceiver::from_parts(PqScheme::BONSAI, commitment))
    }

    #[test]
    fn bonsai_only_address_gives_pq_output_script() {
        let parsed = UTXOAddress::parse(BONSAI_ONLY_TESTNET, ChainKind::Zcash, Network::Testnet)
            .expect("Bonsai address must parse");

        let script = parsed.script_pubkey().unwrap();
        let mut expected = vec![0x04, 0x21, 0x01];
        expected.extend_from_slice(&[0x5a; 32]);
        assert_eq!(script.as_bytes(), expected.as_slice());
        assert_eq!(parsed.to_string(), BONSAI_ONLY_TESTNET);
    }

    #[test]
    fn bonsai_only_test_vector_matches_encoder() {
        assert_eq!(
            encode_r2_address(NetworkType::Test, vec![bonsai_receiver([0x5a; 32])]),
            BONSAI_ONLY_TESTNET
        );
    }

    #[test]
    fn bonsai_only_mainnet_address_uses_tu_prefix() {
        let address = encode_r2_address(NetworkType::Main, vec![bonsai_receiver([0x11; 32])]);
        assert!(address.starts_with("tu1"), "{address}");

        let parsed = UTXOAddress::parse(&address, ChainKind::Zcash, Network::Mainnet).unwrap();
        let mut expected = vec![0x04, 0x21, 0x01];
        expected.extend_from_slice(&[0x11; 32]);
        assert_eq!(
            parsed.script_pubkey().unwrap().as_bytes(),
            expected.as_slice()
        );
        assert!(UTXOAddress::parse(&address, ChainKind::Zcash, Network::Testnet).is_err());
    }

    #[test]
    fn orchard_and_bonsai_address_gives_pq_output_script() {
        let address = encode_r2_address(
            NetworkType::Test,
            vec![Receiver::Orchard([0x22; 43]), bonsai_receiver([0x33; 32])],
        );

        let parsed = UTXOAddress::parse(&address, ChainKind::Zcash, Network::Testnet).unwrap();
        let mut expected = vec![0x04, 0x21, 0x01];
        expected.extend_from_slice(&[0x33; 32]);
        assert_eq!(
            parsed.script_pubkey().unwrap().as_bytes(),
            expected.as_slice()
        );
    }

    #[test]
    fn non_bonsai_pq_scheme_is_rejected() {
        let address = encode_r2_address(
            NetworkType::Test,
            vec![Receiver::PqP2sh(PqP2shReceiver::from_parts(
                PqScheme::from_u8(0x02),
                [0x5a; 32],
            ))],
        );

        let parsed = UTXOAddress::parse(&address, ChainKind::Zcash, Network::Testnet).unwrap();
        let err = parsed.script_pubkey().unwrap_err();
        assert!(err.contains("Unsupported post-quantum scheme 2"), "{err}");
    }

    #[test]
    fn parse_btc_segwit_accepts_uppercase_and_lowercase() {
        let upper = "BC1QTGJGS0VZ4FFAEZ59Y64VYTJP6034RPEZGYH8JT";
        let lower = "bc1qtgjgs0vz4ffaez59y64vytjp6034rpezgyh8jt";

        let parsed_upper = UTXOAddress::parse(upper, ChainKind::Btc, Network::Mainnet)
            .expect("uppercase bech32 must parse");
        let parsed_lower = UTXOAddress::parse(lower, ChainKind::Btc, Network::Mainnet)
            .expect("lowercase bech32 must parse");

        assert_eq!(parsed_upper, parsed_lower);
    }
}
