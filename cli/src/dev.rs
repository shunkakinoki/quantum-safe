//! Test-only commands, called by the Foundry tests through `vm.ffi`.
//!
//! They take the key seed on the command line, where other processes can read
//! it. Never use them with a real key.

use crate::{Scheme, mldsa, parse_digest, parse_hex, slhdsa, to_hex};
use anyhow::Result;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum DevCommand {
    /// Print abi.encode(bytes publicKey, bytes a, bytes t) for the key derived from a seed
    Key {
        #[arg(long, value_enum)]
        scheme: Scheme,
        #[arg(long)]
        seed: String,
    },
    /// Sign a digest with the key derived from a seed
    Sign {
        #[arg(long, value_enum)]
        scheme: Scheme,
        #[arg(long)]
        seed: String,
        #[arg(long)]
        digest: String,
    },
}

/// abi.encode of a tuple of dynamic `bytes` values.
fn abi_encode_bytes(items: &[&[u8]]) -> Vec<u8> {
    fn word(n: usize) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&(n as u64).to_be_bytes());
        w
    }
    let mut head = Vec::new();
    let mut tail = Vec::new();
    for item in items {
        head.extend_from_slice(&word(items.len() * 32 + tail.len()));
        tail.extend_from_slice(&word(item.len()));
        tail.extend_from_slice(item);
        tail.resize(tail.len() + (32 - item.len() % 32) % 32, 0);
    }
    head.extend_from_slice(&tail);
    head
}

pub fn run(command: DevCommand) -> Result<()> {
    match command {
        DevCommand::Key { scheme, seed } => {
            let seed = parse_hex(&seed)?;
            let encoded = match scheme {
                Scheme::Mldsa65 => {
                    let pk = mldsa::SoftwareMlDsa65::from_seed(&seed)?.public_key();
                    let expanded = mldsa::expand_public_key(&pk)?;
                    abi_encode_bytes(&[&pk, &expanded.a, &expanded.t])
                }
                Scheme::Slhdsa128s => {
                    let pk = slhdsa::SoftwareSlhDsa::from_seed(&seed)?.public_key();
                    abi_encode_bytes(&[&pk, &[], &[]])
                }
            };
            println!("{}", to_hex(&encoded));
        }
        DevCommand::Sign {
            scheme,
            seed,
            digest,
        } => {
            let seed = parse_hex(&seed)?;
            let digest = parse_digest(&digest)?;
            let sig = match scheme {
                Scheme::Mldsa65 => mldsa::SoftwareMlDsa65::from_seed(&seed)?.sign(&digest)?,
                Scheme::Slhdsa128s => slhdsa::SoftwareSlhDsa::from_seed(&seed)?.sign(&digest)?,
            };
            println!("{}", to_hex(&sig));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::abi_encode_bytes;

    #[test]
    fn abi_encoding_matches_solidity() {
        // abi.encode(bytes(hex"01"), bytes(""), bytes(hex"0203")) from Solidity.
        let expected = concat!(
            "0000000000000000000000000000000000000000000000000000000000000060",
            "00000000000000000000000000000000000000000000000000000000000000a0",
            "00000000000000000000000000000000000000000000000000000000000000c0",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0203000000000000000000000000000000000000000000000000000000000000",
        );
        assert_eq!(
            hex::encode(abi_encode_bytes(&[&[1], &[], &[2, 3]])),
            expected
        );
    }
}
