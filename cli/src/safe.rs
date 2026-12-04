//! Safe's `signatures` argument, for owners that are contracts.
//!
//! `execTransaction` takes every owner's signature in one byte string: 65 bytes
//! per owner, sorted by owner address. An ECDSA owner's 65 bytes are its
//! signature. A contract owner's 65 bytes are its address, the offset of its
//! signature in the string, and a zero byte; the signatures themselves, each
//! behind a 32-byte length, follow the 65-byte entries.

use anyhow::{Context, Result, anyhow, bail, ensure};

pub struct Part {
    pub owner: [u8; 20],
    pub contract: bool,
    pub signature: Vec<u8>,
}

/// Parses `<owner address>:<signature>`, where the signature is hex or
/// `@path` to a file holding hex.
pub fn parse_part(arg: &str, contract: bool) -> Result<Part> {
    let (owner, signature) = arg
        .split_once(':')
        .ok_or_else(|| anyhow!("expected <owner address>:<signature>, got {arg:?}"))?;
    let owner: [u8; 20] = crate::parse_hex(owner)?
        .try_into()
        .map_err(|_| anyhow!("owner address must be 20 bytes: {owner}"))?;
    let signature = match signature.strip_prefix('@') {
        Some(path) => crate::parse_hex(
            &std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?,
        )?,
        None => crate::parse_hex(signature)?,
    };
    if !contract {
        ensure!(
            signature.len() == 65,
            "an ECDSA signature is 65 bytes, got {}",
            signature.len()
        );
    }
    Ok(Part {
        owner,
        contract,
        signature,
    })
}

pub fn pack(mut parts: Vec<Part>) -> Result<Vec<u8>> {
    ensure!(!parts.is_empty(), "no signatures given");
    parts.sort_by_key(|p| p.owner);
    for pair in parts.windows(2) {
        if pair[0].owner == pair[1].owner {
            bail!("owner 0x{} appears twice", hex::encode(pair[0].owner));
        }
    }
    let mut head = Vec::new();
    let mut tail = Vec::new();
    for part in &parts {
        if part.contract {
            let offset = parts.len() * 65 + tail.len();
            head.extend_from_slice(&[0u8; 12]);
            head.extend_from_slice(&part.owner);
            head.extend_from_slice(&word(offset));
            head.push(0);
            tail.extend_from_slice(&word(part.signature.len()));
            tail.extend_from_slice(&part.signature);
        } else {
            head.extend_from_slice(&part.signature);
        }
    }
    head.extend_from_slice(&tail);
    Ok(head)
}

fn word(value: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&(value as u64).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_sorted_by_owner_with_contract_signatures_at_the_end() {
        let ecdsa = Part {
            owner: [0x22; 20],
            contract: false,
            signature: vec![0xee; 65],
        };
        let second = Part {
            owner: [0x33; 20],
            contract: true,
            signature: vec![0xbb; 5],
        };
        let first = Part {
            owner: [0x11; 20],
            contract: true,
            signature: vec![0xaa; 3],
        };
        let packed = pack(vec![ecdsa, second, first]).unwrap();

        // Three 65-byte entries, then (32 + 3) and (32 + 5) bytes of signatures.
        assert_eq!(packed.len(), 3 * 65 + 35 + 37);
        // Entry 0: owner 0x11.., offset 195, v = 0.
        assert_eq!(&packed[12..32], &[0x11; 20]);
        assert_eq!(packed[63], 195);
        assert_eq!(packed[64], 0);
        // Entry 1: the ECDSA signature as given.
        assert_eq!(&packed[65..130], &[0xee; 65]);
        // Entry 2: owner 0x33.., offset 195 + 35.
        assert_eq!(&packed[130 + 12..130 + 32], &[0x33; 20]);
        assert_eq!(packed[130 + 63], 230);
        // The signatures, each behind its length.
        assert_eq!(packed[195 + 31], 3);
        assert_eq!(&packed[195 + 32..195 + 35], &[0xaa; 3]);
        assert_eq!(packed[230 + 31], 5);
        assert_eq!(&packed[230 + 32..], &[0xbb; 5]);
    }

    #[test]
    fn rejects_a_repeated_owner_and_a_short_ecdsa_signature() {
        let a = Part {
            owner: [1; 20],
            contract: true,
            signature: vec![1],
        };
        let b = Part {
            owner: [1; 20],
            contract: true,
            signature: vec![2],
        };
        assert!(pack(vec![a, b]).is_err());
        assert!(parse_part("0x0101010101010101010101010101010101010101:0x00", false).is_err());
        assert!(parse_part("0x0101010101010101010101010101010101010101:0x00", true).is_ok());
    }
}
