//! SLH-DSA-SHA2-128s (FIPS 205) software signer, via the RustCrypto `slh-dsa`
//! crate. Slow to sign, so it suits a key kept offline.

use anyhow::{Result, anyhow};
use slh_dsa::signature::{Signer, Verifier};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

pub const SEED_LEN: usize = 48;
pub const PK_LEN: usize = 32;
pub const SIG_LEN: usize = 7856;

/// A software SLH-DSA key. Development only: the seed lives in process memory.
pub struct SoftwareSlhDsa {
    key: SigningKey<Sha2_128s>,
}

impl SoftwareSlhDsa {
    /// `seed` is SK.seed, SK.prf and PK.seed, 16 bytes each (slh_keygen_internal).
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != SEED_LEN {
            return Err(anyhow!("SLH-DSA-SHA2-128s seed must be {SEED_LEN} bytes"));
        }
        let key =
            SigningKey::<Sha2_128s>::slh_keygen_internal(&seed[..16], &seed[16..32], &seed[32..]);
        Ok(Self { key })
    }

    pub fn public_key(&self) -> Vec<u8> {
        let vk: &VerifyingKey<Sha2_128s> = self.key.as_ref();
        vk.to_bytes().to_vec()
    }

    /// slh_sign, deterministic variant, empty context, over a 32-byte digest.
    pub fn sign(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let sig: Signature<Sha2_128s> = self
            .key
            .try_sign(digest)
            .map_err(|_| anyhow!("SLH-DSA signing failed"))?;
        Ok(sig.to_bytes().to_vec())
    }
}

/// Off-chain check of a signature against a 32-byte public key.
pub fn verify(pk: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(pk) else {
        return false;
    };
    let Ok(sig) = Signature::<Sha2_128s>::try_from(sig) else {
        return false;
    };
    vk.verify(digest, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let key = SoftwareSlhDsa::from_seed(&[9u8; SEED_LEN]).unwrap();
        let pk = key.public_key();
        assert_eq!(pk.len(), PK_LEN);
        let digest = [3u8; 32];
        let sig = key.sign(&digest).unwrap();
        assert_eq!(sig.len(), SIG_LEN);
        assert!(verify(&pk, &digest, &sig));
        let mut other = digest;
        other[31] ^= 1;
        assert!(!verify(&pk, &other, &sig));
    }
}
