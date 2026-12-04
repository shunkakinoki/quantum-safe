//! ML-DSA-65 (FIPS 204) software signer, plus the on-chain key expansion and a
//! reference implementation of the verification algorithm that
//! `MLDSA65Verifier.sol` runs.
//!
//! Signing uses the RustCrypto `ml-dsa` crate. The expansion and the reference
//! verifier are written here so they can be checked against that crate.

use anyhow::{Result, anyhow, bail};
use ml_dsa::{KeyExport, MlDsa65, Signature, SigningKey};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::{Shake128, Shake256};

pub const Q: u32 = 8_380_417;
pub const N: usize = 256;
pub const K: usize = 6;
pub const L: usize = 5;
pub const D: u32 = 13;
pub const TAU: usize = 49;
pub const BETA: u32 = 196;
pub const GAMMA1: u32 = 1 << 19;
pub const GAMMA2: u32 = (Q - 1) / 32;
pub const OMEGA: usize = 55;
pub const CTILDE_LEN: usize = 48;
pub const PK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;
/// 256^-1 mod q, applied after the inverse NTT.
const F: u64 = 8_347_681;

/// Bytes of the expanded matrix A-hat: 30 polynomials, 3 bytes per coefficient.
pub const A_BLOB_LEN: usize = K * L * N * 3;
/// Bytes of NTT(t1 * 2^d) followed by tr (64 bytes).
pub const T_BLOB_LEN: usize = K * N * 3 + 64;

type Poly = [u32; N];

fn pow_mod(mut base: u64, mut exp: u32) -> u64 {
    let q = Q as u64;
    let mut acc = 1u64;
    base %= q;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc * base % q;
        }
        base = base * base % q;
        exp >>= 1;
    }
    acc
}

/// zetas[k] = 1753^bitrev8(k) mod q (FIPS 204, Appendix B).
pub fn zetas() -> [u32; N] {
    let mut z = [0u32; N];
    for (k, slot) in z.iter_mut().enumerate() {
        let brv = (k as u8).reverse_bits() as u32;
        *slot = pow_mod(1753, brv) as u32;
    }
    z
}

fn ntt(w: &mut Poly, zetas: &[u32; N]) {
    let q = Q as u64;
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            m += 1;
            let z = zetas[m] as u64;
            for j in start..start + len {
                let t = (z * w[j + len] as u64 % q) as u32;
                w[j + len] = (w[j] + Q - t) % Q;
                w[j] = (w[j] + t) % Q;
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn inv_ntt(w: &mut Poly, zetas: &[u32; N]) {
    let q = Q as u64;
    let mut m = N;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            m -= 1;
            let z = (Q - zetas[m]) as u64;
            for j in start..start + len {
                let t = w[j];
                w[j] = (t + w[j + len]) % Q;
                w[j + len] = (z * ((t + Q - w[j + len]) % Q) as u64 % q) as u32;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = (*c as u64 * F % q) as u32;
    }
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

/// RejNTTPoly (FIPS 204, Algorithm 30) for A-hat[r][s].
fn rej_ntt_poly(rho: &[u8], r: usize, s: usize) -> Poly {
    let mut h = Shake128::default();
    h.update(rho);
    h.update(&[s as u8, r as u8]);
    let mut reader = h.finalize_xof();
    let mut a = [0u32; N];
    let mut j = 0;
    let mut b = [0u8; 3];
    while j < N {
        reader.read(&mut b);
        let z = ((b[2] as u32 & 0x7f) << 16) | ((b[1] as u32) << 8) | b[0] as u32;
        if z < Q {
            a[j] = z;
            j += 1;
        }
    }
    a
}

fn put3(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
}

fn get3(blob: &[u8], idx: usize) -> u32 {
    let o = idx * 3;
    ((blob[o] as u32) << 16) | ((blob[o + 1] as u32) << 8) | blob[o + 2] as u32
}

/// The on-chain form of an ML-DSA-65 public key.
///
/// `a` is A-hat (row-major, 3 big-endian bytes per coefficient). `t` is
/// NTT(t1 * 2^d) in the same encoding, followed by tr = SHAKE256(pk, 64).
/// Each blob is deployed as contract code behind a leading 0x00 byte.
pub struct ExpandedKey {
    pub a: Vec<u8>,
    pub t: Vec<u8>,
}

/// Expands a standard 1952-byte ML-DSA-65 public key for `MLDSA65Verifier`.
pub fn expand_public_key(pk: &[u8]) -> Result<ExpandedKey> {
    if pk.len() != PK_LEN {
        bail!(
            "ML-DSA-65 public key must be {PK_LEN} bytes, got {}",
            pk.len()
        );
    }
    let zt = zetas();
    let rho = &pk[..32];

    let mut a = Vec::with_capacity(A_BLOB_LEN);
    for r in 0..K {
        for s in 0..L {
            for c in rej_ntt_poly(rho, r, s) {
                put3(&mut a, c);
            }
        }
    }

    let mut t = Vec::with_capacity(T_BLOB_LEN);
    for i in 0..K {
        // SimpleBitUnpack, 10 bits per coefficient: 5 bytes -> 4 coefficients.
        let enc = &pk[32 + i * 320..32 + (i + 1) * 320];
        let mut poly = [0u32; N];
        for (n, coeff) in poly.iter_mut().enumerate() {
            let bit = n * 10;
            let byte = bit / 8;
            let shift = bit % 8;
            let raw = (enc[byte] as u32 | ((enc[byte + 1] as u32) << 8)) >> shift;
            *coeff = (raw & 0x3ff) << D;
        }
        ntt(&mut poly, &zt);
        for c in poly {
            put3(&mut t, c);
        }
    }
    let mut tr = [0u8; 64];
    shake256(&[pk], &mut tr);
    t.extend_from_slice(&tr);

    Ok(ExpandedKey { a, t })
}

/// HintBitUnpack (FIPS 204, Algorithm 21). Returns one 256-bit map per row.
fn unpack_hints(y: &[u8]) -> Option<[[bool; N]; K]> {
    let mut h = [[false; N]; K];
    let mut index = 0usize;
    for (i, row) in h.iter_mut().enumerate() {
        let lim = y[OMEGA + i] as usize;
        if lim < index || lim > OMEGA {
            return None;
        }
        let first = index;
        while index < lim {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            row[y[index] as usize] = true;
            index += 1;
        }
    }
    if y[index..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(h)
}

/// SampleInBall (FIPS 204, Algorithm 29).
fn sample_in_ball(ctilde: &[u8]) -> Poly {
    let mut h = Shake256::default();
    h.update(ctilde);
    let mut reader = h.finalize_xof();
    let mut s = [0u8; 8];
    reader.read(&mut s);
    let signs = u64::from_le_bytes(s);
    let mut c = [0u32; N];
    for i in (N - TAU)..N {
        let mut j = [0u8; 1];
        loop {
            reader.read(&mut j);
            if j[0] as usize <= i {
                break;
            }
        }
        let j = j[0] as usize;
        c[i] = c[j];
        c[j] = if (signs >> (i + TAU - N)) & 1 == 1 {
            Q - 1
        } else {
            1
        };
    }
    c
}

/// UseHint (FIPS 204, Algorithm 40) for gamma2 = (q - 1) / 32.
fn use_hint(hint: bool, r: u32) -> u32 {
    let two_g2 = 2 * GAMMA2;
    let r0u = r % two_g2;
    let mut r1 = (r - r0u) / two_g2 + u32::from(r0u > GAMMA2);
    if r1 == 16 {
        r1 = 0;
    }
    if !hint {
        return r1;
    }
    let positive = r0u > 0 && r0u <= GAMMA2;
    if positive {
        (r1 + 1) & 15
    } else {
        (r1 + 15) & 15
    }
}

/// Reference for `MLDSA65Verifier.verify`: ML-DSA.Verify (pure, empty context)
/// over a 32-byte digest, using the expanded key.
pub fn verify_expanded(key: &ExpandedKey, digest: &[u8; 32], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN || key.a.len() != A_BLOB_LEN || key.t.len() != T_BLOB_LEN {
        return false;
    }
    let zt = zetas();
    let ctilde = &sig[..CTILDE_LEN];
    let Some(hints) = unpack_hints(&sig[CTILDE_LEN + L * 640..]) else {
        return false;
    };

    // z: BitUnpack with 20 bits per coefficient, and the infinity-norm check.
    let mut z = [[0u32; N]; L];
    for (j, poly) in z.iter_mut().enumerate() {
        let enc = &sig[CTILDE_LEN + j * 640..CTILDE_LEN + (j + 1) * 640];
        for (n, coeff) in poly.iter_mut().enumerate() {
            let bit = n * 20;
            let byte = bit / 8;
            let shift = bit % 8;
            let word =
                enc[byte] as u32 | ((enc[byte + 1] as u32) << 8) | ((enc[byte + 2] as u32) << 16);
            let raw = (word >> shift) & 0xfffff;
            if raw <= BETA || raw >= 2 * GAMMA1 - BETA {
                return false;
            }
            *coeff = (GAMMA1 + Q - raw) % Q;
        }
        ntt(poly, &zt);
    }

    let tr = &key.t[K * N * 3..];
    let mut mu = [0u8; 64];
    shake256(&[tr, &[0u8, 0u8], digest], &mut mu);

    let mut c = sample_in_ball(ctilde);
    ntt(&mut c, &zt);

    let q = Q as u64;
    let mut w1 = [0u8; K * 128];
    for i in 0..K {
        let mut w = [0u32; N];
        for (n, slot) in w.iter_mut().enumerate() {
            let mut acc = 0u64;
            for (j, zj) in z.iter().enumerate() {
                acc += get3(&key.a, (i * L + j) * N + n) as u64 * zj[n] as u64 % q;
            }
            let ct = c[n] as u64 * get3(&key.t, i * N + n) as u64 % q;
            *slot = ((acc + q - ct) % q) as u32;
        }
        inv_ntt(&mut w, &zt);
        for n in 0..N {
            let r1 = use_hint(hints[i][n], w[n]) as u8;
            w1[i * 128 + n / 2] |= r1 << (4 * (n % 2));
        }
    }

    let mut check = [0u8; CTILDE_LEN];
    shake256(&[&mu, &w1], &mut check);
    check == ctilde
}

/// A software ML-DSA-65 key. Development only: the seed lives in process memory.
pub struct SoftwareMlDsa65 {
    key: SigningKey<MlDsa65>,
}

impl SoftwareMlDsa65 {
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| anyhow!("ML-DSA seed must be 32 bytes"))?;
        Ok(Self {
            key: SigningKey::<MlDsa65>::from_seed(&seed.into()),
        })
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.key.expanded_key().verifying_key().to_bytes().to_vec()
    }

    /// ML-DSA.Sign, deterministic variant, empty context, over a 32-byte digest.
    pub fn sign(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let sig: Signature<MlDsa65> = self
            .key
            .expanded_key()
            .sign_deterministic(digest, &[])
            .map_err(|_| anyhow!("ML-DSA signing failed"))?;
        Ok(sig.encode().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(seed_byte: u8) -> (SoftwareMlDsa65, ExpandedKey) {
        let key = SoftwareMlDsa65::from_seed(&[seed_byte; 32]).unwrap();
        let expanded = expand_public_key(&key.public_key()).unwrap();
        (key, expanded)
    }

    #[test]
    fn ntt_round_trip() {
        let zt = zetas();
        let mut p = [0u32; N];
        for (i, c) in p.iter_mut().enumerate() {
            *c = (i as u32 * 7919 + 13) % Q;
        }
        let orig = p;
        ntt(&mut p, &zt);
        assert_ne!(p, orig);
        inv_ntt(&mut p, &zt);
        assert_eq!(p, orig);
    }

    #[test]
    fn accepts_rustcrypto_signatures() {
        for seed in 0u8..8 {
            let (key, expanded) = fixture(seed);
            for m in 0u8..4 {
                let digest = [seed.wrapping_mul(31).wrapping_add(m); 32];
                let sig = key.sign(&digest).unwrap();
                assert_eq!(sig.len(), SIG_LEN);
                assert!(
                    verify_expanded(&expanded, &digest, &sig),
                    "seed {seed} msg {m}"
                );
            }
        }
    }

    #[test]
    fn rejects_tampering() {
        let (key, expanded) = fixture(42);
        let digest = [7u8; 32];
        let sig = key.sign(&digest).unwrap();

        let mut other = digest;
        other[0] ^= 1;
        assert!(!verify_expanded(&expanded, &other, &sig));

        for pos in [0, 47, 48, 1000, 3247, 3248, 3308] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x01;
            assert!(!verify_expanded(&expanded, &digest, &bad), "flip at {pos}");
        }

        let (_, wrong_key) = fixture(43);
        assert!(!verify_expanded(&wrong_key, &digest, &sig));
        assert!(!verify_expanded(&expanded, &digest, &sig[..SIG_LEN - 1]));
    }
}
