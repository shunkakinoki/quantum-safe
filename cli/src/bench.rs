//! `pqsafe bench`: how long the off-chain operations take on this machine.

use crate::{mldsa, slhdsa};
use anyhow::{Result, ensure};
use std::time::{Duration, Instant};

/// Runs `op` `iterations` times and returns the mean duration.
fn time<T>(iterations: u32, mut op: impl FnMut(u32) -> Result<T>) -> Result<Duration> {
    let start = Instant::now();
    for i in 0..iterations {
        std::hint::black_box(op(i)?);
    }
    Ok(start.elapsed() / iterations)
}

fn row(name: &str, iterations: u32, mean: Duration) {
    println!(
        "{name:<28} {:>12.3} ms   (mean of {iterations})",
        mean.as_secs_f64() * 1e3
    );
}

fn digest(i: u32) -> [u8; 32] {
    let mut d = [0x5a; 32];
    d[..4].copy_from_slice(&i.to_le_bytes());
    d
}

pub fn run() -> Result<()> {
    println!("ML-DSA-65");
    let n = 50;
    row(
        "  keygen",
        n,
        time(n, |i| mldsa::SoftwareMlDsa65::from_seed(&digest(i)))?,
    );
    let key = mldsa::SoftwareMlDsa65::from_seed(&[7; 32])?;
    let pk = key.public_key();
    row("  sign", n, time(n, |i| key.sign(&digest(i)))?);
    row(
        "  expand public key",
        n,
        time(n, |_| mldsa::expand_public_key(&pk))?,
    );
    let expanded = mldsa::expand_public_key(&pk)?;
    let sig = key.sign(&digest(0))?;
    ensure!(
        mldsa::verify_expanded(&expanded, &digest(0), &sig),
        "ML-DSA self-check failed"
    );
    row(
        "  verify (reference)",
        n,
        time(n, |_| {
            Ok(mldsa::verify_expanded(&expanded, &digest(0), &sig))
        })?,
    );
    println!(
        "  sizes: public key {} B, signature {} B, on-chain key {} B",
        pk.len(),
        sig.len(),
        expanded.a.len() + expanded.t.len()
    );

    println!("SLH-DSA-SHA2-128s");
    let n = 3;
    let seed = |i: u32| [i as u8 + 1; slhdsa::SEED_LEN];
    row(
        "  keygen",
        n,
        time(n, |i| slhdsa::SoftwareSlhDsa::from_seed(&seed(i)))?,
    );
    let key = slhdsa::SoftwareSlhDsa::from_seed(&seed(0))?;
    let pk = key.public_key();
    row("  sign", n, time(n, |i| key.sign(&digest(i)))?);
    let sig = key.sign(&digest(0))?;
    ensure!(
        slhdsa::verify(&pk, &digest(0), &sig),
        "SLH-DSA self-check failed"
    );
    let n = 50;
    row(
        "  verify",
        n,
        time(n, |_| Ok(slhdsa::verify(&pk, &digest(0), &sig)))?,
    );
    println!(
        "  sizes: public key {} B, signature {} B",
        pk.len(),
        sig.len()
    );
    Ok(())
}
