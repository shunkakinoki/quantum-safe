//! Deterministic test vectors for the contract tests.
//!
//! Keys come from fixed seeds and both schemes sign deterministically, so the
//! output is reproducible: rerunning this must not change the committed files.

use crate::{mldsa, slhdsa, to_hex};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use sha3::{Digest, Keccak256};
use std::path::Path;

fn digest(label: &str) -> [u8; 32] {
    Keccak256::digest(label.as_bytes()).into()
}

pub fn write(out: &Path) -> Result<()> {
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;

    let mut mldsa_keys = Vec::new();
    for k in 0u8..2 {
        let key = mldsa::SoftwareMlDsa65::from_seed(&[0xA0 + k; 32])?;
        let pk = key.public_key();
        let expanded = mldsa::expand_public_key(&pk)?;
        let mut sigs = Vec::new();
        for m in 0..3 {
            let d = digest(&format!("pqsafe mldsa65 vector {k}/{m}"));
            let sig = key.sign(&d)?;
            ensure!(
                mldsa::verify_expanded(&expanded, &d, &sig),
                "reference verifier rejected its own vector"
            );
            sigs.push(json!({ "digest": to_hex(&d), "signature": to_hex(&sig) }));
        }
        mldsa_keys.push(json!({
            "publicKey": to_hex(&pk),
            "a": to_hex(&expanded.a),
            "t": to_hex(&expanded.t),
            "signatures": sigs,
        }));
    }
    let path = out.join("mldsa65.json");
    std::fs::write(
        &path,
        serde_json::to_string(&json!({ "scheme": "ML-DSA-65", "keys": mldsa_keys }))? + "\n",
    )?;
    eprintln!("wrote {}", path.display());

    let mut slh_keys = Vec::new();
    for k in 0u8..1 {
        let key = slhdsa::SoftwareSlhDsa::from_seed(&[0xB0 + k; slhdsa::SEED_LEN])?;
        let pk = key.public_key();
        let mut sigs = Vec::new();
        for m in 0..2 {
            let d = digest(&format!("pqsafe slhdsa128s vector {k}/{m}"));
            let sig = key.sign(&d)?;
            ensure!(
                pk.len() == slhdsa::PK_LEN && sig.len() == slhdsa::SIG_LEN,
                "unexpected SLH-DSA sizes"
            );
            ensure!(
                slhdsa::verify(&pk, &d, &sig),
                "slh-dsa crate rejected its own vector"
            );
            sigs.push(json!({ "digest": to_hex(&d), "signature": to_hex(&sig) }));
        }
        slh_keys.push(json!({ "publicKey": to_hex(&pk), "signatures": sigs }));
    }
    let path = out.join("slhdsa128s.json");
    std::fs::write(
        &path,
        serde_json::to_string(&json!({ "scheme": "SLH-DSA-SHA2-128s", "keys": slh_keys }))? + "\n",
    )?;
    eprintln!("wrote {}", path.display());
    Ok(())
}
