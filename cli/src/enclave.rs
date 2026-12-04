//! Secure Enclave backend (macOS 26+).
//!
//! Check it on your own Mac with `tools/enclave-check.sh`, which builds this,
//! makes a key, and verifies its signatures off-chain and in the contracts.
//!
//! Design: the ML-DSA-65 key is generated inside the enclave and never
//! exported. What is stored on disk is CryptoKit's `dataRepresentation`, an
//! opaque handle only this device's enclave can use.
//!
//! SLH-DSA keys are not handled here: the enclave cannot run SLH-DSA.

use anyhow::Result;
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum EnclaveCommand {
    /// Create an ML-DSA-65 key in the Secure Enclave and save its opaque handle
    Create {
        #[arg(long)]
        out: PathBuf,
        /// Require Touch ID for every signature
        #[arg(long)]
        biometry: bool,
    },
    /// Print the standard public key of an enclave key handle, as hex
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign a 32-byte digest inside the Secure Enclave
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        digest: String,
    },
}

#[cfg(not(all(target_os = "macos", feature = "secure-enclave")))]
pub fn run(_command: EnclaveCommand) -> Result<()> {
    anyhow::bail!(
        "Secure Enclave support needs macOS 26+ and a build with `--features secure-enclave`"
    )
}

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
pub fn run(command: EnclaveCommand) -> Result<()> {
    use crate::{parse_digest, to_hex};
    match command {
        EnclaveCommand::Create { out, biometry } => {
            let blob = ffi::mldsa65_create(biometry)?;
            let pk = ffi::mldsa65_public_key(&blob)?;
            std::fs::write(&out, &blob)?;
            println!("{}", to_hex(&pk));
        }
        EnclaveCommand::Pubkey { key } => {
            println!(
                "{}",
                to_hex(&ffi::mldsa65_public_key(&std::fs::read(key)?)?)
            );
        }
        EnclaveCommand::Sign { key, digest } => {
            let sig = ffi::mldsa65_sign(&std::fs::read(key)?, &parse_digest(&digest)?)?;
            println!("{}", to_hex(&sig));
        }
    }
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
mod ffi {
    use anyhow::{Result, bail};

    unsafe extern "C" {
        fn pqse_free(ptr: *mut u8);
        fn pqse_mldsa65_create(biometry: bool, out: *mut *mut u8, out_len: *mut usize) -> i32;
        fn pqse_mldsa65_public_key(
            blob: *const u8,
            blob_len: usize,
            out: *mut *mut u8,
            out_len: *mut usize,
        ) -> i32;
        fn pqse_mldsa65_sign(
            blob: *const u8,
            blob_len: usize,
            msg: *const u8,
            msg_len: usize,
            out: *mut *mut u8,
            out_len: *mut usize,
        ) -> i32;
    }

    /// Runs one shim call and copies its malloc'd result into a Vec. On
    /// failure the result is the error text instead.
    fn take(call: impl FnOnce(*mut *mut u8, *mut usize) -> i32, what: &str) -> Result<Vec<u8>> {
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len = 0usize;
        let status = call(&mut ptr, &mut len);
        if ptr.is_null() {
            bail!("Secure Enclave: {what} failed (status {status}, no result)");
        }
        // SAFETY: the shim returns a malloc'd buffer of `len` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len).to_vec() };
        unsafe {
            std::ptr::write_bytes(ptr, 0, len);
            pqse_free(ptr);
        }
        if status != 0 {
            bail!(
                "Secure Enclave: {what} failed: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        Ok(bytes)
    }

    pub fn mldsa65_create(biometry: bool) -> Result<Vec<u8>> {
        take(
            |o, l| unsafe { pqse_mldsa65_create(biometry, o, l) },
            "creating the ML-DSA-65 key",
        )
    }

    pub fn mldsa65_public_key(blob: &[u8]) -> Result<Vec<u8>> {
        take(
            |o, l| unsafe { pqse_mldsa65_public_key(blob.as_ptr(), blob.len(), o, l) },
            "reading the public key",
        )
    }

    pub fn mldsa65_sign(blob: &[u8], digest: &[u8; 32]) -> Result<Vec<u8>> {
        take(
            |o, l| unsafe {
                pqse_mldsa65_sign(
                    blob.as_ptr(),
                    blob.len(),
                    digest.as_ptr(),
                    digest.len(),
                    o,
                    l,
                )
            },
            "signing",
        )
    }
}
