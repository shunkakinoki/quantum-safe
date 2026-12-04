//! pqsafe: keys and signatures for PQSafeSigner and PQSafeModule.
//!
//! Two schemes. The module treats signers of either as equal:
//!   - ML-DSA-65 (FIPS 204). The only post-quantum signature that Apple's
//!     Secure Enclave and Android Keystore hold non-exportably.
//!   - SLH-DSA-SHA2-128s (FIPS 205). Hash-based and slow to sign, so it suits
//!     a key kept offline.

mod bench;
mod dev;
mod enclave;
mod keyfile;
mod mldsa;
mod safe;
mod slhdsa;
mod vectors;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Scheme {
    /// ML-DSA-65
    Mldsa65,
    /// SLH-DSA-SHA2-128s
    Slhdsa128s,
}

#[derive(Parser)]
#[command(
    name = "pqsafe",
    version,
    about = "Post-quantum keys and signatures for a Safe"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a software key file (development only: the seed is stored in plain text)
    Keygen {
        #[arg(long, value_enum)]
        scheme: Scheme,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the standard public key of a software key file, as hex
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Expand an ML-DSA-65 public key into the two blobs MLDSA65Verifier reads on-chain
    Expand {
        /// Standard 1952-byte public key, as hex
        #[arg(long, conflicts_with = "key")]
        pubkey: Option<String>,
        /// Software key file to take the public key from
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Sign a 32-byte digest with a software key file
    Sign {
        #[arg(long)]
        key: PathBuf,
        /// 32-byte digest, as hex
        #[arg(long)]
        digest: String,
    },
    /// Check a signature off-chain, the same way the contracts do
    Verify {
        #[arg(long, value_enum)]
        scheme: Scheme,
        /// Standard public key, as hex
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        sig: String,
    },
    /// Pack owner signatures into the `signatures` argument of Safe's execTransaction
    SafeSignatures {
        /// A PQSafeSigner owner's signature, as `<owner address>:<hex or @file>`. Repeatable.
        #[arg(long)]
        contract: Vec<String>,
        /// An ECDSA owner's 65-byte signature over the Safe transaction hash, as
        /// `<owner address>:<hex or @file>`. Repeatable.
        #[arg(long)]
        ecdsa: Vec<String>,
    },
    /// Write deterministic test vectors for the contract tests
    Vectors {
        #[arg(long)]
        out: PathBuf,
    },
    /// Time key generation, signing and verification on this machine
    Bench,
    /// Secure Enclave keys (macOS 26+, build with --features secure-enclave)
    Enclave {
        #[command(subcommand)]
        command: enclave::EnclaveCommand,
    },
    /// Test-only helpers that take the seed on the command line (never for real keys)
    #[command(hide = true)]
    Dev {
        #[command(subcommand)]
        command: dev::DevCommand,
    },
}

pub fn parse_hex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim().trim_start_matches("0x")).context("invalid hex")
}

pub fn parse_digest(s: &str) -> Result<[u8; 32]> {
    parse_hex(s)?
        .try_into()
        .map_err(|_| anyhow!("digest must be 32 bytes"))
}

pub fn to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen { scheme, out } => {
            let key = keyfile::KeyFile::generate(scheme)?;
            key.save(&out)?;
            println!("{}", to_hex(&key.public_key()?));
            eprintln!(
                "wrote {} (development key: the seed is stored unencrypted)",
                out.display()
            );
        }
        Command::Pubkey { key } => {
            println!("{}", to_hex(&keyfile::KeyFile::load(&key)?.public_key()?));
        }
        Command::Expand { pubkey, key } => {
            let pk = match (pubkey, key) {
                (Some(hex), None) => parse_hex(&hex)?,
                (None, Some(path)) => {
                    let key = keyfile::KeyFile::load(&path)?;
                    if key.scheme != Scheme::Mldsa65 {
                        bail!(
                            "only ML-DSA-65 keys are expanded; SLH-DSA public keys are used as they are"
                        );
                    }
                    key.public_key()?
                }
                _ => bail!("pass exactly one of --pubkey or --key"),
            };
            let expanded = mldsa::expand_public_key(&pk)?;
            let json = serde_json::json!({ "a": to_hex(&expanded.a), "t": to_hex(&expanded.t) });
            println!("{}", serde_json::to_string_pretty(&json)?);
        }
        Command::Sign { key, digest } => {
            let key = keyfile::KeyFile::load(&key)?;
            println!("{}", to_hex(&key.sign(&parse_digest(&digest)?)?));
        }
        Command::Verify {
            scheme,
            pubkey,
            digest,
            sig,
        } => {
            let pk = parse_hex(&pubkey)?;
            let digest = parse_digest(&digest)?;
            let sig = parse_hex(&sig)?;
            let ok = match scheme {
                Scheme::Mldsa65 => {
                    mldsa::verify_expanded(&mldsa::expand_public_key(&pk)?, &digest, &sig)
                }
                Scheme::Slhdsa128s => slhdsa::verify(&pk, &digest, &sig),
            };
            println!("{}", if ok { "valid" } else { "invalid" });
            if !ok {
                std::process::exit(1);
            }
        }
        Command::SafeSignatures { contract, ecdsa } => {
            let mut parts = Vec::new();
            for arg in &contract {
                parts.push(safe::parse_part(arg, true)?);
            }
            for arg in &ecdsa {
                parts.push(safe::parse_part(arg, false)?);
            }
            println!("{}", to_hex(&safe::pack(parts)?));
        }
        Command::Vectors { out } => vectors::write(&out)?,
        Command::Bench => bench::run()?,
        Command::Enclave { command } => enclave::run(command)?,
        Command::Dev { command } => dev::run(command)?,
    }
    Ok(())
}
