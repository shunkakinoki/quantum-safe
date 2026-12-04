//! Software key files. Development only: the seed is stored unencrypted.
//! Production keys belong in hardware (see `enclave.rs`).

use crate::{Scheme, mldsa, slhdsa};
use anyhow::{Context, Result, bail};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct Stored {
    scheme: String,
    seed: String,
}

pub struct KeyFile {
    pub scheme: Scheme,
    seed: Zeroizing<Vec<u8>>,
}

fn scheme_name(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::Mldsa65 => "mldsa65",
        Scheme::Slhdsa128s => "slhdsa128s",
    }
}

impl KeyFile {
    pub fn generate(scheme: Scheme) -> Result<Self> {
        let len = match scheme {
            Scheme::Mldsa65 => 32,
            Scheme::Slhdsa128s => slhdsa::SEED_LEN,
        };
        let mut seed = Zeroizing::new(vec![0u8; len]);
        rand::rng().fill_bytes(&mut seed);
        Ok(Self { scheme, seed })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
        );
        let stored: Stored = serde_json::from_str(&text).context("parsing key file")?;
        let scheme = match stored.scheme.as_str() {
            "mldsa65" => Scheme::Mldsa65,
            "slhdsa128s" => Scheme::Slhdsa128s,
            other => bail!("unknown scheme {other:?} in key file"),
        };
        let seed = Zeroizing::new(
            hex::decode(stored.seed.trim_start_matches("0x")).context("invalid seed hex")?,
        );
        Ok(Self { scheme, seed })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let stored = Stored {
            scheme: scheme_name(self.scheme).to_string(),
            seed: hex::encode(&*self.seed),
        };
        let text = Zeroizing::new(serde_json::to_string_pretty(&stored)?);
        write_private(path, text.as_bytes()).with_context(|| format!("writing {}", path.display()))
    }

    pub fn public_key(&self) -> Result<Vec<u8>> {
        Ok(match self.scheme {
            Scheme::Mldsa65 => mldsa::SoftwareMlDsa65::from_seed(&self.seed)?.public_key(),
            Scheme::Slhdsa128s => slhdsa::SoftwareSlhDsa::from_seed(&self.seed)?.public_key(),
        })
    }

    pub fn sign(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        match self.scheme {
            Scheme::Mldsa65 => mldsa::SoftwareMlDsa65::from_seed(&self.seed)?.sign(digest),
            Scheme::Slhdsa128s => slhdsa::SoftwareSlhDsa::from_seed(&self.seed)?.sign(digest),
        }
    }
}

/// Creates the file readable by the owner only, and refuses to overwrite.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)
}
