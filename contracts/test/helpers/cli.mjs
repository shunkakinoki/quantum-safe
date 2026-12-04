// Runs the Rust `pqsafe` CLI (built from ../cli) for keys and signatures.

import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
export const PQSAFE_BIN = process.env.PQSAFE_BIN ?? join(HERE, '..', '..', '..', 'cli', 'target', 'release', 'pqsafe');

export function requireCli() {
  if (!existsSync(PQSAFE_BIN)) {
    throw new Error(`pqsafe binary not found at ${PQSAFE_BIN}. Build it with: cargo build --release (in cli/)`);
  }
}

const run = (...args) => execFileSync(PQSAFE_BIN, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

const dir = mkdtempSync(join(tmpdir(), 'pqsafe-test-'));
let counter = 0;

/// Generates a throwaway software key. `scheme` is 'mldsa65' or 'slhdsa128s'.
export function keygen(scheme) {
  const path = join(dir, `${scheme}-${counter++}.json`);
  const publicKey = run('keygen', '--scheme', scheme, '--out', path);
  return { scheme, path, publicKey, sign: (digest) => run('sign', '--key', path, '--digest', digest) };
}

/// Expands a standard ML-DSA-65 public key into the two on-chain blobs.
export function expand(publicKey) {
  return JSON.parse(run('expand', '--pubkey', publicKey));
}
