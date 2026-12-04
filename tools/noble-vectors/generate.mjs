// Writes contracts/test/vectors/noble.json: keys and signatures from
// @noble/post-quantum, a second implementation independent of RustCrypto.
//
// The on-chain verifiers must accept any standard FIPS 204 / FIPS 205 signer
// (the Secure Enclave will be a third), so the contract tests check these too.
//
// Usage: npm install && npm run generate   (needs ../../cli/target/release/pqsafe)

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

const root = new URL('../../', import.meta.url);
const pqsafe = new URL('cli/target/release/pqsafe', root).pathname;
const hex = (bytes) => '0x' + Buffer.from(bytes).toString('hex');
const digest = (label) => createHash('sha256').update(label).digest();

// ML-DSA-65. Fixed seed and fixed "randomness", so the file is reproducible.
const mldsa = ml_dsa65.keygen(new Uint8Array(32).fill(0xc0));
const expanded = JSON.parse(execFileSync(pqsafe, ['expand', '--pubkey', hex(mldsa.publicKey)], { encoding: 'utf8' }));
const mldsaDigests = [digest('noble mldsa65 deterministic'), digest('noble mldsa65 hedged')];
const mldsaSignatures = [
  ml_dsa65.sign(mldsaDigests[0], mldsa.secretKey, { extraEntropy: false }),
  // Hedged signing, as hardware signers do; the entropy is fixed only for reproducibility.
  ml_dsa65.sign(mldsaDigests[1], mldsa.secretKey, { extraEntropy: new Uint8Array(32).fill(0x5a) }),
];
for (const [i, sig] of mldsaSignatures.entries()) {
  if (!ml_dsa65.verify(sig, mldsaDigests[i], mldsa.publicKey)) throw new Error('noble rejected its own ML-DSA signature');
}
if (hex(mldsaSignatures[0]) === hex(ml_dsa65.sign(mldsaDigests[0], mldsa.secretKey, { extraEntropy: new Uint8Array(32).fill(0x5a) }))) {
  throw new Error('extraEntropy had no effect: the hedged vector would not exercise hedged signing');
}

// SLH-DSA-SHA2-128s.
const slh = slh_dsa_sha2_128s.keygen(new Uint8Array(48).fill(0xd0));
const slhDigests = [digest('noble slhdsa128s')];
const slhSignatures = slhDigests.map((d) => slh_dsa_sha2_128s.sign(d, slh.secretKey, { extraEntropy: false }));

const out = {
  source: '@noble/post-quantum 0.7.1',
  mldsa65: {
    publicKey: hex(mldsa.publicKey),
    a: expanded.a,
    t: expanded.t,
    digests: mldsaDigests.map(hex),
    signatures: mldsaSignatures.map(hex),
  },
  slhdsa128s: {
    publicKey: hex(slh.publicKey),
    digests: slhDigests.map(hex),
    signatures: slhSignatures.map(hex),
  },
};
writeFileSync(new URL('contracts/test/vectors/noble.json', root), JSON.stringify(out) + '\n');
console.log('wrote contracts/test/vectors/noble.json');
