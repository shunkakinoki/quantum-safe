// Interoperability: signatures from a second, independent implementation
// (@noble/post-quantum) must verify on-chain too. The Secure Enclave will be a
// third signer, so the verifiers must accept any standard FIPS 204/205 signer.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { AbiCoder } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { Chain } from './helpers/evm.mjs';
import { expand, requireCli } from './helpers/cli.mjs';

const hex = (bytes) => '0x' + Buffer.from(bytes).toString('hex');
const coder = AbiCoder.defaultAbiCoder();
const load = (name) => JSON.parse(readFileSync(new URL(`./vectors/${name}.json`, import.meta.url), 'utf8'));

test('ML-DSA-65: noble and RustCrypto derive the same key, and noble signatures verify on-chain', async () => {
  requireCli();
  // The first vector key comes from the seed 0xA0 repeated 32 times (cli/src/vectors.rs).
  const fromVectorSeed = ml_dsa65.keygen(new Uint8Array(32).fill(0xa0));
  assert.equal(hex(fromVectorSeed.publicKey), load('mldsa65').keys[0].publicKey);

  const chain = await Chain.create();
  const verifier = await chain.deploy('MLDSA65Verifier');
  const store = await chain.deploy('CodeStore');
  const { publicKey, secretKey } = ml_dsa65.keygen(randomBytes(32));
  const { a, t } = expand(hex(publicKey));
  const aStore = (await store.send('write', [a])).logs[0].args.store;
  const tStore = (await store.send('write', [t])).logs[0].args.store;
  const onChainKey = coder.encode(['address', 'address'], [aStore, tStore]);

  for (let i = 0; i < 2; i++) {
    const digest = randomBytes(32);
    // noble signs hedged (randomised) by default, as hardware signers do.
    const signature = ml_dsa65.sign(digest, secretKey);
    const res = await verifier.call('verify', [onChainKey, hex(digest), hex(signature)]);
    assert.equal(res.reverted, false);
    assert.equal(res.values[0], true);
  }
});

test('SLH-DSA-SHA2-128s: noble and RustCrypto derive the same key, and noble signatures verify on-chain', async () => {
  // The vector key comes from the seed 0xB0 repeated 48 times (cli/src/vectors.rs).
  const fromVectorSeed = slh_dsa_sha2_128s.keygen(new Uint8Array(48).fill(0xb0));
  assert.equal(hex(fromVectorSeed.publicKey), load('slhdsa128s').keys[0].publicKey);

  const chain = await Chain.create();
  const verifier = await chain.deploy('SlhDsaSha2_128sVerifier');
  const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen(randomBytes(48));
  const digest = randomBytes(32);
  const signature = slh_dsa_sha2_128s.sign(digest, secretKey);
  const res = await verifier.call('verify', [hex(publicKey), hex(digest), hex(signature)]);
  assert.equal(res.reverted, false);
  assert.equal(res.values[0], true);
});
