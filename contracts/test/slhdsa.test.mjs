import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Chain, TX_GAS_CAP } from './helpers/evm.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors/slhdsa128s.json', import.meta.url), 'utf8'));

const flip = (hex, byteIndex) => {
  const buf = Buffer.from(hex.slice(2), 'hex');
  buf[byteIndex] ^= 0x01;
  return '0x' + buf.toString('hex');
};

test('SLH-DSA-SHA2-128s: accepts every RustCrypto vector', async () => {
  const chain = await Chain.create();
  const verifier = await chain.deploy('SlhDsaSha2_128sVerifier');
  for (const key of vectors.keys) {
    for (const { digest, signature } of key.signatures) {
      const res = await verifier.call('verify', [key.publicKey, digest, signature]);
      assert.equal(res.reverted, false);
      assert.equal(res.values[0], true);
      assert.ok(res.gasUsed < TX_GAS_CAP);
      console.log(`  verify: ${res.gasUsed} execution gas`);
    }
  }
});

test('SLH-DSA-SHA2-128s: rejects a wrong digest, a wrong key, tampering and bad lengths', async () => {
  const chain = await Chain.create();
  const verifier = await chain.deploy('SlhDsaSha2_128sVerifier');
  const key = vectors.keys[0];
  const { digest, signature } = key.signatures[0];
  const expectFalse = async (args, what) => {
    const res = await verifier.call('verify', args);
    assert.equal(res.reverted, false, `${what}: must not revert`);
    assert.equal(res.values[0], false, what);
  };
  await expectFalse([key.publicKey, key.signatures[1].digest, signature], 'wrong digest');
  await expectFalse([flip(key.publicKey, 20), digest, signature], 'wrong public key root');
  await expectFalse([flip(key.publicKey, 3), digest, signature], 'wrong public key seed');
  // R, a FORS node, a WOTS chain value, and the last authentication node.
  for (const index of [0, 16, 2000, 2928, 7855]) {
    await expectFalse([key.publicKey, digest, flip(signature, index)], `bit flip at byte ${index}`);
  }
  await expectFalse([key.publicKey, digest, signature.slice(0, -2)], 'short signature');
  await expectFalse([key.publicKey + '00', digest, signature], 'long public key');
});
