import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { AbiCoder } from 'ethers';
import { Chain, TX_GAS_CAP } from './helpers/evm.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors/mldsa65.json', import.meta.url), 'utf8'));
const coder = AbiCoder.defaultAbiCoder();

async function setup() {
  const chain = await Chain.create();
  const verifier = await chain.deploy('MLDSA65Verifier');
  const store = await chain.deploy('CodeStore');
  const keys = [];
  for (const key of vectors.keys) {
    const a = await store.send('write', [key.a]);
    const t = await store.send('write', [key.t]);
    assert.equal(a.reverted, false);
    assert.equal(t.reverted, false);
    keys.push({
      publicKey: coder.encode(['address', 'address'], [a.logs[0].args.store, t.logs[0].args.store]),
      storeGas: a.gasUsed + t.gasUsed,
      signatures: key.signatures,
    });
  }
  return { chain, verifier, store, keys };
}

const flip = (hex, byteIndex, mask = 0x01) => {
  const buf = Buffer.from(hex.slice(2), 'hex');
  buf[byteIndex] ^= mask;
  return '0x' + buf.toString('hex');
};

test('ML-DSA-65: accepts every RustCrypto vector, under the per-transaction gas cap', async () => {
  const { verifier, keys } = await setup();
  console.log(`  key storage (one-time): ${keys[0].storeGas} gas`);
  for (const key of keys) {
    for (const { digest, signature } of key.signatures) {
      const res = await verifier.call('verify', [key.publicKey, digest, signature]);
      assert.equal(res.reverted, false);
      assert.equal(res.values[0], true);
      assert.ok(res.gasUsed < TX_GAS_CAP);
      console.log(`  verify: ${res.gasUsed} execution gas`);
    }
  }
});

test('ML-DSA-65: rejects a wrong digest, a wrong key and tampered signatures', async () => {
  const { verifier, keys } = await setup();
  const [key, other] = keys;
  const { digest, signature } = key.signatures[0];
  const expectFalse = async (args, what) => {
    const res = await verifier.call('verify', args);
    assert.equal(res.reverted, false, `${what}: must not revert`);
    assert.equal(res.values[0], false, what);
  };

  await expectFalse([key.publicKey, key.signatures[1].digest, signature], 'wrong digest');
  await expectFalse([other.publicKey, digest, signature], 'wrong key');
  // c-tilde, z (first, middle, last byte) and the hint section.
  for (const index of [0, 47, 48, 1700, 3247]) {
    await expectFalse([key.publicKey, digest, flip(signature, index)], `bit flip at byte ${index}`);
  }
  for (const index of [3248, 3302, 3303, 3308]) {
    await expectFalse([key.publicKey, digest, flip(signature, index, 0x02)], `hint change at byte ${index}`);
  }
});

test('ML-DSA-65: malformed input returns false without reverting', async () => {
  const { verifier, keys } = await setup();
  const key = keys[0];
  const { digest, signature } = key.signatures[0];
  const expectFalse = async (args, what) => {
    const res = await verifier.call('verify', args);
    assert.equal(res.reverted, false, `${what}: must not revert`);
    assert.equal(res.values[0], false, what);
  };

  await expectFalse([key.publicKey, digest, signature.slice(0, -2)], 'short signature');
  await expectFalse([key.publicKey, digest, signature + '00'], 'long signature');
  await expectFalse([key.publicKey, digest, '0x'], 'empty signature');
  await expectFalse(['0x', digest, signature], 'empty public key');
  await expectFalse([key.publicKey + '00', digest, signature], 'long public key');
  const noCode = coder.encode(['address', 'address'], ['0x' + '12'.repeat(20), '0x' + '34'.repeat(20)]);
  await expectFalse([noCode, digest, signature], 'stores without code');
  const dirty = '0x' + 'ff' + key.publicKey.slice(4);
  await expectFalse([dirty, digest, signature], 'dirty address bits');
  // The two stores swapped: right contracts, wrong sizes.
  const swapped = '0x' + key.publicKey.slice(66) + key.publicKey.slice(2, 66);
  await expectFalse([swapped, digest, signature], 'swapped stores');
  // z coefficient outside the norm bound: raw value 0 in the first coefficient.
  const z0 = Buffer.from(signature.slice(2), 'hex');
  z0[48] = 0;
  z0[49] = 0;
  z0[50] &= 0xf0;
  await expectFalse([key.publicKey, digest, '0x' + z0.toString('hex')], 'z out of range');
  // Hint count above omega.
  const h = Buffer.from(signature.slice(2), 'hex');
  h[3308] = 56;
  await expectFalse([key.publicKey, digest, '0x' + h.toString('hex')], 'hint count above omega');
});

test('ML-DSA-65: only the canonical hint encoding is accepted', async () => {
  const { verifier, keys } = await setup();
  const key = keys[0];
  const HINT = 3248;
  const OMEGA = 55;
  // Pick a vector whose first hint row has at least two entries and whose
  // hint section has unused padding, so both encodings below can be built.
  const pick = key.signatures.find(({ signature }) => {
    const sig = Buffer.from(signature.slice(2), 'hex');
    return sig[HINT + OMEGA] >= 2 && sig[HINT + OMEGA + 5] < OMEGA;
  });
  assert.ok(pick, 'no suitable vector');
  const sig = Buffer.from(pick.signature.slice(2), 'hex');
  const verify = async (bytes) => {
    const res = await verifier.call('verify', [key.publicKey, pick.digest, '0x' + bytes.toString('hex')]);
    assert.equal(res.reverted, false);
    return res.values[0];
  };

  // The same hint set with two positions out of order. Without the ordering
  // check this would be a second valid signature for the same message.
  const swapped = Buffer.from(sig);
  [swapped[HINT], swapped[HINT + 1]] = [swapped[HINT + 1], swapped[HINT]];
  assert.equal(await verify(swapped), false, 'out-of-order hint positions');

  // A nonzero byte in the unused padding after the last hint position.
  const padded = Buffer.from(sig);
  padded[HINT + OMEGA - 1] = 1;
  assert.equal(await verify(padded), false, 'nonzero hint padding');

  assert.equal(await verify(sig), true, 'the untouched signature still verifies');
});
