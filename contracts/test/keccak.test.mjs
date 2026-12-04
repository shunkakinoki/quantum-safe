import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { Chain } from './helpers/evm.mjs';

const hex = (buf) => '0x' + Buffer.from(buf).toString('hex');
const shake256 = (data, outLen) => hex(createHash('shake256', { outputLength: outLen }).update(data).digest());

// Lengths around the 136-byte rate, where padding bugs hide.
const LENGTHS = [0, 1, 31, 32, 98, 134, 135, 136, 137, 271, 272, 273, 832, 1952];

test('Keccak-256 through the generated permutation matches the KECCAK256 opcode', async () => {
  const chain = await Chain.create();
  const harness = await chain.deploy('KeccakHarness');
  for (const len of LENGTHS) {
    const res = await harness.call('keccak256ViaSponge', [hex(randomBytes(len))]);
    assert.equal(res.reverted, false);
    assert.equal(res.values.viaSponge, res.values.viaOpcode, `input length ${len}`);
  }
});

test('SHAKE256 matches the reference implementation', async () => {
  const chain = await Chain.create();
  const harness = await chain.deploy('KeccakHarness');
  for (const len of LENGTHS) {
    for (const outLen of [1, 48, 64, 136, 137, 300]) {
      const data = randomBytes(len);
      const res = await harness.call('shake256', [hex(data), outLen]);
      assert.equal(res.reverted, false);
      assert.equal(res.values[0], shake256(data, outLen), `input ${len}, output ${outLen}`);
    }
  }
  // FIPS 202 known answer: SHAKE256 of the empty string.
  const empty = await harness.call('shake256', ['0x', 32]);
  assert.equal(empty.values[0], '0x46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f');
});

test('one permutation costs a known amount of gas', async () => {
  const chain = await Chain.create();
  const harness = await chain.deploy('KeccakHarness');
  const one = await harness.call('shake256', ['0x', 32]);
  const two = await harness.call('shake256', [hex(randomBytes(136)), 32]);
  console.log(`  Keccak-f[1600]: about ${two.gasUsed - one.gasUsed} gas per permutation`);
  assert.ok(two.gasUsed - one.gasUsed < 120_000n);
});
