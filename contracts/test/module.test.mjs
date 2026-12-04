// End-to-end: keys and signatures come from the Rust CLI, verification runs
// on-chain through PQSafeModule and the real verifiers.

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { AbiCoder, TypedDataEncoder } from 'ethers';
import { hexToBytes } from '@ethereumjs/util';
import { createAddressFromString } from '@ethereumjs/util';
import { Chain } from './helpers/evm.mjs';
import { expand, keygen, requireCli } from './helpers/cli.mjs';

const coder = AbiCoder.defaultAbiCoder();
const DAILY = 0;
const RECOVERY = 1;
const ETHER = 10n ** 18n;

let ctx;

async function storeMlDsaKey(store, publicKey) {
  const { a, t } = expand(publicKey);
  const aRes = await store.send('write', [a]);
  const tRes = await store.send('write', [t]);
  return coder.encode(['address', 'address'], [aRes.logs[0].args.store, tRes.logs[0].args.store]);
}

before(async () => {
  requireCli();
  const chain = await Chain.create();
  const mldsa = await chain.deploy('MLDSA65Verifier');
  const slhdsa = await chain.deploy('SlhDsaSha2_128sVerifier');
  const store = await chain.deploy('CodeStore');
  const module = await chain.deploy('PQSafeModule');
  const safe = await chain.deploy('MockSafe');
  const target = await chain.deploy('Target');

  const daily = keygen('mldsa65');
  const recovery = keygen('slhdsa128s');
  const dailyKey = { verifier: mldsa.address, publicKey: await storeMlDsaKey(store, daily.publicKey) };
  const recoveryKey = { verifier: slhdsa.address, publicKey: recovery.publicKey };

  // The Safe's owner enables the module and sets both keys.
  const enable = safe.iface.encodeFunctionData('enableModule', [module.address]);
  assert.equal((await safe.send('execAsOwner', [safe.address, 0, enable])).reverted, false);
  const configure = module.iface.encodeFunctionData('configure', [dailyKey, recoveryKey]);
  assert.equal((await safe.send('execAsOwner', [module.address, 0, configure])).reverted, false);

  // Fund the Safe.
  await chain.sendTx({ to: createAddressFromString(safe.address), data: '0x', value: 5n * ETHER });

  ctx = { chain, mldsa, slhdsa, store, module, safe, target, daily, recovery, dailyKey, recoveryKey };
});

const nonceOf = async () => (await ctx.module.call('nonces', [ctx.safe.address])).values[0];
const deadline = () => ctx.chain.time + 3600n;
const balanceOf = async (address) =>
  (await ctx.chain.vm.stateManager.getAccount(createAddressFromString(address)))?.balance ?? 0n;

/// Builds, signs and submits a daily-key `execute`.
async function dailyExecute({ to, value = 0n, data = '0x', signer = ctx.daily, until = deadline(), safe = ctx.safe.address }) {
  const nonce = await nonceOf();
  const digest = (await ctx.module.call('getExecuteHash', [safe, to, value, data, nonce, until])).values[0];
  const signature = signer.sign(digest);
  const result = await ctx.module.send('execute', [safe, to, value, data, until, signature]);
  return { result, digest, signature, nonce, until };
}

test('the module hashes with standard EIP-712', async () => {
  const { module, safe, target } = ctx;
  const data = target.iface.encodeFunctionData('set', [1n]);
  const onChain = (await module.call('getExecuteHash', [safe.address, target.address, 3n, data, 9n, 12345n])).values[0];
  const offChain = TypedDataEncoder.hash(
    { name: 'PQSafeModule', version: '1', chainId: 1n, verifyingContract: module.address },
    {
      Execute: [
        { name: 'safe', type: 'address' },
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'data', type: 'bytes' },
        { name: 'nonce', type: 'uint256' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    { safe: safe.address, to: target.address, value: 3n, data, nonce: 9n, deadline: 12345n },
  );
  assert.equal(onChain, offChain);
});

test('daily key (ML-DSA-65): executes a call with value from the Safe, once', async () => {
  const { module, safe, target } = ctx;
  const data = target.iface.encodeFunctionData('set', [42n]);
  const before = await balanceOf(target.address);
  const { result, signature, nonce, until } = await dailyExecute({ to: target.address, value: ETHER, data });
  assert.equal(result.reverted, false, result.error);
  console.log(`  execute with ML-DSA-65: ${result.gasUsed} gas for the whole transaction`);

  assert.equal((await target.call('value')).values[0], 42n);
  assert.equal((await target.call('lastCaller')).values[0].toLowerCase(), safe.address.toLowerCase());
  assert.equal((await balanceOf(target.address)) - before, ETHER);
  assert.equal(await nonceOf(), nonce + 1n);
  assert.equal(result.logs.find((l) => l.name === 'Executed').args.role, BigInt(DAILY));

  // The same signature cannot be replayed: the nonce it covers is spent.
  const replay = await module.send('execute', [safe.address, target.address, ETHER, data, until, signature]);
  assert.equal(replay.reverted, true);
  assert.equal(replay.error, 'InvalidSignature');
});

test('daily key: cannot administer the Safe or the module, and respects the deadline', async () => {
  const { chain, module, safe, target, recovery } = ctx;
  const enable = safe.iface.encodeFunctionData('enableModule', [target.address]);
  const start = await nonceOf();

  let attempt = await dailyExecute({ to: safe.address, data: enable });
  assert.equal(attempt.result.error, 'ForbiddenTarget');

  attempt = await dailyExecute({ to: module.address, data: module.iface.encodeFunctionData('deconfigure') });
  assert.equal(attempt.result.error, 'ForbiddenTarget');

  attempt = await dailyExecute({ to: target.address, until: chain.time - 1n });
  assert.equal(attempt.result.error, 'Expired');

  // A reverting call reverts the whole transaction, so the nonce is not spent.
  attempt = await dailyExecute({ to: target.address, data: target.iface.encodeFunctionData('fail') });
  assert.equal(attempt.result.error, 'ExecutionFailed');

  // The recovery key's signature is not accepted where the daily key's is required.
  attempt = await dailyExecute({ to: target.address, signer: recovery });
  assert.equal(attempt.result.error, 'InvalidSignature');

  assert.equal(await nonceOf(), start);
  assert.equal((await safe.call('isModuleEnabled', [target.address])).values[0], false);
});

test('recovery key (SLH-DSA): rotates the daily key; the daily key cannot', async () => {
  const { module, safe, target, store, mldsa, daily, recovery } = ctx;
  const newDaily = keygen('mldsa65');
  const newKey = { verifier: mldsa.address, publicKey: await storeMlDsaKey(store, newDaily.publicKey) };
  const until = deadline();
  const digest = (await module.call('getRotateKeyHash', [safe.address, DAILY, newKey, await nonceOf(), until])).values[0];

  // Signed by the daily key: rejected.
  let res = await module.send('rotateKey', [safe.address, DAILY, newKey, until, daily.sign(digest)]);
  assert.equal(res.error, 'InvalidSignature');

  // Signed by the recovery key: accepted.
  res = await module.send('rotateKey', [safe.address, DAILY, newKey, until, recovery.sign(digest)]);
  assert.equal(res.reverted, false, res.error);
  console.log(`  rotateKey with SLH-DSA-SHA2-128s: ${res.gasUsed} gas for the whole transaction`);
  assert.equal(res.logs.find((l) => l.name === 'KeyRotated').args.role, BigInt(DAILY));
  assert.equal((await module.call('getKey', [safe.address, DAILY])).values[0].publicKey, newKey.publicKey);

  // The old daily key no longer works; the new one does.
  const data = target.iface.encodeFunctionData('set', [7n]);
  const stale = await dailyExecute({ to: target.address, data, signer: daily });
  assert.equal(stale.result.error, 'InvalidSignature');
  const fresh = await dailyExecute({ to: target.address, data, signer: newDaily });
  assert.equal(fresh.result.reverted, false, fresh.result.error);
  assert.equal((await target.call('value')).values[0], 7n);
  ctx.daily = newDaily;
});

test('recovery key: can make the Safe call itself', async () => {
  const { module, safe, target, recovery } = ctx;
  const enable = safe.iface.encodeFunctionData('enableModule', [target.address]);
  const until = deadline();
  const args = [safe.address, safe.address, 0n, enable, 0];
  const digest = (await module.call('getRecoveryExecuteHash', [...args, await nonceOf(), until])).values[0];
  const res = await module.send('executeRecovery', [...args, until, recovery.sign(digest)]);
  assert.equal(res.reverted, false, res.error);
  assert.equal((await safe.call('isModuleEnabled', [target.address])).values[0], true);
  assert.equal(res.logs.find((l) => l.name === 'Executed').args.role, BigInt(RECOVERY));
});

test('configuration: rejects bad keys, and an unconfigured Safe has no authority', async () => {
  const { chain, module, safe, target, mldsa, dailyKey, recoveryKey, recovery } = ctx;

  // Called directly, the sender plays the Safe. A verifier without code is refused.
  const noCode = { verifier: '0x' + 'ab'.repeat(20), publicKey: '0x01' };
  assert.equal((await module.send('configure', [noCode, recoveryKey])).error, 'InvalidKey');
  assert.equal((await module.send('configure', [dailyKey, { verifier: mldsa.address, publicKey: '0x' }])).error, 'InvalidKey');
  const tooLong = { verifier: mldsa.address, publicKey: '0x' + '00'.repeat(257) };
  assert.equal((await module.send('configure', [tooLong, recoveryKey])).error, 'InvalidKey');

  // A Safe that never configured the module: nothing verifies.
  const other = await chain.deploy('MockSafe');
  const until = deadline();
  const digest = (await module.call('getExecuteHash', [other.address, target.address, 0n, '0x', 0n, until])).values[0];
  const res = await module.send('execute', [other.address, target.address, 0n, '0x', until, ctx.daily.sign(digest)]);
  assert.equal(res.error, 'NotConfigured');

  // After the Safe deconfigures, its keys are gone.
  const deconfigure = module.iface.encodeFunctionData('deconfigure');
  assert.equal((await safe.send('execAsOwner', [module.address, 0, deconfigure])).reverted, false);
  const args = [safe.address, target.address, 0n, '0x', 0];
  const rDigest = (await module.call('getRecoveryExecuteHash', [...args, await nonceOf(), until])).values[0];
  const after = await module.send('executeRecovery', [...args, until, recovery.sign(rDigest)]);
  assert.equal(after.error, 'NotConfigured');
});
