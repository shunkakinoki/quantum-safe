// Minimal test harness: compile with solc-js, run on the ethereumjs VM.
//
// No network access and no native binaries are needed, so `npm test` works
// from a clean checkout after `npm install`.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import solc from 'solc';
import { createBlock } from '@ethereumjs/block';
import { Common, Hardfork, Mainnet } from '@ethereumjs/common';
import { createLegacyTx } from '@ethereumjs/tx';
import { createAccount, createAddressFromPrivateKey, createAddressFromString, hexToBytes, bytesToHex } from '@ethereumjs/util';
import { createVM, runTx } from '@ethereumjs/vm';
import { Interface } from 'ethers';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SENDER_KEY = hexToBytes('0x' + '11'.repeat(32));

/// The per-transaction gas cap of EIP-7825 (Osaka).
export const TX_GAS_CAP = 1n << 24n;

function collectSources(dir, out = {}) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) collectSources(path, out);
    else if (name.endsWith('.sol')) out[relative(ROOT, path)] = { content: readFileSync(path, 'utf8') };
  }
  return out;
}

let compiled;

/// Compiles everything under src/ and test/harness/ once per process.
export function compile() {
  if (compiled) return compiled;
  const sources = { ...collectSources(join(ROOT, 'src')), ...collectSources(join(ROOT, 'test', 'harness')) };
  const input = {
    language: 'Solidity',
    sources,
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: 'cancun',
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } },
    },
  };
  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors ?? []).filter((e) => e.severity === 'error');
  if (errors.length) throw new Error(errors.map((e) => e.formattedMessage).join('\n'));
  compiled = { contracts: {}, warnings: (output.errors ?? []).map((e) => e.formattedMessage) };
  for (const file of Object.values(output.contracts)) {
    for (const [name, artifact] of Object.entries(file)) {
      compiled.contracts[name] = {
        abi: artifact.abi,
        bytecode: '0x' + artifact.evm.bytecode.object,
        deployedSize: artifact.evm.deployedBytecode.object.length / 2,
      };
    }
  }
  return compiled;
}

export class Chain {
  static async create() {
    const chain = new Chain();
    chain.common = new Common({ chain: Mainnet, hardfork: Hardfork.Osaka });
    chain.vm = await createVM({ common: chain.common });
    chain.sender = createAddressFromPrivateKey(SENDER_KEY);
    await chain.vm.stateManager.putAccount(chain.sender, createAccount({ nonce: 0n, balance: 10n ** 24n }));
    chain.time = 1_800_000_000n;
    return chain;
  }

  get senderAddress() {
    return this.sender.toString();
  }

  /// The block every call and transaction runs in; `time` sets its timestamp.
  block() {
    return createBlock(
      { header: { number: 1n, timestamp: this.time, gasLimit: 60_000_000n, baseFeePerGas: 7n } },
      { common: this.common },
    );
  }

  async sendTx({ to, data, value = 0n, gasLimit = TX_GAS_CAP }) {
    const { nonce } = await this.vm.stateManager.getAccount(this.sender);
    const tx = createLegacyTx(
      { to, data: hexToBytes(data), value, gasLimit, gasPrice: 10n ** 9n, nonce },
      { common: this.common },
    ).sign(SENDER_KEY);
    return runTx(this.vm, { tx, block: this.block(), skipBlockGasLimitValidation: true });
  }

  /// Deploys raw init code. Returns the new contract's address.
  async deployCode(initCode) {
    const result = await this.sendTx({ data: initCode });
    if (result.execResult.exceptionError) throw new Error(`deployment failed: ${result.execResult.exceptionError.error}`);
    return { address: result.createdAddress.toString(), gasUsed: result.totalGasSpent };
  }

  /// Deploys a compiled contract. Returns a handle with `call` and `send`.
  async deploy(name, args = []) {
    const artifact = compile().contracts[name];
    if (!artifact) throw new Error(`unknown contract ${name}`);
    const iface = new Interface(artifact.abi);
    const { address, gasUsed } = await this.deployCode(artifact.bytecode + iface.encodeDeploy(args).slice(2));
    return new Contract(this, address, iface, gasUsed);
  }
}

export class Contract {
  constructor(chain, address, iface, deployGas) {
    this.chain = chain;
    this.address = address;
    this.iface = iface;
    this.deployGas = deployGas;
  }

  /// Read-only call. Returns { values, gasUsed, reverted }, where gasUsed is
  /// execution gas only (no intrinsic or calldata cost).
  async call(fn, args = [], { gasLimit = TX_GAS_CAP } = {}) {
    const data = this.iface.encodeFunctionData(fn, args);
    // Run inside a checkpoint and roll back, so a call never changes state.
    const journal = this.chain.vm.evm.journal;
    await journal.checkpoint();
    let res;
    try {
      res = await this.chain.vm.evm.runCall({
        to: createAddressFromString(this.address),
        caller: this.chain.sender,
        data: hexToBytes(data),
        gasLimit,
        block: this.chain.block(),
      });
    } finally {
      await journal.revert();
    }
    const exec = res.execResult;
    if (exec.exceptionError) return { reverted: true, error: exec.exceptionError.error, gasUsed: exec.executionGasUsed };
    return {
      reverted: false,
      values: this.iface.decodeFunctionResult(fn, bytesToHex(exec.returnValue)),
      gasUsed: exec.executionGasUsed,
      calldataBytes: (data.length - 2) / 2,
    };
  }

  /// State-changing transaction. Returns { gasUsed, reverted, error, logs }.
  /// gasUsed is the full transaction gas, including calldata.
  async send(fn, args = [], { value = 0n } = {}) {
    const data = this.iface.encodeFunctionData(fn, args);
    const result = await this.chain.sendTx({ to: createAddressFromString(this.address), data, value });
    const exec = result.execResult;
    let error;
    if (exec.exceptionError) {
      error = exec.exceptionError.error;
      try {
        const parsed = this.iface.parseError(bytesToHex(exec.returnValue));
        if (parsed) error = parsed.name;
      } catch {
        // not a custom error of this contract
      }
    }
    const logs = [];
    for (const [addr, topics, logData] of exec.logs ?? []) {
      try {
        const parsed = this.iface.parseLog({ topics: topics.map(bytesToHex), data: bytesToHex(logData) });
        if (parsed) logs.push({ address: bytesToHex(addr), name: parsed.name, args: parsed.args });
      } catch {
        // log from another contract
      }
    }
    return { reverted: Boolean(exec.exceptionError), error, gasUsed: result.totalGasSpent, logs };
  }
}
