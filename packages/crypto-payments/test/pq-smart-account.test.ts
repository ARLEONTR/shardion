import { describe, expect, it } from 'vitest';
import {
  createPqCofferDescriptor,
  generateMlDsa65Custodian,
  sha384Hex,
  signActionIntentMlDsa65,
  type ActionIntent,
} from '@cofferguard/pats-core';
import {
  ERC4337_ENTRYPOINT_V07,
  buildAndVerifyPqUserOpEnvelope,
  derivePqErc4337SmartAccount,
} from '../src/index.js';

describe('@cofferguard/crypto-payments — ERC-4337 Post-Quantum Smart Account', () => {
  it('derives deterministic EIP-55 PQ Smart Account & verifies 2-of-3 FIPS 204 ML-DSA-65 UserOperation', () => {
    const a = generateMlDsa65Custodian('agent');
    const b = generateMlDsa65Custodian('policy');
    const c = generateMlDsa65Custodian('human');
    const desc = createPqCofferDescriptor({
      cofferId: 'coffer-erc4337-pq',
      threshold: 2,
      publicKeys: { agent: a.publicKeyHex, policy: b.publicKeyHex, human: c.publicKeyHex },
    });

    const acct = derivePqErc4337SmartAccount(desc.cofferRootSha384, 84532, 'base-sepolia');
    expect(acct.accountAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(acct.quantumSafeOnChain).toBe(true);

    const target = '0x71C7656EC7ab88b098defB751B7401B5f6d8976F';
    const nonce = '0x1';
    const valueWei = '10000000000000000';
    const callDataHex = '0x';
    const userOpHashSha384 = sha384Hex(
      `${ERC4337_ENTRYPOINT_V07}|84532|${acct.accountAddress}|${nonce}|${target}|${valueWei}|${callDataHex}`
    );

    const now = Date.now();
    const intent: ActionIntent = {
      actionId: 'uop-pq-1',
      cofferId: desc.cofferId,
      actionType: 'agent_tool_exec',
      summary: 'ERC-4337 Post-Quantum Base Sepolia transfer',
      parametersHash: userOpHashSha384,
      expiresAt: now + 60_000,
    };

    const env = buildAndVerifyPqUserOpEnvelope({
      descriptor: desc,
      chainId: 84532,
      nonce,
      target,
      valueWei,
      callDataHex,
      intent,
      signatures: [
        signActionIntentMlDsa65(a, desc, intent, now),
        signActionIntentMlDsa65(c, desc, intent, now),
      ],
      now,
    });
    expect(env.sender).toBe(acct.accountAddress);
    expect(env.pqQuorumProof.approvers).toEqual(['agent', 'human']);
  });
});
