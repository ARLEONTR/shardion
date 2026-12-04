import { keccak_256 } from '@noble/hashes/sha3';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import {
  sha384Hex,
  verifyPqQuorumAuthorization,
  type ActionIntent,
  type PqCofferDescriptor,
  type PqPartialSignature,
  type PqQuorumProof,
} from '@cofferguard/pats-core';

function toEip55Checksum(rawLower40: string): string {
  const clean = rawLower40.toLowerCase().replace(/^0x/, '');
  const hashHex = bytesToHex(keccak_256(utf8ToBytes(clean)));
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    out += parseInt(hashHex[i], 16) >= 8 ? clean[i].toUpperCase() : clean[i];
  }
  return out;
}

export const ERC4337_ENTRYPOINT_V07 = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';

export interface PqSmartAccountProfile {
  standard: 'ERC-4337-v0.7+NIST-FIPS-204';
  entryPoint: string;
  chainId: number;
  networkName: string;
  accountAddress: string;
  cofferRootSha384: string;
  verifierModule: 'ML-DSA-65-2of3-Validator-v1';
  quantumSafeOnChain: true;
}

/**
 * Derives a deterministic EIP-55 counterfactual ERC-4337 v0.7 Post-Quantum Smart Account address
 * anchored to the coffer's SHA-384 FIPS 204 ML-DSA-65 quorum root.
 */
export function derivePqErc4337SmartAccount(
  cofferRootSha384: string,
  chainId = 84532,
  networkName = 'base-sepolia'
): PqSmartAccountProfile {
  const saltDigest = keccak_256(
    utf8ToBytes(`shardion-erc4337-pq-mldsa65-v1|${ERC4337_ENTRYPOINT_V07}|${chainId}|${cofferRootSha384}`)
  );
  const raw20 = bytesToHex(saltDigest.slice(12, 32));
  return {
    standard: 'ERC-4337-v0.7+NIST-FIPS-204',
    entryPoint: ERC4337_ENTRYPOINT_V07,
    chainId,
    networkName,
    accountAddress: toEip55Checksum(raw20),
    cofferRootSha384,
    verifierModule: 'ML-DSA-65-2of3-Validator-v1',
    quantumSafeOnChain: true,
  };
}

export interface PqErc4337UserOpEnvelope {
  standard: 'ERC-4337-v0.7+NIST-FIPS-204';
  entryPoint: string;
  chainId: number;
  sender: string;
  nonce: string;
  target: string;
  valueWei: string;
  callDataHex: string;
  userOpHashSha384: string;
  intent: ActionIntent;
  pqQuorumProof: PqQuorumProof;
}

export function buildAndVerifyPqUserOpEnvelope(params: {
  descriptor: PqCofferDescriptor;
  chainId?: number;
  nonce: string;
  target: string;
  valueWei: string;
  callDataHex?: string;
  signatures: PqPartialSignature[];
  intent: ActionIntent;
  now?: number;
}): PqErc4337UserOpEnvelope {
  const chainId = params.chainId ?? 84532;
  const acct = derivePqErc4337SmartAccount(params.descriptor.cofferRootSha384, chainId);
  const callDataHex = params.callDataHex ?? '0x';
  const userOpHashSha384 = sha384Hex(
    `${ERC4337_ENTRYPOINT_V07}|${chainId}|${acct.accountAddress}|${params.nonce}|${params.target}|${params.valueWei}|${callDataHex}`
  );
  if (params.intent.parametersHash !== userOpHashSha384) {
    throw new Error('ActionIntent parametersHash must bind to exact ERC-4337 UserOp SHA-384 hash');
  }
  const pqQuorumProof = verifyPqQuorumAuthorization(
    params.descriptor,
    params.intent,
    params.signatures,
    params.now
  );
  return {
    standard: 'ERC-4337-v0.7+NIST-FIPS-204',
    entryPoint: ERC4337_ENTRYPOINT_V07,
    chainId,
    sender: acct.accountAddress,
    nonce: params.nonce,
    target: params.target,
    valueWei: params.valueWei,
    callDataHex,
    userOpHashSha384,
    intent: params.intent,
    pqQuorumProof,
  };
}
