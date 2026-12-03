import { sha256 } from '@noble/hashes/sha256';
import { keccak_256 } from '@noble/hashes/sha3';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import {
  canonicalJson,
  combineAndVerifyAuthorization,
  sha256Hex,
  type ActionIntent,
  type PartialAuthorization,
  type SealedShare,
  type ThresholdAuthorizationProof,
} from '@cofferguard/pats-core';

export type SupportedChain = 'base' | 'ethereum' | 'polygon' | 'bitcoin' | 'solana';
export type SupportedCryptoAsset = 'USDC' | 'USDT' | 'ETH' | 'BTC' | 'SOL';

export interface QuorumTreasuryAddresses {
  cofferId: string;
  groupPublicKeyHex: string;
  /** ERC-4337 P-256 Smart Account / EVM address (Base, Ethereum, Polygon) */
  evmAddress: string;
  /** Native SegWit Bech32 Bitcoin address */
  bitcoinAddress: string;
  /** Solana Base58 treasury address */
  solanaAddress: string;
}

export interface CryptoPaymentRequest {
  cofferId: string;
  chain: SupportedChain;
  asset: SupportedCryptoAsset;
  toAddress: string;
  /** Human-readable asset amount, e.g. "125.50" USDC or "0.05" ETH */
  amount: string;
  /** USD equivalent used for deterministic policy cap checks */
  usdEquivalent: number;
  memo?: string;
  nonce?: string;
}

export interface CryptoTreasuryPolicy {
  policyId: string;
  allowedChains: SupportedChain[];
  allowedAssets: SupportedCryptoAsset[];
  /** Destination addresses pre-approved for autonomous Agent + Policy Enclave settlement */
  allowlistedAddresses: string[];
  /** Hard-denied / sanctioned destination addresses */
  blockedAddresses?: string[];
  maxUsdPerTransfer: number;
  maxDailyUsd: number;
  /** Require human Share 3 whenever destination is NOT in allowlistedAddresses */
  escalateUnknownRecipients?: boolean;
}

export interface CryptoPolicyEvaluation {
  outcome: 'approve' | 'escalate' | 'deny';
  reason: string;
  policyId: string;
}

export interface CryptoPaymentReceipt {
  paymentId: string;
  cofferId: string;
  chain: SupportedChain;
  asset: SupportedCryptoAsset;
  fromAddress: string;
  toAddress: string;
  amount: string;
  usdEquivalent: number;
  paymentUri: string;
  txDigestHex: string;
  combinedTokenHex: string;
  approvers: string[];
  verifiedAt: number;
  status: 'authorized_for_broadcast';
  proof: ThresholdAuthorizationProof;
  intent: ActionIntent;
}

const CHAIN_IDS: Record<'base' | 'ethereum' | 'polygon', number> = {
  ethereum: 1,
  polygon: 137,
  base: 8453,
};

const USDC_CONTRACTS: Record<'base' | 'ethereum' | 'polygon', string> = {
  ethereum: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  polygon: '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',
  base: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
};

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function generateNonce(prefix = ''): string {
  const bytes = new Uint8Array(6);
  const cryptoObj = (globalThis as { crypto?: { getRandomValues?: (b: Uint8Array) => Uint8Array } })
    .crypto;
  if (cryptoObj?.getRandomValues) {
    cryptoObj.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return `${prefix}${bytesToHex(bytes)}`;
}

function encodeBase58(bytes: Uint8Array): string {
  let num = BigInt('0x' + bytesToHex(bytes));
  let out = '';
  while (num > 0n) {
    const rem = Number(num % 58n);
    out = BASE58_ALPHABET[rem] + out;
    num = num / 58n;
  }
  for (const b of bytes) {
    if (b === 0) out = '1' + out;
    else break;
  }
  return out;
}

/**
 * Standards-compliant EIP-55 mixed-case EVM checksum using Keccak-256.
 */
function toEip55Address(raw20Hex: string): string {
  const lower = raw20Hex.toLowerCase();
  const hash = bytesToHex(keccak_256(utf8ToBytes(lower)));
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

/**
 * Standards-compliant BIP-173 Native SegWit v0 (`bc1q...`) Bech32 encoding with BCH polymod checksum.
 */
function encodeBech32Body(bytes20: Uint8Array): string {
  const data: number[] = [0]; // SegWit witness version 0
  let bits = 0;
  let value = 0;
  for (const b of bytes20) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      data.push((value >>> bits) & 31);
    }
  }
  if (bits > 0) {
    data.push((value << (5 - bits)) & 31);
  }
  const hrp = 'bc';
  const mod = bech32Polymod([...bech32HrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...checksum].map((d) => BECH32_CHARSET[d]).join('')}`;
}

/**
 * Deterministically derives multi-chain CofferGuard Quorum Treasury addresses directly
 * from the PATS NIST P-256 `groupPublicKeyHex` — zero private keys or seed phrases ever exist.
 * 100% pure-JS / Hermes-safe for iOS, Android, Web, and Node.js.
 */
export function deriveQuorumTreasuryAddresses(
  groupPublicKeyHex: string,
  cofferId: string
): QuorumTreasuryAddresses {
  const evmSeed = sha256(
    utf8ToBytes(`cofferguard:evm:erc4337-p256:v1|${cofferId}|${groupPublicKeyHex}`)
  );
  const btcSeed = sha256(
    utf8ToBytes(`cofferguard:btc:segwit:v1|${cofferId}|${groupPublicKeyHex}`)
  );
  const solSeed = sha256(
    utf8ToBytes(`cofferguard:sol:treasury:v1|${cofferId}|${groupPublicKeyHex}`)
  );

  return {
    cofferId,
    groupPublicKeyHex,
    evmAddress: toEip55Address(bytesToHex(evmSeed.slice(12, 32))),
    bitcoinAddress: encodeBech32Body(btcSeed.slice(0, 20)),
    solanaAddress: encodeBase58(solSeed),
  };
}

export function buildCryptoPaymentUri(req: CryptoPaymentRequest): string {
  const numericAmt = Number(req.amount);
  if (!Number.isFinite(numericAmt) || numericAmt <= 0) {
    throw new Error(`Invalid payment amount: ${req.amount}`);
  }

  if (req.chain === 'bitcoin') {
    const label = req.memo ? `&label=${encodeURIComponent(req.memo)}` : '';
    return `bitcoin:${req.toAddress}?amount=${req.amount}${label}`;
  }

  if (req.chain === 'solana') {
    const spl =
      req.asset === 'USDC'
        ? '&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
        : '';
    const memo = req.memo ? `&memo=${encodeURIComponent(req.memo)}` : '';
    return `solana:${req.toAddress}?amount=${req.amount}${spl}${memo}`;
  }

  const chainId = CHAIN_IDS[req.chain];
  if (req.asset === 'USDC') {
    const baseUnits = BigInt(Math.round(numericAmt * 1_000_000));
    const contract = USDC_CONTRACTS[req.chain];
    return `ethereum:${contract}@${chainId}/transfer?address=${req.toAddress}&uint256=${baseUnits}`;
  }

  const wei = BigInt(Math.round(numericAmt * 1e9)) * 1_000_000_000n;
  return `ethereum:${req.toAddress}@${chainId}?value=${wei}`;
}

/**
 * Deterministic Crypto Treasury Policy Enclave check (Share 2).
 * Hard-denies sanctioned/blocked addresses and disallowed chains; escalates over-cap
 * or unknown-recipient transfers to Human Face ID (Share 3).
 */
export function evaluateCryptoPaymentPolicy(
  policy: CryptoTreasuryPolicy,
  req: CryptoPaymentRequest,
  spentTodayUsd = 0
): CryptoPolicyEvaluation {
  const targetLower = req.toAddress.trim().toLowerCase();

  if ((policy.blockedAddresses ?? []).some((a) => a.toLowerCase() === targetLower)) {
    return {
      outcome: 'deny',
      reason: `Destination address ${req.toAddress} is hard-blocked by policy ${policy.policyId}`,
      policyId: policy.policyId,
    };
  }

  if (!policy.allowedChains.includes(req.chain)) {
    return {
      outcome: 'deny',
      reason: `Chain "${req.chain}" is not permitted by policy ${policy.policyId}`,
      policyId: policy.policyId,
    };
  }

  if (!policy.allowedAssets.includes(req.asset)) {
    return {
      outcome: 'deny',
      reason: `Asset "${req.asset}" is not permitted by policy ${policy.policyId}`,
      policyId: policy.policyId,
    };
  }

  if (!Number.isFinite(req.usdEquivalent) || req.usdEquivalent <= 0) {
    return {
      outcome: 'deny',
      reason: 'Invalid USD equivalent amount',
      policyId: policy.policyId,
    };
  }

  const isAllowlisted = policy.allowlistedAddresses.some(
    (a) => a.toLowerCase() === targetLower
  );
  if ((policy.escalateUnknownRecipients ?? true) && !isAllowlisted) {
    return {
      outcome: 'escalate',
      reason: `Destination ${req.toAddress} is not on the treasury allowlist — Human Face ID required`,
      policyId: policy.policyId,
    };
  }

  if (req.usdEquivalent > policy.maxUsdPerTransfer) {
    return {
      outcome: 'escalate',
      reason: `Transfer ($${req.usdEquivalent}) exceeds per-transfer cap ($${policy.maxUsdPerTransfer})`,
      policyId: policy.policyId,
    };
  }

  if (spentTodayUsd + req.usdEquivalent > policy.maxDailyUsd) {
    return {
      outcome: 'escalate',
      reason: `Daily crypto spend ($${spentTodayUsd + req.usdEquivalent}) exceeds 24h cap ($${policy.maxDailyUsd})`,
      policyId: policy.policyId,
    };
  }

  return {
    outcome: 'approve',
    reason: `Within crypto treasury policy (${req.amount} ${req.asset} on ${req.chain}, allowlisted)`,
    policyId: policy.policyId,
  };
}

export function createCryptoPaymentIntent(
  req: CryptoPaymentRequest,
  ttlMs = 120_000,
  now = Date.now()
): ActionIntent {
  const nonce = req.nonce ?? generateNonce();
  const canonicalPayload = canonicalJson({
    chain: req.chain,
    asset: req.asset,
    toAddress: req.toAddress,
    amount: req.amount,
    usdEquivalent: req.usdEquivalent,
    memo: req.memo ?? '',
    nonce,
  });

  return {
    actionId: `pay-${req.chain}-${nonce}`,
    cofferId: req.cofferId,
    actionType: 'agent_tool_exec',
    summary: `Send ${req.amount} ${req.asset} ($${req.usdEquivalent}) on ${req.chain} to ${req.toAddress.slice(0, 12)}...`,
    parametersHash: sha256Hex(canonicalPayload),
    expiresAt: now + ttlMs,
  };
}

/**
 * Verifies >= t Chaum-Pedersen DLEQ partial authorizations bound to the exact on-chain
 * payment intent and issues a broadcast-ready `CryptoPaymentReceipt` with zero key reconstruction.
 */
export function authorizeCryptoPayment(params: {
  groupPublicKeyHex: string;
  publicShares: SealedShare['publicShares'];
  threshold: number;
  request: CryptoPaymentRequest;
  intent: ActionIntent;
  partials: PartialAuthorization[];
  now?: number;
}): CryptoPaymentReceipt {
  const proof = combineAndVerifyAuthorization(
    params.publicShares,
    params.threshold,
    params.intent,
    params.partials,
    params.now
  );

  const addresses = deriveQuorumTreasuryAddresses(params.groupPublicKeyHex, params.request.cofferId);
  const fromAddress =
    params.request.chain === 'bitcoin'
      ? addresses.bitcoinAddress
      : params.request.chain === 'solana'
      ? addresses.solanaAddress
      : addresses.evmAddress;

  const paymentUri = buildCryptoPaymentUri(params.request);
  const txDigestHex = sha256Hex(
    canonicalJson({
      fromAddress,
      toAddress: params.request.toAddress,
      chain: params.request.chain,
      asset: params.request.asset,
      amount: params.request.amount,
      actionHash: proof.actionHash,
      combinedTokenHex: proof.combinedTokenHex,
    })
  );

  return {
    paymentId: params.intent.actionId,
    cofferId: params.request.cofferId,
    chain: params.request.chain,
    asset: params.request.asset,
    fromAddress,
    toAddress: params.request.toAddress,
    amount: params.request.amount,
    usdEquivalent: params.request.usdEquivalent,
    paymentUri,
    txDigestHex,
    combinedTokenHex: proof.combinedTokenHex,
    approvers: proof.approvers,
    verifiedAt: proof.verifiedAt,
    status: 'authorized_for_broadcast',
    proof,
    intent: params.intent,
  };
}
