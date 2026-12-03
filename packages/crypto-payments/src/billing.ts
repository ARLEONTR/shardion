import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  buildCryptoPaymentUri,
  deriveQuorumTreasuryAddresses,
  type SupportedChain,
  type SupportedCryptoAsset,
} from './treasury.js';

export type PlanTier = 'community' | 'pro' | 'business' | 'enterprise';

export interface BillingPlan {
  tier: PlanTier;
  name: string;
  monthlyUsd: number;
  description: string;
  features: string[];
}

export const COFFERGUARD_PLANS: Record<PlanTier, BillingPlan> = {
  community: {
    tier: 'community',
    name: 'Community',
    monthlyUsd: 0,
    description: 'Self-sovereign multi-device 2FA & offline proximity ceremonies',
    features: ['Unlimited P2P BLE/QR ceremonies', '2-of-3 Multi-Device MFA', '1 Active Coffer'],
  },
  pro: {
    tier: 'pro',
    name: 'Pro',
    monthlyUsd: 29,
    description: 'AI Agent MCP sidecar guardrails + cloud blind relay + crypto treasury',
    features: [
      'Up to 10 Coffers',
      'Deterministic Policy Enclave + MCP Guardrails',
      'Multi-Chain Crypto Quorum (USDC/ETH/BTC/SOL)',
    ],
  },
  business: {
    tier: 'business',
    name: 'Business',
    monthlyUsd: 149,
    description: 'OIDC ES256 Step-Up MFA + SOC 2 / DORA / EU AI Act ZKP Audit Certificates',
    features: [
      'Unlimited Coffers & Custodians',
      'Asymmetric ES256 OIDC + JWKS Federation',
      'Printable Offline-Verifiable ZKP Compliance PDFs',
    ],
  },
  enterprise: {
    tier: 'enterprise',
    name: 'Enterprise',
    monthlyUsd: 499,
    description: 'Dedicated AWS Nitro Enclave + Hardware ESP32/BLE Safe Fleet + Custom SLA',
    features: [
      'AWS Nitro Enclave Policy Attestation',
      'Hardware Smart-Safe Rust Verifier Licensing',
      'Dedicated Serverless AWS VPC Deployment',
    ],
  },
};

export interface PaymentInvoice {
  invoiceId: string;
  organization: string;
  targetTier: PlanTier;
  amountUsd: number;
  method: 'stripe_card' | 'crypto_usdc' | 'crypto_eth' | 'crypto_btc';
  status: 'pending' | 'paid' | 'expired';
  createdAt: number;
  expiresAt: number;
  paidAt?: number;
  /** Present for Stripe card checkouts */
  stripeCheckoutUrl?: string;
  /** Present for on-chain crypto invoices */
  cryptoPayment?: {
    chain: SupportedChain;
    asset: SupportedCryptoAsset;
    amount: string;
    recipientAddress: string;
    paymentUri: string;
    txHash?: string;
  };
}

/**
 * Creates a Stripe Checkout payload (or live Stripe Checkout session descriptor) for fiat card billing.
 */
export function createStripeBillingInvoice(params: {
  organization: string;
  targetTier: PlanTier;
  baseUrl: string;
  now?: number;
}): PaymentInvoice {
  const plan = COFFERGUARD_PLANS[params.targetTier];
  const now = params.now ?? Date.now();
  const invoiceId = `inv_stripe_${randomUUID().slice(0, 10)}`;
  const cleanBase = params.baseUrl.replace(/\/+$/, '');

  return {
    invoiceId,
    organization: params.organization,
    targetTier: params.targetTier,
    amountUsd: plan.monthlyUsd,
    method: 'stripe_card',
    status: plan.monthlyUsd === 0 ? 'paid' : 'pending',
    createdAt: now,
    expiresAt: now + 30 * 60_000,
    ...(plan.monthlyUsd === 0 ? { paidAt: now } : {}),
    stripeCheckoutUrl: `${cleanBase}/api/billing/stripe/checkout?invoiceId=${encodeURIComponent(invoiceId)}`,
  };
}

/**
 * Verifies a Stripe `Stripe-Signature: t=...,v1=...` webhook header using constant-time HMAC-SHA256
 * with replay timestamp tolerance (default 5 minutes).
 */
export function verifyStripeWebhookSignature(params: {
  rawBody: string;
  signatureHeader: string;
  webhookSecret: string;
  toleranceSeconds?: number;
  nowSec?: number;
}): { valid: boolean; timestamp?: number; error?: string } {
  const parts = new Map<string, string>();
  for (const item of params.signatureHeader.split(',')) {
    const [k, v] = item.trim().split('=');
    if (k && v) parts.set(k, v);
  }

  const tsStr = parts.get('t');
  const v1 = parts.get('v1');
  if (!tsStr || !v1) {
    return { valid: false, error: 'Missing t or v1 in Stripe-Signature header' };
  }

  const ts = Number(tsStr);
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const tolerance = params.toleranceSeconds ?? 300;
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > tolerance) {
    return { valid: false, error: 'Stripe webhook timestamp outside replay tolerance window' };
  }

  const expectedHex = createHmac('sha256', params.webhookSecret)
    .update(`${tsStr}.${params.rawBody}`)
    .digest('hex');

  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = Buffer.from(v1, 'hex');
  if (expectedBuf.length !== actualBuf.length || !timingSafeEqual(expectedBuf, actualBuf)) {
    return { valid: false, error: 'Invalid Stripe webhook HMAC-SHA256 signature' };
  }

  return { valid: true, timestamp: ts };
}

/**
 * Generates a real `Stripe-Signature` header (useful for tests & webhook simulators).
 */
export function signStripeWebhookPayload(
  rawBody: string,
  webhookSecret: string,
  timestampSec = Math.floor(Date.now() / 1000)
): string {
  const sig = createHmac('sha256', webhookSecret)
    .update(`${timestampSec}.${rawBody}`)
    .digest('hex');
  return `t=${timestampSec},v1=${sig}`;
}

/**
 * Creates a Crypto Subscription Invoice (USDC on Base/Polygon/Ethereum, ETH, or BTC)
 * paying directly into the organization's CofferGuard Quorum Treasury address.
 */
export function createCryptoBillingInvoice(params: {
  organization: string;
  targetTier: PlanTier;
  groupPublicKeyHex: string;
  cofferId: string;
  chain?: SupportedChain;
  asset?: 'USDC' | 'ETH' | 'BTC';
  now?: number;
}): PaymentInvoice {
  const plan = COFFERGUARD_PLANS[params.targetTier];
  const now = params.now ?? Date.now();
  const asset = params.asset ?? 'USDC';
  const chain: SupportedChain =
    params.chain ?? (asset === 'BTC' ? 'bitcoin' : asset === 'ETH' ? 'ethereum' : 'base');

  const addresses = deriveQuorumTreasuryAddresses(params.groupPublicKeyHex, params.cofferId);
  const recipientAddress =
    chain === 'bitcoin'
      ? addresses.bitcoinAddress
      : chain === 'solana'
      ? addresses.solanaAddress
      : addresses.evmAddress;

  // Indicative conversion rates for non-stablecoin assets (stablecoins are 1:1 USD)
  const amount =
    asset === 'USDC'
      ? plan.monthlyUsd.toFixed(2)
      : asset === 'ETH'
      ? (plan.monthlyUsd / 3200).toFixed(6)
      : (plan.monthlyUsd / 95000).toFixed(8);

  const invoiceId = `inv_crypto_${randomUUID().slice(0, 10)}`;
  const paymentUri =
    plan.monthlyUsd > 0
      ? buildCryptoPaymentUri({
          cofferId: params.cofferId,
          chain,
          asset,
          toAddress: recipientAddress,
          amount,
          usdEquivalent: plan.monthlyUsd,
          memo: `Shardion ${plan.name} (${invoiceId})`,
        })
      : '';

  return {
    invoiceId,
    organization: params.organization,
    targetTier: params.targetTier,
    amountUsd: plan.monthlyUsd,
    method: asset === 'USDC' ? 'crypto_usdc' : asset === 'ETH' ? 'crypto_eth' : 'crypto_btc',
    status: plan.monthlyUsd === 0 ? 'paid' : 'pending',
    createdAt: now,
    expiresAt: now + 30 * 60_000,
    ...(plan.monthlyUsd === 0 ? { paidAt: now } : {}),
    cryptoPayment: {
      chain,
      asset,
      amount,
      recipientAddress,
      paymentUri,
    },
  };
}

/**
 * Validates an on-chain settlement transaction hash format for EVM (`0x` + 64 hex) or BTC (64 hex)
 * and marks a pending crypto invoice as settled.
 */
export function settleCryptoBillingInvoice(
  invoice: PaymentInvoice,
  txHash: string,
  now = Date.now()
): PaymentInvoice {
  if (!invoice.cryptoPayment) {
    throw new Error('Invoice is not a crypto billing invoice');
  }
  if (now > invoice.expiresAt) {
    throw new Error('Crypto invoice has expired');
  }

  const trimmed = txHash.trim();
  const isEvm =
    invoice.cryptoPayment.chain === 'base' ||
    invoice.cryptoPayment.chain === 'ethereum' ||
    invoice.cryptoPayment.chain === 'polygon';

  const validHash = isEvm
    ? /^0x[0-9a-fA-F]{64}$/.test(trimmed)
    : /^[0-9a-fA-F]{64}$/.test(trimmed);

  if (!validHash) {
    throw new Error(
      isEvm
        ? 'Invalid EVM transaction hash (expected 0x followed by 64 hex chars)'
        : 'Invalid Bitcoin transaction hash (expected 64 hex chars)'
    );
  }

  return {
    ...invoice,
    status: 'paid',
    paidAt: now,
    cryptoPayment: {
      ...invoice.cryptoPayment,
      txHash: trimmed,
    },
  };
}
