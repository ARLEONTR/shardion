import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  createPartialAuthorization,
  type CeremonyConfig,
  type ProtocolEnvelope,
  type SealedShare,
} from '@cofferguard/pats-core';
import {
  authorizeCryptoPayment,
  createCryptoBillingInvoice,
  createCryptoPaymentIntent,
  createStripeBillingInvoice,
  deriveQuorumTreasuryAddresses,
  evaluateCryptoPaymentPolicy,
  settleCryptoBillingInvoice,
  signStripeWebhookPayload,
  verifyStripeWebhookSignature,
  type CryptoTreasuryPolicy,
} from '../src/index.js';

function runCeremony(config: CeremonyConfig, pw: string): Record<string, SealedShare> {
  const sessions = new Map(config.participants.map((p) => [p, new PatsCeremonySession(config, p)]));
  const q: ProtocolEnvelope[] = [];
  for (const s of sessions.values()) q.push(...s.start(pw));
  while (q.length > 0) {
    const env = q.shift()!;
    for (const [id, s] of sessions.entries()) {
      if (id === env.senderId || (env.recipientId && env.recipientId !== id)) continue;
      q.push(...s.receive(env).outgoing);
    }
  }
  const out: Record<string, SealedShare> = {};
  for (const [id, s] of sessions.entries()) out[id] = s.exportSealedShare();
  return out;
}

describe('@cofferguard/crypto-payments — Multi-Chain Quorum Treasury & Stripe/Crypto Billing', () => {
  it('derives deterministic EVM/BTC/SOL addresses, enforces policy, and authorizes USDC payment via 2-of-3 DLEQ', () => {
    const cfg: CeremonyConfig = {
      ceremonyId: 'crypto-cer-01',
      cofferId: 'coffer-treasury-01',
      threshold: 2,
      participants: ['agent', 'policy', 'ciso'],
      mode: 'distributed',
      kdfIterations: 500,
    };
    const shares = runCeremony(cfg, 'treasury-pass-2026');
    const addrs = deriveQuorumTreasuryAddresses(shares.agent.groupPublicKeyHex, cfg.cofferId);

    expect(addrs.evmAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(addrs.bitcoinAddress).toMatch(/^bc1q[a-z0-9]{38}$/);
    expect(addrs.solanaAddress.length).toBeGreaterThanOrEqual(32);

    const vendorWallet = '0x71C7656EC7ab88b098defB751B7401B5f6d8976F';
    const sanctionedWallet = '0x000000000000000000000000000000000000dEaD';

    const policy: CryptoTreasuryPolicy = {
      policyId: 'treasury-usdc-v1',
      allowedChains: ['base', 'ethereum', 'bitcoin'],
      allowedAssets: ['USDC', 'ETH', 'BTC'],
      allowlistedAddresses: [vendorWallet],
      blockedAddresses: [sanctionedWallet],
      maxUsdPerTransfer: 500,
      maxDailyUsd: 2500,
      escalateUnknownRecipients: true,
    };

    // 1. Routine allowlisted $150 USDC -> autonomous approve
    const routineReq = {
      cofferId: cfg.cofferId,
      chain: 'base' as const,
      asset: 'USDC' as const,
      toAddress: vendorWallet,
      amount: '150.00',
      usdEquivalent: 150,
      memo: 'Cloud GPU invoice #402',
    };
    expect(evaluateCryptoPaymentPolicy(policy, routineReq).outcome).toBe('approve');

    // 2. Over-cap $4,500 USDC -> escalate to Human Face ID
    expect(
      evaluateCryptoPaymentPolicy(policy, { ...routineReq, amount: '4500.00', usdEquivalent: 4500 })
        .outcome
    ).toBe('escalate');

    // 3. Unknown wallet address -> escalate to Human Face ID (anti-wallet-drain!)
    expect(
      evaluateCryptoPaymentPolicy(policy, {
        ...routineReq,
        toAddress: '0x1111111111111111111111111111111111111111',
      }).outcome
    ).toBe('escalate');

    // 4. Sanctioned/blocked wallet -> hard deny
    expect(
      evaluateCryptoPaymentPolicy(policy, { ...routineReq, toAddress: sanctionedWallet }).outcome
    ).toBe('deny');

    // 5. Cryptographic 2-of-3 DLEQ payment authorization (zero master key reconstruction)
    const intent = createCryptoPaymentIntent(routineReq);
    const receipt = authorizeCryptoPayment({
      groupPublicKeyHex: shares.agent.groupPublicKeyHex,
      publicShares: shares.agent.publicShares,
      threshold: 2,
      request: routineReq,
      intent,
      partials: [
        createPartialAuthorization(shares.agent, intent),
        createPartialAuthorization(shares.policy, intent),
      ],
    });
    expect(receipt.status).toBe('authorized_for_broadcast');
    expect(receipt.paymentUri).toContain('ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer');
    expect(receipt.approvers).toEqual(['agent', 'policy']);
  });

  it('supports Stripe HMAC-SHA256 webhook verification and on-chain USDC/BTC billing settlement', () => {
    const stripeInv = createStripeBillingInvoice({
      organization: 'ARLEON Cyber Inc.',
      targetTier: 'business',
      baseUrl: 'https://console.cofferguard.io',
    });
    expect(stripeInv.amountUsd).toBe(149);
    expect(stripeInv.status).toBe('pending');

    const webhookPayload = JSON.stringify({
      type: 'checkout.session.completed',
      data: { object: { metadata: { invoiceId: stripeInv.invoiceId } } },
    });
    const secret = 'whsec_test_arleon_2026';
    const sigHeader = signStripeWebhookPayload(webhookPayload, secret);
    expect(
      verifyStripeWebhookSignature({
        rawBody: webhookPayload,
        signatureHeader: sigHeader,
        webhookSecret: secret,
      }).valid
    ).toBe(true);

    // Tampered webhook payload must fail HMAC verification
    expect(
      verifyStripeWebhookSignature({
        rawBody: webhookPayload + ' ',
        signatureHeader: sigHeader,
        webhookSecret: secret,
      }).valid
    ).toBe(false);

    // Crypto USDC subscription invoice + txHash settlement
    const cryptoInv = createCryptoBillingInvoice({
      organization: 'ARLEON Cyber Inc.',
      targetTier: 'enterprise',
      groupPublicKeyHex: '02'.padEnd(66, 'a'),
      cofferId: 'coffer-arleon-billing',
      chain: 'base',
      asset: 'USDC',
    });
    expect(cryptoInv.amountUsd).toBe(499);
    expect(cryptoInv.cryptoPayment?.paymentUri).toContain('uint256=499000000');

    const badTx = () => settleCryptoBillingInvoice(cryptoInv, '0xshort');
    expect(badTx).toThrow(/Invalid EVM transaction hash/);

    const settled = settleCryptoBillingInvoice(
      cryptoInv,
      '0x' + 'ab'.repeat(32)
    );
    expect(settled.status).toBe('paid');
    expect(settled.cryptoPayment?.txHash).toBe('0x' + 'ab'.repeat(32));
  });
});
