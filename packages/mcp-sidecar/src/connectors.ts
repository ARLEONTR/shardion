import { sha256Hex } from '@cofferguard/pats-core';
import {
  buildCryptoPaymentUri,
  evaluateCryptoPaymentPolicy,
  type CryptoTreasuryPolicy,
  type SupportedChain,
  type SupportedCryptoAsset,
} from '@cofferguard/crypto-payments';
import type { ProtectedToolDefinition } from './gateway.js';

export interface AwsStsConnectorOptions {
  roleArn: string;
  region?: string;
  ttlSeconds?: number;
  /** Optional custom AWS SDK STS AssumeRole executor for production */
  assumeRoleFn?: (input: {
    roleArn: string;
    sessionName: string;
    durationSeconds: number;
  }) => Promise<Record<string, unknown>>;
}

export function createAwsStsConnector(options: AwsStsConnectorOptions): ProtectedToolDefinition {
  const ttl = Math.min(900, Math.max(60, options.ttlSeconds ?? 60));
  return {
    name: 'aws_sts_assume_role',
    description: 'Mint short-lived, quorum-approved AWS STS temporary session credentials',
    inputSchema: {
      type: 'object',
      properties: {
        reason: { type: 'string' },
        environment: { type: 'string' },
      },
      required: ['reason'],
    },
    execute: async (params, proof) => {
      const sessionName = `cg-${proof.actionId.replace(/[^a-zA-Z0-9+=,.@-]/g, '')}`.slice(0, 32);
      if (options.assumeRoleFn) {
        return options.assumeRoleFn({ roleArn: options.roleArn, sessionName, durationSeconds: ttl });
      }
      const digest = sha256Hex(`${proof.combinedTokenHex}|${sessionName}`);
      return {
        provider: 'aws-sts',
        roleArn: options.roleArn,
        region: options.region ?? 'eu-central-1',
        sessionName,
        accessKeyId: `ASIA${digest.slice(0, 16).toUpperCase()}`,
        expiresInSeconds: ttl,
        quorumApprovers: proof.approvers,
        actionHash: proof.actionHash,
      };
    },
  };
}

export interface GitHubReleaseConnectorOptions {
  repo: string;
  publishReleaseFn?: (input: {
    repo: string;
    tag: string;
    commit: string;
    attestation: string;
  }) => Promise<Record<string, unknown>>;
}

export function createGitHubReleaseConnector(
  options: GitHubReleaseConnectorOptions
): ProtectedToolDefinition {
  return {
    name: 'github_create_release',
    description: 'Publish a quorum-signed GitHub production release with PATS DLEQ attestation',
    inputSchema: {
      type: 'object',
      properties: {
        tag: { type: 'string' },
        commit: { type: 'string' },
        environment: { type: 'string' },
      },
      required: ['tag', 'commit'],
    },
    execute: async (params, proof) => {
      const tag = String(params.tag ?? '');
      const commit = String(params.commit ?? '');
      const attestation = `pats-dleq:${proof.combinedTokenHex.slice(0, 32)}:approvers=${proof.approvers.join(',')}`;
      if (options.publishReleaseFn) {
        return options.publishReleaseFn({ repo: options.repo, tag, commit, attestation });
      }
      return {
        provider: 'github',
        repo: options.repo,
        tag,
        commit,
        released: true,
        attestation,
        approvers: proof.approvers,
      };
    },
  };
}

export interface StripePayoutConnectorOptions {
  currency?: string;
  executePayoutFn?: (input: {
    vendor: string;
    amount: number;
    currency: string;
    idempotencyKey: string;
  }) => Promise<Record<string, unknown>>;
}

export function createStripePayoutConnector(
  options: StripePayoutConnectorOptions = {}
): ProtectedToolDefinition {
  const currency = options.currency ?? 'USD';
  return {
    name: 'stripe_payout',
    description: 'Execute a quorum-authorized vendor payout bound to exact vendor & amount',
    inputSchema: {
      type: 'object',
      properties: {
        vendor: { type: 'string' },
        amount: { type: 'number' },
      },
      required: ['vendor', 'amount'],
    },
    execute: async (params, proof) => {
      const vendor = String(params.vendor ?? '');
      const amount = Number(params.amount ?? 0);
      if (!Number.isFinite(amount) || amount <= 0) {
        throw new Error('Payout amount must be a positive number');
      }
      const idempotencyKey = `cg_${proof.actionHash.slice(0, 24)}`;
      if (options.executePayoutFn) {
        return options.executePayoutFn({ vendor, amount, currency, idempotencyKey });
      }
      return {
        provider: 'stripe',
        status: 'PAID',
        vendor,
        amount,
        currency,
        idempotencyKey,
        approvers: proof.approvers,
      };
    },
  };
}

const DESTRUCTIVE_SQL_RE = /\b(DROP|TRUNCATE|DELETE|ALTER\s+SYSTEM|GRANT\s+ALL|COPY\s+.+\s+PROGRAM|CREATE\s+(OR\s+REPLACE\s+)?FUNCTION)\b/i;

export function createPostgresWriteGateConnector(options?: {
  executeSqlFn?: (sql: string) => Promise<Record<string, unknown>>;
}): ProtectedToolDefinition {
  return {
    name: 'postgres_write_query',
    description: 'Execute a quorum-approved SQL migration/write while blocking destructive DDL & comment bypasses',
    inputSchema: {
      type: 'object',
      properties: {
        sql: { type: 'string' },
        environment: { type: 'string' },
      },
      required: ['sql'],
    },
    execute: async (params, proof) => {
      const sql = String(params.sql ?? '').trim();
      // Strip SQL block/line comments before policy check to prevent DR/**/OP obfuscation
      const stripped = sql.replace(/\/\*[\s\S]*?\*\//g, '').replace(/--[^\n]*/g, '').trim();
      const statements = stripped.split(';').map((s) => s.trim()).filter(Boolean);
      if (!stripped || statements.length > 1 || DESTRUCTIVE_SQL_RE.test(stripped)) {
        throw new Error('Blocked destructive SQL (or multi-statement) at Postgres Write Gate');
      }
      if (options?.executeSqlFn) {
        return options.executeSqlFn(sql);
      }
      return {
        provider: 'postgres',
        executed: true,
        sqlHash: sha256Hex(sql).slice(0, 16),
        approvers: proof.approvers,
      };
    },
  };
}

export interface CryptoPaymentConnectorOptions {
  cofferId: string;
  policy: CryptoTreasuryPolicy;
  broadcastTxFn?: (input: {
    chain: SupportedChain;
    asset: SupportedCryptoAsset;
    toAddress: string;
    amount: string;
    paymentUri: string;
    txDigestHex: string;
    approvers: string[];
  }) => Promise<Record<string, unknown>>;
}

/**
 * Quorum-gated Crypto Treasury Payment connector (`crypto_send_payment`) for AI agents.
 * Hard-blocks sanctioned addresses & disallowed chains; binds exact chain/asset/recipient/amount
 * into the Chaum-Pedersen DLEQ quorum proof before broadcasting.
 */
export function createCryptoPaymentConnector(
  options: CryptoPaymentConnectorOptions
): ProtectedToolDefinition {
  return {
    name: 'crypto_send_payment',
    description: 'Send a quorum-authorized on-chain USDC/ETH/BTC/SOL treasury payment',
    inputSchema: {
      type: 'object',
      properties: {
        chain: { type: 'string' },
        asset: { type: 'string' },
        toAddress: { type: 'string' },
        amount: { type: 'string' },
        usdEquivalent: { type: 'number' },
        memo: { type: 'string' },
      },
      required: ['chain', 'asset', 'toAddress', 'amount', 'usdEquivalent'],
    },
    execute: async (params, proof) => {
      const req = {
        cofferId: options.cofferId,
        chain: String(params.chain ?? 'base') as SupportedChain,
        asset: String(params.asset ?? 'USDC') as SupportedCryptoAsset,
        toAddress: String(params.toAddress ?? '').trim(),
        amount: String(params.amount ?? '0'),
        usdEquivalent: Number(params.usdEquivalent ?? 0),
        memo: params.memo ? String(params.memo) : undefined,
      };
      const evalRes = evaluateCryptoPaymentPolicy(options.policy, req);
      if (evalRes.outcome === 'deny') {
        throw new Error(`Crypto treasury policy denied transfer: ${evalRes.reason}`);
      }
      const paymentUri = buildCryptoPaymentUri(req);
      const txDigestHex = sha256Hex(`${proof.combinedTokenHex}|${paymentUri}`);
      if (options.broadcastTxFn) {
        return options.broadcastTxFn({
          chain: req.chain,
          asset: req.asset,
          toAddress: req.toAddress,
          amount: req.amount,
          paymentUri,
          txDigestHex,
          approvers: proof.approvers,
        });
      }
      return {
        provider: 'cofferguard-crypto-treasury',
        status: 'AUTHORIZED_FOR_BROADCAST',
        chain: req.chain,
        asset: req.asset,
        toAddress: req.toAddress,
        amount: req.amount,
        usdEquivalent: req.usdEquivalent,
        paymentUri,
        txDigestHex,
        approvers: proof.approvers,
        policyNote: evalRes.reason,
      };
    },
  };
}
