import {
  canonicalJson,
  createPartialAuthorization,
  sha256Hex,
  type ActionIntent,
  type PartialAuthorization,
  type SealedShare,
} from '@cofferguard/pats-core';
import {
  evaluatePolicyRules,
  type PolicyRuleSet,
  type SpendLedgerEntry,
} from './rules.js';

export interface PolicyAuditEntry {
  seq: number;
  timestamp: number;
  actionId: string;
  toolName: string;
  outcome: 'approve' | 'escalate' | 'deny';
  reason: string;
  prevHash: string;
  entryHash: string;
}

export type EnclaveDecision =
  | { decision: 'approve'; partial: PartialAuthorization }
  | { decision: 'escalate'; reason: string }
  | { decision: 'deny'; reason: string };

/**
 * Deterministic Policy Enclave (holds Share 2 in a 2-of-3 Agent + Policy + Human quorum).
 * Evaluates strictly deterministic non-LLM rules and maintains a hash-chained audit trail.
 */
export class DeterministicPolicyEnclave {
  public readonly id: string;
  public readonly role = 'policy_enclave' as const;

  private readonly share: SealedShare;
  private ledger: SpendLedgerEntry[] = [];
  private auditLog: PolicyAuditEntry[] = [];
  private lastHash = '0'.repeat(64);

  constructor(
    share: SealedShare,
    private rules: PolicyRuleSet
  ) {
    this.share = structuredClone(share);
    this.id = share.participantId;
  }

  public updateRules(next: PolicyRuleSet): void {
    this.rules = structuredClone(next);
  }

  public getRules(): PolicyRuleSet {
    return structuredClone(this.rules);
  }

  public getAuditLog(): PolicyAuditEntry[] {
    return structuredClone(this.auditLog);
  }

  public async requestApproval(
    intent: ActionIntent,
    context: { toolName: string; toolParams: Record<string, unknown> },
    now: number = Date.now()
  ): Promise<EnclaveDecision> {
    const evalRes = evaluatePolicyRules(
      this.rules,
      context.toolName,
      context.toolParams,
      this.ledger,
      now
    );

    const entryPayload = {
      seq: this.auditLog.length + 1,
      timestamp: now,
      actionId: intent.actionId,
      toolName: context.toolName,
      outcome: evalRes.outcome,
      reason: evalRes.reason,
      prevHash: this.lastHash,
    };
    const entryHash = sha256Hex(canonicalJson(entryPayload));
    this.lastHash = entryHash;
    this.auditLog.push({ ...entryPayload, entryHash });

    if (evalRes.outcome === 'approve') {
      const amount = typeof context.toolParams.amount === 'number' ? context.toolParams.amount : 0;
      this.ledger.push({
        timestamp: now,
        actionId: intent.actionId,
        toolName: context.toolName,
        amount,
      });
      return {
        decision: 'approve',
        partial: createPartialAuthorization(this.share, intent, { includeShare: false, now }),
      };
    }

    if (evalRes.outcome === 'escalate') {
      return { decision: 'escalate', reason: evalRes.reason };
    }

    return { decision: 'deny', reason: evalRes.reason };
  }
}
