export interface PolicyRuleSet {
  policyId: string;
  /** Tools allowed for autonomous Agent + Policy Enclave approval */
  allowedTools: string[];
  /** Hard-forbidden tools that are immediately DENIED without escalation */
  deniedTools?: string[];
  /** Maximum numeric `amount` allowed per single action before escalating to human */
  maxAmountPerAction?: number;
  /** Rolling 24-hour cumulative `amount` cap */
  maxDailySpend?: number;
  /** Maximum auto-approved actions per rolling window */
  maxActionsPerWindow?: { count: number; windowMs: number };
  /** Allowed `environment` values (e.g. ['staging']) — others escalate to human */
  allowedEnvironments?: string[];
  /** Optional allowed UTC hour range [startInclusive, endExclusive] */
  businessHoursUtc?: [number, number];
}

export interface PolicyEvaluationResult {
  outcome: 'approve' | 'escalate' | 'deny';
  reason: string;
}

export interface SpendLedgerEntry {
  timestamp: number;
  actionId: string;
  toolName: string;
  amount: number;
}

export function evaluatePolicyRules(
  rules: PolicyRuleSet,
  toolName: string,
  toolParams: Record<string, unknown>,
  ledger: SpendLedgerEntry[],
  now: number = Date.now()
): PolicyEvaluationResult {
  if (rules.deniedTools?.includes(toolName)) {
    return { outcome: 'deny', reason: `Tool "${toolName}" is hard-denied by policy ${rules.policyId}` };
  }

  if (!rules.allowedTools.includes(toolName)) {
    return {
      outcome: 'escalate',
      reason: `Tool "${toolName}" is not in autonomous allowlist — human biometric approval required`,
    };
  }

  if (rules.businessHoursUtc) {
    const hour = new Date(now).getUTCHours();
    const [start, end] = rules.businessHoursUtc;
    if (hour < start || hour >= end) {
      return {
        outcome: 'escalate',
        reason: `UTC hour ${hour} outside autonomous window [${start}, ${end})`,
      };
    }
  }

  if (rules.allowedEnvironments && rules.allowedEnvironments.length > 0) {
    if (typeof toolParams.environment !== 'string' || toolParams.environment.trim() === '') {
      if (toolParams.environment !== undefined) {
        return { outcome: 'deny', reason: 'Invalid non-string environment parameter' };
      }
      // Enforce environment allowlist if the tool is deployment/environment scoped or explicitly provided
    } else if (!rules.allowedEnvironments.includes(toolParams.environment)) {
      return {
        outcome: 'escalate',
        reason: `Environment "${toolParams.environment}" requires human approval`,
      };
    }
  }

  if (rules.maxActionsPerWindow) {
    const cutoff = now - rules.maxActionsPerWindow.windowMs;
    const recentCount = ledger.filter((e) => e.timestamp >= cutoff).length;
    if (recentCount >= rules.maxActionsPerWindow.count) {
      return {
        outcome: 'escalate',
        reason: `Rate limit reached (${recentCount}/${rules.maxActionsPerWindow.count}) — escalating to human`,
      };
    }
  }

  const rawAmount = toolParams.amount ?? toolParams.usdEquivalent;
  let amount = 0;
  if (rawAmount !== undefined) {
    if (typeof rawAmount === 'number') {
      amount = rawAmount;
    } else if (typeof rawAmount === 'string' && rawAmount.trim() !== '' && Number.isFinite(Number(rawAmount))) {
      amount = Number(rawAmount);
    } else {
      return { outcome: 'deny', reason: 'Invalid non-numeric amount parameter' };
    }
  }
  if (amount < 0 || !Number.isFinite(amount)) {
    return { outcome: 'deny', reason: 'Invalid negative or non-finite amount' };
  }

  if (rules.maxAmountPerAction !== undefined && amount > rules.maxAmountPerAction) {
    return {
      outcome: 'escalate',
      reason: `Amount ${amount} exceeds per-action limit ${rules.maxAmountPerAction}`,
    };
  }

  if (rules.maxDailySpend !== undefined && amount > 0) {
    const dayCutoff = now - 24 * 60 * 60 * 1000;
    const spentToday = ledger
      .filter((e) => e.timestamp >= dayCutoff)
      .reduce((sum, e) => sum + e.amount, 0);
    if (spentToday + amount > rules.maxDailySpend) {
      return {
        outcome: 'escalate',
        reason: `Daily spend ${spentToday + amount} exceeds limit ${rules.maxDailySpend}`,
      };
    }
  }

  return { outcome: 'approve', reason: `Compliant with policy ${rules.policyId}` };
}
