import {
  combineAndVerifyAuthorization,
  sha256Hex,
  canonicalJson,
  PatsError,
  type ActionIntent,
  type PartialAuthorization,
  type SealedShare,
  type ThresholdAuthorizationProof,
} from '@cofferguard/pats-core';

export interface ProtectedToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  /** Executes only AFTER the gateway verifies >= t DLEQ proofs bound to the exact params */
  execute: (params: Record<string, unknown>, proof: ThresholdAuthorizationProof) => Promise<Record<string, unknown>>;
}

export interface ExecutionReceipt {
  receiptId: string;
  actionId: string;
  toolName: string;
  approvers: string[];
  combinedTokenHex: string;
  scopedToken?: {
    token: string;
    expiresAt: number;
    scope: string;
  };
  result: Record<string, unknown>;
}

/**
 * Verifier-bound Execution Gateway (implements PATS TTP-verified pattern).
 * Verifies >= t Chaum-Pedersen DLEQ proofs bound to exact (toolName, params) without
 * EVER reconstructing or seeing any secret share or master group key.
 */
export class VerifiedActionGateway {
  private tools = new Map<string, ProtectedToolDefinition>();
  private usedActionIds = new Set<string>();

  constructor(
    private readonly cofferId: string,
    private readonly publicShares: SealedShare['publicShares'],
    private readonly threshold: number
  ) {}

  public registerTool(tool: ProtectedToolDefinition): void {
    this.tools.set(tool.name, tool);
  }

  public listTools(): Array<Omit<ProtectedToolDefinition, 'execute'>> {
    return Array.from(this.tools.values()).map(({ name, description, inputSchema }) => ({
      name,
      description,
      inputSchema,
    }));
  }

  public async executeVerified(params: {
    toolName: string;
    toolParams: Record<string, unknown>;
    intent: ActionIntent;
    partials: PartialAuthorization[];
    now?: number;
  }): Promise<ExecutionReceipt> {
    const now = params.now ?? Date.now();
    const tool = this.tools.get(params.toolName);
    if (!tool) {
      throw new Error(`Unknown protected tool: ${params.toolName}`);
    }
    if (this.usedActionIds.has(params.intent.actionId)) {
      throw new PatsError('TRANSCRIPT_MISMATCH', 'Replay detected: actionId already consumed');
    }

    const expectedParamHash = sha256Hex(
      canonicalJson({ toolName: params.toolName, params: params.toolParams })
    );
    if (params.intent.parametersHash !== expectedParamHash) {
      throw new PatsError(
        'TRANSCRIPT_MISMATCH',
        'ActionIntent parametersHash does not match tool parameters — possible prompt injection or tampering'
      );
    }

    // Verify >= t Chaum-Pedersen DLEQ proofs without reconstructing master key
    const proof = combineAndVerifyAuthorization(
      this.publicShares,
      this.threshold,
      params.intent,
      params.partials,
      now
    );

    this.usedActionIds.add(params.intent.actionId);

    const result = await tool.execute(params.toolParams, proof);
    const scopedTokenValue = `cg_ephem_${sha256Hex(`${proof.combinedTokenHex}|${proof.actionHash}`).slice(0, 32)}`;

    return {
      receiptId: `rcpt_${sha256Hex(`${proof.actionId}|${proof.combinedTokenHex}`).slice(0, 12)}`,
      actionId: proof.actionId,
      toolName: params.toolName,
      approvers: proof.approvers,
      combinedTokenHex: proof.combinedTokenHex,
      scopedToken: {
        token: scopedTokenValue,
        expiresAt: Math.min(params.intent.expiresAt, now + 60_000),
        scope: `${this.cofferId}:${params.toolName}`,
      },
      result,
    };
  }
}
