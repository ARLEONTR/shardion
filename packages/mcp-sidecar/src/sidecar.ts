import { randomUUID } from 'node:crypto';
import {
  canonicalJson,
  createPartialAuthorization,
  sha256Hex,
  type ActionIntent,
  type PartialAuthorization,
  type SealedShare,
} from '@cofferguard/pats-core';
import { VerifiedActionGateway, type ExecutionReceipt } from './gateway.js';

export type CoSignerDecision =
  | { decision: 'approve'; partial: PartialAuthorization }
  | { decision: 'escalate'; reason: string }
  | { decision: 'deny'; reason: string };

export interface CoSignerProvider {
  readonly id: string;
  readonly role: 'policy_enclave' | 'human_mobile' | 'auditor_agent';
  requestApproval(
    intent: ActionIntent,
    context: { toolName: string; toolParams: Record<string, unknown> }
  ): Promise<CoSignerDecision>;
}

/**
 * Isolated CofferGuard MCP Sidecar holding ONLY the AI Agent's Share 1.
 * The LLM interacts with this sidecar via MCP tool calls and NEVER sees Share 1,
 * other parties' shares, or any long-lived credentials.
 */
export class CofferGuardMcpSidecar {
  private readonly agentShare: SealedShare;

  constructor(
    agentShare: SealedShare,
    private readonly gateway: VerifiedActionGateway,
    private readonly coSigners: CoSignerProvider[],
    private readonly defaultTtlMs = 60_000
  ) {
    this.agentShare = structuredClone(agentShare);
  }

  public listMcpTools() {
    return this.gateway.listTools();
  }

  public async invokeProtectedTool(
    toolName: string,
    toolParams: Record<string, unknown>,
    summary?: string
  ): Promise<{ receipt: ExecutionReceipt; escalationTrail: string[] }> {
    const now = Date.now();
    const parametersHash = sha256Hex(canonicalJson({ toolName, params: toolParams }));
    const intent: ActionIntent = {
      actionId: `mcp-${randomUUID().slice(0, 12)}`,
      cofferId: this.agentShare.cofferId,
      actionType: 'agent_tool_exec',
      summary: summary ?? `AI Agent requests ${toolName}(${JSON.stringify(toolParams)})`,
      parametersHash,
      expiresAt: now + this.defaultTtlMs,
    };

    // Share 1: Agent sidecar contributes its DLEQ proof (includeShare = false)
    const partials: PartialAuthorization[] = [
      createPartialAuthorization(this.agentShare, intent, { includeShare: false, now }),
    ];

    const escalationTrail: string[] = [];

    for (const signer of this.coSigners) {
      if (partials.length >= this.agentShare.threshold) break;
      const response = await signer.requestApproval(intent, { toolName, toolParams });
      if (response.decision === 'approve') {
        partials.push(response.partial);
        escalationTrail.push(`${signer.id} (${signer.role}): APPROVED`);
      } else if (response.decision === 'escalate') {
        escalationTrail.push(`${signer.id} (${signer.role}): ESCALATED (${response.reason})`);
      } else {
        escalationTrail.push(`${signer.id} (${signer.role}): DENIED (${response.reason})`);
        throw new Error(`Action denied by ${signer.id}: ${response.reason}`);
      }
    }

    if (partials.length < this.agentShare.threshold) {
      throw new Error(
        `Quorum not reached for ${toolName}: need ${this.agentShare.threshold}, got ${partials.length}`
      );
    }

    const receipt = await this.gateway.executeVerified({
      toolName,
      toolParams,
      intent,
      partials,
      now: Date.now(),
    });

    return { receipt, escalationTrail };
  }
}

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number;
  result?: unknown;
  error?: { code: number; message: string };
}

/**
 * Pure MCP JSON-RPC 2.0 handler (works over stdio, HTTP, or in-process tests).
 */
export async function handleMcpJsonRpc(
  sidecar: CofferGuardMcpSidecar,
  req: JsonRpcRequest
): Promise<JsonRpcResponse> {
  try {
    if (req.method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: {
          protocolVersion: '2024-11-05',
          serverInfo: { name: '@cofferguard/mcp', version: '0.1.0' },
          capabilities: { tools: {} },
        },
      };
    }
    if (req.method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: { tools: sidecar.listMcpTools() },
      };
    }
    if (req.method === 'tools/call') {
      const name = String(req.params?.name ?? '');
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
      const { receipt, escalationTrail } = await sidecar.invokeProtectedTool(name, args);
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({
                receiptId: receipt.receiptId,
                approvers: receipt.approvers,
                escalationTrail,
                result: receipt.result,
              }),
            },
          ],
        },
      };
    }
    return {
      jsonrpc: '2.0',
      id: req.id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    };
  } catch (err) {
    return {
      jsonrpc: '2.0',
      id: req.id,
      error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
    };
  }
}
