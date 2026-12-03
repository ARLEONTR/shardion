import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  createPartialAuthorization,
  type CeremonyConfig,
} from '@cofferguard/pats-core';
import { InMemoryP2PBus, runCeremonyOverTransport } from '@cofferguard/transports';
import {
  VerifiedActionGateway,
  CofferGuardMcpSidecar,
  handleMcpJsonRpc,
  type CoSignerProvider,
} from '../src/index.js';

async function setupAgentQuorum() {
  const bus = new InMemoryP2PBus();
  const config: CeremonyConfig = {
    ceremonyId: 'mcp-cer-001',
    cofferId: 'coffer-agent-prod',
    threshold: 2,
    participants: ['agent', 'policy', 'human'],
    mode: 'ttp-verified',
    kdfIterations: 1000,
  };
  const [agentShare, policyShare, humanShare] = await Promise.all([
    runCeremonyOverTransport(new PatsCeremonySession(config, 'agent'), 'agent-setup-pw', bus.createAdapter()),
    runCeremonyOverTransport(new PatsCeremonySession(config, 'policy'), 'agent-setup-pw', bus.createAdapter()),
    runCeremonyOverTransport(new PatsCeremonySession(config, 'human'), 'agent-setup-pw', bus.createAdapter()),
  ]);
  return { agentShare, policyShare, humanShare };
}

describe('@cofferguard/mcp — Cryptographic AI Agent Guardrail Sidecar', () => {
  it('executes protected MCP tool only when quorum approves and never leaks share material', async () => {
    const { agentShare, humanShare } = await setupAgentQuorum();

    const gateway = new VerifiedActionGateway(
      agentShare.cofferId,
      agentShare.publicShares,
      agentShare.threshold
    );
    gateway.registerTool({
      name: 'prod_deploy',
      description: 'Deploy verified commit to production',
      inputSchema: { type: 'object', properties: { commit: { type: 'string' } } },
      execute: async (params, proof) => ({
        deployed: true,
        commit: params.commit,
        quorumApprovers: proof.approvers,
      }),
    });

    const humanMobile: CoSignerProvider = {
      id: 'human',
      role: 'human_mobile',
      requestApproval: async (intent) => ({
        decision: 'approve',
        partial: createPartialAuthorization(humanShare, intent),
      }),
    };

    const sidecar = new CofferGuardMcpSidecar(agentShare, gateway, [humanMobile]);

    // Standard MCP JSON-RPC flow: initialize -> tools/list -> tools/call
    const initRes = await handleMcpJsonRpc(sidecar, { jsonrpc: '2.0', id: 1, method: 'initialize' });
    expect((initRes.result as { serverInfo: { name: string } }).serverInfo.name).toBe('@cofferguard/mcp');

    const listRes = await handleMcpJsonRpc(sidecar, { jsonrpc: '2.0', id: 2, method: 'tools/list' });
    expect((listRes.result as { tools: unknown[] }).tools).toHaveLength(1);

    const callRes = await handleMcpJsonRpc(sidecar, {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'prod_deploy', arguments: { commit: '9f2a1c' } },
    });

    const text = (callRes.result as { content: Array<{ text: string }> }).content[0].text;
    expect(text).toContain('"deployed":true');
    expect(text).toContain('"commit":"9f2a1c"');
    // Crucial zero-trust check: agent's secret share NEVER appears in output!
    expect(text).not.toContain(agentShare.shareHex);
    expect(text).not.toContain(humanShare.shareHex);
  });

  it('blocks prompt-injected agent when human denies or no co-signer approves', async () => {
    const { agentShare } = await setupAgentQuorum();
    const gateway = new VerifiedActionGateway(
      agentShare.cofferId,
      agentShare.publicShares,
      agentShare.threshold
    );
    gateway.registerTool({
      name: 'wire_transfer',
      description: 'Send funds',
      inputSchema: {},
      execute: async () => ({ sent: true }),
    });

    const denyingHuman: CoSignerProvider = {
      id: 'human',
      role: 'human_mobile',
      requestApproval: async () => ({
        decision: 'deny',
        reason: 'Suspicious destination address — rejected via FaceID',
      }),
    };

    const sidecar = new CofferGuardMcpSidecar(agentShare, gateway, [denyingHuman]);
    await expect(
      sidecar.invokeProtectedTool('wire_transfer', { to: 'attacker', amount: 50000 })
    ).rejects.toThrow(/denied by human/i);

    // Even with zero co-signers, agent Share 1 alone CANNOT reach quorum!
    const rogueSidecar = new CofferGuardMcpSidecar(agentShare, gateway, []);
    await expect(
      rogueSidecar.invokeProtectedTool('wire_transfer', { to: 'attacker', amount: 50000 })
    ).rejects.toThrow(/Quorum not reached/i);
  });

  it('blocks replay and parameter-tampering attacks at the VerifiedActionGateway', async () => {
    const { agentShare, humanShare } = await setupAgentQuorum();
    const gateway = new VerifiedActionGateway(
      agentShare.cofferId,
      agentShare.publicShares,
      agentShare.threshold
    );
    gateway.registerTool({
      name: 'wire_transfer',
      description: 'Send funds',
      inputSchema: {},
      execute: async (p) => ({ sentAmount: p.amount }),
    });

    const sidecar = new CofferGuardMcpSidecar(agentShare, gateway, [
      {
        id: 'human',
        role: 'human_mobile',
        requestApproval: async (intent) => ({
          decision: 'approve',
          partial: createPartialAuthorization(humanShare, intent),
        }),
      },
    ]);

    const { receipt } = await sidecar.invokeProtectedTool('wire_transfer', { amount: 50 });
    expect(receipt.result.sentAmount).toBe(50);

    // Trying to invoke gateway directly with tampered params against an old intent fails!
    await expect(
      gateway.executeVerified({
        toolName: 'wire_transfer',
        toolParams: { amount: 999999 },
        intent: {
          actionId: receipt.actionId,
          cofferId: agentShare.cofferId,
          actionType: 'agent_tool_exec',
          summary: 'tampered',
          parametersHash: 'wrong-hash',
          expiresAt: Date.now() + 60_000,
        },
        partials: [],
      })
    ).rejects.toThrow(/Replay detected/i);
  });
});
