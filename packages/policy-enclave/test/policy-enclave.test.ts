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
  type CoSignerProvider,
} from '@cofferguard/mcp';
import { DeterministicPolicyEnclave } from '../src/index.js';

describe('Deterministic Policy Enclave — (2, 3) Agent + Policy + Human Flow', () => {
  it('auto-approves 50 compliant actions autonomously, escalates #51 & over-cap transfers to human, and hard-denies forbidden tools', async () => {
    const bus = new InMemoryP2PBus();
    const config: CeremonyConfig = {
      ceremonyId: 'pol-cer-001',
      cofferId: 'coffer-agent-ops',
      threshold: 2,
      participants: ['agent', 'policy', 'human'],
      mode: 'ttp-verified',
      kdfIterations: 500,
    };

    const [agentShare, policyShare, humanShare] = await Promise.all([
      runCeremonyOverTransport(new PatsCeremonySession(config, 'agent'), 'ops-pass-2026', bus.createAdapter()),
      runCeremonyOverTransport(new PatsCeremonySession(config, 'policy'), 'ops-pass-2026', bus.createAdapter()),
      runCeremonyOverTransport(new PatsCeremonySession(config, 'human'), 'ops-pass-2026', bus.createAdapter()),
    ]);

    const enclave = new DeterministicPolicyEnclave(policyShare, {
      policyId: 'prod-guard-v1',
      allowedTools: ['transfer', 'deploy'],
      deniedTools: ['drop_database'],
      maxAmountPerAction: 500,
      maxDailySpend: 5000,
      maxActionsPerWindow: { count: 50, windowMs: 3_600_000 },
      allowedEnvironments: ['staging'],
    });

    let humanPrompts = 0;
    const humanMobile: CoSignerProvider = {
      id: 'human',
      role: 'human_mobile',
      requestApproval: async (intent) => {
        humanPrompts++;
        return {
          decision: 'approve',
          partial: createPartialAuthorization(humanShare, intent),
        };
      },
    };

    const gateway = new VerifiedActionGateway(config.cofferId, agentShare.publicShares, 2);
    gateway.registerTool({
      name: 'transfer',
      description: 'Execute payment',
      inputSchema: {},
      execute: async (p) => ({ paid: p.amount }),
    });
    gateway.registerTool({
      name: 'deploy',
      description: 'Deploy service',
      inputSchema: {},
      execute: async (p) => ({ env: p.environment }),
    });
    gateway.registerTool({
      name: 'drop_database',
      description: 'Drop DB',
      inputSchema: {},
      execute: async () => ({ dropped: true }),
    });

    const sidecar = new CofferGuardMcpSidecar(agentShare, gateway, [enclave, humanMobile]);

    // 50 compliant actions execute autonomously with ZERO human interruptions
    for (let i = 0; i < 50; i++) {
      const { receipt } = await sidecar.invokeProtectedTool('transfer', { amount: 10, idx: i });
      expect(receipt.approvers).toEqual(['agent', 'policy']);
    }
    expect(humanPrompts).toBe(0);

    // Action #51 hits rate limit -> Policy Enclave escalates -> Human FaceID approves!
    const escalatedRate = await sidecar.invokeProtectedTool('transfer', { amount: 10, idx: 50 });
    expect(humanPrompts).toBe(1);
    expect(escalatedRate.receipt.approvers).toEqual(['agent', 'human']);
    expect(escalatedRate.escalationTrail[0]).toContain('ESCALATED');

    // Prod deploy exceeds staging-only allowlist -> escalates to Human!
    const escalatedProd = await sidecar.invokeProtectedTool('deploy', { environment: 'prod' });
    expect(humanPrompts).toBe(2);
    expect(escalatedProd.receipt.approvers).toEqual(['agent', 'human']);

    // Hard-denied tool is blocked immediately without even paging the human
    await expect(sidecar.invokeProtectedTool('drop_database', {})).rejects.toThrow(/hard-denied/i);
    expect(humanPrompts).toBe(2);
    expect(enclave.getAuditLog()).toHaveLength(53);
  });
});
