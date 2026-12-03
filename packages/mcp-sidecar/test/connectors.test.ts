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
  createAwsStsConnector,
  createGitHubReleaseConnector,
  createStripePayoutConnector,
  createPostgresWriteGateConnector,
} from '../src/index.js';

describe('Turnkey @cofferguard/mcp Connectors (AWS STS, GitHub, Stripe, Postgres)', () => {
  it('executes quorum-verified AWS STS, GitHub Release, Stripe Payout, and blocks DROP SQL', async () => {
    const bus = new InMemoryP2PBus();
    const cfg: CeremonyConfig = {
      ceremonyId: 'conn-cer-1',
      cofferId: 'coffer-prod-connectors',
      threshold: 2,
      participants: ['agent', 'human'],
      mode: 'ttp-verified',
      kdfIterations: 500,
    };
    const [agentShare, humanShare] = await Promise.all([
      runCeremonyOverTransport(new PatsCeremonySession(cfg, 'agent'), 'conn-pass', bus.createAdapter()),
      runCeremonyOverTransport(new PatsCeremonySession(cfg, 'human'), 'conn-pass', bus.createAdapter()),
    ]);

    const gateway = new VerifiedActionGateway(cfg.cofferId, agentShare.publicShares, 2);
    gateway.registerTool(createAwsStsConnector({ roleArn: 'arn:aws:iam::123456789012:role/ProdDeploy' }));
    gateway.registerTool(createGitHubReleaseConnector({ repo: 'arleon/cofferguard' }));
    gateway.registerTool(createStripePayoutConnector({ currency: 'USD' }));
    gateway.registerTool(createPostgresWriteGateConnector());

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

    const aws = await sidecar.invokeProtectedTool('aws_sts_assume_role', { reason: 'Hotfix deploy' });
    expect(String(aws.receipt.result.accessKeyId)).toMatch(/^ASIA/);
    expect(aws.receipt.result.expiresInSeconds).toBe(60);

    const gh = await sidecar.invokeProtectedTool('github_create_release', { tag: 'v1.0.0', commit: 'abc123' });
    expect(gh.receipt.result.released).toBe(true);
    expect(String(gh.receipt.result.attestation)).toContain('pats-dleq:');

    const stripe = await sidecar.invokeProtectedTool('stripe_payout', { vendor: 'aws', amount: 250 });
    expect(stripe.receipt.result.status).toBe('PAID');

    const pgOk = await sidecar.invokeProtectedTool('postgres_write_query', { sql: 'UPDATE flags SET enabled = true WHERE id = 1' });
    expect(pgOk.receipt.result.executed).toBe(true);

    await expect(
      sidecar.invokeProtectedTool('postgres_write_query', { sql: 'DROP TABLE users;' })
    ).rejects.toThrow(/Blocked destructive SQL/i);
  });
});
