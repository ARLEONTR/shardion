import { describe, expect, it } from 'vitest';
import { runQuorumGatedExec } from '../src/exec-gate.js';

describe('@cofferguard/cli — shardion exec Quorum Gate', () => {
  it('blocks command execution until Shardion quorum approves (and fails closed on reject)', async () => {
    let polls = 0;
    const okRes = await runQuorumGatedExec({
      apiBaseUrl: 'https://api.shardion.net',
      bearerToken: 'tok_123',
      command: ['terraform', 'apply', '-auto-approve'],
      pollIntervalMs: 5,
      timeoutSec: 5,
      dryRun: true,
      fetchImpl: (async (url: string) => {
        if (url.endsWith('/request')) {
          return new Response(JSON.stringify({ approvalId: 'apr-cli-1' }), { status: 201 });
        }
        polls += 1;
        return new Response(
          JSON.stringify({ status: polls >= 2 ? 'approved' : 'pending' }),
          { status: 200 }
        );
      }) as typeof fetch,
    });
    expect(okRes.approved).toBe(true);
    expect(okRes.commandHash).toHaveLength(64);
    expect(polls).toBe(2);

    const deniedRes = await runQuorumGatedExec({
      apiBaseUrl: 'https://api.shardion.net',
      bearerToken: 'tok_123',
      command: ['kubectl', 'delete', 'ns', 'prod'],
      pollIntervalMs: 5,
      timeoutSec: 5,
      dryRun: true,
      fetchImpl: (async (url: string) => {
        if (url.endsWith('/request')) {
          return new Response(JSON.stringify({ approvalId: 'apr-cli-2' }), { status: 201 });
        }
        return new Response(
          JSON.stringify({ status: 'rejected', rejectionReason: 'Blocked via Telegram /deny' }),
          { status: 200 }
        );
      }) as typeof fetch,
    });
    expect(deniedRes.approved).toBe(false);
    expect(deniedRes.rejectionReason).toContain('Telegram');
  });
});
