import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';

export interface QuorumExecGateOptions {
  apiBaseUrl: string;
  bearerToken: string;
  command: string[];
  cwd?: string;
  timeoutSec?: number;
  pollIntervalMs?: number;
  proofOutPath?: string;
  dryRun?: boolean;
  fetchImpl?: typeof fetch;
}

export interface QuorumExecGateResult {
  approved: boolean;
  approvalId: string;
  approveUrl: string;
  commandHash: string;
  executed: boolean;
  rejectionReason?: string;
}

/**
 * Cryptographic CLI Quorum Gate (`shardion exec -- <command>`).
 * Hashes the exact command + args + cwd, requests 2-of-3 quorum approval from Shardion,
 * blocks until approved (fail-closed on reject or timeout), saves the proof JSON, and executes.
 */
export async function runQuorumGatedExec(
  options: QuorumExecGateOptions
): Promise<QuorumExecGateResult> {
  if (!options.command.length) {
    throw new Error('No command provided after "--"');
  }
  const api = options.apiBaseUrl.replace(/\/+$/, '');
  const fetcher = options.fetchImpl ?? fetch;
  const cwd = options.cwd ?? process.cwd();
  const cmdStr = options.command.join(' ');
  const commandHash = createHash('sha256')
    .update(JSON.stringify({ command: options.command, cwd }))
    .digest('hex');

  const createRes = await fetcher(`${api}/api/approvals/request`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${options.bearerToken}`,
    },
    body: JSON.stringify({
      summary: `CLI Quorum Gate: ${cmdStr.slice(0, 140)}`,
      actionType: 'agent_tool_exec',
      toolName: 'shardion_cli_exec',
      toolParams: { command: options.command, cwd },
      parametersHash: commandHash,
    }),
  });
  const created = (await createRes.json()) as { approvalId?: string; error?: string };
  if (!createRes.ok || !created.approvalId) {
    throw new Error(`Shardion CLI gate request failed (${createRes.status}): ${created.error ?? 'unknown'}`);
  }

  const approvalId = created.approvalId;
  const approveUrl = `${api.replace('api.shardion.net', 'shardion.com')}/approve/${approvalId}`;
  const deadline = Date.now() + (options.timeoutSec ?? 600) * 1000;
  const pollMs = options.pollIntervalMs ?? 2000;

  while (Date.now() < deadline) {
    const res = await fetcher(`${api}/api/approvals/${encodeURIComponent(approvalId)}`, {
      headers: { authorization: `Bearer ${options.bearerToken}` },
    });
    const rec = (await res.json()) as { status?: string; rejectionReason?: string };
    if (rec.status === 'approved') {
      if (options.proofOutPath) {
        writeFileSync(options.proofOutPath, JSON.stringify(rec, null, 2));
      }
      if (!options.dryRun) {
        execFileSync(options.command[0], options.command.slice(1), { cwd, stdio: 'inherit' });
      }
      return {
        approved: true,
        approvalId,
        approveUrl,
        commandHash,
        executed: !options.dryRun,
      };
    }
    if (rec.status === 'rejected') {
      return {
        approved: false,
        approvalId,
        approveUrl,
        commandHash,
        executed: false,
        rejectionReason: rec.rejectionReason ?? 'Rejected by human custodian',
      };
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }

  return {
    approved: false,
    approvalId,
    approveUrl,
    commandHash,
    executed: false,
    rejectionReason: 'Timed out waiting for Shardion quorum (fail-closed)',
  };
}
