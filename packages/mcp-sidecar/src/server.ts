#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import type { SealedShare } from '@cofferguard/pats-core';
import { VerifiedActionGateway } from './gateway.js';
import { CofferGuardMcpSidecar, handleMcpJsonRpc, type JsonRpcRequest } from './sidecar.js';

/**
 * Stdio MCP Server entrypoint for @cofferguard/mcp.
 * Usage: COFFERGUARD_AGENT_SHARE=./agent.share.json cofferguard-mcp
 */
export function startStdioMcpServer(sidecar: CofferGuardMcpSidecar): void {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const res = await handleMcpJsonRpc(sidecar, req);
      process.stdout.write(JSON.stringify(res) + '\n');
    } catch (err) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 0,
          error: { code: -32700, message: err instanceof Error ? err.message : 'Parse error' },
        }) + '\n'
      );
    }
  });
}

if (process.argv[1]?.endsWith('server.js') && process.env.COFFERGUARD_AGENT_SHARE) {
  const share = JSON.parse(readFileSync(process.env.COFFERGUARD_AGENT_SHARE, 'utf8')) as SealedShare;
  const gateway = new VerifiedActionGateway(share.cofferId, share.publicShares, share.threshold);
  const sidecar = new CofferGuardMcpSidecar(share, gateway, []);
  startStdioMcpServer(sidecar);
}
