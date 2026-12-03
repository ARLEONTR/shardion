#!/usr/bin/env node
import {
  runLocalCeremonySimulation,
  joinNetworkCeremony,
  sealSecretWithShares,
  openSecretWithShares,
  generateQuorumTotp,
  startLocalRelay,
  verifyAuditReportFile,
} from './commands.js';
import { renderCeremonyBeaconQr } from './qr-bridge.js';
import { runQuorumGatedExec } from './exec-gate.js';
import { hostLanCeremony, discoverLanCeremonies } from '@cofferguard/transports';

function parseFlags(argv: string[]): Record<string, string> {
  const flags: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const val = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : 'true';
      flags[key] = val;
    }
  }
  return flags;
}

async function main() {
  const [group, sub, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);

  if (group === 'ceremony' && sub === 'simulate') {
    const res = await runLocalCeremonySimulation({
      cofferId: flags.coffer ?? 'coffer-default',
      threshold: Number(flags.t ?? 2),
      participants: (flags.participants ?? 'alice,bob,carol').split(','),
      passphrase: flags.passphrase ?? '',
      outDir: flags.out ?? './.cofferguard-shares',
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (group === 'ceremony' && sub === 'host-lan') {
    const hosted = await hostLanCeremony({
      ceremonyId: flags.ceremony ?? `lan-${Date.now().toString(36)}`,
      cofferId: flags.coffer ?? 'coffer-lan',
      threshold: Number(flags.t ?? 2),
      participants: (flags.participants ?? 'laptop,phone1,phone2').split(','),
      hostId: flags.id ?? 'laptop',
    });
    console.log(`Hosting LAN ceremony on ${hosted.wsUrl}`);
    console.log(`Join URI: ${hosted.joinUri}`);
    return;
  }

  if (group === 'ceremony' && sub === 'discover') {
    const rooms = await discoverLanCeremonies({ timeoutMs: Number(flags.timeout ?? 2500) });
    console.log(JSON.stringify(rooms, null, 2));
    return;
  }

  if (group === 'ceremony' && sub === 'qr-beacon') {
    const res = await renderCeremonyBeaconQr({
      version: 'cg-join-v1',
      ceremonyId: flags.ceremony ?? `cer-${Date.now().toString(36)}`,
      cofferId: flags.coffer ?? 'coffer-airgap',
      threshold: Number(flags.t ?? 2),
      participants: (flags.participants ?? 'laptop,phone1,phone2').split(','),
      hostId: flags.id ?? 'laptop',
      transports: ['qr-airgap'],
    });
    console.log(res.asciiQr);
    console.log(res.uri);
    return;
  }

  if (group === 'ceremony' && sub === 'join') {
    const share = await joinNetworkCeremony({
      relayUrl: flags.relay ?? 'ws://127.0.0.1:8787',
      ceremonyId: flags.ceremony,
      cofferId: flags.coffer,
      selfId: flags.id,
      participants: flags.participants.split(','),
      threshold: Number(flags.t ?? 2),
      passphrase: flags.passphrase,
      outFile: flags.out ?? `./${flags.id}.share.json`,
    });
    console.log(`Sealed share saved for ${share.participantId}. Group pubkey: ${share.groupPublicKeyHex}`);
    return;
  }

  if (group === 'coffer' && sub === 'seal') {
    const blob = sealSecretWithShares({
      sharePaths: flags.shares.split(','),
      plaintext: flags.secret,
      outBlobPath: flags.out ?? './coffer.blob.json',
    });
    console.log(`Sealed coffer ${blob.cofferId} -> ${flags.out ?? './coffer.blob.json'}`);
    return;
  }

  if (group === 'coffer' && sub === 'open') {
    const secret = openSecretWithShares({
      sharePaths: flags.shares.split(','),
      blobPath: flags.blob,
    });
    console.log(secret);
    return;
  }

  if (group === 'totp' && sub === 'code') {
    const res = generateQuorumTotp({
      sharePaths: flags.shares.split(','),
      blobPath: flags.blob,
    });
    console.log(`${res.issuer} (${res.account}): ${res.code} (${res.remainingSeconds}s left)`);
    return;
  }

  if (group === 'audit' && sub === 'verify') {
    const res = verifyAuditReportFile(flags.report ?? rest[0]);
    console.log(JSON.stringify(res, null, 2));
    if (!res.valid) process.exit(1);
    return;
  }

  if (group === 'exec') {
    const rawArgs = process.argv.slice(3);
    const sepIdx = rawArgs.indexOf('--');
    const cmdArgs = sepIdx >= 0 ? rawArgs.slice(sepIdx + 1) : rawArgs;
    const execFlags = parseFlags(sepIdx >= 0 ? rawArgs.slice(0, sepIdx) : []);
    const token = execFlags.token ?? process.env.SHARDION_API_TOKEN ?? '';
    if (!token) throw new Error('Pass --token <token> or set SHARDION_API_TOKEN');
    const res = await runQuorumGatedExec({
      apiBaseUrl: execFlags.api ?? process.env.SHARDION_API_URL ?? 'https://api.shardion.net',
      bearerToken: token,
      command: cmdArgs,
      timeoutSec: Number(execFlags.timeout ?? 600),
      proofOutPath: execFlags['proof-out'],
      dryRun: execFlags['dry-run'] === 'true',
    });
    if (!res.approved) {
      console.error(`Blocked by Shardion Quorum: ${res.rejectionReason}`);
      process.exit(1);
    }
    return;
  }

  if (group === 'relay' && sub === 'start') {
    const port = Number(flags.port ?? 8787);
    const host = flags.host ?? '127.0.0.1';
    await startLocalRelay(port, host);
    console.log(`CofferGuard Zero-Trust Blind Relay listening on ws://${host}:${port}`);
    return;
  }

  console.log(`CofferGuard CLI (Zero-Trust PATS)
Usage:
  cg ceremony simulate --coffer <id> --t 2 --participants a,b,c --passphrase <pw> --out <dir>
  cg ceremony join --relay <ws://...> --ceremony <id> --coffer <id> --id <me> --participants a,b,c --t 2 --passphrase <pw> --out <file>
  cg coffer seal --shares s1.json,s2.json --secret <text> --out <blob.json>
  cg coffer open --shares s1.json,s2.json --blob <blob.json>
  cg totp code --shares s1.json,s2.json --blob <totp-blob.json>
  cg relay start --port 8787`);
}

main().catch((err) => {
  console.error('Error:', err instanceof Error ? err.message : err);
  process.exit(1);
});
