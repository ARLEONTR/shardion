import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import {
  PatsCeremonySession,
  createPartialAuthorization,
  reconstructGroupKey,
  sealVaultPayload,
  openVaultPayload,
  generateTotpCode,
  parseOtpAuthUri,
  verifyComplianceAuditReport,
  zeroize,
  type ActionIntent,
  type CeremonyConfig,
  type ComplianceAuditReport,
  type EncryptedVaultBlob,
  type SealedShare,
} from '@cofferguard/pats-core';
import {
  InMemoryP2PBus,
  LocalBlindRelayServer,
  WebSocketTransport,
  runCeremonyOverTransport,
} from '@cofferguard/transports';

export async function runLocalCeremonySimulation(params: {
  cofferId: string;
  threshold: number;
  participants: string[];
  passphrase: string;
  outDir: string;
  kdfIterations?: number;
}): Promise<{ ceremonyId: string; groupPublicKeyHex: string; sharePaths: Record<string, string> }> {
  const ceremonyId = `cer-${randomUUID().slice(0, 8)}`;
  const config: CeremonyConfig = {
    ceremonyId,
    cofferId: params.cofferId,
    threshold: params.threshold,
    participants: params.participants,
    mode: 'distributed',
    kdfIterations: params.kdfIterations ?? 100_000,
  };

  const bus = new InMemoryP2PBus();
  const shares = await Promise.all(
    params.participants.map((p) =>
      runCeremonyOverTransport(
        new PatsCeremonySession(config, p),
        params.passphrase,
        bus.createAdapter()
      )
    )
  );

  mkdirSync(params.outDir, { recursive: true });
  const sharePaths: Record<string, string> = {};
  for (const s of shares) {
    const filePath = join(params.outDir, `${s.participantId}.share.json`);
    writeFileSync(filePath, JSON.stringify(s, null, 2), { mode: 0o600 });
    sharePaths[s.participantId] = filePath;
  }

  return {
    ceremonyId,
    groupPublicKeyHex: shares[0].groupPublicKeyHex,
    sharePaths,
  };
}

export async function joinNetworkCeremony(params: {
  relayUrl: string;
  ceremonyId: string;
  cofferId: string;
  selfId: string;
  participants: string[];
  threshold: number;
  passphrase: string;
  outFile: string;
}): Promise<SealedShare> {
  const config: CeremonyConfig = {
    ceremonyId: params.ceremonyId,
    cofferId: params.cofferId,
    threshold: params.threshold,
    participants: params.participants,
    mode: 'distributed',
  };
  const transport = new WebSocketTransport(params.relayUrl, params.ceremonyId);
  try {
    const share = await runCeremonyOverTransport(
      new PatsCeremonySession(config, params.selfId),
      params.passphrase,
      transport
    );
    writeFileSync(params.outFile, JSON.stringify(share, null, 2), { mode: 0o600 });
    return share;
  } finally {
    await transport.close();
  }
}

export function sealSecretWithShares(params: {
  sharePaths: string[];
  plaintext: string;
  outBlobPath: string;
}): EncryptedVaultBlob {
  const shares = params.sharePaths.map(
    (p) => JSON.parse(readFileSync(p, 'utf8')) as SealedShare
  );
  const first = shares[0];
  const intent: ActionIntent = {
    actionId: `seal-${randomUUID().slice(0, 8)}`,
    cofferId: first.cofferId,
    actionType: 'vault_decrypt',
    summary: 'Seal secret into CofferGuard vault',
    parametersHash: 'seal',
    expiresAt: Date.now() + 60_000,
  };
  const partials = shares.map((s) =>
    createPartialAuthorization(s, intent, { includeShare: true })
  );
  const groupKey = reconstructGroupKey(
    first.groupPublicKeyHex,
    first.publicShares,
    first.threshold,
    intent,
    partials
  );
  try {
    const blob = sealVaultPayload(groupKey, first.cofferId, params.plaintext);
    writeFileSync(params.outBlobPath, JSON.stringify(blob, null, 2));
    return blob;
  } finally {
    zeroize(groupKey);
  }
}

export function openSecretWithShares(params: {
  sharePaths: string[];
  blobPath: string;
}): string {
  const shares = params.sharePaths.map(
    (p) => JSON.parse(readFileSync(p, 'utf8')) as SealedShare
  );
  const blob = JSON.parse(readFileSync(params.blobPath, 'utf8')) as EncryptedVaultBlob;
  const first = shares[0];
  const intent: ActionIntent = {
    actionId: `open-${randomUUID().slice(0, 8)}`,
    cofferId: first.cofferId,
    actionType: 'vault_decrypt',
    summary: 'Open CofferGuard vault secret',
    parametersHash: blob.nonceHex,
    expiresAt: Date.now() + 60_000,
  };
  const partials = shares.map((s) =>
    createPartialAuthorization(s, intent, { includeShare: true })
  );
  const groupKey = reconstructGroupKey(
    first.groupPublicKeyHex,
    first.publicShares,
    first.threshold,
    intent,
    partials
  );
  try {
    const plaintext = openVaultPayload(groupKey, blob);
    const decoded = new TextDecoder().decode(plaintext);
    zeroize(plaintext);
    return decoded;
  } finally {
    zeroize(groupKey);
  }
}

export function generateQuorumTotp(params: {
  sharePaths: string[];
  blobPath: string;
  timestampMs?: number;
}): { issuer: string; account: string; code: string; remainingSeconds: number } {
  const uri = openSecretWithShares(params);
  const parsed = parseOtpAuthUri(uri);
  const totp = generateTotpCode(parsed.secret, params.timestampMs, {
    digits: parsed.digits,
    period: parsed.period,
  });
  return {
    issuer: parsed.issuer,
    account: parsed.account,
    code: totp.code,
    remainingSeconds: totp.remainingSeconds,
  };
}

export async function startLocalRelay(port = 8787, host = '127.0.0.1'): Promise<LocalBlindRelayServer> {
  const server = new LocalBlindRelayServer();
  await server.start(port, host);
  return server;
}

export function verifyAuditReportFile(reportPath: string) {
  const report = JSON.parse(readFileSync(reportPath, 'utf8')) as ComplianceAuditReport;
  return verifyComplianceAuditReport(report);
}
