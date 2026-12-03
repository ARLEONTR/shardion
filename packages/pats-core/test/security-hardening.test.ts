import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  applyShareRefresh,
  buildComplianceAuditReport,
  combineAndVerifyAuthorization,
  createPartialAuthorization,
  createShareRefreshPackage,
  decodeNfcBackupCard,
  encodeNfcBackupCard,
  openVaultPayload,
  sealVaultPayload,
  verifyComplianceAuditReport,
  type ActionIntent,
  type CeremonyConfig,
  type ProtocolEnvelope,
  type SealedShare,
} from '../src/index.js';

function runCeremony(config: CeremonyConfig, pw: string): Record<string, SealedShare> {
  const sessions = new Map(config.participants.map((p) => [p, new PatsCeremonySession(config, p)]));
  const q: ProtocolEnvelope[] = [];
  for (const s of sessions.values()) q.push(...s.start(pw));
  while (q.length > 0) {
    const env = q.shift()!;
    for (const [id, s] of sessions.entries()) {
      if (id === env.senderId || (env.recipientId && env.recipientId !== id)) continue;
      q.push(...s.receive(env).outgoing);
    }
  }
  const out: Record<string, SealedShare> = {};
  for (const [id, s] of sessions.entries()) out[id] = s.exportSealedShare();
  return out;
}

describe('Security Hardening Regression Suite (P0/P1/P2 Fixes)', () => {
  it('blocks duplicate senderId replay in applyShareRefresh (HIGH-02)', () => {
    const cfg: CeremonyConfig = {
      ceremonyId: 'sec-ref-01',
      cofferId: 'coffer-sec-ref',
      threshold: 2,
      participants: ['a', 'b', 'c'],
      mode: 'distributed',
      kdfIterations: 500,
    };
    const shares = runCeremony(cfg, 'sec-refresh-pass');
    const pkgA = createShareRefreshPackage(shares.a);
    expect(() => applyShareRefresh(shares.a, [pkgA, pkgA])).toThrow(/Duplicate refresh package/i);
  });

  it('rejects self-signed forged ComplianceAuditReport when group key is pinned or inconsistent (HIGH-01)', () => {
    const cfg: CeremonyConfig = {
      ceremonyId: 'sec-aud-01',
      cofferId: 'coffer-sec-aud',
      threshold: 2,
      participants: ['a', 'b', 'c'],
      mode: 'distributed',
      kdfIterations: 500,
    };
    const realShares = runCeremony(cfg, 'real-pass-2026');
    const rogueShares = runCeremony({ ...cfg, ceremonyId: 'rogue-01' }, 'rogue-pass-2026');

    const intent: ActionIntent = {
      actionId: 'act-sec-1',
      cofferId: cfg.cofferId,
      actionType: 'agent_tool_exec',
      summary: 'Forged action',
      parametersHash: 'deadbeef',
      expiresAt: Date.now() + 60_000,
    };
    const rogueProof = combineAndVerifyAuthorization(rogueShares.a.publicShares, 2, intent, [
      createPartialAuthorization(rogueShares.a, intent),
      createPartialAuthorization(rogueShares.b, intent),
    ]);

    const forgedReport = buildComplianceAuditReport({
      organization: 'ARLEON',
      cofferId: cfg.cofferId,
      threshold: 2,
      totalShares: 3,
      groupPublicKeyHex: rogueShares.a.groupPublicKeyHex,
      ceremonyTranscriptHash: rogueShares.a.transcriptHash,
      publicShares: rogueShares.a.publicShares,
      actions: [{ intent, proof: rogueProof }],
    });

    // Pinned groupPublicKeyHex catches the rogue key substitution immediately
    const pinnedRes = verifyComplianceAuditReport(forgedReport, {
      expectedGroupPublicKeyHex: realShares.a.groupPublicKeyHex,
    });
    expect(pinnedRes.valid).toBe(false);

    // Mismatched groupPublicKeyHex vs publicShares fails Lagrange consistency check
    const mismatched = buildComplianceAuditReport({
      organization: 'ARLEON',
      cofferId: cfg.cofferId,
      threshold: 2,
      totalShares: 3,
      groupPublicKeyHex: realShares.a.groupPublicKeyHex,
      ceremonyTranscriptHash: rogueShares.a.transcriptHash,
      publicShares: rogueShares.a.publicShares,
      actions: [{ intent, proof: rogueProof }],
    });
    const lagrangeRes = verifyComplianceAuditReport(mismatched);
    expect(lagrangeRes.valid).toBe(false);
    expect(lagrangeRes.errors.join(' ')).toMatch(/Lagrange interpolation/i);
  });

  it('rejects crafted NFC cards with extreme KDF iterations (HIGH-08) and Vault AAD tampering (MED-02)', () => {
    const cfg: CeremonyConfig = {
      ceremonyId: 'sec-nfc-01',
      cofferId: 'coffer-sec-nfc',
      threshold: 2,
      participants: ['a', 'b', 'c'],
      mode: 'distributed',
      kdfIterations: 500,
    };
    const shares = runCeremony(cfg, 'nfc-sec-2026');
    const card = encodeNfcBackupCard(shares.a, '948271', 10_000);
    const dosBytes = new Uint8Array(card.ndefBytes);
    // Set kdfIterations = 4,000,000,000 to simulate CPU-freeze attack
    new DataView(dosBytes.buffer).setUint32(6, 4_000_000_000, false);
    expect(() => decodeNfcBackupCard(dosBytes, '948271')).toThrow(/Unsafe NFC KDF/i);

    // Vault AAD mismatch rejection
    const key = new Uint8Array(32).fill(7);
    const blob = sealVaultPayload(key, 'coffer-sec-nfc', 'secret-value');
    const badAadBlob = { ...blob, aadHex: '00112233' };
    expect(() => openVaultPayload(key, badAadBlob)).toThrow(/Vault AAD mismatch/i);
  });
});
