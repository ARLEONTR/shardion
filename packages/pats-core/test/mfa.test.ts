import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  createSelfSovereignMfaConfig,
  createPartialAuthorization,
  reconstructGroupKey,
  enrollQuorumTotp,
  generateQuorumTotpFromPartials,
  exportOfflineBackupSheet,
  verifyOfflineBackupSheet,
  createShareRefreshPackage,
  applyShareRefresh,
  zeroize,
  type ActionIntent,
  type ProtocolEnvelope,
  type SealedShare,
} from '../src/index.js';

function runCeremony(config: ReturnType<typeof createSelfSovereignMfaConfig>, pw: string) {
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

describe('Self-Sovereign Multi-Device MFA & Quorum Authenticator', () => {
  it('enrolls (2, 3) Phone+Laptop+Backup MFA, generates Quorum TOTP, and recovers via Backup Sheet after stolen phone', () => {
    const cfg = createSelfSovereignMfaConfig('ertan', 'cer-mfa-01', 1000);
    const shares = runCeremony(cfg, 'my-spoken-mfa-pass');
    const phone = shares['ertan-phone'];
    const laptop = shares['ertan-laptop'];
    const backup = shares['ertan-backup'];

    // Export and verify offline backup QR sheet
    const sheet = exportOfflineBackupSheet(backup);
    const verifiedBackup = verifyOfflineBackupSheet(sheet);
    expect(verifiedBackup.shareHex).toBe(backup.shareHex);

    // Enroll AWS Root TOTP under the (2, 3) coffer
    const enrollIntent: ActionIntent = {
      actionId: 'enroll-1',
      cofferId: cfg.cofferId,
      actionType: 'totp_generate',
      summary: 'Enroll AWS Root 2FA',
      parametersHash: 'aws',
      expiresAt: Date.now() + 60_000,
    };
    const key = reconstructGroupKey(phone.groupPublicKeyHex, phone.publicShares, 2, enrollIntent, [
      createPartialAuthorization(phone, enrollIntent, { includeShare: true }),
      createPartialAuthorization(laptop, enrollIntent, { includeShare: true }),
    ]);
    const record = enrollQuorumTotp(
      key,
      cfg.cofferId,
      'otpauth://totp/AWS:root@arleon.com.tr?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AWS'
    );
    zeroize(key);

    // Phone + Laptop generate 6-digit Quorum TOTP code
    const code1 = generateQuorumTotpFromPartials({
      groupPublicKeyHex: phone.groupPublicKeyHex,
      publicShares: phone.publicShares,
      threshold: 2,
      intent: { ...enrollIntent, actionId: 'totp-1', expiresAt: 120_000 },
      partials: [
        createPartialAuthorization(phone, { ...enrollIntent, actionId: 'totp-1', expiresAt: 120_000 }, { includeShare: true, now: 59_000 }),
        createPartialAuthorization(laptop, { ...enrollIntent, actionId: 'totp-1', expiresAt: 120_000 }, { includeShare: true, now: 59_000 }),
      ],
      record,
      now: 59_000,
    });
    expect(code1.code).toBe('287082');

    // Phone is stolen -> Laptop + Offline Backup Sheet rotate shares & keep AWS Root TOTP working!
    const pkgLaptop = createShareRefreshPackage(laptop);
    const pkgBackup = createShareRefreshPackage(verifiedBackup);
    const rotatedLaptop = applyShareRefresh(laptop, [pkgLaptop, pkgBackup]);
    const rotatedBackup = applyShareRefresh(verifiedBackup, [pkgLaptop, pkgBackup]);

    const code2 = generateQuorumTotpFromPartials({
      groupPublicKeyHex: rotatedLaptop.groupPublicKeyHex,
      publicShares: rotatedLaptop.publicShares,
      threshold: 2,
      intent: { ...enrollIntent, actionId: 'totp-2', expiresAt: 120_000 },
      partials: [
        createPartialAuthorization(rotatedLaptop, { ...enrollIntent, actionId: 'totp-2', expiresAt: 120_000 }, { includeShare: true, now: 59_000 }),
        createPartialAuthorization(rotatedBackup, { ...enrollIntent, actionId: 'totp-2', expiresAt: 120_000 }, { includeShare: true, now: 59_000 }),
      ],
      record,
      now: 59_000,
    });
    expect(code2.code).toBe('287082');
  });
});
