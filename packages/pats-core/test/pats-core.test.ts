import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  PatsError,
  createPartialAuthorization,
  combineAndVerifyAuthorization,
  reconstructGroupKey,
  sealVaultPayload,
  openVaultPayload,
  generateTotpCode,
  parseOtpAuthUri,
  createShareRefreshPackage,
  applyShareRefresh,
  zeroize,
  type CeremonyConfig,
  type ProtocolEnvelope,
  type SealedShare,
  type ActionIntent,
} from '../src/index.js';

function runInMemoryCeremony(
  config: CeremonyConfig,
  passphrases: Record<string, string>,
  tamperFn?: (env: ProtocolEnvelope) => ProtocolEnvelope
): Record<string, SealedShare> {
  const sessions = new Map<string, PatsCeremonySession>();
  for (const p of config.participants) {
    sessions.set(p, new PatsCeremonySession(config, p));
  }

  const queue: ProtocolEnvelope[] = [];
  for (const p of config.participants) {
    const out = sessions.get(p)!.start(passphrases[p]);
    queue.push(...out);
  }

  while (queue.length > 0) {
    const raw = queue.shift()!;
    const env = tamperFn ? tamperFn(structuredClone(raw)) : raw;
    for (const [id, session] of sessions.entries()) {
      if (id === env.senderId) continue;
      if (env.recipientId && env.recipientId !== id) continue;
      const { outgoing } = session.receive(env);
      queue.push(...outgoing);
    }
  }

  const result: Record<string, SealedShare> = {};
  for (const [id, session] of sessions.entries()) {
    result[id] = session.exportSealedShare();
  }
  return result;
}

describe('PATS Core — Dealerless Password-Authenticated (t, n) Key Share', () => {
  it('completes a (2, 3) ceremony and produces matching group key & verifiable non-reconstructive action tokens', () => {
    const config: CeremonyConfig = {
      ceremonyId: 'cer-2of3-001',
      cofferId: 'coffer-root-aws',
      threshold: 2,
      participants: ['alice', 'bob', 'carol'],
      mode: 'distributed',
      kdfIterations: 1000,
    };
    const shares = runInMemoryCeremony(config, {
      alice: 'correct-horse-battery',
      bob: 'correct-horse-battery',
      carol: 'correct-horse-battery',
    });

    // All parties agree on group public key, public shares, and audit transcript hash
    expect(shares.alice.groupPublicKeyHex).toBe(shares.bob.groupPublicKeyHex);
    expect(shares.bob.groupPublicKeyHex).toBe(shares.carol.groupPublicKeyHex);
    expect(shares.alice.transcriptHash).toBe(shares.carol.transcriptHash);

    // Every share is unique
    expect(shares.alice.shareHex).not.toBe(shares.bob.shareHex);
    expect(shares.bob.shareHex).not.toBe(shares.carol.shareHex);

    const intent: ActionIntent = {
      actionId: 'act-001',
      cofferId: 'coffer-root-aws',
      actionType: 'agent_tool_exec',
      summary: 'Deploy release v1.2.0 to prod',
      parametersHash: 'aabbccdd',
      expiresAt: Date.now() + 60_000,
    };

    // Any 2-of-3 subset produces the EXACT SAME verifiable threshold token sigma = s * U
    const pAlice = createPartialAuthorization(shares.alice, intent);
    const pBob = createPartialAuthorization(shares.bob, intent);
    const pCarol = createPartialAuthorization(shares.carol, intent);

    const proofAB = combineAndVerifyAuthorization(shares.alice.publicShares, 2, intent, [pAlice, pBob]);
    const proofAC = combineAndVerifyAuthorization(shares.alice.publicShares, 2, intent, [pAlice, pCarol]);
    const proofBC = combineAndVerifyAuthorization(shares.alice.publicShares, 2, intent, [pBob, pCarol]);

    expect(proofAB.combinedTokenHex).toBe(proofAC.combinedTokenHex);
    expect(proofAC.combinedTokenHex).toBe(proofBC.combinedTokenHex);
    expect(proofAB.approvers).toHaveLength(2);
  });

  it('supports general (3, 5) threshold vault sealing and opening by any 3-of-5 quorum', () => {
    const participants = ['p1', 'p2', 'p3', 'p4', 'p5'];
    const config: CeremonyConfig = {
      ceremonyId: 'cer-3of5-001',
      cofferId: 'coffer-treasury',
      threshold: 3,
      participants,
      mode: 'centralized-relay',
      kdfIterations: 1000,
    };
    const passphrases = Object.fromEntries(participants.map((p) => [p, 'boardroom-pass-2026']));
    const shares = runInMemoryCeremony(config, passphrases);

    const intent: ActionIntent = {
      actionId: 'act-seal',
      cofferId: 'coffer-treasury',
      actionType: 'vault_decrypt',
      summary: 'Seal & open treasury break-glass secret',
      parametersHash: '112233',
      expiresAt: Date.now() + 60_000,
    };

    // Subset {p1, p3, p5} reconstructs group key to seal payload
    const key135 = reconstructGroupKey(
      shares.p1.groupPublicKeyHex,
      shares.p1.publicShares,
      3,
      intent,
      [
        createPartialAuthorization(shares.p1, intent, { includeShare: true }),
        createPartialAuthorization(shares.p3, intent, { includeShare: true }),
        createPartialAuthorization(shares.p5, intent, { includeShare: true }),
      ]
    );
    const blob = sealVaultPayload(key135, 'coffer-treasury', 'AWS_ROOT_SECRET=super-classified-999');

    // Different subset {p2, p4, p5} opens the exact same vault blob
    const key245 = reconstructGroupKey(
      shares.p2.groupPublicKeyHex,
      shares.p2.publicShares,
      3,
      intent,
      [
        createPartialAuthorization(shares.p2, intent, { includeShare: true }),
        createPartialAuthorization(shares.p4, intent, { includeShare: true }),
        createPartialAuthorization(shares.p5, intent, { includeShare: true }),
      ]
    );
    const decrypted = new TextDecoder().decode(openVaultPayload(key245, blob));
    expect(decrypted).toBe('AWS_ROOT_SECRET=super-classified-999');

    // Only 2 approvals must fail with INSUFFICIENT_QUORUM
    expect(() =>
      combineAndVerifyAuthorization(shares.p1.publicShares, 3, intent, [
        createPartialAuthorization(shares.p1, intent),
        createPartialAuthorization(shares.p2, intent),
      ])
    ).toThrow(PatsError);

    zeroize(key135);
    zeroize(key245);
    expect(key135.every((b) => b === 0)).toBe(true);
  });

  it('aborts with PASSWORD_MISMATCH when one party enters the wrong ceremony passphrase', () => {
    const config: CeremonyConfig = {
      ceremonyId: 'cer-wrong-pw',
      cofferId: 'coffer-x',
      threshold: 2,
      participants: ['alice', 'bob', 'carol'],
      mode: 'distributed',
      kdfIterations: 1000,
    };
    expect(() =>
      runInMemoryCeremony(config, {
        alice: 'correct-passphrase',
        bob: 'correct-passphrase',
        carol: 'wrong-passphrase!!',
      })
    ).toThrow(/passphrase mismatch|Degenerate/i);
  });

  it('aborts with ZKP_VERIFICATION_FAILED when a relay tampers with a Round 1 ZKP', () => {
    const config: CeremonyConfig = {
      ceremonyId: 'cer-tamper-zkp',
      cofferId: 'coffer-y',
      threshold: 2,
      participants: ['alice', 'bob', 'carol'],
      mode: 'centralized-relay',
      kdfIterations: 1000,
    };
    expect(() =>
      runInMemoryCeremony(
        config,
        { alice: 'shared-pass', bob: 'shared-pass', carol: 'shared-pass' },
        (env) => {
          if (env.round === 1 && env.senderId === 'alice') {
            const p = env.payload as { zkp1: { sHex: string } };
            p.zkp1.sHex = '0000000000000000000000000000000000000000000000000000000000000001';
          }
          return env;
        }
      )
    ).toThrow(/ZKP1 failed/i);
  });

  it('rejects expired ActionIntents and tampered DLEQ proofs', () => {
    const config: CeremonyConfig = {
      ceremonyId: 'cer-dleq',
      cofferId: 'coffer-dleq',
      threshold: 2,
      participants: ['alice', 'bob'],
      mode: 'ttp-verified',
      kdfIterations: 1000,
    };
    const shares = runInMemoryCeremony(config, { alice: 'pass1234', bob: 'pass1234' });

    const expired: ActionIntent = {
      actionId: 'act-exp',
      cofferId: 'coffer-dleq',
      actionType: 'oidc_stepup',
      summary: 'Expired login',
      parametersHash: '00',
      expiresAt: Date.now() - 1000,
    };
    expect(() => createPartialAuthorization(shares.alice, expired)).toThrow(/expired/i);

    const valid: ActionIntent = { ...expired, actionId: 'act-ok', expiresAt: Date.now() + 60_000 };
    const pA = createPartialAuthorization(shares.alice, valid);
    const pB = createPartialAuthorization(shares.bob, valid);
    pB.dleqProof.sHex = '0000000000000000000000000000000000000000000000000000000000000002';

    expect(() =>
      combineAndVerifyAuthorization(shares.alice.publicShares, 2, valid, [pA, pB])
    ).toThrow(/DLEQ proof failed/i);
  });

  it('performs proactive share refresh that invalidates old shares while preserving group key', () => {
    const config: CeremonyConfig = {
      ceremonyId: 'cer-refresh',
      cofferId: 'coffer-mfa',
      threshold: 2,
      participants: ['phone', 'laptop', 'backup'],
      mode: 'distributed',
      kdfIterations: 1000,
    };
    const shares = runInMemoryCeremony(config, {
      phone: 'my-device-ceremony',
      laptop: 'my-device-ceremony',
      backup: 'my-device-ceremony',
    });

    const intent: ActionIntent = {
      actionId: 'act-before',
      cofferId: 'coffer-mfa',
      actionType: 'totp_generate',
      summary: 'Before refresh',
      parametersHash: 'ff',
      expiresAt: Date.now() + 60_000,
    };
    const keyBefore = reconstructGroupKey(shares.phone.groupPublicKeyHex, shares.phone.publicShares, 2, intent, [
      createPartialAuthorization(shares.phone, intent, { includeShare: true }),
      createPartialAuthorization(shares.laptop, intent, { includeShare: true }),
    ]);

    // Laptop + Backup refresh shares (invalidating a stolen Phone share)
    const pkgLaptop = createShareRefreshPackage(shares.laptop);
    const pkgBackup = createShareRefreshPackage(shares.backup);

    const newLaptop = applyShareRefresh(shares.laptop, [pkgLaptop, pkgBackup]);
    const newBackup = applyShareRefresh(shares.backup, [pkgLaptop, pkgBackup]);

    expect(newLaptop.shareHex).not.toBe(shares.laptop.shareHex);
    expect(newLaptop.groupPublicKeyHex).toBe(shares.laptop.groupPublicKeyHex);

    const keyAfter = reconstructGroupKey(newLaptop.groupPublicKeyHex, newLaptop.publicShares, 2, intent, [
      createPartialAuthorization(newLaptop, intent, { includeShare: true }),
      createPartialAuthorization(newBackup, intent, { includeShare: true }),
    ]);

    expect(Buffer.from(keyAfter).toString('hex')).toBe(Buffer.from(keyBefore).toString('hex'));

    // Old stolen phone share is now rejected against newPublicShares!
    const oldPhonePartial = createPartialAuthorization(shares.phone, intent, { includeShare: true });
    expect(() =>
      combineAndVerifyAuthorization(newLaptop.publicShares, 2, intent, [
        oldPhonePartial,
        createPartialAuthorization(newLaptop, intent),
      ])
    ).toThrow(/DLEQ proof failed/i);
  });

  it('parses otpauth:// URIs and generates RFC 6238 TOTP codes matching standard test vector', () => {
    // RFC 6238 / RFC 4226 test secret: "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    const parsed = parseOtpAuthUri(
      'otpauth://totp/AWS:root@arleon.com.tr?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AWS&digits=6&period=30'
    );
    expect(parsed.issuer).toBe('AWS');
    expect(parsed.account).toBe('root@arleon.com.tr');

    // RFC 6238 Table 1 for T = 59s (SHA1, 8 digits = 94287082 -> 6 digits = 287082)
    const totp = generateTotpCode(parsed.secret, 59_000, { digits: 6, period: 30 });
    expect(totp.code).toBe('287082');
  });
});
