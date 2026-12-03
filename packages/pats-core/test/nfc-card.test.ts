import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  createSelfSovereignMfaConfig,
  encodeNfcBackupCard,
  decodeNfcBackupCard,
  NTAG215_MAX_BYTES,
  NTAG216_MAX_BYTES,
  type ProtocolEnvelope,
  type SealedShare,
} from '../src/index.js';

describe('Sprint P5: PIN-Protected Physical NFC Backup Share Cards (NTAG 215/216)', () => {
  it('fits inside an NTAG 215/216 card, recovers with right PIN, and rejects wrong PIN or bit flip', () => {
    const cfg = createSelfSovereignMfaConfig('ertan', 'cer-nfc-01', 500);
    const sessions = new Map(cfg.participants.map((p) => [p, new PatsCeremonySession(cfg, p)]));
    const q: ProtocolEnvelope[] = [];
    for (const s of sessions.values()) q.push(...s.start('nfc-setup-pw'));
    while (q.length > 0) {
      const env = q.shift()!;
      for (const [id, s] of sessions.entries()) {
        if (id === env.senderId || (env.recipientId && env.recipientId !== id)) continue;
        q.push(...s.receive(env).outgoing);
      }
    }
    const backupShare: SealedShare = sessions.get('ertan-backup')!.exportSealedShare();

    const card = encodeNfcBackupCard(backupShare, '948271', 10_000);
    expect(card.byteLength).toBeLessThanOrEqual(NTAG215_MAX_BYTES);
    expect(card.byteLength).toBeLessThanOrEqual(NTAG216_MAX_BYTES);
    expect(card.fitsNtag215).toBe(true);
    expect(card.fitsNtag216).toBe(true);

    // Recover with valid PIN
    const recovered = decodeNfcBackupCard(card.ndefBytes, '948271');
    expect(recovered.cofferId).toBe(backupShare.cofferId);
    expect(recovered.shareHex).toBe(backupShare.shareHex);
    expect(recovered.groupPublicKeyHex).toBe(backupShare.groupPublicKeyHex);

    // Wrong PIN must fail AEAD auth
    expect(() => decodeNfcBackupCard(card.ndefBytes, '000000')).toThrow(/Wrong NFC recovery PIN/i);

    // 1-bit tamper on NDEF bytes must fail AEAD auth
    const tampered = new Uint8Array(card.ndefBytes);
    tampered[tampered.length - 1] ^= 0x01;
    expect(() => decodeNfcBackupCard(tampered, '948271')).toThrow(/Wrong NFC recovery PIN/i);
  });
});
