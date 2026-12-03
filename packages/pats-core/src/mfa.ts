import { bytesToUtf8, sha256Hex, zeroize } from './curves.js';
import { reconstructGroupKey } from './unlock.js';
import {
  sealVaultPayload,
  openVaultPayload,
  parseOtpAuthUri,
  generateTotpCode,
} from './vault.js';
import type {
  ActionIntent,
  CeremonyConfig,
  EncryptedVaultBlob,
  PartialAuthorization,
  SealedShare,
} from './types.js';

export interface QuorumTotpRecord {
  id: string;
  cofferId: string;
  issuer: string;
  account: string;
  digits: number;
  period: number;
  encryptedSeed: EncryptedVaultBlob;
  createdAt: number;
}

/**
 * Builds a standard (2, 3) Self-Sovereign Multi-Device MFA ceremony config
 * across Phone + Laptop + Offline Backup Sheet (zero cloud trust required).
 */
export function createSelfSovereignMfaConfig(
  userLabel: string,
  ceremonyId: string,
  kdfIterations = 100_000
): CeremonyConfig {
  const clean = userLabel.toLowerCase().replace(/[^a-z0-9-]/g, '-');
  return {
    ceremonyId,
    cofferId: `mfa-${clean}`,
    threshold: 2,
    participants: [`${clean}-phone`, `${clean}-laptop`, `${clean}-backup`],
    mode: 'distributed',
    kdfIterations,
  };
}

/**
 * Enrolls an otpauth://totp/ URI into a PATS-protected Quorum Authenticator record.
 */
export function enrollQuorumTotp(
  groupKeyBytes: Uint8Array,
  cofferId: string,
  otpAuthUri: string
): QuorumTotpRecord {
  const parsed = parseOtpAuthUri(otpAuthUri);
  const encryptedSeed = sealVaultPayload(groupKeyBytes, cofferId, otpAuthUri);
  return {
    id: `totp_${sha256Hex(`${cofferId}|${parsed.issuer}|${parsed.account}`).slice(0, 12)}`,
    cofferId,
    issuer: parsed.issuer,
    account: parsed.account,
    digits: parsed.digits,
    period: parsed.period,
    encryptedSeed,
    createdAt: Date.now(),
  };
}

/**
 * Computes a single RFC 6238 6-digit OTP code using >= t verified partial authorizations
 * and immediately zeroizes both the reconstructed group key and decrypted seed bytes.
 */
export function generateQuorumTotpFromPartials(params: {
  groupPublicKeyHex: string;
  publicShares: SealedShare['publicShares'];
  threshold: number;
  intent: ActionIntent;
  partials: PartialAuthorization[];
  record: QuorumTotpRecord;
  now?: number;
}): { issuer: string; account: string; code: string; remainingSeconds: number; period: number } {
  const now = params.now ?? Date.now();
  const groupKey = reconstructGroupKey(
    params.groupPublicKeyHex,
    params.publicShares,
    params.threshold,
    params.intent,
    params.partials,
    now
  );
  let plaintextBytes: Uint8Array | null = null;
  try {
    plaintextBytes = openVaultPayload(groupKey, params.record.encryptedSeed);
    const uri = bytesToUtf8(plaintextBytes);
    const parsed = parseOtpAuthUri(uri);
    const totp = generateTotpCode(parsed.secret, now, {
      digits: parsed.digits,
      period: parsed.period,
    });
    return {
      issuer: parsed.issuer,
      account: parsed.account,
      code: totp.code,
      remainingSeconds: totp.remainingSeconds,
      period: totp.period,
    };
  } finally {
    zeroize(groupKey);
    zeroize(plaintextBytes);
  }
}

export interface OfflineBackupSheet {
  format: 'cofferguard-backup-sheet-v1';
  checksum: string;
  share: SealedShare;
}

export function exportOfflineBackupSheet(backupShare: SealedShare): OfflineBackupSheet {
  const checksum = sha256Hex(
    `${backupShare.cofferId}|${backupShare.participantId}|${backupShare.shareHex}|${backupShare.groupPublicKeyHex}`
  ).slice(0, 16);
  return {
    format: 'cofferguard-backup-sheet-v1',
    checksum,
    share: backupShare,
  };
}

export function verifyOfflineBackupSheet(sheet: OfflineBackupSheet): SealedShare {
  if (sheet.format !== 'cofferguard-backup-sheet-v1') {
    throw new Error('Unsupported offline backup sheet format');
  }
  const expected = sha256Hex(
    `${sheet.share.cofferId}|${sheet.share.participantId}|${sheet.share.shareHex}|${sheet.share.groupPublicKeyHex}`
  ).slice(0, 16);
  if (expected !== sheet.checksum) {
    throw new Error('Offline backup sheet checksum verification failed');
  }
  return sheet.share;
}
