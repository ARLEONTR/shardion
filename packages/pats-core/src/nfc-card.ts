import { gcm } from '@noble/ciphers/aes';
import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { sha256 } from '@noble/hashes/sha256';
import {
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './curves.js';
import { PatsError, type SealedShare } from './types.js';

export const NTAG215_MAX_BYTES = 504;
export const NTAG216_MAX_BYTES = 888;
const NFC_MAGIC = 'CGNFC1';

export interface RecoveredNfcShare {
  cofferId: string;
  participantId: string;
  index: number;
  threshold: number;
  totalShares: number;
  shareHex: string;
  groupPublicKeyHex: string;
}

export interface EncodedNfcBackupCard {
  ndefBytes: Uint8Array;
  byteLength: number;
  fitsNtag215: boolean;
  fitsNtag216: boolean;
  hexPayload: string;
}

/**
 * Encodes a PATS secret share into a compact, PIN-protected AES-256-GCM NFC NDEF payload
 * sized to fit on standard NTAG 215 (504B) / NTAG 216 (888B) / NTAG 424 DNA cards.
 *
 * Binary layout:
 * [6B magic "CGNFC1"][4B kdfIterations BE][16B salt][12B nonce][ciphertext + 16B GCM tag]
 */
export function encodeNfcBackupCard(
  share: SealedShare,
  recoveryPin: string,
  kdfIterations = 50_000
): EncodedNfcBackupCard {
  if (!recoveryPin || recoveryPin.length < 4) {
    throw new PatsError('INVALID_CONFIG', 'NFC backup card PIN must be at least 4 characters');
  }

  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = pbkdf2(sha256, utf8ToBytes(recoveryPin.normalize('NFKC')), salt, {
    c: kdfIterations,
    dkLen: 32,
  });

  const compactJson = JSON.stringify({
    c: share.cofferId,
    p: share.participantId,
    i: share.index,
    t: share.threshold,
    n: share.totalShares,
    s: share.shareHex,
    g: share.groupPublicKeyHex,
  });

  try {
    const header = new Uint8Array(6 + 4 + 16 + 12);
    header.set(utf8ToBytes(NFC_MAGIC), 0);
    new DataView(header.buffer).setUint32(6, kdfIterations, false);
    header.set(salt, 10);
    header.set(nonce, 26);

    const plaintext = utf8ToBytes(compactJson);
    const ciphertext = gcm(key, nonce, header).encrypt(plaintext);
    zeroize(plaintext);

    const ndefBytes = new Uint8Array(header.length + ciphertext.length);
    ndefBytes.set(header, 0);
    ndefBytes.set(ciphertext, header.length);

    return {
      ndefBytes,
      byteLength: ndefBytes.length,
      fitsNtag215: ndefBytes.length <= NTAG215_MAX_BYTES,
      fitsNtag216: ndefBytes.length <= NTAG216_MAX_BYTES,
      hexPayload: bytesToHex(ndefBytes),
    };
  } finally {
    zeroize(key);
  }
}

export function decodeNfcBackupCard(
  input: Uint8Array | string,
  recoveryPin: string
): RecoveredNfcShare {
  const bytes = typeof input === 'string' ? hexToBytes(input) : input;
  if (bytes.length < 6 + 4 + 16 + 12 + 16) {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'NFC payload too short');
  }
  const magic = bytesToUtf8(bytes.slice(0, 6));
  if (magic !== NFC_MAGIC) {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'Not a valid CofferGuard NFC backup card');
  }

  const kdfIterations = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(6, false);
  if (kdfIterations < 10_000 || kdfIterations > 1_000_000) {
    throw new PatsError(
      'INVALID_CONFIG',
      `Unsafe NFC KDF iteration count (${kdfIterations}); must be within [10000, 1000000]`
    );
  }
  const salt = bytes.slice(10, 26);
  const nonce = bytes.slice(26, 38);
  const header = bytes.slice(0, 38);
  const ciphertext = bytes.slice(38);

  const key = pbkdf2(sha256, utf8ToBytes(recoveryPin.normalize('NFKC')), salt, {
    c: kdfIterations,
    dkLen: 32,
  });

  let plaintext: Uint8Array | null = null;
  try {
    plaintext = gcm(key, nonce, header).decrypt(ciphertext);
    const parsed = JSON.parse(bytesToUtf8(plaintext)) as {
      c: string;
      p: string;
      i: number;
      t: number;
      n: number;
      s: string;
      g: string;
    };
    return {
      cofferId: parsed.c,
      participantId: parsed.p,
      index: parsed.i,
      threshold: parsed.t,
      totalShares: parsed.n,
      shareHex: parsed.s,
      groupPublicKeyHex: parsed.g,
    };
  } catch {
    throw new PatsError('PASSWORD_MISMATCH', 'Wrong NFC recovery PIN or tampered NFC card');
  } finally {
    zeroize(key);
    zeroize(plaintext);
  }
}
