import { gcm } from '@noble/ciphers/aes';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha1 } from '@noble/hashes/sha1';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes, zeroize } from './curves.js';
import { PATS_PROTOCOL_VERSION, PatsError, type EncryptedVaultBlob } from './types.js';

function deriveVaultKey(groupKeyBytes: Uint8Array, cofferId: string): Uint8Array {
  return hkdf(
    sha256,
    groupKeyBytes,
    utf8ToBytes(cofferId),
    utf8ToBytes('cofferguard-vault-aead-v1'),
    32
  );
}

export function sealVaultPayload(
  groupKeyBytes: Uint8Array,
  cofferId: string,
  plaintext: Uint8Array | string
): EncryptedVaultBlob {
  const key = deriveVaultKey(groupKeyBytes, cofferId);
  try {
    const nonce = randomBytes(12);
    const aad = utf8ToBytes(`${PATS_PROTOCOL_VERSION}|${cofferId}`);
    const data = typeof plaintext === 'string' ? utf8ToBytes(plaintext) : plaintext;
    const ciphertext = gcm(key, nonce, aad).encrypt(data);
    return {
      version: PATS_PROTOCOL_VERSION,
      cofferId,
      algorithm: 'AES-256-GCM',
      nonceHex: bytesToHex(nonce),
      ciphertextHex: bytesToHex(ciphertext),
      aadHex: bytesToHex(aad),
    };
  } finally {
    zeroize(key);
  }
}

export function openVaultPayload(
  groupKeyBytes: Uint8Array,
  blob: EncryptedVaultBlob
): Uint8Array {
  const expectedAadHex = bytesToHex(utf8ToBytes(`${blob.version}|${blob.cofferId}`));
  if (blob.aadHex !== expectedAadHex) {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'Vault AAD mismatch against cofferId/version');
  }
  const key = deriveVaultKey(groupKeyBytes, blob.cofferId);
  try {
    return gcm(key, hexToBytes(blob.nonceHex), hexToBytes(expectedAadHex)).decrypt(
      hexToBytes(blob.ciphertextHex)
    );
  } catch {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'Vault AEAD decryption failed');
  } finally {
    zeroize(key);
  }
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function decodeBase32(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new PatsError('INVALID_CONFIG', `Invalid Base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/**
 * RFC 6238 TOTP generator for Quorum Authenticator.
 */
export function generateTotpCode(
  base32Secret: string,
  timestampMs: number = Date.now(),
  options: { digits?: number; period?: number } = {}
): { code: string; remainingSeconds: number; period: number } {
  const digits = options.digits ?? 6;
  const period = options.period ?? 30;
  const epochSec = Math.floor(timestampMs / 1000);
  const counter = BigInt(Math.floor(epochSec / period));
  const remainingSeconds = period - (epochSec % period);

  const counterBuf = new Uint8Array(8);
  new DataView(counterBuf.buffer).setBigUint64(0, counter, false);

  const secretBytes = decodeBase32(base32Secret);
  try {
    const digest = hmac(sha1, secretBytes, counterBuf);
    const offset = digest[digest.length - 1] & 0x0f;
    const binary =
      ((digest[offset] & 0x7f) << 24) |
      ((digest[offset + 1] & 0xff) << 16) |
      ((digest[offset + 2] & 0xff) << 8) |
      (digest[offset + 3] & 0xff);
    const modVal = 10 ** digits;
    const code = (binary % modVal).toString().padStart(digits, '0');
    return { code, remainingSeconds, period };
  } finally {
    zeroize(secretBytes);
  }
}

export interface ParsedOtpAuth {
  issuer: string;
  account: string;
  secret: string;
  digits: number;
  period: number;
}

export function parseOtpAuthUri(uri: string): ParsedOtpAuth {
  const match = /^otpauth:\/\/totp\/([^?]+)\?(.+)$/i.exec(uri.trim());
  if (!match) {
    throw new PatsError('INVALID_CONFIG', 'Only otpauth://totp/ URIs are supported');
  }
  const rawLabel = decodeURIComponent(match[1]);
  const params = new Map<string, string>();
  for (const part of match[2].split('&')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const k = decodeURIComponent(part.slice(0, eq)).toLowerCase();
    const v = decodeURIComponent(part.slice(eq + 1));
    params.set(k, v);
  }
  const secret = params.get('secret');
  if (!secret) {
    throw new PatsError('INVALID_CONFIG', 'Missing secret parameter in otpauth URI');
  }
  const [labelIssuer, labelAccount] = rawLabel.includes(':')
    ? rawLabel.split(':', 2)
    : ['', rawLabel];
  return {
    issuer: params.get('issuer') || labelIssuer || 'Unknown',
    account: (labelAccount || rawLabel).trim(),
    secret: secret.toUpperCase(),
    digits: Number(params.get('digits') ?? 6),
    period: Number(params.get('period') ?? 30),
  };
}
