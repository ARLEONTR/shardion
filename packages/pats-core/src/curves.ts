import { p256 } from '@noble/curves/p256';
import { sha256 } from '@noble/hashes/sha256';
import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { hkdf } from '@noble/hashes/hkdf';
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes, randomBytes } from '@noble/hashes/utils';
import { PatsError } from './types.js';

export const CURVE_ORDER: bigint = p256.CURVE.n;
export const Point = p256.ProjectivePoint;
export type CurvePoint = InstanceType<typeof p256.ProjectivePoint>;
export const G: CurvePoint = Point.BASE;

export { bytesToHex, hexToBytes, concatBytes, utf8ToBytes, randomBytes };

/**
 * Pure-JS UTF-8 decoder (works identically on Hermes, iOS, Android, Browser, and Node
 * without requiring global TextDecoder).
 */
export function bytesToUtf8(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b1 = bytes[i++];
    if (b1 < 0x80) {
      out += String.fromCharCode(b1);
    } else if (b1 < 0xe0) {
      const b2 = bytes[i++] & 0x3f;
      out += String.fromCharCode(((b1 & 0x1f) << 6) | b2);
    } else if (b1 < 0xf0) {
      const b2 = bytes[i++] & 0x3f;
      const b3 = bytes[i++] & 0x3f;
      out += String.fromCharCode(((b1 & 0x0f) << 12) | (b2 << 6) | b3);
    } else {
      const b2 = bytes[i++] & 0x3f;
      const b3 = bytes[i++] & 0x3f;
      const b4 = bytes[i++] & 0x3f;
      const cp = (((b1 & 0x07) << 18) | (b2 << 12) | (b3 << 6) | b4) - 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    }
  }
  return out;
}

export function sha256Hex(data: Uint8Array | string): string {
  const bytes = typeof data === 'string' ? utf8ToBytes(data) : data;
  return bytesToHex(sha256(bytes));
}

export function zeroize(buf: Uint8Array | undefined | null): void {
  if (buf) {
    buf.fill(0);
  }
}

export function mod(a: bigint, n: bigint = CURVE_ORDER): bigint {
  const res = a % n;
  return res >= 0n ? res : res + n;
}

export function modAdd(a: bigint, b: bigint): bigint {
  return mod(a + b);
}

export function modSub(a: bigint, b: bigint): bigint {
  return mod(a - b);
}

export function modMul(a: bigint, b: bigint): bigint {
  return mod(a * b);
}

export function modInv(a: bigint, n: bigint = CURVE_ORDER): bigint {
  let t = 0n;
  let newT = 1n;
  let r = n;
  let newR = mod(a, n);
  if (newR === 0n) {
    throw new PatsError('INVALID_CONFIG', 'Cannot invert zero modulo curve order');
  }
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) {
    throw new PatsError('INVALID_CONFIG', 'Scalar is not invertible');
  }
  return t < 0n ? t + n : t;
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (const b of bytes) {
    result = (result << 8n) | BigInt(b);
  }
  return result;
}

export function scalarToBytes(scalar: bigint): Uint8Array {
  const v = mod(scalar);
  const hex = v.toString(16).padStart(64, '0');
  return hexToBytes(hex);
}

export function scalarToHex(scalar: bigint): string {
  return mod(scalar).toString(16).padStart(64, '0');
}

export function hexToScalar(hex: string): bigint {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]{1,64}$/.test(clean)) {
    throw new PatsError('INVALID_POINT', 'Invalid scalar hex encoding');
  }
  const v = BigInt('0x' + clean);
  if (v >= CURVE_ORDER) {
    throw new PatsError('INVALID_POINT', 'Scalar out of range');
  }
  return v;
}

export function randomScalar(): bigint {
  while (true) {
    const bytes = randomBytes(48); // 384 bits -> negligible bias mod 256-bit q
    const candidate = mod(bytesToBigInt(bytes), CURVE_ORDER - 1n) + 1n;
    zeroize(bytes);
    if (candidate > 0n && candidate < CURVE_ORDER) {
      return candidate;
    }
  }
}

export function pointToHex(pt: CurvePoint): string {
  if (pt.equals(Point.ZERO)) {
    throw new PatsError('INVALID_POINT', 'Point at infinity cannot be serialized');
  }
  return bytesToHex(pt.toRawBytes(true));
}

export function hexToPoint(hex: string): CurvePoint {
  try {
    const pt = Point.fromHex(hex);
    pt.assertValidity();
    if (pt.equals(Point.ZERO)) {
      throw new Error('Point at infinity');
    }
    return pt;
  } catch {
    throw new PatsError('INVALID_POINT', `Invalid P-256 curve point: ${hex.slice(0, 16)}...`);
  }
}

export function hashToScalar(...parts: (Uint8Array | string)[]): bigint {
  const encoded = parts.map((p) => {
    const b = typeof p === 'string' ? utf8ToBytes(p) : p;
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, b.length, false);
    return concatBytes(len, b);
  });
  const h1 = sha256(concatBytes(...encoded));
  const h2 = sha256(concatBytes(utf8ToBytes('pats-h2s-ext'), h1));
  const wide = bytesToBigInt(concatBytes(h1, h2));
  const reduced = mod(wide, CURVE_ORDER);
  return reduced === 0n ? 1n : reduced;
}

/**
 * Deterministic try-and-increment hash-to-curve on P-256 with unknown discrete log.
 */
export function hashToPoint(domain: string, data: Uint8Array | string): CurvePoint {
  const dataBytes = typeof data === 'string' ? utf8ToBytes(data) : data;
  const domainBytes = utf8ToBytes(domain);
  for (let counter = 0; counter < 256; counter++) {
    const ctr = new Uint8Array([counter]);
    const digest = sha256(concatBytes(domainBytes, ctr, dataBytes));
    const compressed = new Uint8Array(33);
    compressed[0] = 0x02;
    compressed.set(digest, 1);
    try {
      const pt = Point.fromHex(compressed);
      pt.assertValidity();
      if (!pt.equals(Point.ZERO)) {
        return pt;
      }
    } catch {
      // Not a valid x-coordinate; try next counter
    }
  }
  throw new PatsError('INVALID_POINT', 'Failed to hash to P-256 point');
}

/**
 * Derive non-zero ceremony password scalar s_pw in F_q* using PBKDF2-SHA256 + HKDF.
 */
export function derivePasswordScalar(
  passphrase: string,
  ceremonyId: string,
  sortedParticipants: string[],
  threshold: number,
  iterations = 100_000
): bigint {
  if (!passphrase || passphrase.length < 4) {
    throw new PatsError('INVALID_CONFIG', 'Ceremony passphrase must be at least 4 characters');
  }
  const salt = sha256(
    utf8ToBytes(
      `cofferguard-pats-pw-v1|${ceremonyId}|${threshold}|${sortedParticipants.join(',')}`
    )
  );
  const dk = pbkdf2(sha256, utf8ToBytes(passphrase.normalize('NFKC')), salt, {
    c: iterations,
    dkLen: 32,
  });
  const okm = hkdf(sha256, dk, salt, utf8ToBytes('pats-pw-scalar-v1'), 48);
  zeroize(dk);
  const scalar = mod(bytesToBigInt(okm), CURVE_ORDER - 1n) + 1n;
  zeroize(okm);
  return scalar;
}

export function evalPolynomial(coeffs: bigint[], x: bigint): bigint {
  let result = 0n;
  let power = 1n;
  for (const c of coeffs) {
    result = modAdd(result, modMul(c, power));
    power = modMul(power, x);
  }
  return result;
}

/**
 * Lagrange coefficient lambda_i(0) for evaluating polynomial at x = 0.
 */
export function lagrangeCoefficient(index: number, allIndices: number[]): bigint {
  const xi = BigInt(index);
  let num = 1n;
  let den = 1n;
  for (const j of allIndices) {
    if (j === index) continue;
    const xj = BigInt(j);
    num = modMul(num, modSub(0n, xj));
    den = modMul(den, modSub(xi, xj));
  }
  return modMul(num, modInv(den));
}
