import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import {
  G,
  CurvePoint,
  Point,
  randomScalar,
  modAdd,
  modMul,
  pointToHex,
  hexToPoint,
  scalarToHex,
  hexToScalar,
  hashToScalar,
} from './curves.js';
import type { SchnorrProof, DleqProof, ProtocolEnvelope } from './types.js';

/**
 * Fiat-Shamir Schnorr ZKP proving knowledge of x such that Y = x * B.
 */
export function proveDiscreteLog(
  secret: bigint,
  basePoint: CurvePoint = G,
  context: string = ''
): SchnorrProof {
  const publicPoint = basePoint.multiply(secret);
  const k = randomScalar();
  const R = basePoint.multiply(k);
  const c = hashToScalar(
    'pats-zkp-dlog-v1',
    pointToHex(basePoint),
    pointToHex(publicPoint),
    pointToHex(R),
    context
  );
  const s = modAdd(k, modMul(c, secret));
  return {
    rHex: pointToHex(R),
    sHex: scalarToHex(s),
  };
}

export function verifyDiscreteLog(
  publicPoint: CurvePoint,
  proof: SchnorrProof,
  basePoint: CurvePoint = G,
  context: string = ''
): boolean {
  try {
    const R = hexToPoint(proof.rHex);
    const s = hexToScalar(proof.sHex);
    if (s === 0n) return false;
    const c = hashToScalar(
      'pats-zkp-dlog-v1',
      pointToHex(basePoint),
      pointToHex(publicPoint),
      pointToHex(R),
      context
    );
    const lhs = basePoint.multiply(s);
    const rhs = R.add(publicPoint.multiply(c));
    return lhs.equals(rhs);
  } catch {
    return false;
  }
}

/**
 * Chaum-Pedersen DLEQ ZKP proving log_G(Y) == log_U(P) without revealing x.
 */
export function proveDleq(
  secret: bigint,
  Y: CurvePoint,
  U: CurvePoint,
  P: CurvePoint,
  context: string
): DleqProof {
  const k = randomScalar();
  const R1 = G.multiply(k);
  const R2 = U.multiply(k);
  const c = hashToScalar(
    'pats-zkp-dleq-v1',
    pointToHex(G),
    pointToHex(Y),
    pointToHex(U),
    pointToHex(P),
    pointToHex(R1),
    pointToHex(R2),
    context
  );
  const s = modAdd(k, modMul(c, secret));
  return {
    r1Hex: pointToHex(R1),
    r2Hex: pointToHex(R2),
    sHex: scalarToHex(s),
  };
}

export function verifyDleq(
  Y: CurvePoint,
  U: CurvePoint,
  P: CurvePoint,
  proof: DleqProof,
  context: string
): boolean {
  try {
    const R1 = hexToPoint(proof.r1Hex);
    const R2 = hexToPoint(proof.r2Hex);
    const s = hexToScalar(proof.sHex);
    if (s === 0n || P.equals(Point.ZERO) || Y.equals(Point.ZERO)) return false;
    const c = hashToScalar(
      'pats-zkp-dleq-v1',
      pointToHex(G),
      pointToHex(Y),
      pointToHex(U),
      pointToHex(P),
      pointToHex(R1),
      pointToHex(R2),
      context
    );
    const lhs1 = G.multiply(s);
    const rhs1 = R1.add(Y.multiply(c));
    const lhs2 = U.multiply(s);
    const rhs2 = R2.add(P.multiply(c));
    return lhs1.equals(rhs1) && lhs2.equals(rhs2);
  } catch {
    return false;
  }
}

/**
 * Deterministic canonical JSON serialization for transcript hashing.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',') + '}';
}

export function computeTranscriptHash(
  prevHash: string,
  envelopes: ProtocolEnvelope[]
): string {
  const sorted = [...envelopes].sort((a, b) => {
    if (a.round !== b.round) return a.round - b.round;
    if (a.senderId !== b.senderId) return a.senderId.localeCompare(b.senderId);
    return (a.recipientId ?? '').localeCompare(b.recipientId ?? '');
  });
  const material = prevHash + '|' + sorted.map((e) => canonicalJson(e)).join('|');
  return bytesToHex(sha256(utf8ToBytes(material)));
}
