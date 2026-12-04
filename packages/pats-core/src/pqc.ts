import { gcm } from '@noble/ciphers/aes';
import { hkdf } from '@noble/hashes/hkdf';
import { sha384 } from '@noble/hashes/sha512';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './curves.js';
import { canonicalJson } from './zkp.js';
import { computeActionHash } from './unlock.js';
import { PatsError, type ActionIntent, type ParticipantId } from './types.js';
import type { ComplianceAuditReport } from './audit.js';

export type CryptoSuiteId = 'pats-p256-v1' | 'hybrid-p256-mldsa65-v2' | 'pq-mldsa65-v2';

export function sha384Hex(data: Uint8Array | string): string {
  const bytes = typeof data === 'string' ? utf8ToBytes(data) : data;
  return bytesToHex(sha384(bytes));
}

// ============================================================================
// PHASE PQ-1: NIST FIPS 203 (ML-KEM-1024) Hybrid Key Encapsulation
// ============================================================================

export interface MlKem1024KeyPair {
  algorithm: 'ML-KEM-1024';
  publicKeyHex: string;
  secretKeyHex: string;
}

export function generateMlKem1024KeyPair(): MlKem1024KeyPair {
  const { publicKey, secretKey } = ml_kem1024.keygen();
  return {
    algorithm: 'ML-KEM-1024',
    publicKeyHex: bytesToHex(publicKey),
    secretKeyHex: bytesToHex(secretKey),
  };
}

export function mlKem1024Encapsulate(recipientPublicKeyHex: string): {
  cipherTextHex: string;
  sharedSecret: Uint8Array;
} {
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(hexToBytes(recipientPublicKeyHex));
  return { cipherTextHex: bytesToHex(cipherText), sharedSecret };
}

export function mlKem1024Decapsulate(
  cipherTextHex: string,
  recipientSecretKeyHex: string
): Uint8Array {
  return ml_kem1024.decapsulate(hexToBytes(cipherTextHex), hexToBytes(recipientSecretKeyHex));
}

/**
 * Combines classical J-PAKE shared secret with dual-direction ML-KEM-1024 shared secrets
 * via HKDF-SHA-384 (CNSA 2.0 compliant). Defeats Harvest-Now-Decrypt-Later even if P-256 falls.
 */
export function deriveHybridPairwiseKey(params: {
  classicalSharedBytes: Uint8Array;
  mlKemSharedSecrets: Uint8Array[];
  ceremonyId: string;
  pairTag: string;
}): Uint8Array {
  const ikm = concatBytes(params.classicalSharedBytes, ...params.mlKemSharedSecrets);
  try {
    return hkdf(
      sha384,
      ikm,
      utf8ToBytes(params.ceremonyId),
      utf8ToBytes(`shardion-hybrid-mlkem1024-v2|${params.pairTag}`),
      32
    );
  } finally {
    zeroize(ikm);
  }
}

// ============================================================================
// PHASE PQ-1B: Information-Theoretic Shamir Secret Sharing over GF(2^8)
// Unconditionally quantum-safe (zero elliptic-curve & zero lattice assumptions)
// ============================================================================

function gfMul(a: number, b: number): number {
  let p = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if ((y & 1) !== 0) p ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi !== 0) x ^= 0x1b; // AES Rijndael polynomial x^8 + x^4 + x^3 + x + 1
    y >>= 1;
  }
  return p;
}

function gfPow(base: number, exp: number): number {
  let res = 1;
  let b = base & 0xff;
  let e = exp;
  while (e > 0) {
    if ((e & 1) !== 0) res = gfMul(res, b);
    b = gfMul(b, b);
    e >>= 1;
  }
  return res;
}

function gfInv(a: number): number {
  if ((a & 0xff) === 0) throw new PatsError('INVALID_CONFIG', 'GF(256) division by zero');
  return gfPow(a, 254); // Fermat's Little Theorem in GF(2^8)
}

export interface Gf256Share {
  index: number;
  threshold: number;
  dataHex: string;
  commitmentSha384: string;
}

export interface Gf256SplitBundle {
  threshold: number;
  totalShares: number;
  secretCommitmentSha384: string;
  shares: Gf256Share[];
}

export function splitSecretGf256(
  secret: Uint8Array,
  threshold: number,
  totalShares: number
): Gf256SplitBundle {
  if (threshold < 2 || totalShares < threshold || totalShares > 255) {
    throw new PatsError('INVALID_CONFIG', 'GF(256) Shamir requires 2 <= threshold <= totalShares <= 255');
  }
  if (secret.length === 0) {
    throw new PatsError('INVALID_CONFIG', 'Cannot split empty secret');
  }

  const outBuffers = Array.from({ length: totalShares }, () => new Uint8Array(secret.length));
  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    const coeffs = new Uint8Array(threshold);
    coeffs[0] = secret[byteIdx];
    const rand = randomBytes(threshold - 1);
    coeffs.set(rand, 1);

    for (let s = 0; s < totalShares; s++) {
      const x = s + 1;
      let y = 0;
      for (let d = threshold - 1; d >= 0; d--) {
        y = gfMul(y, x) ^ coeffs[d];
      }
      outBuffers[s][byteIdx] = y;
    }
    zeroize(coeffs);
  }

  const shares: Gf256Share[] = outBuffers.map((buf, idx) => {
    const dataHex = bytesToHex(buf);
    zeroize(buf);
    return {
      index: idx + 1,
      threshold,
      dataHex,
      commitmentSha384: sha384Hex(`shardion-gf256-share-v1|${idx + 1}|${dataHex}`),
    };
  });

  return {
    threshold,
    totalShares,
    secretCommitmentSha384: sha384Hex(concatBytes(utf8ToBytes('shardion-gf256-secret-v1|'), secret)),
    shares,
  };
}

export function combineSharesGf256(
  shares: Gf256Share[],
  expectedSecretCommitmentSha384?: string
): Uint8Array {
  if (shares.length < 2) {
    throw new PatsError('INSUFFICIENT_QUORUM', 'Need at least threshold shares to combine GF(256) secret');
  }
  const threshold = shares[0].threshold;
  if (shares.length < threshold) {
    throw new PatsError('INSUFFICIENT_QUORUM', `Need ${threshold} shares, got ${shares.length}`);
  }
  const seen = new Set<number>();
  const decoded: Array<{ x: number; bytes: Uint8Array }> = [];
  for (const sh of shares.slice(0, threshold)) {
    if (sh.index < 1 || sh.index > 255 || seen.has(sh.index)) {
      throw new PatsError('DUPLICATE_SENDER', `Duplicate or invalid GF(256) share index: ${sh.index}`);
    }
    const expectedCommit = sha384Hex(`shardion-gf256-share-v1|${sh.index}|${sh.dataHex}`);
    if (expectedCommit !== sh.commitmentSha384) {
      throw new PatsError('SHARE_VERIFICATION_FAILED', `Tampered GF(256) share commitment at index ${sh.index}`);
    }
    seen.add(sh.index);
    decoded.push({ x: sh.index, bytes: hexToBytes(sh.dataHex) });
  }

  const len = decoded[0].bytes.length;
  if (decoded.some((d) => d.bytes.length !== len)) {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'Mismatched GF(256) share lengths');
  }

  // Precompute Lagrange basis coefficients at x = 0 in GF(2^8)
  const lambdas = decoded.map((di, i) => {
    let num = 1;
    let den = 1;
    for (let j = 0; j < decoded.length; j++) {
      if (i === j) continue;
      num = gfMul(num, decoded[j].x);
      den = gfMul(den, decoded[j].x ^ di.x);
    }
    return gfMul(num, gfInv(den));
  });

  const secret = new Uint8Array(len);
  for (let b = 0; b < len; b++) {
    let acc = 0;
    for (let i = 0; i < decoded.length; i++) {
      acc ^= gfMul(decoded[i].bytes[b], lambdas[i]);
    }
    secret[b] = acc;
  }
  for (const d of decoded) zeroize(d.bytes);

  if (expectedSecretCommitmentSha384) {
    const actual = sha384Hex(concatBytes(utf8ToBytes('shardion-gf256-secret-v1|'), secret));
    if (actual !== expectedSecretCommitmentSha384) {
      zeroize(secret);
      throw new PatsError('SHARE_VERIFICATION_FAILED', 'Reconstructed GF(256) secret failed SHA-384 commitment check');
    }
  }
  return secret;
}

export interface QuantumSafeVaultEnvelope {
  schema: 'shardion-pq-vault-gf256-v1';
  cofferId: string;
  algorithm: 'AES-256-GCM+SHAMIR-GF256';
  nonceHex: string;
  aadHex: string;
  ciphertextHex: string;
  keyCommitmentSha384: string;
  threshold: number;
  totalShares: number;
}

export function sealQuantumSafeVault(
  plaintext: Uint8Array | string,
  cofferId: string,
  threshold: number,
  totalShares: number
): { envelope: QuantumSafeVaultEnvelope; keyShares: Gf256Share[] } {
  const dek = randomBytes(32);
  try {
    const nonce = randomBytes(12);
    const aad = utf8ToBytes(`shardion-pq-vault-gf256-v1|${cofferId}`);
    const data = typeof plaintext === 'string' ? utf8ToBytes(plaintext) : plaintext;
    const ct = gcm(dek, nonce, aad).encrypt(data);
    const split = splitSecretGf256(dek, threshold, totalShares);
    return {
      envelope: {
        schema: 'shardion-pq-vault-gf256-v1',
        cofferId,
        algorithm: 'AES-256-GCM+SHAMIR-GF256',
        nonceHex: bytesToHex(nonce),
        aadHex: bytesToHex(aad),
        ciphertextHex: bytesToHex(ct),
        keyCommitmentSha384: split.secretCommitmentSha384,
        threshold,
        totalShares,
      },
      keyShares: split.shares,
    };
  } finally {
    zeroize(dek);
  }
}

export function openQuantumSafeVault(
  envelope: QuantumSafeVaultEnvelope,
  keyShares: Gf256Share[]
): Uint8Array {
  const expectedAadHex = bytesToHex(utf8ToBytes(`shardion-pq-vault-gf256-v1|${envelope.cofferId}`));
  if (envelope.aadHex !== expectedAadHex) {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'PQ vault AAD mismatch');
  }
  const dek = combineSharesGf256(keyShares, envelope.keyCommitmentSha384);
  try {
    return gcm(dek, hexToBytes(envelope.nonceHex), hexToBytes(expectedAadHex)).decrypt(
      hexToBytes(envelope.ciphertextHex)
    );
  } catch {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'PQ vault AES-256-GCM decryption failed');
  } finally {
    zeroize(dek);
  }
}

// ============================================================================
// PHASE PQ-2: NIST FIPS 204 (ML-DSA-65) 2-of-3 Multi-Signature Quorum Engine
// ============================================================================

export interface MlDsa65CustodianKeyPair {
  participantId: ParticipantId;
  algorithm: 'ML-DSA-65';
  publicKeyHex: string;
  secretKeyHex: string;
}

export interface PqCofferDescriptor {
  version: 'shardion-pq-coffer-v1';
  suite: CryptoSuiteId;
  cofferId: string;
  threshold: number;
  totalShares: number;
  /** Map of participantId -> FIPS 204 ML-DSA-65 public key hex (1952 bytes) */
  publicKeys: Record<ParticipantId, string>;
  /** Canonical SHA-384 Merkle/descriptor root identifying the PQ coffer */
  cofferRootSha384: string;
}

export interface PqPartialSignature {
  participantId: ParticipantId;
  algorithm: 'ML-DSA-65';
  actionId: string;
  cofferId: string;
  signatureHex: string;
  signedAt: number;
}

export interface PqQuorumProof {
  version: 'shardion-pq-quorum-v1';
  suite: CryptoSuiteId;
  cofferId: string;
  cofferRootSha384: string;
  actionId: string;
  actionHash: string;
  threshold: number;
  approvers: ParticipantId[];
  signatures: PqPartialSignature[];
  combinedDigestSha384: string;
}

export function generateMlDsa65Custodian(participantId: ParticipantId): MlDsa65CustodianKeyPair {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  return {
    participantId,
    algorithm: 'ML-DSA-65',
    publicKeyHex: bytesToHex(publicKey),
    secretKeyHex: bytesToHex(secretKey),
  };
}

export function signBytesMlDsa65(message: Uint8Array | string, secretKeyHex: string): string {
  const bytes = typeof message === 'string' ? utf8ToBytes(message) : message;
  return bytesToHex(ml_dsa65.sign(bytes, hexToBytes(secretKeyHex)));
}

export function verifyBytesMlDsa65(
  message: Uint8Array | string,
  signatureHex: string,
  publicKeyHex: string
): boolean {
  try {
    const bytes = typeof message === 'string' ? utf8ToBytes(message) : message;
    return ml_dsa65.verify(hexToBytes(signatureHex), bytes, hexToBytes(publicKeyHex));
  } catch {
    return false;
  }
}

/**
 * Verifies an anti-MITM `X-Shardion-PQC-Signature` response header signed by Shardion's
 * permanent AWS KMS ML_DSA_65 hardware key (defeats forged RSA/ECDSA TLS certificates on Q-Day).
 */
export function buildPqcResponseSigningPayload(params: {
  timestampSec: number;
  method: string;
  pathname: string;
  body: string;
}): Uint8Array {
  const bodyHash = sha384Hex(params.body);
  return utf8ToBytes(
    `shardion-pqc-http-resp-v1|${params.timestampSec}|${params.method.toUpperCase()}|${params.pathname}|${bodyHash}`
  );
}

export function verifyShardionPqcResponseSignature(params: {
  timestampSec: number;
  method: string;
  pathname: string;
  body: string;
  signatureHex: string;
  pinnedMlDsa65PublicKeyHex: string;
  maxSkewSec?: number;
  nowSec?: number;
}): boolean {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const maxSkew = params.maxSkewSec ?? 300;
  if (!Number.isFinite(params.timestampSec) || Math.abs(nowSec - params.timestampSec) > maxSkew) {
    return false;
  }
  const payload = buildPqcResponseSigningPayload(params);
  return verifyBytesMlDsa65(payload, params.signatureHex, params.pinnedMlDsa65PublicKeyHex);
}

export function createPqCofferDescriptor(params: {
  cofferId: string;
  threshold: number;
  publicKeys: Record<ParticipantId, string>;
  suite?: CryptoSuiteId;
}): PqCofferDescriptor {
  const ids = Object.keys(params.publicKeys).sort();
  if (params.threshold < 2 || ids.length < params.threshold) {
    throw new PatsError('INVALID_CONFIG', 'PQ coffer requires 2 <= threshold <= total participants');
  }
  const canonicalPubs: Record<string, string> = {};
  for (const id of ids) canonicalPubs[id] = params.publicKeys[id];
  const suite: CryptoSuiteId = params.suite ?? 'hybrid-p256-mldsa65-v2';
  const cofferRootSha384 = sha384Hex(
    canonicalJson({
      version: 'shardion-pq-coffer-v1',
      suite,
      cofferId: params.cofferId,
      threshold: params.threshold,
      publicKeys: canonicalPubs,
    })
  );
  return {
    version: 'shardion-pq-coffer-v1',
    suite,
    cofferId: params.cofferId,
    threshold: params.threshold,
    totalShares: ids.length,
    publicKeys: canonicalPubs,
    cofferRootSha384,
  };
}

function pqIntentSigningMessage(
  descriptor: PqCofferDescriptor,
  intent: ActionIntent,
  participantId: ParticipantId
): Uint8Array {
  const actionHash = computeActionHash(intent);
  return sha384(
    utf8ToBytes(
      `shardion-pq-mldsa65-intent-v1|${descriptor.cofferRootSha384}|${intent.cofferId}|${intent.actionId}|${actionHash}|${intent.expiresAt}|${participantId}`
    )
  );
}

export function signActionIntentMlDsa65(
  custodian: MlDsa65CustodianKeyPair,
  descriptor: PqCofferDescriptor,
  intent: ActionIntent,
  now = Date.now()
): PqPartialSignature {
  if (intent.cofferId !== descriptor.cofferId) {
    throw new PatsError('INVALID_CONFIG', 'ActionIntent cofferId does not match PQ descriptor');
  }
  if (now > intent.expiresAt) {
    throw new PatsError('ACTION_EXPIRED', 'ActionIntent has expired');
  }
  const msg = pqIntentSigningMessage(descriptor, intent, custodian.participantId);
  const sig = ml_dsa65.sign(msg, hexToBytes(custodian.secretKeyHex));
  return {
    participantId: custodian.participantId,
    algorithm: 'ML-DSA-65',
    actionId: intent.actionId,
    cofferId: intent.cofferId,
    signatureHex: bytesToHex(sig),
    signedAt: now,
  };
}

export function verifyPqQuorumAuthorization(
  descriptor: PqCofferDescriptor,
  intent: ActionIntent,
  signatures: PqPartialSignature[],
  now = Date.now()
): PqQuorumProof {
  if (now > intent.expiresAt) {
    throw new PatsError('ACTION_EXPIRED', 'ActionIntent has expired');
  }
  if (intent.cofferId !== descriptor.cofferId) {
    throw new PatsError('INVALID_CONFIG', 'ActionIntent cofferId mismatch');
  }

  const seen = new Set<string>();
  const validSigs: PqPartialSignature[] = [];

  for (const s of signatures) {
    if (seen.has(s.participantId)) {
      throw new PatsError('DUPLICATE_SENDER', `Duplicate PQ signature from ${s.participantId}`);
    }
    const pubHex = descriptor.publicKeys[s.participantId];
    if (!pubHex) {
      throw new PatsError('UNKNOWN_PARTICIPANT', `Unknown PQ custodian: ${s.participantId}`);
    }
    if (s.actionId !== intent.actionId || s.cofferId !== intent.cofferId) {
      throw new PatsError('ZKP_VERIFICATION_FAILED', 'PQ signature metadata mismatch');
    }
    const msg = pqIntentSigningMessage(descriptor, intent, s.participantId);
    const ok = ml_dsa65.verify(hexToBytes(s.signatureHex), msg, hexToBytes(pubHex));
    if (!ok) {
      throw new PatsError('ZKP_VERIFICATION_FAILED', `FIPS 204 ML-DSA-65 verification failed for ${s.participantId}`);
    }
    seen.add(s.participantId);
    validSigs.push(s);
  }

  if (validSigs.length < descriptor.threshold) {
    throw new PatsError(
      'INSUFFICIENT_QUORUM',
      `Need ${descriptor.threshold} valid ML-DSA-65 signatures, got ${validSigs.length}`
    );
  }

  const actionHash = computeActionHash(intent);
  const approvers = validSigs.map((s) => s.participantId).sort();
  const combinedDigestSha384 = sha384Hex(
    canonicalJson({
      cofferRootSha384: descriptor.cofferRootSha384,
      actionHash,
      approvers,
      signatures: validSigs.map((s) => s.signatureHex).sort(),
    })
  );

  return {
    version: 'shardion-pq-quorum-v1',
    suite: descriptor.suite,
    cofferId: descriptor.cofferId,
    cofferRootSha384: descriptor.cofferRootSha384,
    actionId: intent.actionId,
    actionHash,
    threshold: descriptor.threshold,
    approvers,
    signatures: validSigs,
    combinedDigestSha384,
  };
}

// ============================================================================
// PHASE PQ-2B: Dual-Assumption Compliance Sealer (FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA)
// Defense-in-depth: Lattice + Pure Hash-Based (zero lattice & zero ECC assumptions!)
// ============================================================================

export interface SlhDsa128fKeyPair {
  algorithm: 'SLH-DSA-SHA2-128f';
  publicKeyHex: string;
  secretKeyHex: string;
}

export function generateSlhDsa128fKeyPair(): SlhDsa128fKeyPair {
  const { publicKey, secretKey } = slh_dsa_sha2_128f.keygen();
  return {
    algorithm: 'SLH-DSA-SHA2-128f',
    publicKeyHex: bytesToHex(publicKey),
    secretKeyHex: bytesToHex(secretKey),
  };
}

export function signBytesSlhDsa128f(message: Uint8Array | string, secretKeyHex: string): string {
  const bytes = typeof message === 'string' ? utf8ToBytes(message) : message;
  return bytesToHex(slh_dsa_sha2_128f.sign(bytes, hexToBytes(secretKeyHex)));
}

export function computeComplianceReportSha384Bytes(report: ComplianceAuditReport): Uint8Array {
  const { pqcSeal: _ignored, ...coreReport } = report as ComplianceAuditReport & {
    pqcSeal?: PqcComplianceSeal;
  };
  return sha384(utf8ToBytes(canonicalJson(coreReport)));
}

export interface PqcComplianceSeal {
  version: 'shardion-pqc-seal-v1';
  sealedAt: number;
  reportSha384: string;
  mlDsa65: {
    standard: 'NIST-FIPS-204';
    publicKeyHex: string;
    signatureHex: string;
  };
  slhDsaSha2128f: {
    standard: 'NIST-FIPS-205';
    publicKeyHex: string;
    signatureHex: string;
  };
}

export function sealComplianceAuditWithPqc(
  report: ComplianceAuditReport,
  keys: {
    mlDsa65: { publicKeyHex: string; secretKeyHex: string };
    slhDsa128f: { publicKeyHex: string; secretKeyHex: string };
  },
  now = Date.now()
): PqcComplianceSeal {
  // Strip any pre-existing pqcSeal before computing canonical SHA-384 digest
  const { pqcSeal: _ignored, ...coreReport } = report as ComplianceAuditReport & {
    pqcSeal?: PqcComplianceSeal;
  };
  const digestBytes = sha384(utf8ToBytes(canonicalJson(coreReport)));
  const reportSha384 = bytesToHex(digestBytes);
  const mlSig = ml_dsa65.sign(digestBytes, hexToBytes(keys.mlDsa65.secretKeyHex));
  const slhSig = slh_dsa_sha2_128f.sign(digestBytes, hexToBytes(keys.slhDsa128f.secretKeyHex));

  return {
    version: 'shardion-pqc-seal-v1',
    sealedAt: now,
    reportSha384,
    mlDsa65: {
      standard: 'NIST-FIPS-204',
      publicKeyHex: keys.mlDsa65.publicKeyHex,
      signatureHex: bytesToHex(mlSig),
    },
    slhDsaSha2128f: {
      standard: 'NIST-FIPS-205',
      publicKeyHex: keys.slhDsa128f.publicKeyHex,
      signatureHex: bytesToHex(slhSig),
    },
  };
}

export function verifyPqcComplianceSeal(
  report: ComplianceAuditReport,
  seal: PqcComplianceSeal
): {
  valid: boolean;
  mlDsa65Valid: boolean;
  slhDsaValid: boolean;
  sha384Valid: boolean;
  errors: string[];
} {
  const errors: string[] = [];
  const { pqcSeal: _ignored, ...coreReport } = report as ComplianceAuditReport & {
    pqcSeal?: PqcComplianceSeal;
  };
  const digestBytes = sha384(utf8ToBytes(canonicalJson(coreReport)));
  const sha384Valid = bytesToHex(digestBytes) === seal.reportSha384;
  if (!sha384Valid) errors.push('PQC SHA-384 report digest mismatch');

  let mlDsa65Valid = false;
  try {
    mlDsa65Valid = ml_dsa65.verify(
      hexToBytes(seal.mlDsa65.signatureHex),
      digestBytes,
      hexToBytes(seal.mlDsa65.publicKeyHex)
    );
  } catch {
    mlDsa65Valid = false;
  }
  if (!mlDsa65Valid) errors.push('NIST FIPS 204 ML-DSA-65 compliance seal invalid');

  let slhDsaValid = false;
  try {
    slhDsaValid = slh_dsa_sha2_128f.verify(
      hexToBytes(seal.slhDsaSha2128f.signatureHex),
      digestBytes,
      hexToBytes(seal.slhDsaSha2128f.publicKeyHex)
    );
  } catch {
    slhDsaValid = false;
  }
  if (!slhDsaValid) errors.push('NIST FIPS 205 SLH-DSA hash-based compliance seal invalid');

  return {
    valid: sha384Valid && mlDsa65Valid && slhDsaValid,
    mlDsa65Valid,
    slhDsaValid,
    sha384Valid,
    errors,
  };
}
