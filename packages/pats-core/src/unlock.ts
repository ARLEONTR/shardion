import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import {
  G,
  Point,
  hexToPoint,
  hexToScalar,
  pointToHex,
  hashToPoint,
  lagrangeCoefficient,
  modAdd,
  modMul,
  scalarToBytes,
} from './curves.js';
import { canonicalJson, proveDleq, verifyDleq } from './zkp.js';
import {
  PatsError,
  type ActionIntent,
  type PartialAuthorization,
  type SealedShare,
  type ThresholdAuthorizationProof,
} from './types.js';

export function computeActionHash(intent: ActionIntent): string {
  return bytesToHex(sha256(utf8ToBytes(canonicalJson(intent))));
}

function actionChallengePoint(cofferId: string, actionHash: string) {
  return hashToPoint('cofferguard-pats-action-v1', `${cofferId}|${actionHash}`);
}

/**
 * Produces a participant's Chaum-Pedersen DLEQ-verified partial authorization
 * bound to a specific ActionIntent.
 *
 * - For verifier-bound auth (AI agents, OIDC step-up, BLE locks): includeShare = false (never exposes share)
 * - For Mode A vault decryption reconstruction: includeShare = true (send over E2EE channel to requester)
 */
export function createPartialAuthorization(
  sealedShare: SealedShare,
  intent: ActionIntent,
  options: { includeShare?: boolean; now?: number } = {}
): PartialAuthorization {
  const now = options.now ?? Date.now();
  if (intent.cofferId !== sealedShare.cofferId) {
    throw new PatsError('INVALID_CONFIG', 'ActionIntent cofferId does not match SealedShare');
  }
  if (now > intent.expiresAt) {
    throw new PatsError('ACTION_EXPIRED', 'ActionIntent has expired');
  }

  const actionHash = computeActionHash(intent);
  const share = hexToScalar(sealedShare.shareHex);
  const Y = hexToPoint(sealedShare.publicShares[sealedShare.participantId].publicShareHex);
  const U = actionChallengePoint(intent.cofferId, actionHash);
  const P = U.multiply(share);

  const context = `${intent.cofferId}|${intent.actionId}|${actionHash}|${sealedShare.participantId}`;
  const dleqProof = proveDleq(share, Y, U, P, context);

  return {
    actionId: intent.actionId,
    cofferId: intent.cofferId,
    participantId: sealedShare.participantId,
    index: sealedShare.index,
    partialPointHex: pointToHex(P),
    dleqProof,
    ...(options.includeShare ? { shareHex: sealedShare.shareHex } : {}),
  };
}

/**
 * Verifies >= t partial authorizations using Chaum-Pedersen DLEQ proofs and combines
 * them via Lagrange interpolation into a unique, non-reconstructive action token sigma = s * U.
 *
 * The verifier NEVER learns any secret share or the master group key s.
 */
export function combineAndVerifyAuthorization(
  publicShares: SealedShare['publicShares'],
  threshold: number,
  intent: ActionIntent,
  partials: PartialAuthorization[],
  now: number = Date.now()
): ThresholdAuthorizationProof {
  if (now > intent.expiresAt) {
    throw new PatsError('ACTION_EXPIRED', 'ActionIntent has expired');
  }

  const actionHash = computeActionHash(intent);
  const U = actionChallengePoint(intent.cofferId, actionHash);

  const uniquePartials = new Map<string, PartialAuthorization>();
  for (const p of partials) {
    if (p.actionId !== intent.actionId || p.cofferId !== intent.cofferId) {
      throw new PatsError('TRANSCRIPT_MISMATCH', 'Partial authorization does not match ActionIntent');
    }
    const pubInfo = publicShares[p.participantId];
    if (!pubInfo || pubInfo.index !== p.index) {
      throw new PatsError('UNKNOWN_PARTICIPANT', `Unknown participant ${p.participantId}`);
    }
    const Y = hexToPoint(pubInfo.publicShareHex);
    const P = hexToPoint(p.partialPointHex);
    const context = `${intent.cofferId}|${intent.actionId}|${actionHash}|${p.participantId}`;
    if (!verifyDleq(Y, U, P, p.dleqProof, context)) {
      throw new PatsError('ZKP_VERIFICATION_FAILED', `DLEQ proof failed for ${p.participantId}`);
    }
    uniquePartials.set(p.participantId, p);
  }

  if (uniquePartials.size < threshold) {
    throw new PatsError(
      'INSUFFICIENT_QUORUM',
      `Need at least ${threshold} valid approvals, received ${uniquePartials.size}`
    );
  }

  // Select exactly t verified partials sorted by index for deterministic combination
  const selected = Array.from(uniquePartials.values())
    .sort((a, b) => a.index - b.index)
    .slice(0, threshold);
  const indices = selected.map((p) => p.index);

  let combined = Point.ZERO;
  for (const p of selected) {
    const lambda = lagrangeCoefficient(p.index, indices);
    const term = hexToPoint(p.partialPointHex).multiply(lambda);
    combined = combined.equals(Point.ZERO) ? term : combined.add(term);
  }

  return {
    actionId: intent.actionId,
    cofferId: intent.cofferId,
    actionHash,
    combinedTokenHex: pointToHex(combined),
    approvers: selected.map((p) => p.participantId),
    partials: selected,
    verifiedAt: now,
  };
}

/**
 * Mode A: Reconstructs the 32-byte group key scalar s = sum(lambda_i * s_i) mod q
 * for decrypting an AEAD-sealed Coffer / TOTP seed, verifying s * G == Y_group.
 *
 * Caller MUST call zeroize() on the returned Uint8Array immediately after use.
 */
export function reconstructGroupKey(
  groupPublicKeyHex: string,
  publicShares: SealedShare['publicShares'],
  threshold: number,
  intent: ActionIntent,
  partials: PartialAuthorization[],
  now: number = Date.now()
): Uint8Array {
  // First verify all DLEQ proofs and quorum size
  const proof = combineAndVerifyAuthorization(publicShares, threshold, intent, partials, now);
  const selected = proof.partials;
  const indices = selected.map((p) => p.index);

  let secret = 0n;
  for (const p of selected) {
    if (!p.shareHex) {
      throw new PatsError(
        'SHARE_VERIFICATION_FAILED',
        `Participant ${p.participantId} did not include shareHex for reconstruction`
      );
    }
    const si = hexToScalar(p.shareHex);
    const expectedY = hexToPoint(publicShares[p.participantId].publicShareHex);
    if (!G.multiply(si).equals(expectedY)) {
      throw new PatsError(
        'SHARE_VERIFICATION_FAILED',
        `Share scalar does not match public share key for ${p.participantId}`
      );
    }
    const lambda = lagrangeCoefficient(p.index, indices);
    secret = modAdd(secret, modMul(lambda, si));
  }

  const expectedGroupPub = hexToPoint(groupPublicKeyHex);
  if (!G.multiply(secret).equals(expectedGroupPub)) {
    throw new PatsError(
      'SHARE_VERIFICATION_FAILED',
      'Reconstructed group key failed public key verification'
    );
  }

  return scalarToBytes(secret);
}
