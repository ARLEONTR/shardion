import {
  G,
  evalPolynomial,
  hexToPoint,
  hexToScalar,
  modAdd,
  pointToHex,
  randomScalar,
  scalarToHex,
} from './curves.js';
import { evaluateCommitmentPoint } from './ceremony.js';
import { PatsError, type ParticipantId, type SealedShare } from './types.js';

export interface RefreshDeltaPackage {
  senderId: ParticipantId;
  /** Commitments to zero-constant-term polynomial g_i(x) where g_i(0) = 0 -> C_0 omitted */
  nonZeroCommitmentsHex: string[];
  /** Evaluations delta_{i -> j} = g_i(j) */
  deltasHex: Record<ParticipantId, string>;
}

/**
 * Generates a proactive share-refresh contribution polynomial g_i(x) with g_i(0) = 0.
 * Adding sum_i g_i(j) to each participant's share s_j refreshes all shares and invalidates
 * stolen old shares while keeping the master group secret s and Y_group completely unchanged!
 */
export function createShareRefreshPackage(
  sealedShare: SealedShare,
  targetParticipants?: Record<ParticipantId, { index: number }>
): RefreshDeltaPackage {
  const participants = targetParticipants ?? sealedShare.publicShares;
  // Degree (t-1) polynomial with constant term 0: g(x) = c_1*x + ... + c_{t-1}*x^{t-1}
  const coeffs: bigint[] = [0n];
  for (let k = 1; k < sealedShare.threshold; k++) {
    coeffs.push(randomScalar());
  }

  const nonZeroCommitmentsHex = coeffs.slice(1).map((c) => pointToHex(G.multiply(c)));
  const deltasHex: Record<ParticipantId, string> = {};
  for (const [pId, info] of Object.entries(participants)) {
    deltasHex[pId] = scalarToHex(evalPolynomial(coeffs, BigInt(info.index)));
  }

  return {
    senderId: sealedShare.participantId,
    nonZeroCommitmentsHex,
    deltasHex,
  };
}

/**
 * Verifies incoming zero-constant-term refresh deltas and produces a fresh SealedShare
 * with identical groupPublicKeyHex (so existing encrypted coffers remain decryptable).
 */
export function applyShareRefresh(
  currentShare: SealedShare,
  packages: RefreshDeltaPackage[]
): SealedShare {
  const uniqueBySender = new Map<ParticipantId, RefreshDeltaPackage>();
  for (const pkg of packages) {
    if (!currentShare.publicShares[pkg.senderId]) {
      throw new PatsError('UNKNOWN_PARTICIPANT', `Unknown refresh sender: ${pkg.senderId}`);
    }
    if (uniqueBySender.has(pkg.senderId)) {
      throw new PatsError('DUPLICATE_SENDER', `Duplicate refresh package from ${pkg.senderId}`);
    }
    uniqueBySender.set(pkg.senderId, pkg);
  }

  if (uniqueBySender.size < currentShare.threshold) {
    throw new PatsError(
      'INSUFFICIENT_QUORUM',
      `Need at least ${currentShare.threshold} distinct refresh packages`
    );
  }

  let newShareScalar = hexToScalar(currentShare.shareHex);
  const newPublicShares: SealedShare['publicShares'] = {};

  // Start from existing public share keys
  const pubPoints = new Map<ParticipantId, ReturnType<typeof hexToPoint>>();
  for (const [pId, info] of Object.entries(currentShare.publicShares)) {
    pubPoints.set(pId, hexToPoint(info.publicShareHex));
  }

  for (const pkg of uniqueBySender.values()) {
    if (pkg.nonZeroCommitmentsHex.length !== currentShare.threshold - 1) {
      throw new PatsError('SHARE_VERIFICATION_FAILED', 'Invalid refresh commitment degree');
    }
    const deltaHex = pkg.deltasHex[currentShare.participantId];
    if (!deltaHex) {
      throw new PatsError('SHARE_VERIFICATION_FAILED', `Missing refresh delta from ${pkg.senderId}`);
    }
    const delta = hexToScalar(deltaHex);
    const nonZeroCommits = pkg.nonZeroCommitmentsHex.map(hexToPoint);

    // Verify delta * G == sum_{k=1}^{t-1} (selfIndex^k * C_k)
    const evalCommit = evaluateCommitmentPoint(
      nonZeroCommits,
      BigInt(currentShare.index)
    ).multiply(BigInt(currentShare.index));

    if (!G.multiply(delta).equals(evalCommit)) {
      throw new PatsError(
        'SHARE_VERIFICATION_FAILED',
        `Refresh commitment verification failed for ${pkg.senderId}`
      );
    }

    newShareScalar = modAdd(newShareScalar, delta);

    // Update every participant's public share key deterministically
    for (const [pId, info] of Object.entries(currentShare.publicShares)) {
      const idx = BigInt(info.index);
      const shift = evaluateCommitmentPoint(nonZeroCommits, idx).multiply(idx);
      pubPoints.set(pId, pubPoints.get(pId)!.add(shift));
    }
  }

  for (const [pId, info] of Object.entries(currentShare.publicShares)) {
    newPublicShares[pId] = {
      index: info.index,
      publicShareHex: pointToHex(pubPoints.get(pId)!),
    };
  }

  if (
    !G.multiply(newShareScalar).equals(
      hexToPoint(newPublicShares[currentShare.participantId].publicShareHex)
    )
  ) {
    throw new PatsError('SHARE_VERIFICATION_FAILED', 'Refreshed share failed public verification');
  }

  return {
    ...currentShare,
    shareHex: scalarToHex(newShareScalar),
    publicShares: newPublicShares,
    createdAt: Date.now(),
  };
}
