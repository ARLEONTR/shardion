import { canonicalJson } from './zkp.js';
import { Point, hexToPoint, lagrangeCoefficient, pointToHex, sha256Hex } from './curves.js';
import { combineAndVerifyAuthorization } from './unlock.js';
import type {
  ActionIntent,
  SealedShare,
  ThresholdAuthorizationProof,
} from './types.js';
import { verifyPqcComplianceSeal, type PqcComplianceSeal } from './pqc.js';

export interface AuditedActionRecord {
  intent: ActionIntent;
  proof: ThresholdAuthorizationProof;
}

export interface ComplianceAuditReport {
  format: 'cofferguard-zkp-audit-v1';
  generatedAt: number;
  organization: string;
  cofferId: string;
  threshold: number;
  totalShares: number;
  groupPublicKeyHex: string;
  ceremonyTranscriptHash: string;
  publicShares: SealedShare['publicShares'];
  controlsMapped: string[];
  actions: AuditedActionRecord[];
  reportHash: string;
  /** Optional NIST FIPS 204 (ML-DSA-65) + FIPS 205 (SLH-DSA) post-quantum compliance seal */
  pqcSeal?: PqcComplianceSeal;
}

export function buildComplianceAuditReport(params: {
  organization: string;
  cofferId: string;
  threshold: number;
  totalShares: number;
  groupPublicKeyHex: string;
  ceremonyTranscriptHash: string;
  publicShares: SealedShare['publicShares'];
  actions: AuditedActionRecord[];
  generatedAt?: number;
}): ComplianceAuditReport {
  const body = {
    format: 'cofferguard-zkp-audit-v1' as const,
    generatedAt: params.generatedAt ?? Date.now(),
    organization: params.organization,
    cofferId: params.cofferId,
    threshold: params.threshold,
    totalShares: params.totalShares,
    groupPublicKeyHex: params.groupPublicKeyHex,
    ceremonyTranscriptHash: params.ceremonyTranscriptHash,
    publicShares: params.publicShares,
    controlsMapped: [
      'SOC2-CC6.1 (Logical Access / Dual Control)',
      'ISO27001-A.9 (Cryptographic Access Governance)',
      'EU-DORA-Art9 (Operational Resilience & Split Custody)',
      'EU-AI-Act-Art14 (Cryptographic Human Oversight for AI Agents)',
    ],
    actions: params.actions,
  };
  const reportHash = sha256Hex(canonicalJson(body));
  return { ...body, reportHash };
}

/**
 * Independently verifies a ComplianceAuditReport offline (used by `cg audit verify`
 * and external SOC 2 / ISO / DORA auditors). Re-verifies:
 * 1. SHA-256 report integrity hash
 * 2. Optional externally pinned `expectedGroupPublicKeyHex`
 * 3. Mathematical Lagrange consistency: publicShares interpolate to `report.groupPublicKeyHex`
 * 4. Every Chaum-Pedersen DLEQ proof and combined quorum token
 */
export function verifyComplianceAuditReport(
  report: ComplianceAuditReport,
  options: { expectedGroupPublicKeyHex?: string } = {}
): {
  valid: boolean;
  verifiedActions: number;
  errors: string[];
} {
  const errors: string[] = [];
  if (report.format !== 'cofferguard-zkp-audit-v1') {
    errors.push(`Unsupported format: ${String(report.format)}`);
  }

  if (
    options.expectedGroupPublicKeyHex &&
    report.groupPublicKeyHex !== options.expectedGroupPublicKeyHex
  ) {
    errors.push('Report groupPublicKeyHex does not match pinned expectedGroupPublicKeyHex');
  }

  const { reportHash, pqcSeal, ...body } = report;
  const expectedHash = sha256Hex(canonicalJson(body));
  if (expectedHash !== reportHash) {
    errors.push('Report integrity hash mismatch — report was tampered with');
  }
  if (pqcSeal) {
    const pqCheck = verifyPqcComplianceSeal(report, pqcSeal);
    if (!pqCheck.valid) {
      errors.push(...pqCheck.errors);
    }
  }

  // Verify publicShares mathematically interpolate to report.groupPublicKeyHex at x = 0
  try {
    const shareList = Object.values(report.publicShares ?? {}).sort((a, b) => a.index - b.index);
    if (shareList.length < report.threshold) {
      errors.push('Insufficient publicShares in report to satisfy threshold');
    } else {
      const subset = shareList.slice(0, report.threshold);
      const indices = subset.map((s) => s.index);
      let interpolated = Point.ZERO;
      for (const s of subset) {
        const lambda = lagrangeCoefficient(s.index, indices);
        const term = hexToPoint(s.publicShareHex).multiply(lambda);
        interpolated = interpolated.equals(Point.ZERO) ? term : interpolated.add(term);
      }
      if (pointToHex(interpolated) !== report.groupPublicKeyHex) {
        errors.push('Public shares fail Lagrange interpolation consistency against groupPublicKeyHex');
      }
    }
  } catch (err) {
    errors.push(
      `Invalid publicShares / groupPublicKeyHex: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  let verifiedActions = 0;
  for (const record of report.actions ?? []) {
    try {
      const recomputed = combineAndVerifyAuthorization(
        report.publicShares,
        report.threshold,
        record.intent,
        record.proof.partials,
        record.proof.verifiedAt
      );
      if (recomputed.combinedTokenHex !== record.proof.combinedTokenHex) {
        errors.push(`Action ${record.intent.actionId}: combined token mismatch`);
      } else {
        verifiedActions++;
      }
    } catch (err) {
      errors.push(
        `Action ${record.intent?.actionId ?? 'unknown'}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  return {
    valid: errors.length === 0,
    verifiedActions,
    errors,
  };
}
