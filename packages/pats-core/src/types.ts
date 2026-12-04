export const PATS_PROTOCOL_VERSION = 'pats-v1' as const;

export type ParticipantId = string;

export type CurveName = 'P-256';

export type CeremonyMode = 'distributed' | 'centralized-relay' | 'ttp-verified';

export interface CeremonyConfig {
  ceremonyId: string;
  cofferId: string;
  threshold: number; // t
  participants: ParticipantId[]; // n distinct participant IDs
  mode: CeremonyMode;
  curve?: CurveName;
  /** Optional KDF iteration count (defaults to 100_000 in prod; can be lowered in unit tests) */
  kdfIterations?: number;
  /** Enable NIST FIPS 203 ML-KEM-1024 hybrid pairwise key exchange in Rounds 1-2 (defeats HNDL) */
  pqHybrid?: boolean;
}

export interface SchnorrProof {
  /** Compressed point R = k * B (hex) */
  rHex: string;
  /** Response scalar s = k + c * x mod q (hex) */
  sHex: string;
}

export interface DleqProof {
  /** R1 = k * G (hex) */
  r1Hex: string;
  /** R2 = k * U (hex) */
  r2Hex: string;
  /** Response scalar s = k + c * x mod q (hex) */
  sHex: string;
}

export interface ProtocolEnvelope {
  version: typeof PATS_PROTOCOL_VERSION;
  ceremonyId: string;
  round: 1 | 2 | 3;
  senderId: ParticipantId;
  recipientId?: ParticipantId;
  /** JSON-encoded round payload */
  payload: Record<string, unknown>;
  /** Running SHA-256 hex digest binding prior transcript */
  transcriptHash: string;
}

export interface SealedShare {
  version: typeof PATS_PROTOCOL_VERSION;
  cofferId: string;
  ceremonyId: string;
  curve: CurveName;
  participantId: ParticipantId;
  /** 1-based polynomial evaluation coordinate x_i */
  index: number;
  threshold: number;
  totalShares: number;
  /** Secret share scalar s_i (hex) — MUST be stored in hardware keystore */
  shareHex: string;
  /** Group public key Y_group = s * G (compressed hex) */
  groupPublicKeyHex: string;
  /** Map of participantId -> { index, publicShareHex: s_i * G } */
  publicShares: Record<ParticipantId, { index: number; publicShareHex: string }>;
  /** Final SHA-256 ceremony audit transcript hash */
  transcriptHash: string;
  createdAt: number;
}

export type ActionType =
  | 'vault_decrypt'
  | 'totp_generate'
  | 'agent_tool_exec'
  | 'oidc_stepup'
  | 'physical_unlock'
  | 'share_refresh';

export interface ActionIntent {
  actionId: string;
  cofferId: string;
  actionType: ActionType;
  summary: string;
  parametersHash: string;
  expiresAt: number;
}

export interface PartialAuthorization {
  actionId: string;
  cofferId: string;
  participantId: ParticipantId;
  index: number;
  /** P_i = s_i * U where U = hashToPoint(cofferId || actionHash) */
  partialPointHex: string;
  /** Chaum-Pedersen DLEQ proof: log_G(Y_i) == log_U(P_i) bound to ActionIntent */
  dleqProof: DleqProof;
  /** Optional encrypted share contribution for Mode A (vault reconstruction) */
  shareHex?: string;
}

export interface ThresholdAuthorizationProof {
  actionId: string;
  cofferId: string;
  actionHash: string;
  /** Combined point sigma = s * U (compressed hex) */
  combinedTokenHex: string;
  /** Approving participant IDs (>= t) */
  approvers: ParticipantId[];
  partials: PartialAuthorization[];
  verifiedAt: number;
}

export interface EncryptedVaultBlob {
  version: typeof PATS_PROTOCOL_VERSION;
  cofferId: string;
  algorithm: 'AES-256-GCM';
  nonceHex: string;
  ciphertextHex: string;
  aadHex: string;
}

export class PatsError extends Error {
  constructor(
    public readonly code:
      | 'INVALID_CONFIG'
      | 'ZKP_VERIFICATION_FAILED'
      | 'PASSWORD_MISMATCH'
      | 'SHARE_VERIFICATION_FAILED'
      | 'INVALID_ROUND'
      | 'DUPLICATE_SENDER'
      | 'UNKNOWN_PARTICIPANT'
      | 'TRANSCRIPT_MISMATCH'
      | 'ACTION_EXPIRED'
      | 'INSUFFICIENT_QUORUM'
      | 'INVALID_POINT',
    message: string
  ) {
    super(message);
    this.name = 'PatsError';
  }
}
