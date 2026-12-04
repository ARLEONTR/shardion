import { gcm } from '@noble/ciphers/aes';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import {
  G,
  Point,
  CurvePoint,
  randomScalar,
  modAdd,
  modMul,
  pointToHex,
  hexToPoint,
  scalarToBytes,
  scalarToHex,
  hexToScalar,
  derivePasswordScalar,
  evalPolynomial,
  bytesToHex,
  hexToBytes,
  utf8ToBytes,
  randomBytes,
  zeroize,
} from './curves.js';
import { proveDiscreteLog, verifyDiscreteLog, computeTranscriptHash } from './zkp.js';
import {
  deriveHybridPairwiseKey,
  generateMlKem1024KeyPair,
  mlKem1024Decapsulate,
  mlKem1024Encapsulate,
} from './pqc.js';
import {
  PATS_PROTOCOL_VERSION,
  PatsError,
  type CeremonyConfig,
  type ParticipantId,
  type ProtocolEnvelope,
  type SchnorrProof,
  type SealedShare,
} from './types.js';

interface Round1Payload {
  g1Hex: string;
  g2Hex: string;
  zkp1: SchnorrProof;
  zkp2: SchnorrProof;
  /** Optional NIST FIPS 203 ML-KEM-1024 ephemeral public key (when pqHybrid: true) */
  mlKem1024PubKeyHex?: string;
}

interface Round2Payload {
  /** A_{i -> j} = (x_{i,2} * s_pw) * (G_{i,1} + G_{j,1} + G_{j,2}) */
  aHex: string;
  zkpA: SchnorrProof;
  /** Optional NIST FIPS 203 ML-KEM-1024 ciphertext encapsulated to peer j (when pqHybrid: true) */
  mlKemCipherTextHex?: string;
}

interface Round3Payload {
  /** Feldman commitments C_{i,0..t-1} */
  commitmentsHex: string[];
  /** ZKP proving knowledge of party i's secret contribution a_{i,0} */
  zkpC0: SchnorrProof;
  /** Pairwise AEAD-encrypted shares f_i(j) keyed by J-PAKE shared secret S_{ij} */
  encryptedShares: Record<ParticipantId, { nonceHex: string; ciphertextHex: string }>;
}

/**
 * Transport-agnostic PATS (Password-Authenticated (t, n)-Threshold Group Key Share)
 * dealerless ceremony state machine.
 *
 * Round 1: J-PAKE ephemeral key broadcast + Schnorr ZKPs
 * Round 2: Pairwise J-PAKE password-authenticated blinding + Schnorr ZKPs (zero offline dictionary attack)
 * Round 3: Dealerless Feldman (t, n) polynomial commitments + encrypted share distribution over PAKE channels
 */
export class PatsCeremonySession {
  public readonly config: CeremonyConfig;
  public readonly selfId: ParticipantId;
  public readonly selfIndex: number;
  public readonly sortedParticipants: ParticipantId[];

  private sPw: bigint = 0n;
  private x1: bigint = 0n;
  private x2: bigint = 0n;
  private polyCoeffs: bigint[] = [];
  private commitments: CurvePoint[] = [];

  private round1Messages = new Map<ParticipantId, { env: ProtocolEnvelope; data: Round1Payload }>();
  private round2Messages = new Map<ParticipantId, { env: ProtocolEnvelope; data: Round2Payload }>();
  private round3Messages = new Map<ParticipantId, { env: ProtocolEnvelope; data: Round3Payload }>();
  private pairwiseKeys = new Map<ParticipantId, Uint8Array>();
  private mlKemSecretKeyHex: string | null = null;
  private mlKemOutboundSecrets = new Map<ParticipantId, Uint8Array>();

  private currentRound: 0 | 1 | 2 | 3 | 4 = 0;
  private transcriptHash: string;
  private sealedShare: SealedShare | null = null;

  constructor(config: CeremonyConfig, selfId: ParticipantId) {
    if (config.threshold < 2) {
      throw new PatsError('INVALID_CONFIG', 'Threshold t must be at least 2');
    }
    const unique = Array.from(new Set(config.participants)).sort();
    if (unique.length !== config.participants.length) {
      throw new PatsError('INVALID_CONFIG', 'Participant IDs must be unique');
    }
    if (unique.length < config.threshold) {
      throw new PatsError('INVALID_CONFIG', 'Participant count n must be >= threshold t');
    }
    const idx = unique.indexOf(selfId);
    if (idx === -1) {
      throw new PatsError('UNKNOWN_PARTICIPANT', `Self ID "${selfId}" not in ceremony participants`);
    }
    this.config = { ...config, curve: 'P-256' };
    this.sortedParticipants = unique;
    this.selfId = selfId;
    this.selfIndex = idx + 1;
    this.transcriptHash = bytesToHex(
      sha256(
        utf8ToBytes(
          `${PATS_PROTOCOL_VERSION}|${config.ceremonyId}|${config.cofferId}|${config.threshold}|${unique.join(',')}`
        )
      )
    );
  }

  private context(round: number, sender: ParticipantId, recipient = ''): string {
    return `${PATS_PROTOCOL_VERSION}|${this.config.ceremonyId}|r${round}|${sender}|${recipient}`;
  }

  /**
   * Starts Round 1: derives password scalar, picks J-PAKE secrets + polynomial ("our say"),
   * and returns our Round 1 broadcast envelope.
   */
  public start(ceremonyPassphrase: string): ProtocolEnvelope[] {
    if (this.currentRound !== 0) {
      throw new PatsError('INVALID_ROUND', 'Ceremony already started');
    }
    this.sPw = derivePasswordScalar(
      ceremonyPassphrase,
      this.config.ceremonyId,
      this.sortedParticipants,
      this.config.threshold,
      this.config.kdfIterations ?? 100_000
    );

    this.x1 = randomScalar();
    this.x2 = randomScalar();

    // Party i's random degree-(t-1) polynomial f_i(x); a_{i,0} is party i's own say in the group key
    this.polyCoeffs = Array.from({ length: this.config.threshold }, () => randomScalar());
    this.commitments = this.polyCoeffs.map((c) => G.multiply(c));

    const g1 = G.multiply(this.x1);
    const g2 = G.multiply(this.x2);
    let mlKem1024PubKeyHex: string | undefined;
    if (this.config.pqHybrid) {
      const kem = generateMlKem1024KeyPair();
      this.mlKemSecretKeyHex = kem.secretKeyHex;
      mlKem1024PubKeyHex = kem.publicKeyHex;
    }
    const data: Round1Payload = {
      g1Hex: pointToHex(g1),
      g2Hex: pointToHex(g2),
      zkp1: proveDiscreteLog(this.x1, G, this.context(1, this.selfId, 'g1')),
      zkp2: proveDiscreteLog(this.x2, G, this.context(1, this.selfId, 'g2')),
      ...(mlKem1024PubKeyHex ? { mlKem1024PubKeyHex } : {}),
    };

    const env: ProtocolEnvelope = {
      version: PATS_PROTOCOL_VERSION,
      ceremonyId: this.config.ceremonyId,
      round: 1,
      senderId: this.selfId,
      payload: data as unknown as Record<string, unknown>,
      transcriptHash: this.transcriptHash,
    };

    this.round1Messages.set(this.selfId, { env, data });
    this.currentRound = 1;
    return [env];
  }

  /**
   * Processes an incoming envelope from any transport (P2P, QR, BLE, or Blind Relay).
   */
  public receive(envelope: ProtocolEnvelope): {
    outgoing: ProtocolEnvelope[];
    status: 'in_progress' | 'complete';
  } {
    if (envelope.version !== PATS_PROTOCOL_VERSION) {
      throw new PatsError('INVALID_ROUND', 'Unsupported protocol version');
    }
    if (envelope.ceremonyId !== this.config.ceremonyId) {
      throw new PatsError('TRANSCRIPT_MISMATCH', 'Envelope belongs to a different ceremony');
    }
    if (!this.sortedParticipants.includes(envelope.senderId)) {
      throw new PatsError('UNKNOWN_PARTICIPANT', `Unknown sender: ${envelope.senderId}`);
    }
    if (envelope.senderId === this.selfId) {
      return { outgoing: [], status: this.currentRound === 4 ? 'complete' : 'in_progress' };
    }
    if (envelope.recipientId && envelope.recipientId !== this.selfId) {
      return { outgoing: [], status: this.currentRound === 4 ? 'complete' : 'in_progress' };
    }

    if (envelope.round === 1) {
      return this.handleRound1(envelope);
    }
    if (envelope.round === 2) {
      return this.handleRound2(envelope);
    }
    if (envelope.round === 3) {
      return this.handleRound3(envelope);
    }
    throw new PatsError('INVALID_ROUND', `Unexpected round ${envelope.round}`);
  }

  private handleRound1(envelope: ProtocolEnvelope): {
    outgoing: ProtocolEnvelope[];
    status: 'in_progress' | 'complete';
  } {
    if (this.currentRound !== 1) {
      throw new PatsError('INVALID_ROUND', `Received Round 1 message in state ${this.currentRound}`);
    }
    if (this.round1Messages.has(envelope.senderId)) {
      throw new PatsError('DUPLICATE_SENDER', `Duplicate Round 1 message from ${envelope.senderId}`);
    }
    const data = envelope.payload as unknown as Round1Payload;
    const g1 = hexToPoint(data.g1Hex);
    const g2 = hexToPoint(data.g2Hex);

    if (!verifyDiscreteLog(g1, data.zkp1, G, this.context(1, envelope.senderId, 'g1'))) {
      throw new PatsError('ZKP_VERIFICATION_FAILED', `Round 1 ZKP1 failed for ${envelope.senderId}`);
    }
    if (!verifyDiscreteLog(g2, data.zkp2, G, this.context(1, envelope.senderId, 'g2'))) {
      throw new PatsError('ZKP_VERIFICATION_FAILED', `Round 1 ZKP2 failed for ${envelope.senderId}`);
    }

    this.round1Messages.set(envelope.senderId, { env: envelope, data });

    if (this.round1Messages.size < this.sortedParticipants.length) {
      return { outgoing: [], status: 'in_progress' };
    }

    // All n Round 1 messages verified -> advance transcript and emit pairwise Round 2 J-PAKE messages
    this.transcriptHash = computeTranscriptHash(
      this.transcriptHash,
      Array.from(this.round1Messages.values()).map((m) => m.env)
    );
    this.currentRound = 2;

    const myR1 = this.round1Messages.get(this.selfId)!.data;
    const myG1 = hexToPoint(myR1.g1Hex);
    const x2s = modMul(this.x2, this.sPw);

    const outgoing: ProtocolEnvelope[] = [];
    for (const peerId of this.sortedParticipants) {
      if (peerId === this.selfId) continue;
      const peerR1 = this.round1Messages.get(peerId)!.data;
      const peerG1 = hexToPoint(peerR1.g1Hex);
      const peerG2 = hexToPoint(peerR1.g2Hex);
      const base = myG1.add(peerG1).add(peerG2);
      if (base.equals(Point.ZERO)) {
        throw new PatsError('INVALID_POINT', `Degenerate J-PAKE Round 2 base with ${peerId}`);
      }
      const A = base.multiply(x2s);

      let mlKemCipherTextHex: string | undefined;
      if (this.config.pqHybrid) {
        if (!peerR1.mlKem1024PubKeyHex) {
          throw new PatsError('ZKP_VERIFICATION_FAILED', `Peer ${peerId} missing FIPS 203 ML-KEM-1024 public key in pqHybrid mode`);
        }
        const enc = mlKem1024Encapsulate(peerR1.mlKem1024PubKeyHex);
        this.mlKemOutboundSecrets.set(peerId, enc.sharedSecret);
        mlKemCipherTextHex = enc.cipherTextHex;
      }

      const r2Payload: Round2Payload = {
        aHex: pointToHex(A),
        zkpA: proveDiscreteLog(x2s, base, this.context(2, this.selfId, peerId)),
        ...(mlKemCipherTextHex ? { mlKemCipherTextHex } : {}),
      };
      outgoing.push({
        version: PATS_PROTOCOL_VERSION,
        ceremonyId: this.config.ceremonyId,
        round: 2,
        senderId: this.selfId,
        recipientId: peerId,
        payload: r2Payload as unknown as Record<string, unknown>,
        transcriptHash: this.transcriptHash,
      });
    }

    return { outgoing, status: 'in_progress' };
  }

  private handleRound2(envelope: ProtocolEnvelope): {
    outgoing: ProtocolEnvelope[];
    status: 'in_progress' | 'complete';
  } {
    if (this.currentRound !== 2) {
      throw new PatsError('INVALID_ROUND', `Received Round 2 message in state ${this.currentRound}`);
    }
    if (envelope.transcriptHash !== this.transcriptHash) {
      throw new PatsError('TRANSCRIPT_MISMATCH', `Round 2 transcript mismatch from ${envelope.senderId}`);
    }
    if (this.round2Messages.has(envelope.senderId)) {
      throw new PatsError('DUPLICATE_SENDER', `Duplicate Round 2 message from ${envelope.senderId}`);
    }

    const peerId = envelope.senderId;
    const data = envelope.payload as unknown as Round2Payload;
    const peerA = hexToPoint(data.aHex);

    const myR1 = this.round1Messages.get(this.selfId)!.data;
    const peerR1 = this.round1Messages.get(peerId)!.data;
    const myG1 = hexToPoint(myR1.g1Hex);
    const myG2 = hexToPoint(myR1.g2Hex);
    const peerG1 = hexToPoint(peerR1.g1Hex);
    const peerG2 = hexToPoint(peerR1.g2Hex);

    // Base used by peer j when sending A_{j -> i}: G_{j,1} + G_{i,1} + G_{i,2}
    const peerBase = peerG1.add(myG1).add(myG2);
    if (!verifyDiscreteLog(peerA, data.zkpA, peerBase, this.context(2, peerId, this.selfId))) {
      throw new PatsError('ZKP_VERIFICATION_FAILED', `Round 2 J-PAKE ZKP failed for ${peerId}`);
    }

    // Derive pairwise J-PAKE shared secret:
    // S_{ij} = x_{i,2} * (A_{j -> i} - (x_{i,2} * s_pw) * G_{j,2})
    const x2s = modMul(this.x2, this.sPw);
    const unblinded = peerA.subtract(peerG2.multiply(x2s));
    if (unblinded.equals(Point.ZERO)) {
      throw new PatsError('PASSWORD_MISMATCH', `Degenerate J-PAKE key with ${peerId}`);
    }
    const sharedPoint = unblinded.multiply(this.x2);
    const pairTag = [this.selfId, peerId].sort().join('|');
    let sharedKey: Uint8Array;
    if (this.config.pqHybrid) {
      if (!data.mlKemCipherTextHex || !this.mlKemSecretKeyHex) {
        throw new PatsError('ZKP_VERIFICATION_FAILED', `Missing ML-KEM-1024 ciphertext from ${peerId}`);
      }
      const inboundSs = mlKem1024Decapsulate(data.mlKemCipherTextHex, this.mlKemSecretKeyHex);
      const outboundSs = this.mlKemOutboundSecrets.get(peerId);
      if (!outboundSs) {
        throw new PatsError('INVALID_ROUND', `Missing outbound ML-KEM-1024 secret for ${peerId}`);
      }
      // Deterministic ordering by sorted participant IDs so both peers derive identical hybrid key
      const orderedKem = this.selfId < peerId ? [outboundSs, inboundSs] : [inboundSs, outboundSs];
      sharedKey = deriveHybridPairwiseKey({
        classicalSharedBytes: sharedPoint.toRawBytes(true),
        mlKemSharedSecrets: orderedKem,
        ceremonyId: this.config.ceremonyId,
        pairTag,
      });
      zeroize(inboundSs);
      zeroize(outboundSs);
      this.mlKemOutboundSecrets.delete(peerId);
    } else {
      sharedKey = hkdf(
        sha256,
        sharedPoint.toRawBytes(true),
        utf8ToBytes(this.config.ceremonyId),
        utf8ToBytes(`pats-jpake-key-v1|${pairTag}`),
        32
      );
    }

    this.pairwiseKeys.set(peerId, sharedKey);
    this.round2Messages.set(peerId, { env: envelope, data });

    if (this.round2Messages.size < this.sortedParticipants.length - 1) {
      return { outgoing: [], status: 'in_progress' };
    }
    this.mlKemSecretKeyHex = null;

    // All pairwise J-PAKE channels established -> emit Round 3 Feldman commitments + encrypted shares
    // Note: Round 2 messages are pairwise, so global transcriptHash advances only on broadcast rounds (R1 & R3).
    this.currentRound = 3;

    const encryptedShares: Record<ParticipantId, { nonceHex: string; ciphertextHex: string }> = {};
    for (let idx = 0; idx < this.sortedParticipants.length; idx++) {
      const peer = this.sortedParticipants[idx];
      if (peer === this.selfId) continue;
      const peerEvalIndex = BigInt(idx + 1);
      const shareForPeer = evalPolynomial(this.polyCoeffs, peerEvalIndex);
      const shareBytes = scalarToBytes(shareForPeer);
      const key = this.pairwiseKeys.get(peer)!;
      const nonce = randomBytes(12);
      const aad = utf8ToBytes(
        `${PATS_PROTOCOL_VERSION}|${this.config.ceremonyId}|${this.selfId}|${peer}`
      );
      const ciphertext = gcm(key, nonce, aad).encrypt(shareBytes);
      zeroize(shareBytes);
      encryptedShares[peer] = {
        nonceHex: bytesToHex(nonce),
        ciphertextHex: bytesToHex(ciphertext),
      };
    }

    const r3Payload: Round3Payload = {
      commitmentsHex: this.commitments.map(pointToHex),
      zkpC0: proveDiscreteLog(this.polyCoeffs[0], G, this.context(3, this.selfId, 'c0')),
      encryptedShares,
    };

    const env: ProtocolEnvelope = {
      version: PATS_PROTOCOL_VERSION,
      ceremonyId: this.config.ceremonyId,
      round: 3,
      senderId: this.selfId,
      payload: r3Payload as unknown as Record<string, unknown>,
      transcriptHash: this.transcriptHash,
    };
    this.round3Messages.set(this.selfId, { env, data: r3Payload });
    return { outgoing: [env], status: 'in_progress' };
  }

  private handleRound3(envelope: ProtocolEnvelope): {
    outgoing: ProtocolEnvelope[];
    status: 'in_progress' | 'complete';
  } {
    if (this.currentRound !== 3) {
      throw new PatsError('INVALID_ROUND', `Received Round 3 message in state ${this.currentRound}`);
    }
    if (envelope.transcriptHash !== this.transcriptHash) {
      throw new PatsError('TRANSCRIPT_MISMATCH', `Round 3 transcript mismatch from ${envelope.senderId}`);
    }
    if (this.round3Messages.has(envelope.senderId)) {
      throw new PatsError('DUPLICATE_SENDER', `Duplicate Round 3 message from ${envelope.senderId}`);
    }

    const peerId = envelope.senderId;
    const data = envelope.payload as unknown as Round3Payload;
    if (!Array.isArray(data.commitmentsHex) || data.commitmentsHex.length !== this.config.threshold) {
      throw new PatsError('SHARE_VERIFICATION_FAILED', `Invalid commitment count from ${peerId}`);
    }

    const peerCommitments = data.commitmentsHex.map(hexToPoint);
    if (!verifyDiscreteLog(peerCommitments[0], data.zkpC0, G, this.context(3, peerId, 'c0'))) {
      throw new PatsError('ZKP_VERIFICATION_FAILED', `Round 3 C0 ZKP failed for ${peerId}`);
    }

    const enc = data.encryptedShares[this.selfId];
    if (!enc) {
      throw new PatsError('SHARE_VERIFICATION_FAILED', `Missing encrypted share from ${peerId}`);
    }

    const key = this.pairwiseKeys.get(peerId)!;
    const aad = utf8ToBytes(
      `${PATS_PROTOCOL_VERSION}|${this.config.ceremonyId}|${peerId}|${this.selfId}`
    );
    let decrypted: Uint8Array;
    try {
      decrypted = gcm(key, hexToBytes(enc.nonceHex), aad).decrypt(hexToBytes(enc.ciphertextHex));
    } catch {
      throw new PatsError(
        'PASSWORD_MISMATCH',
        `Failed to decrypt share from ${peerId} — ceremony passphrase mismatch or tampered message`
      );
    }

    const shareFromPeer = hexToScalar(bytesToHex(decrypted));
    zeroize(decrypted);

    // Feldman verification: s_{peer -> self} * G == sum_{k=0}^{t-1} (selfIndex^k * C_{peer,k})
    const expectedPoint = evaluateCommitmentPoint(peerCommitments, BigInt(this.selfIndex));
    if (!G.multiply(shareFromPeer).equals(expectedPoint)) {
      throw new PatsError(
        'SHARE_VERIFICATION_FAILED',
        `Feldman commitment verification failed for share from ${peerId}`
      );
    }

    this.round3Messages.set(peerId, { env: envelope, data });

    if (this.round3Messages.size < this.sortedParticipants.length) {
      return { outgoing: [], status: 'in_progress' };
    }

    // All n Round 3 shares verified! Assemble our final share s_i = sum_j f_j(i)
    let myTotalShare = evalPolynomial(this.polyCoeffs, BigInt(this.selfIndex));
    for (const [sender, msg] of this.round3Messages.entries()) {
      if (sender === this.selfId) continue;
      const k = this.pairwiseKeys.get(sender)!;
      const e = msg.data.encryptedShares[this.selfId];
      const a = utf8ToBytes(
        `${PATS_PROTOCOL_VERSION}|${this.config.ceremonyId}|${sender}|${this.selfId}`
      );
      const dec = gcm(k, hexToBytes(e.nonceHex), a).decrypt(hexToBytes(e.ciphertextHex));
      myTotalShare = modAdd(myTotalShare, hexToScalar(bytesToHex(dec)));
      zeroize(dec);
    }

    // Compute group public key Y_group = sum_i C_{i,0} and every participant's public share key Y_j
    let groupPub = Point.ZERO;
    const allCommitments = new Map<ParticipantId, CurvePoint[]>();
    for (const [sender, msg] of this.round3Messages.entries()) {
      const pts = msg.data.commitmentsHex.map(hexToPoint);
      allCommitments.set(sender, pts);
      groupPub = groupPub.equals(Point.ZERO) ? pts[0] : groupPub.add(pts[0]);
    }

    const publicShares: SealedShare['publicShares'] = {};
    for (let idx = 0; idx < this.sortedParticipants.length; idx++) {
      const pId = this.sortedParticipants[idx];
      const evalIdx = BigInt(idx + 1);
      let pubShare = Point.ZERO;
      for (const pts of allCommitments.values()) {
        const contrib = evaluateCommitmentPoint(pts, evalIdx);
        pubShare = pubShare.equals(Point.ZERO) ? contrib : pubShare.add(contrib);
      }
      publicShares[pId] = {
        index: idx + 1,
        publicShareHex: pointToHex(pubShare),
      };
    }

    // Final sanity check: myTotalShare * G == publicShares[selfId]
    if (!G.multiply(myTotalShare).equals(hexToPoint(publicShares[this.selfId].publicShareHex))) {
      throw new PatsError('SHARE_VERIFICATION_FAILED', 'Internal self-share consistency check failed');
    }

    const finalTranscriptHash = computeTranscriptHash(
      this.transcriptHash,
      Array.from(this.round3Messages.values()).map((m) => m.env)
    );

    this.sealedShare = {
      version: PATS_PROTOCOL_VERSION,
      cofferId: this.config.cofferId,
      ceremonyId: this.config.ceremonyId,
      curve: 'P-256',
      participantId: this.selfId,
      index: this.selfIndex,
      threshold: this.config.threshold,
      totalShares: this.sortedParticipants.length,
      shareHex: scalarToHex(myTotalShare),
      groupPublicKeyHex: pointToHex(groupPub),
      publicShares,
      transcriptHash: finalTranscriptHash,
      createdAt: Date.now(),
    };

    // Wipe ephemeral ceremony secrets from memory
    this.sPw = 0n;
    this.x1 = 0n;
    this.x2 = 0n;
    this.polyCoeffs = [];
    for (const k of this.pairwiseKeys.values()) {
      zeroize(k);
    }
    this.pairwiseKeys.clear();
    this.currentRound = 4;

    return { outgoing: [], status: 'complete' };
  }

  public exportSealedShare(): SealedShare {
    if (!this.sealedShare) {
      throw new PatsError('INVALID_ROUND', 'Ceremony has not completed yet');
    }
    return this.sealedShare;
  }
}

export function evaluateCommitmentPoint(commitments: CurvePoint[], x: bigint): CurvePoint {
  let acc = Point.ZERO;
  let power = 1n;
  for (const C of commitments) {
    const term = C.multiply(power);
    acc = acc.equals(Point.ZERO) ? term : acc.add(term);
    power = modMul(power, x);
  }
  return acc;
}
