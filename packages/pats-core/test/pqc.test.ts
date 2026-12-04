import { describe, expect, it } from 'vitest';
import {
  PatsCeremonySession,
  buildComplianceAuditReport,
  combineAndVerifyAuthorization,
  combineSharesGf256,
  createPartialAuthorization,
  createPqCofferDescriptor,
  generateMlDsa65Custodian,
  generateSlhDsa128fKeyPair,
  openQuantumSafeVault,
  sealComplianceAuditWithPqc,
  sealQuantumSafeVault,
  signActionIntentMlDsa65,
  splitSecretGf256,
  verifyComplianceAuditReport,
  verifyPqcComplianceSeal,
  verifyPqQuorumAuthorization,
  type ActionIntent,
  type CeremonyConfig,
  type ProtocolEnvelope,
  type SealedShare,
} from '../src/index.js';

describe('NIST Post-Quantum Cryptography (FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-65, FIPS 205 SLH-DSA, GF(2^8) Shamir)', () => {
  it('Phase PQ-1: completes 3-round dealerless ceremony with Hybrid J-PAKE + NIST FIPS 203 ML-KEM-1024 (defeats HNDL)', () => {
    const cfg: CeremonyConfig = {
      ceremonyId: 'pq-hybrid-cer-1',
      cofferId: 'coffer-pq-hybrid',
      threshold: 2,
      participants: ['agent', 'policy', 'human'],
      mode: 'distributed',
      kdfIterations: 500,
      pqHybrid: true,
    };
    const sessions = new Map(cfg.participants.map((p) => [p, new PatsCeremonySession(cfg, p)]));
    const q: ProtocolEnvelope[] = [];
    for (const s of sessions.values()) q.push(...s.start('quantum-safe-passphrase'));

    let sawMlKemPub = false;
    let sawMlKemCt = false;
    while (q.length > 0) {
      const env = q.shift()!;
      if (env.round === 1 && typeof env.payload.mlKem1024PubKeyHex === 'string') {
        expect(env.payload.mlKem1024PubKeyHex.length).toBe(1568 * 2);
        sawMlKemPub = true;
      }
      if (env.round === 2 && typeof env.payload.mlKemCipherTextHex === 'string') {
        expect(env.payload.mlKemCipherTextHex.length).toBe(1568 * 2);
        sawMlKemCt = true;
      }
      for (const [id, s] of sessions.entries()) {
        if (id === env.senderId || (env.recipientId && env.recipientId !== id)) continue;
        q.push(...s.receive(env).outgoing);
      }
    }
    expect(sawMlKemPub).toBe(true);
    expect(sawMlKemCt).toBe(true);

    const shares: Record<string, SealedShare> = {};
    for (const [id, s] of sessions.entries()) shares[id] = s.exportSealedShare();
    expect(shares.agent.groupPublicKeyHex).toBe(shares.policy.groupPublicKeyHex);
    expect(shares.agent.groupPublicKeyHex).toBe(shares.human.groupPublicKeyHex);

    // Verify threshold authorization works identically on the hybrid-established shares
    const now = Date.now();
    const intent: ActionIntent = {
      actionId: 'act-pq-1',
      cofferId: cfg.cofferId,
      actionType: 'agent_tool_exec',
      summary: 'Execute post-quantum protected settlement',
      parametersHash: 'abc123',
      expiresAt: now + 60_000,
    };
    const proof = combineAndVerifyAuthorization(
      shares.agent.publicShares,
      2,
      intent,
      [
        createPartialAuthorization(shares.agent, intent, { now }),
        createPartialAuthorization(shares.human, intent, { now }),
      ],
      now
    );
    expect(proof.approvers).toEqual(['agent', 'human']);
  });

  it('Phase PQ-1B: splits & recovers secrets with Information-Theoretic Shamir GF(2^8) + AES-256-GCM vault', () => {
    const secret = new TextEncoder().encode('TOP-SECRET-TOTP-SEED-AND-RECOVERY-KEY-2026');
    const split = splitSecretGf256(secret, 2, 3);
    expect(split.shares).toHaveLength(3);

    // Any 2-of-3 subset reconstructs identically
    const r12 = combineSharesGf256([split.shares[0], split.shares[1]], split.secretCommitmentSha384);
    const r23 = combineSharesGf256([split.shares[1], split.shares[2]], split.secretCommitmentSha384);
    const r13 = combineSharesGf256([split.shares[0], split.shares[2]], split.secretCommitmentSha384);
    expect(Buffer.from(r12).toString('utf8')).toBe('TOP-SECRET-TOTP-SEED-AND-RECOVERY-KEY-2026');
    expect(Buffer.from(r23).toString('utf8')).toBe('TOP-SECRET-TOTP-SEED-AND-RECOVERY-KEY-2026');
    expect(Buffer.from(r13).toString('utf8')).toBe('TOP-SECRET-TOTP-SEED-AND-RECOVERY-KEY-2026');

    // Tampered share fails SHA-384 commitment immediately
    const tampered = { ...split.shares[0], dataHex: '00'.repeat(secret.length) };
    expect(() => combineSharesGf256([tampered, split.shares[1]])).toThrow(/Tampered GF\(256\)/);

    // Full quantum-safe AES-256-GCM + GF(2^8) vault
    const { envelope, keyShares } = sealQuantumSafeVault('vault-secret-payload', 'coffer-gf256', 2, 3);
    const opened = openQuantumSafeVault(envelope, [keyShares[0], keyShares[2]]);
    expect(Buffer.from(opened).toString('utf8')).toBe('vault-secret-payload');
  });

  it('Phase PQ-2: verifies 2-of-3 NIST FIPS 204 ML-DSA-65 quorum & dual FIPS 204 + FIPS 205 SLH-DSA compliance seals', () => {
    const agent = generateMlDsa65Custodian('agent');
    const policy = generateMlDsa65Custodian('policy');
    const human = generateMlDsa65Custodian('human');

    const desc = createPqCofferDescriptor({
      cofferId: 'coffer-mldsa65',
      threshold: 2,
      publicKeys: {
        agent: agent.publicKeyHex,
        policy: policy.publicKeyHex,
        human: human.publicKeyHex,
      },
      suite: 'hybrid-p256-mldsa65-v2',
    });

    const now = Date.now();
    const intent: ActionIntent = {
      actionId: 'act-mldsa-1',
      cofferId: desc.cofferId,
      actionType: 'agent_tool_exec',
      summary: 'Authorize $5,000 institutional settlement under NIST FIPS 204',
      parametersHash: '99887766',
      expiresAt: now + 60_000,
    };

    const sigAgent = signActionIntentMlDsa65(agent, desc, intent, now);
    const sigHuman = signActionIntentMlDsa65(human, desc, intent, now);
    const quorumProof = verifyPqQuorumAuthorization(desc, intent, [sigAgent, sigHuman], now);
    expect(quorumProof.approvers).toEqual(['agent', 'human']);
    expect(quorumProof.combinedDigestSha384).toHaveLength(96);

    // Reject duplicate signer
    expect(() => verifyPqQuorumAuthorization(desc, intent, [sigAgent, sigAgent], now)).toThrow(/Duplicate PQ/);
    // Reject tampered summary
    expect(() =>
      verifyPqQuorumAuthorization(desc, { ...intent, summary: 'FORGED' }, [sigAgent, sigHuman], now)
    ).toThrow(/ML-DSA-65 verification failed/);

    // Dual-Assumption Compliance Seal: FIPS 204 (ML-DSA-65) + FIPS 205 (SLH-DSA hash-based!)
    const cfg: CeremonyConfig = {
      ceremonyId: 'audit-pq-cer',
      cofferId: 'coffer-audit-pq',
      threshold: 2,
      participants: ['agent', 'policy', 'human'],
      mode: 'ttp-verified',
      kdfIterations: 500,
      pqHybrid: true,
    };
    const sessions = new Map(cfg.participants.map((p) => [p, new PatsCeremonySession(cfg, p)]));
    const q: ProtocolEnvelope[] = [];
    for (const s of sessions.values()) q.push(...s.start('audit-pass'));
    while (q.length > 0) {
      const env = q.shift()!;
      for (const [id, s] of sessions.entries()) {
        if (id === env.senderId || (env.recipientId && env.recipientId !== id)) continue;
        q.push(...s.receive(env).outgoing);
      }
    }
    const first = sessions.values().next().value!.exportSealedShare();
    const report = buildComplianceAuditReport({
      organization: 'ARLEON Quantum Defense',
      cofferId: cfg.cofferId,
      threshold: 2,
      totalShares: 3,
      groupPublicKeyHex: first.groupPublicKeyHex,
      ceremonyTranscriptHash: first.transcriptHash,
      publicShares: first.publicShares,
      actions: [],
    });

    const slh = generateSlhDsa128fKeyPair();
    const pqcSeal = sealComplianceAuditWithPqc(report, { mlDsa65: policy, slhDsa128f: slh });
    report.pqcSeal = pqcSeal;

    expect(verifyPqcComplianceSeal(report, pqcSeal).valid).toBe(true);
    expect(verifyComplianceAuditReport(report).valid).toBe(true);

    // Tampering breaks BOTH SHA-256 reportHash AND NIST FIPS 204/205 seals!
    const forged = { ...report, organization: 'EVIL CORP' };
    const forgedCheck = verifyComplianceAuditReport(forged);
    expect(forgedCheck.valid).toBe(false);
    expect(forgedCheck.errors.some((e) => e.includes('ML-DSA-65'))).toBe(true);
    expect(forgedCheck.errors.some((e) => e.includes('SLH-DSA'))).toBe(true);
  });
});
