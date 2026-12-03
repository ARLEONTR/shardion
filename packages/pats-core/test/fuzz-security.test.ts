import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  hexToPoint,
  hexToScalar,
  createPartialAuthorization,
  combineAndVerifyAuthorization,
  type CeremonyConfig,
  type ProtocolEnvelope,
  type SealedShare,
  type ActionIntent,
} from '../src/index.js';

function shuffle<T>(arr: T[], seed: number): T[] {
  const copy = [...arr];
  let s = seed;
  for (let i = copy.length - 1; i > 0; i--) {
    s = (s * 1664525 + 1013904223) >>> 0;
    const j = s % (i + 1);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function runShuffledCeremony(config: CeremonyConfig, passphrase: string, seed: number) {
  const sessions = new Map(config.participants.map((p) => [p, new PatsCeremonySession(config, p)]));
  const byRound = new Map<number, ProtocolEnvelope[]>([
    [1, []],
    [2, []],
    [3, []],
  ]);

  for (const s of sessions.values()) {
    byRound.get(1)!.push(...s.start(passphrase));
  }

  for (const round of [1, 2, 3] as const) {
    const msgs = shuffle(byRound.get(round)!, seed + round);
    for (const env of msgs) {
      for (const [id, s] of sessions.entries()) {
        if (id === env.senderId || (env.recipientId && env.recipientId !== id)) continue;
        const { outgoing } = s.receive(env);
        for (const out of outgoing) {
          byRound.get(out.round)!.push(out);
        }
      }
    }
  }

  const shares: Record<string, SealedShare> = {};
  for (const [id, s] of sessions.entries()) {
    shares[id] = s.exportSealedShare();
  }
  return shares;
}

describe('Adversarial Fuzz & Property-Based Security Suite', () => {
  it('succeeds across multiple (t, n) topologies under shuffled delivery orders', () => {
    const cases: Array<{ t: number; n: number; seed: number }> = [
      { t: 2, n: 2, seed: 11 },
      { t: 2, n: 4, seed: 29 },
      { t: 3, n: 4, seed: 47 },
      { t: 4, n: 6, seed: 83 },
    ];

    for (const { t, n, seed } of cases) {
      const participants = Array.from({ length: n }, (_, i) => `node-${i + 1}`);
      const config: CeremonyConfig = {
        ceremonyId: `fuzz-${t}-of-${n}`,
        cofferId: `coffer-${t}-${n}`,
        threshold: t,
        participants,
        mode: 'distributed',
        kdfIterations: 500,
      };
      const shares = runShuffledCeremony(config, 'fuzz-passphrase-2026', seed);

      const expectedGroupKey = shares['node-1'].groupPublicKeyHex;
      for (const p of participants) {
        expect(shares[p].groupPublicKeyHex).toBe(expectedGroupKey);
      }

      // First t participants vs last t participants produce identical threshold action token
      const intent: ActionIntent = {
        actionId: `act-${t}-${n}`,
        cofferId: config.cofferId,
        actionType: 'physical_unlock',
        summary: 'Unlock safe',
        parametersHash: 'deadbeef',
        expiresAt: Date.now() + 60_000,
      };
      const firstT = participants.slice(0, t).map((p) => createPartialAuthorization(shares[p], intent));
      const lastT = participants.slice(n - t).map((p) => createPartialAuthorization(shares[p], intent));

      const proof1 = combineAndVerifyAuthorization(shares['node-1'].publicShares, t, intent, firstT);
      const proof2 = combineAndVerifyAuthorization(shares['node-1'].publicShares, t, intent, lastT);
      expect(proof1.combinedTokenHex).toBe(proof2.combinedTokenHex);
    }
  });

  it('rejects malformed curve points, out-of-range scalars, and cross-ceremony replays', () => {
    expect(() => hexToPoint('00'.repeat(33))).toThrow();
    expect(() => hexToPoint('02' + 'ff'.repeat(32))).toThrow();
    expect(() => hexToPoint('not-hex')).toThrow();
    expect(() => hexToScalar('ff'.repeat(32))).toThrow();
    expect(() => hexToScalar('zzzz')).toThrow();

    const cfgA: CeremonyConfig = {
      ceremonyId: 'cer-A',
      cofferId: 'cof-A',
      threshold: 2,
      participants: ['a', 'b'],
      mode: 'distributed',
      kdfIterations: 500,
    };
    const cfgB: CeremonyConfig = { ...cfgA, ceremonyId: 'cer-B' };

    const sA = new PatsCeremonySession(cfgA, 'a');
    const sB = new PatsCeremonySession(cfgB, 'b');
    const [envFromA] = sA.start('shared-pw');
    sB.start('shared-pw');

    expect(() => sB.receive(envFromA)).toThrow(/different ceremony/i);
  });

  it('rejects duplicate sender injection in Round 1', () => {
    const cfg: CeremonyConfig = {
      ceremonyId: 'cer-dup',
      cofferId: 'cof-dup',
      threshold: 2,
      participants: ['a', 'b', 'c'],
      mode: 'distributed',
      kdfIterations: 500,
    };
    const sA = new PatsCeremonySession(cfg, 'a');
    const sB = new PatsCeremonySession(cfg, 'b');
    const [envA] = sA.start('shared-pw');
    sB.start('shared-pw');
    sB.receive(envA);
    expect(() => sB.receive(envA)).toThrow(/Duplicate Round 1/i);
  });
});
