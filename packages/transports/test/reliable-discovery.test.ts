import { describe, it, expect } from 'vitest';
import { PatsCeremonySession, type CeremonyConfig, type ProtocolEnvelope } from '@cofferguard/pats-core';
import {
  ReliableEnvelopeTransport,
  encodeJoinUri,
  parseJoinUri,
  runCeremonyOverTransport,
  type TransportAdapter,
} from '../src/index.js';

/**
 * Simulates a harsh RF environment (35% packet drops + random 0-35ms delivery jitter).
 */
class LossyRadioBus {
  private subscribers = new Set<(env: ProtocolEnvelope) => void>();
  private rngState = 1337;

  constructor(private readonly dropProbability = 0.35) {}

  private nextRandom(): number {
    this.rngState = (this.rngState * 1664525 + 1013904223) >>> 0;
    return this.rngState / 0xffffffff;
  }

  public createAdapter(): TransportAdapter {
    const handlers = new Set<(env: ProtocolEnvelope) => void>();
    const dispatch = (env: ProtocolEnvelope) => {
      if (this.nextRandom() < this.dropProbability) {
        return; // Simulate radio packet loss!
      }
      const jitterMs = Math.floor(this.nextRandom() * 25);
      setTimeout(() => {
        for (const h of handlers) h(JSON.parse(JSON.stringify(env)));
      }, jitterMs);
    };
    this.subscribers.add(dispatch);

    return {
      kind: 'ble-local',
      send: async (env) => {
        for (const sub of this.subscribers) sub(env);
      },
      onReceive: (h) => {
        handlers.add(h);
        return () => handlers.delete(h);
      },
      close: async () => {
        handlers.clear();
        this.subscribers.delete(dispatch);
      },
    };
  }
}

describe('Sprint P1: ReliableEnvelopeTransport & cg-join:// Discovery Beacons', () => {
  it('completes a (2, 3) PATS ceremony reliably despite 35% RF packet loss and reordering', async () => {
    const bus = new LossyRadioBus(0.35);
    const config: CeremonyConfig = {
      ceremonyId: 'lossy-rf-001',
      cofferId: 'coffer-rf-test',
      threshold: 2,
      participants: ['alice', 'bob', 'carol'],
      mode: 'distributed',
      kdfIterations: 500,
    };

    const tA = new ReliableEnvelopeTransport(bus.createAdapter(), {
      expectedAcks: 2,
      initialRetryMs: 40,
      maxRetries: 10,
    });
    const tB = new ReliableEnvelopeTransport(bus.createAdapter(), {
      expectedAcks: 2,
      initialRetryMs: 40,
      maxRetries: 10,
    });
    const tC = new ReliableEnvelopeTransport(bus.createAdapter(), {
      expectedAcks: 2,
      initialRetryMs: 40,
      maxRetries: 10,
    });

    try {
      const [sA, sB, sC] = await Promise.all([
        runCeremonyOverTransport(new PatsCeremonySession(config, 'alice'), 'rf-pass-2026', tA, 15_000),
        runCeremonyOverTransport(new PatsCeremonySession(config, 'bob'), 'rf-pass-2026', tB, 15_000),
        runCeremonyOverTransport(new PatsCeremonySession(config, 'carol'), 'rf-pass-2026', tC, 15_000),
      ]);

      expect(sA.groupPublicKeyHex).toBe(sB.groupPublicKeyHex);
      expect(sB.groupPublicKeyHex).toBe(sC.groupPublicKeyHex);
      expect(sA.transcriptHash).toBe(sC.transcriptHash);
    } finally {
      await Promise.all([tA.close(), tB.close(), tC.close()]);
    }
  });

  it('encodes & parses cg-join:// discovery URIs and blocks any secret/passphrase leakage', () => {
    const uri = encodeJoinUri({
      version: 'cg-join-v1',
      ceremonyId: 'cer-room-42',
      cofferId: 'coffer-boardroom',
      threshold: 2,
      participants: ['ertan', 'cansu', 'adnan'],
      hostId: 'ertan',
      transports: ['wifi-lan', 'ble-mesh', 'qr-airgap'],
      wsUrl: 'ws://192.168.1.42:49152',
      bleServiceUuid: '7c3f0001-4a51-4e6a-9c71-2a00c0ffe001',
      maxProximityMeters: 1.5,
    });

    const parsed = parseJoinUri(uri);
    expect(parsed.ceremonyId).toBe('cer-room-42');
    expect(parsed.transports).toEqual(['wifi-lan', 'ble-mesh', 'qr-airgap']);
    expect(parsed.maxProximityMeters).toBe(1.5);

    // Reject insecure URIs trying to smuggle a passphrase
    expect(() => parseJoinUri(`${uri}&passphrase=leaked`)).toThrow(/insecure discovery URI/i);
  });
});
