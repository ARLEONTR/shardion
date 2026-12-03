import { describe, it, expect } from 'vitest';
import { PatsCeremonySession, type CeremonyConfig } from '@cofferguard/pats-core';
import {
  hostLanCeremony,
  discoverLanCeremonies,
  WebSocketTransport,
  runCeremonyOverTransport,
} from '../src/index.js';

describe('Sprint P3: Local Wi-Fi / LAN Auto-Discovery & Embedded Blind Host', () => {
  it('auto-discovers a LAN ceremony beacon and completes (2, 3) PATS over the discovered endpoint', async () => {
    const testDiscoveryPort = 54611;
    const hosted = await hostLanCeremony({
      ceremonyId: 'lan-auto-001',
      cofferId: 'coffer-boardroom-wifi',
      threshold: 2,
      participants: ['host', 'peer1', 'peer2'],
      hostId: 'host',
      discoveryPort: testDiscoveryPort,
      broadcastAddress: '127.0.0.1',
      intervalMs: 80,
    });

    try {
      const discovered = await discoverLanCeremonies({
        discoveryPort: testDiscoveryPort,
        bindAddress: '127.0.0.1',
        timeoutMs: 2000,
        stopAfterFirst: true,
      });

      expect(discovered).toHaveLength(1);
      const room = discovered[0];
      expect(room.ceremonyId).toBe('lan-auto-001');
      expect(room.wsUrl).toBe(hosted.wsUrl);

      const cfg: CeremonyConfig = {
        ceremonyId: room.ceremonyId,
        cofferId: room.cofferId,
        threshold: room.threshold,
        participants: room.participants,
        mode: 'distributed',
        kdfIterations: 500,
      };

      const t0 = new WebSocketTransport(room.wsUrl!, room.ceremonyId);
      const t1 = new WebSocketTransport(room.wsUrl!, room.ceremonyId);
      const t2 = new WebSocketTransport(room.wsUrl!, room.ceremonyId);

      const [s0, s1, s2] = await Promise.all([
        runCeremonyOverTransport(new PatsCeremonySession(cfg, 'host'), 'wifi-room-pass', t0),
        runCeremonyOverTransport(new PatsCeremonySession(cfg, 'peer1'), 'wifi-room-pass', t1),
        runCeremonyOverTransport(new PatsCeremonySession(cfg, 'peer2'), 'wifi-room-pass', t2),
      ]);

      await Promise.all([t0.close(), t1.close(), t2.close()]);
      expect(s0.groupPublicKeyHex).toBe(s1.groupPublicKeyHex);
      expect(s1.groupPublicKeyHex).toBe(s2.groupPublicKeyHex);
    } finally {
      await hosted.stop();
    }
  });
});
