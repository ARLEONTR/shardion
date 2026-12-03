import { describe, it, expect } from 'vitest';
import { PatsCeremonySession, type CeremonyConfig } from '@cofferguard/pats-core';
import {
  InMemoryP2PBus,
  LocalBlindRelayServer,
  WebSocketTransport,
  QrAirGapTransport,
  runCeremonyOverTransport,
} from '../src/index.js';

describe('Pluggable Zero-Trust Transports', () => {
  it('completes a (2, 3) PATS ceremony over real TCP WebSocket LAN P2P relay', async () => {
    const server = new LocalBlindRelayServer();
    const { url } = await server.start(0);

    try {
      const config: CeremonyConfig = {
        ceremonyId: 'ws-cer-001',
        cofferId: 'coffer-ws',
        threshold: 2,
        participants: ['alice', 'bob', 'carol'],
        mode: 'distributed',
        kdfIterations: 1000,
      };

      const tA = new WebSocketTransport(url, config.ceremonyId);
      const tB = new WebSocketTransport(url, config.ceremonyId);
      const tC = new WebSocketTransport(url, config.ceremonyId);

      const [sA, sB, sC] = await Promise.all([
        runCeremonyOverTransport(new PatsCeremonySession(config, 'alice'), 'lan-pass-2026', tA),
        runCeremonyOverTransport(new PatsCeremonySession(config, 'bob'), 'lan-pass-2026', tB),
        runCeremonyOverTransport(new PatsCeremonySession(config, 'carol'), 'lan-pass-2026', tC),
      ]);

      await Promise.all([tA.close(), tB.close(), tC.close()]);

      expect(sA.groupPublicKeyHex).toBe(sB.groupPublicKeyHex);
      expect(sB.groupPublicKeyHex).toBe(sC.groupPublicKeyHex);
      expect(sA.transcriptHash).toBe(sC.transcriptHash);
      expect(server.getOpaqueTranscriptCount(config.ceremonyId)).toBeGreaterThanOrEqual(6);
    } finally {
      await server.stop();
    }
  });

  it('completes a (2, 3) PATS ceremony completely offline via chunked Air-Gapped QR frames', async () => {
    const config: CeremonyConfig = {
      ceremonyId: 'qr-cer-001',
      cofferId: 'coffer-airgap',
      threshold: 2,
      participants: ['dev1', 'dev2', 'dev3'],
      mode: 'distributed',
      kdfIterations: 1000,
    };

    const transports: QrAirGapTransport[] = [];
    const broadcastQr = (senderIdx: number, frames: { frameString: string }[]) => {
      for (let i = 0; i < transports.length; i++) {
        if (i === senderIdx) continue;
        for (const f of frames) {
          queueMicrotask(() => transports[i].scanFrame(f.frameString));
        }
      }
    };

    transports.push(new QrAirGapTransport((frames) => broadcastQr(0, frames)));
    transports.push(new QrAirGapTransport((frames) => broadcastQr(1, frames)));
    transports.push(new QrAirGapTransport((frames) => broadcastQr(2, frames)));

    const [s1, s2, s3] = await Promise.all([
      runCeremonyOverTransport(new PatsCeremonySession(config, 'dev1'), 'airgap-secret', transports[0]),
      runCeremonyOverTransport(new PatsCeremonySession(config, 'dev2'), 'airgap-secret', transports[1]),
      runCeremonyOverTransport(new PatsCeremonySession(config, 'dev3'), 'airgap-secret', transports[2]),
    ]);

    expect(s1.groupPublicKeyHex).toBe(s2.groupPublicKeyHex);
    expect(s2.groupPublicKeyHex).toBe(s3.groupPublicKeyHex);
  });

  it('completes a (2, 3) ceremony over InMemoryP2PBus', async () => {
    const bus = new InMemoryP2PBus();
    const config: CeremonyConfig = {
      ceremonyId: 'mem-cer-001',
      cofferId: 'coffer-mem',
      threshold: 2,
      participants: ['a', 'b', 'c'],
      mode: 'distributed',
      kdfIterations: 1000,
    };
    const [sa, sb, sc] = await Promise.all([
      runCeremonyOverTransport(new PatsCeremonySession(config, 'a'), 'pass-xyz', bus.createAdapter()),
      runCeremonyOverTransport(new PatsCeremonySession(config, 'b'), 'pass-xyz', bus.createAdapter()),
      runCeremonyOverTransport(new PatsCeremonySession(config, 'c'), 'pass-xyz', bus.createAdapter()),
    ]);
    expect(sa.groupPublicKeyHex).toBe(sb.groupPublicKeyHex);
    expect(sb.groupPublicKeyHex).toBe(sc.groupPublicKeyHex);
  });
});
