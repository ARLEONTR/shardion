import { describe, it, expect } from 'vitest';
import { PatsCeremonySession, type CeremonyConfig } from '@cofferguard/pats-core';
import { BleLocalTransport, runCeremonyOverTransport, type BleGattLink } from '../src/index.js';

describe('BLE GATT Local Transport (MTU-chunked offline dual-control)', () => {
  it('completes a (2, 3) PATS ceremony over simulated 64-byte MTU BLE GATT links', async () => {
    const subscribers: Array<(chunk: Uint8Array) => void> = [];
    const makeLink = (myIdx: number): BleGattLink => ({
      writeChunk: async (chunk) => {
        for (let i = 0; i < subscribers.length; i++) {
          if (i !== myIdx) {
            queueMicrotask(() => subscribers[i](new Uint8Array(chunk)));
          }
        }
      },
      onNotification: (h) => {
        subscribers[myIdx] = h;
        return () => {};
      },
      disconnect: async () => {},
    });

    const t0 = new BleLocalTransport(makeLink(0), 64);
    const t1 = new BleLocalTransport(makeLink(1), 64);
    const t2 = new BleLocalTransport(makeLink(2), 64);

    const cfg: CeremonyConfig = {
      ceremonyId: 'ble-cer-01',
      cofferId: 'safe-ankara-01',
      threshold: 2,
      participants: ['op1', 'op2', 'sup1'],
      mode: 'distributed',
      kdfIterations: 500,
    };

    const [s0, s1, s2] = await Promise.all([
      runCeremonyOverTransport(new PatsCeremonySession(cfg, 'op1'), 'safe-ble-pass', t0),
      runCeremonyOverTransport(new PatsCeremonySession(cfg, 'op2'), 'safe-ble-pass', t1),
      runCeremonyOverTransport(new PatsCeremonySession(cfg, 'sup1'), 'safe-ble-pass', t2),
    ]);

    expect(s0.groupPublicKeyHex).toBe(s1.groupPublicKeyHex);
    expect(s1.groupPublicKeyHex).toBe(s2.groupPublicKeyHex);
  });
});
