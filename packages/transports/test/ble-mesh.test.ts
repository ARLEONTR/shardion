import { describe, it, expect } from 'vitest';
import {
  PatsCeremonySession,
  createPartialAuthorization,
  type ActionIntent,
  type CeremonyConfig,
} from '@cofferguard/pats-core';
import {
  BleStarMeshHub,
  createReliableBleTransport,
  buildBleSmartLockPacket,
  runCeremonyOverTransport,
} from '../src/index.js';

describe('Sprint P4: Cross-Platform BLE GATT Star Mesh & Smart-Lock Unlock', () => {
  it('completes a (2, 3) iOS+Android BLE Star Mesh ceremony over 64B MTU with 15% packet drops and builds Rust lock unlock packet', async () => {
    const hub = new BleStarMeshHub(0.15);
    const config: CeremonyConfig = {
      ceremonyId: 'ble-mesh-001',
      cofferId: 'safe-ankara-vault',
      threshold: 2,
      participants: ['iphone-host', 'android-peer', 'iphone-peer'],
      mode: 'distributed',
      kdfIterations: 500,
    };

    const t0 = createReliableBleTransport(hub.connectPeer('iphone-host'), {
      mtu: 64,
      expectedAcks: 2,
      initialRetryMs: 30,
    });
    const t1 = createReliableBleTransport(hub.connectPeer('android-peer'), {
      mtu: 64,
      expectedAcks: 2,
      initialRetryMs: 30,
    });
    const t2 = createReliableBleTransport(hub.connectPeer('iphone-peer'), {
      mtu: 64,
      expectedAcks: 2,
      initialRetryMs: 30,
    });

    try {
      const [s0, s1, s2] = await Promise.all([
        runCeremonyOverTransport(new PatsCeremonySession(config, 'iphone-host'), 'ble-pass-2026', t0),
        runCeremonyOverTransport(new PatsCeremonySession(config, 'android-peer'), 'ble-pass-2026', t1),
        runCeremonyOverTransport(new PatsCeremonySession(config, 'iphone-peer'), 'ble-pass-2026', t2),
      ]);

      expect(s0.groupPublicKeyHex).toBe(s1.groupPublicKeyHex);
      expect(s1.groupPublicKeyHex).toBe(s2.groupPublicKeyHex);

      // Build offline BLE Smart-Lock unlock packet compatible with rust/pats-core-rs
      const nonce = 'ble-lock-nonce-0042';
      const intent: ActionIntent = {
        actionId: nonce,
        cofferId: config.cofferId,
        actionType: 'physical_unlock',
        summary: 'Unlock Safe #4',
        parametersHash: nonce,
        expiresAt: Date.now() + 60_000,
      };
      const packet = buildBleSmartLockPacket(config.cofferId, nonce, [
        createPartialAuthorization(s0, intent),
        createPartialAuthorization(s1, intent),
      ]);
      expect(packet.format).toBe('cg-ble-unlock-v1');
      expect(packet.partials).toHaveLength(2);
      expect(packet.partials[0].dleq_proof.r1_hex).toHaveLength(66);
    } finally {
      await Promise.all([t0.close(), t1.close(), t2.close()]);
    }
  });
});
