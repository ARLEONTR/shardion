import { describe, it, expect } from 'vitest';
import {
  enforceProximityDistance,
  selectOptimalProximityChannel,
} from '../src/index.js';

describe('Sprint P6: ProximityTransportOrchestrator & UWB Anti-Relay Distance Gate', () => {
  it('selects optimal channel across all 6 physical interop scenarios', () => {
    // 1. Mixed devices on office Wi-Fi -> wifi-lan
    expect(
      selectOptimalProximityChannel([
        { deviceId: 'a', os: 'ios', wifiLanAvailable: true, bleAvailable: true, cameraQrAvailable: true },
        { deviceId: 'b', os: 'android', wifiLanAvailable: true, bleAvailable: true, cameraQrAvailable: true },
        { deviceId: 'c', os: 'desktop', wifiLanAvailable: true, bleAvailable: false, cameraQrAvailable: true },
      ]).channel
    ).toBe('wifi-lan');

    // 2. All iOS, no Wi-Fi router -> Apple MultipeerConnectivity
    expect(
      selectOptimalProximityChannel([
        { deviceId: 'a', os: 'ios', wifiLanAvailable: false, bleAvailable: true, cameraQrAvailable: true },
        { deviceId: 'b', os: 'ios', wifiLanAvailable: false, bleAvailable: true, cameraQrAvailable: true },
      ]).channel
    ).toBe('multipeer');

    // 3. All Android, no Wi-Fi router -> Google Nearby P2P_CLUSTER
    expect(
      selectOptimalProximityChannel([
        { deviceId: 'a', os: 'android', wifiLanAvailable: false, bleAvailable: true, cameraQrAvailable: true },
        { deviceId: 'b', os: 'android', wifiLanAvailable: false, bleAvailable: true, cameraQrAvailable: true },
      ]).channel
    ).toBe('nearby');

    // 4. Mixed iOS + Android + ESP32 Lock, no Wi-Fi -> BLE GATT Star Mesh
    expect(
      selectOptimalProximityChannel([
        { deviceId: 'a', os: 'ios', wifiLanAvailable: false, bleAvailable: true, cameraQrAvailable: true },
        { deviceId: 'b', os: 'android', wifiLanAvailable: false, bleAvailable: true, cameraQrAvailable: true },
        { deviceId: 'safe', os: 'embedded-lock', wifiLanAvailable: false, bleAvailable: true, cameraQrAvailable: false },
      ]).channel
    ).toBe('ble-mesh');

    // 5. Airplane mode / SCIF (no Wi-Fi, no BLE) -> Optical Air-Gap QR
    expect(
      selectOptimalProximityChannel([
        { deviceId: 'a', os: 'ios', wifiLanAvailable: false, bleAvailable: false, cameraQrAvailable: true },
        { deviceId: 'b', os: 'desktop', wifiLanAvailable: false, bleAvailable: false, cameraQrAvailable: true },
      ]).channel
    ).toBe('qr-airgap');
  });

  it('enforces UWB distance bounding to block remote BLE relay / Mafia-fraud attacks', () => {
    const now = Date.now();

    // Legitimate custodian standing 0.85m from smart safe -> ALLOWED
    const ok = enforceProximityDistance(
      { peerId: 'safe-1', distanceMeters: 0.85, measuredAt: now - 400, source: 'apple-uwb' },
      1.5,
      { now, requireUwb: true }
    );
    expect(ok.allowed).toBe(true);

    // Remote BLE relay attacker 3.4m away -> BLOCKED
    const tooFar = enforceProximityDistance(
      { peerId: 'safe-1', distanceMeters: 3.4, measuredAt: now - 200, source: 'apple-uwb' },
      1.5,
      { now, requireUwb: true }
    );
    expect(tooFar.allowed).toBe(false);
    expect(tooFar.reason).toContain('relay attack');

    // Stale reading (8s old) -> BLOCKED
    const stale = enforceProximityDistance(
      { peerId: 'safe-1', distanceMeters: 0.5, measuredAt: now - 8_000, source: 'android-uwb' },
      1.5,
      { now, maxReadingAgeMs: 5_000, requireUwb: true }
    );
    expect(stale.allowed).toBe(false);
    expect(stale.reason).toContain('stale');

    // Downgrade attempt to spoofable BLE RSSI when UWB required -> BLOCKED
    const rssi = enforceProximityDistance(
      { peerId: 'safe-1', distanceMeters: 0.5, measuredAt: now - 100, source: 'ble-rssi-estimate' },
      1.5,
      { now, requireUwb: true }
    );
    expect(rssi.allowed).toBe(false);
    expect(rssi.reason).toContain('requires hardware UWB');
  });
});
