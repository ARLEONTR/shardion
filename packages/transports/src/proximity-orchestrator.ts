import type { ProximityTransportHint } from './discovery.js';

export interface UwbRangingReading {
  peerId: string;
  distanceMeters: number;
  azimuthDeg?: number;
  measuredAt: number;
  source: 'apple-uwb' | 'android-uwb' | 'ble-rssi-estimate';
}

export interface ProximityDistanceCheckResult {
  allowed: boolean;
  reason: string;
  distanceMeters: number;
}

/**
 * Enforces physical distance bounding (anti-relay / Mafia-fraud defense).
 * Prevents a remote attacker from relaying BLE packets over the internet from
 * a victim's phone to a physical smart safe or custodian ceremony.
 */
export function enforceProximityDistance(
  reading: UwbRangingReading | null | undefined,
  maxProximityMeters: number,
  options: { now?: number; maxReadingAgeMs?: number; requireUwb?: boolean } = {}
): ProximityDistanceCheckResult {
  const now = options.now ?? Date.now();
  const maxAgeMs = options.maxReadingAgeMs ?? 5_000;

  if (!reading) {
    return {
      allowed: false,
      reason: 'Missing physical proximity ranging measurement',
      distanceMeters: Infinity,
    };
  }
  if (options.requireUwb && reading.source === 'ble-rssi-estimate') {
    return {
      allowed: false,
      reason: 'Policy requires hardware UWB ranging (BLE RSSI estimate rejected)',
      distanceMeters: reading.distanceMeters,
    };
  }
  if (now - reading.measuredAt > maxAgeMs) {
    return {
      allowed: false,
      reason: `Proximity reading is stale (${now - reading.measuredAt}ms > ${maxAgeMs}ms)`,
      distanceMeters: reading.distanceMeters,
    };
  }
  if (!Number.isFinite(reading.distanceMeters) || reading.distanceMeters < 0) {
    return {
      allowed: false,
      reason: 'Invalid distance reading',
      distanceMeters: reading.distanceMeters,
    };
  }
  if (reading.distanceMeters > maxProximityMeters) {
    return {
      allowed: false,
      reason: `Possible relay attack: peer is ${reading.distanceMeters.toFixed(2)}m away (limit ${maxProximityMeters}m)`,
      distanceMeters: reading.distanceMeters,
    };
  }
  return {
    allowed: true,
    reason: `Verified physical proximity (${reading.distanceMeters.toFixed(2)}m <= ${maxProximityMeters}m via ${reading.source})`,
    distanceMeters: reading.distanceMeters,
  };
}

export interface DeviceRadioProfile {
  deviceId: string;
  os: 'ios' | 'android' | 'desktop' | 'embedded-lock';
  wifiLanAvailable: boolean;
  bleAvailable: boolean;
  cameraQrAvailable: boolean;
  uwbAvailable?: boolean;
}

/**
 * Deterministically selects the fastest mutually-supported zero-cloud proximity channel
 * across any heterogeneous set of custodian devices:
 *   1. Local Wi-Fi / LAN mDNS (fastest, cross-platform)
 *   2. iOS MultipeerConnectivity (routerless AWDL Wi-Fi Direct if all iOS)
 *   3. Android Nearby Connections (routerless Wi-Fi Direct if all Android)
 *   4. BLE GATT Star Mesh (universal cross-platform zero-router fallback)
 *   5. Optical Air-Gap QR (zero-RF fallback)
 */
export function selectOptimalProximityChannel(
  devices: DeviceRadioProfile[]
): { channel: ProximityTransportHint; reason: string } {
  if (devices.length === 0) {
    return { channel: 'qr-airgap', reason: 'No peer radio profiles provided' };
  }

  if (devices.every((d) => d.wifiLanAvailable)) {
    return {
      channel: 'wifi-lan',
      reason: 'All devices share local Wi-Fi/LAN — sub-second mDNS + local WS ceremony',
    };
  }

  if (devices.every((d) => d.os === 'ios' && d.bleAvailable)) {
    return {
      channel: 'multipeer',
      reason: 'All iOS devices without Wi-Fi AP — using Apple AWDL MultipeerConnectivity',
    };
  }

  if (devices.every((d) => d.os === 'android' && d.bleAvailable)) {
    return {
      channel: 'nearby',
      reason: 'All Android devices without Wi-Fi AP — using Google Nearby P2P_CLUSTER',
    };
  }

  if (devices.every((d) => d.bleAvailable)) {
    return {
      channel: 'ble-mesh',
      reason: 'Mixed OS / embedded lock without Wi-Fi router — using Cross-Platform BLE GATT Star Mesh',
    };
  }

  if (devices.every((d) => d.cameraQrAvailable)) {
    return {
      channel: 'qr-airgap',
      reason: 'Airplane / Zero-RF environment — using Animated Optical QR (cg-ur:)',
    };
  }

  return {
    channel: 'blind-relay',
    reason: 'No shared physical proximity radio available — falling back to zero-trust Blind Relay',
  };
}
