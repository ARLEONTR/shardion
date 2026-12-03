/**
 * CofferGuard Proximity Discovery & Bootstrap URI (`cg-join://`)
 *
 * SECURITY INVARIANT: Discovery beacons carry ONLY public room metadata and
 * transport endpoints — NEVER ceremony passphrases, secrets, or key shares.
 */

export type ProximityTransportHint =
  | 'wifi-lan'
  | 'ble-mesh'
  | 'multipeer'
  | 'nearby'
  | 'qr-airgap'
  | 'blind-relay';

export interface CeremonyDiscoveryBeacon {
  version: 'cg-join-v1';
  ceremonyId: string;
  cofferId: string;
  threshold: number;
  participants: string[];
  hostId: string;
  transports: ProximityTransportHint[];
  /** Optional local LAN WebSocket URL e.g. ws://192.168.1.42:49152 */
  wsUrl?: string;
  /** Optional BLE GATT Service UUID */
  bleServiceUuid?: string;
  /** Optional UWB anti-relay maximum distance in meters */
  maxProximityMeters?: number;
}

const FORBIDDEN_SECRET_KEYS = ['passphrase', 'password', 'secret', 'share', 'shareHex', 'key'];

export function encodeJoinUri(beacon: CeremonyDiscoveryBeacon): string {
  const rawKeys = Object.keys(beacon as unknown as Record<string, unknown>);
  for (const k of rawKeys) {
    if (FORBIDDEN_SECRET_KEYS.includes(k)) {
      throw new Error(`Security violation: discovery beacon must never contain "${k}"`);
    }
  }

  const params: string[] = [
    `v=${encodeURIComponent(beacon.version)}`,
    `cid=${encodeURIComponent(beacon.ceremonyId)}`,
    `cof=${encodeURIComponent(beacon.cofferId)}`,
    `t=${beacon.threshold}`,
    `p=${encodeURIComponent(beacon.participants.join(','))}`,
    `h=${encodeURIComponent(beacon.hostId)}`,
    `tr=${encodeURIComponent(beacon.transports.join(','))}`,
  ];
  if (beacon.wsUrl) params.push(`ws=${encodeURIComponent(beacon.wsUrl)}`);
  if (beacon.bleServiceUuid) params.push(`ble=${encodeURIComponent(beacon.bleServiceUuid)}`);
  if (beacon.maxProximityMeters !== undefined) {
    params.push(`uwb=${beacon.maxProximityMeters}`);
  }
  return `cg-join://ceremony?${params.join('&')}`;
}

export function parseJoinUri(uri: string): CeremonyDiscoveryBeacon {
  const trimmed = uri.trim();
  const match = /^cg-join:\/\/ceremony\?(.+)$/i.exec(trimmed);
  if (!match) {
    throw new Error('Invalid CofferGuard discovery URI (expected cg-join://ceremony?...)');
  }

  const map = new Map<string, string>();
  for (const pair of match[1].split('&')) {
    const eq = pair.indexOf('=');
    if (eq === -1) continue;
    const k = decodeURIComponent(pair.slice(0, eq));
    const v = decodeURIComponent(pair.slice(eq + 1));
    if (FORBIDDEN_SECRET_KEYS.includes(k.toLowerCase())) {
      throw new Error(`Rejected insecure discovery URI containing "${k}"`);
    }
    map.set(k, v);
  }

  const ceremonyId = map.get('cid');
  const cofferId = map.get('cof');
  const threshold = Number(map.get('t'));
  const participants = (map.get('p') ?? '').split(',').filter(Boolean);
  const hostId = map.get('h');
  const transports = (map.get('tr') ?? '').split(',').filter(Boolean) as ProximityTransportHint[];

  if (!ceremonyId || !cofferId || !hostId || !Number.isInteger(threshold) || threshold < 2 || participants.length < threshold) {
    throw new Error('Incomplete or invalid CofferGuard discovery URI parameters');
  }

  return {
    version: 'cg-join-v1',
    ceremonyId,
    cofferId,
    threshold,
    participants,
    hostId,
    transports,
    ...(map.get('ws') ? { wsUrl: map.get('ws') } : {}),
    ...(map.get('ble') ? { bleServiceUuid: map.get('ble') } : {}),
    ...(map.get('uwb') ? { maxProximityMeters: Number(map.get('uwb')) } : {}),
  };
}
