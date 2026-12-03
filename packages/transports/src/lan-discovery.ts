import dgram from 'node:dgram';
import { networkInterfaces } from 'node:os';
import { encodeJoinUri, parseJoinUri, type CeremonyDiscoveryBeacon } from './discovery.js';
import { LocalBlindRelayServer } from './ws-p2p.js';

export const DEFAULT_LAN_DISCOVERY_PORT = 53599;

export function getLocalLanIpv4(): string {
  const ifaces = networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    for (const info of entries ?? []) {
      if (info.family === 'IPv4' && !info.internal) {
        return info.address;
      }
    }
  }
  return '127.0.0.1';
}

export interface LanHostedCeremony {
  wsUrl: string;
  beacon: CeremonyDiscoveryBeacon;
  joinUri: string;
  stop: () => Promise<void>;
}

/**
 * Starts a local LAN WebSocket blind relay and broadcasts a zero-secret `cg-join://`
 * discovery beacon over local UDP so nearby phones & laptops auto-discover the room
 * with zero internet and zero manual IP configuration.
 */
export async function hostLanCeremony(params: {
  ceremonyId: string;
  cofferId: string;
  threshold: number;
  participants: string[];
  hostId: string;
  wsPort?: number;
  discoveryPort?: number;
  broadcastAddress?: string;
  intervalMs?: number;
}): Promise<LanHostedCeremony> {
  const relay = new LocalBlindRelayServer();
  const bindHost = params.broadcastAddress === '127.0.0.1' ? '127.0.0.1' : '0.0.0.0';
  const { port: actualWsPort } = await relay.start(params.wsPort ?? 0, bindHost);
  const advertisedIp = bindHost === '127.0.0.1' ? '127.0.0.1' : getLocalLanIpv4();
  const wsUrl = `ws://${advertisedIp}:${actualWsPort}`;

  const beacon: CeremonyDiscoveryBeacon = {
    version: 'cg-join-v1',
    ceremonyId: params.ceremonyId,
    cofferId: params.cofferId,
    threshold: params.threshold,
    participants: params.participants,
    hostId: params.hostId,
    transports: ['wifi-lan'],
    wsUrl,
  };
  const joinUri = encodeJoinUri(beacon);
  const payload = Buffer.from(joinUri, 'utf8');

  const discoveryPort = params.discoveryPort ?? DEFAULT_LAN_DISCOVERY_PORT;
  const targetAddr = params.broadcastAddress ?? '255.255.255.255';
  const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });

  await new Promise<void>((resolve, reject) => {
    sock.once('error', reject);
    sock.bind(0, () => {
      if (targetAddr === '255.255.255.255') {
        try {
          sock.setBroadcast(true);
        } catch {
          // Loopback/sandbox fallback
        }
      }
      resolve();
    });
  });

  const emitBeacon = () => {
    sock.send(payload, 0, payload.length, discoveryPort, targetAddr, () => {});
  };
  emitBeacon();
  const timer = setInterval(emitBeacon, params.intervalMs ?? 300);

  return {
    wsUrl,
    beacon,
    joinUri,
    stop: async () => {
      clearInterval(timer);
      await new Promise<void>((resolve) => sock.close(() => resolve()));
      await relay.stop();
    },
  };
}

/**
 * Listens for nearby CofferGuard LAN/Wi-Fi ceremony beacons.
 */
export async function discoverLanCeremonies(params?: {
  timeoutMs?: number;
  discoveryPort?: number;
  bindAddress?: string;
  stopAfterFirst?: boolean;
}): Promise<CeremonyDiscoveryBeacon[]> {
  const timeoutMs = params?.timeoutMs ?? 2000;
  const discoveryPort = params?.discoveryPort ?? DEFAULT_LAN_DISCOVERY_PORT;
  const bindAddress = params?.bindAddress ?? '0.0.0.0';
  const found = new Map<string, CeremonyDiscoveryBeacon>();

  const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });

  return new Promise((resolve, reject) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.close(() => resolve(Array.from(found.values())));
    };

    sock.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        sock.close(() => reject(err));
      }
    });

    sock.on('message', (msg) => {
      try {
        const beacon = parseJoinUri(msg.toString('utf8'));
        found.set(beacon.ceremonyId, beacon);
        if (params?.stopAfterFirst) {
          done();
        }
      } catch {
        // Ignore unrelated UDP packets
      }
    });

    const timer = setTimeout(done, timeoutMs);
    sock.bind(discoveryPort, bindAddress);
  });
}
