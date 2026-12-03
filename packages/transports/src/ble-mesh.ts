import type { PartialAuthorization } from '@cofferguard/pats-core';
import { BleLocalTransport, type BleGattLink } from './ble-local.js';
import { ReliableEnvelopeTransport } from './reliable.js';

/**
 * Star-topology BLE GATT Mesh Hub (runs on the Host Phone's BLE Peripheral GATT Server).
 * Routes raw MTU-sized GATT chunks between the Host and all connected BLE Centrals
 * (iOS and Android alike) without inspecting or learning any key material.
 */
export class BleStarMeshHub {
  private peers = new Map<string, (chunk: Uint8Array) => void>();
  private rng = 4242;

  constructor(private readonly dropRate = 0) {}

  private shouldDrop(): boolean {
    if (this.dropRate <= 0) return false;
    this.rng = (this.rng * 1664525 + 1013904223) >>> 0;
    return this.rng / 0xffffffff < this.dropRate;
  }

  public connectPeer(peerId: string): BleGattLink {
    return {
      writeChunk: async (chunk: Uint8Array) => {
        for (const [otherId, handler] of this.peers.entries()) {
          if (otherId === peerId) continue;
          if (this.shouldDrop()) continue;
          const copy = new Uint8Array(chunk);
          Promise.resolve().then(() => handler(copy));
        }
      },
      onNotification: (handler: (chunk: Uint8Array) => void) => {
        this.peers.set(peerId, handler);
        return () => {
          this.peers.delete(peerId);
        };
      },
      disconnect: async () => {
        this.peers.delete(peerId);
      },
    };
  }
}

export function createReliableBleTransport(
  link: BleGattLink,
  options: { mtu?: number; expectedAcks?: number; initialRetryMs?: number } = {}
): ReliableEnvelopeTransport {
  const rawBle = new BleLocalTransport(link, options.mtu ?? 180);
  return new ReliableEnvelopeTransport(rawBle, {
    expectedAcks: options.expectedAcks ?? 1,
    initialRetryMs: options.initialRetryMs ?? 80,
    maxRetries: 8,
  });
}

export interface BleSmartLockPacket {
  format: 'cg-ble-unlock-v1';
  cofferId: string;
  challengeNonce: string;
  partials: Array<{
    participant_id: string;
    index: number;
    partial_point_hex: string;
    dleq_proof: { r1_hex: string; r2_hex: string; s_hex: string };
  }>;
}

/**
 * Serializes CofferGuard DLEQ partial authorizations into the exact snake_case wire
 * structure verified by the Rust embedded smart-lock verifier (`rust/pats-core-rs`).
 */
export function buildBleSmartLockPacket(
  cofferId: string,
  challengeNonce: string,
  partials: PartialAuthorization[]
): BleSmartLockPacket {
  return {
    format: 'cg-ble-unlock-v1',
    cofferId,
    challengeNonce,
    partials: partials.map((p) => ({
      participant_id: p.participantId,
      index: p.index,
      partial_point_hex: p.partialPointHex,
      dleq_proof: {
        r1_hex: p.dleqProof.r1Hex,
        r2_hex: p.dleqProof.r2Hex,
        s_hex: p.dleqProof.sHex,
      },
    })),
  };
}
