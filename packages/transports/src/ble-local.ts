import { bytesToUtf8, utf8ToBytes, type ProtocolEnvelope } from '@cofferguard/pats-core';
import type { TransportAdapter } from './interface.js';
import { computeCrc32 } from './reliable.js';

export const CG_BLE_SERVICE_UUID = '7c3f0001-4a51-4e6a-9c71-2a00c0ffe001';
export const CG_BLE_TX_CHAR_UUID = '7c3f0002-4a51-4e6a-9c71-2a00c0ffe001';
export const CG_BLE_RX_CHAR_UUID = '7c3f0003-4a51-4e6a-9c71-2a00c0ffe001';

export interface BleGattLink {
  writeChunk(chunk: Uint8Array): Promise<void>;
  onNotification(handler: (chunk: Uint8Array) => void): () => void;
  disconnect(): Promise<void>;
}

/**
 * MTU-aware BLE GATT framing transport for offline phone-to-phone and
 * phone-to-smart-safe PATS ceremonies (Stage 2 Physical OEM SDK).
 *
 * Frame header (6 bytes): [msgId: 2B][seq: 2B][total: 2B][payload: <= mtu-6]
 */
const MAX_BLE_CHUNKS_PER_MSG = 64;
const MAX_CONCURRENT_BLE_BUFFERS = 32;
const BLE_BUFFER_TTL_MS = 15_000;

export class BleLocalTransport implements TransportAdapter {
  public readonly kind = 'ble-local' as const;
  private handlers = new Set<(env: ProtocolEnvelope) => void>();
  private buffers = new Map<number, { total: number; createdAt: number; parts: Map<number, Uint8Array> }>();
  private unsubLink: () => void;

  constructor(
    private readonly link: BleGattLink,
    private readonly mtu = 180
  ) {
    this.unsubLink = this.link.onNotification((chunk) => this.handleChunk(chunk));
  }

  public async send(envelope: ProtocolEnvelope): Promise<void> {
    const json = JSON.stringify(envelope);
    const raw = utf8ToBytes(json);
    const maxBody = Math.max(16, this.mtu - 8);
    const total = Math.max(1, Math.ceil(raw.length / maxBody));
    // Deterministic CRC32 msgId allows retransmitted BLE chunks to merge with already-received chunks!
    const msgId = computeCrc32(json);

    for (let seq = 0; seq < total; seq++) {
      const slice = raw.slice(seq * maxBody, (seq + 1) * maxBody);
      const packet = new Uint8Array(8 + slice.length);
      const view = new DataView(packet.buffer);
      view.setUint32(0, msgId, false);
      view.setUint16(4, seq, false);
      view.setUint16(6, total, false);
      packet.set(slice, 8);
      await this.link.writeChunk(packet);
    }
  }

  private handleChunk(packet: Uint8Array): void {
    if (packet.length < 8) return;
    const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    const msgId = view.getUint32(0, false);
    const seq = view.getUint16(4, false);
    const total = view.getUint16(6, false);
    const body = packet.slice(8);

    // Reject malformed/OOB/DoS chunk headers
    if (total < 1 || total > MAX_BLE_CHUNKS_PER_MSG || seq >= total) return;

    const now = Date.now();
    // Evict expired partial buffers to bound memory against BLE flood attacks
    for (const [id, buf] of this.buffers.entries()) {
      if (now - buf.createdAt > BLE_BUFFER_TTL_MS) this.buffers.delete(id);
    }

    let entry = this.buffers.get(msgId);
    if (!entry) {
      if (this.buffers.size >= MAX_CONCURRENT_BLE_BUFFERS) {
        const oldestKey = this.buffers.keys().next().value;
        if (oldestKey !== undefined) this.buffers.delete(oldestKey);
      }
      entry = { total, createdAt: now, parts: new Map() };
      this.buffers.set(msgId, entry);
    }
    if (entry.total !== total) return;
    entry.parts.set(seq, body);

    if (entry.parts.size < entry.total) return;

    let totalLen = 0;
    for (let i = 0; i < entry.total; i++) {
      const part = entry.parts.get(i);
      if (!part) return;
      totalLen += part.length;
    }
    const assembled = new Uint8Array(totalLen);
    let offset = 0;
    for (let i = 0; i < entry.total; i++) {
      const part = entry.parts.get(i)!;
      assembled.set(part, offset);
      offset += part.length;
    }
    this.buffers.delete(msgId);

    try {
      const env = JSON.parse(bytesToUtf8(assembled)) as ProtocolEnvelope;
      for (const h of this.handlers) {
        h(env);
      }
    } catch {
      // Ignore malformed JSON frames safely without crashing listener
    }
  }

  public onReceive(handler: (envelope: ProtocolEnvelope) => void): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  public async close(): Promise<void> {
    this.unsubLink();
    this.handlers.clear();
    await this.link.disconnect();
  }
}
