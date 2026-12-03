import type { ProtocolEnvelope } from '@cofferguard/pats-core';
import type { TransportAdapter, TransportKind } from './interface.js';

interface ReliableWireFrame {
  __cgRel: 1;
  kind: 'data' | 'ack';
  packetId: string;
  senderTag: string;
  crc32: number;
  envelope?: ProtocolEnvelope;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(str: string): number {
  let crc = 0xffffffff;
  for (let i = 0; i < str.length; i++) {
    crc = CRC_TABLE[(crc ^ str.charCodeAt(i)) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export interface ReliableOptions {
  /** Number of peers expected to ACK each broadcast (default 1 for point-to-point / hub) */
  expectedAcks?: number;
  initialRetryMs?: number;
  maxRetries?: number;
}

/**
 * Adds CRC32 integrity checks, packet deduplication, explicit ACKs, and exponential
 * backoff retransmissions over any lossy radio transport (BLE, Wi-Fi UDP/P2P, NFC).
 */
export class ReliableEnvelopeTransport implements TransportAdapter {
  public readonly kind: TransportKind;
  private readonly senderTag: string;
  private readonly expectedAcks: number;
  private readonly initialRetryMs: number;
  private readonly maxRetries: number;

  private handlers = new Set<(env: ProtocolEnvelope) => void>();
  private seenPacketIds = new Set<string>();
  private pendingAcks = new Map<
    string,
    { ackedBy: Set<string>; timer: ReturnType<typeof setTimeout>; attempts: number; frame: ReliableWireFrame }
  >();
  private seq = 0;
  private unsubInner: () => void;
  private closed = false;

  constructor(
    private readonly inner: TransportAdapter,
    options: ReliableOptions = {}
  ) {
    this.kind = inner.kind;
    this.senderTag = `node-${Math.floor(Math.random() * 0xffffffff).toString(16)}`;
    this.expectedAcks = options.expectedAcks ?? 1;
    this.initialRetryMs = options.initialRetryMs ?? 120;
    this.maxRetries = options.maxRetries ?? 6;

    this.unsubInner = this.inner.onReceive((raw) => {
      this.handleIncoming(raw as unknown as ReliableWireFrame | ProtocolEnvelope);
    });
  }

  public async send(envelope: ProtocolEnvelope): Promise<void> {
    if (this.closed) return;
    const packetId = `${this.senderTag}-${++this.seq}`;
    const crc32 = computeCrc32(JSON.stringify(envelope));
    const frame: ReliableWireFrame = {
      __cgRel: 1,
      kind: 'data',
      packetId,
      senderTag: this.senderTag,
      crc32,
      envelope,
    };

    await this.transmitWithRetry(frame);
  }

  private async transmitWithRetry(frame: ReliableWireFrame): Promise<void> {
    if (this.closed) return;
    await this.inner.send(frame as unknown as ProtocolEnvelope);

    const scheduleRetry = (attempts: number) => {
      const delay = Math.min(2000, this.initialRetryMs * Math.pow(1.6, attempts));
      const timer = setTimeout(() => {
        if (this.closed) return;
        const entry = this.pendingAcks.get(frame.packetId);
        if (!entry) return;
        if (entry.ackedBy.size >= this.expectedAcks || entry.attempts >= this.maxRetries) {
          this.pendingAcks.delete(frame.packetId);
          return;
        }
        entry.attempts += 1;
        void this.inner.send(frame as unknown as ProtocolEnvelope).catch(() => {});
        entry.timer = scheduleRetry(entry.attempts);
      }, delay);
      return timer;
    };

    this.pendingAcks.set(frame.packetId, {
      ackedBy: new Set(),
      attempts: 0,
      frame,
      timer: scheduleRetry(0),
    });
  }

  private handleIncoming(raw: ReliableWireFrame | ProtocolEnvelope): void {
    if (this.closed) return;

    // Backwards-compatible passthrough for raw unwrapped ProtocolEnvelopes
    if (!raw || (raw as ReliableWireFrame).__cgRel !== 1) {
      for (const h of this.handlers) h(raw as ProtocolEnvelope);
      return;
    }

    const frame = raw as ReliableWireFrame;
    if (frame.senderTag === this.senderTag) return;

    if (frame.kind === 'ack') {
      const entry = this.pendingAcks.get(frame.packetId);
      if (entry) {
        entry.ackedBy.add(frame.senderTag);
        if (entry.ackedBy.size >= this.expectedAcks) {
          clearTimeout(entry.timer);
          this.pendingAcks.delete(frame.packetId);
        }
      }
      return;
    }

    if (!frame.envelope) return;
    const expectedCrc = computeCrc32(JSON.stringify(frame.envelope));
    if (expectedCrc !== frame.crc32) {
      // Corrupted radio packet: drop silently so sender retransmits
      return;
    }

    // Always send ACK even for duplicates so sender stops retrying
    const ackFrame: ReliableWireFrame = {
      __cgRel: 1,
      kind: 'ack',
      packetId: frame.packetId,
      senderTag: this.senderTag,
      crc32: 0,
    };
    void this.inner.send(ackFrame as unknown as ProtocolEnvelope).catch(() => {});

    if (this.seenPacketIds.has(frame.packetId)) {
      return;
    }
    this.seenPacketIds.add(frame.packetId);

    for (const h of this.handlers) {
      h(frame.envelope);
    }
  }

  public onReceive(handler: (envelope: ProtocolEnvelope) => void): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  public async close(): Promise<void> {
    this.closed = true;
    for (const entry of this.pendingAcks.values()) {
      clearTimeout(entry.timer);
    }
    this.pendingAcks.clear();
    this.seenPacketIds.clear();
    this.handlers.clear();
    this.unsubInner();
    await this.inner.close();
  }
}
