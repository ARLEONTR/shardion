import { bytesToUtf8, sha256Hex, utf8ToBytes, type ProtocolEnvelope } from '@cofferguard/pats-core';
import type { TransportAdapter } from './interface.js';

export interface QrFrame {
  frameString: string;
  messageId: string;
  seq: number;
  total: number;
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function toBase64Url(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const triple = (a << 16) | (b << 8) | c;
    out += B64_CHARS[(triple >> 18) & 63];
    out += B64_CHARS[(triple >> 12) & 63];
    if (i + 1 < bytes.length) out += B64_CHARS[(triple >> 6) & 63];
    if (i + 2 < bytes.length) out += B64_CHARS[triple & 63];
  }
  return out;
}

function fromBase64Url(str: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < str.length; i += 4) {
    const c0 = B64_CHARS.indexOf(str[i]);
    const c1 = B64_CHARS.indexOf(str[i + 1]);
    const c2 = i + 2 < str.length ? B64_CHARS.indexOf(str[i + 2]) : -1;
    const c3 = i + 3 < str.length ? B64_CHARS.indexOf(str[i + 3]) : -1;
    out.push((c0 << 2) | (c1 >> 4));
    if (c2 !== -1) out.push(((c1 & 15) << 4) | (c2 >> 2));
    if (c3 !== -1) out.push(((c2 & 3) << 6) | c3);
  }
  return new Uint8Array(out);
}

/**
 * Encodes a ProtocolEnvelope into animated multi-part QR strings (`cg-ur:...`)
 * with SHA-256 integrity verification for completely offline air-gapped ceremonies.
 * Pure JS (works on React Native, Browser, and Node).
 */
export function encodeEnvelopeToQrFrames(
  envelope: ProtocolEnvelope,
  maxChunkBytes = 220
): QrFrame[] {
  const json = JSON.stringify(envelope);
  const rawBytes = utf8ToBytes(json);
  const b64 = toBase64Url(rawBytes);
  const checksum = sha256Hex(rawBytes).slice(0, 12);
  const total = Math.max(1, Math.ceil(b64.length / maxChunkBytes));

  const frames: QrFrame[] = [];
  for (let i = 0; i < total; i++) {
    const chunk = b64.slice(i * maxChunkBytes, (i + 1) * maxChunkBytes);
    frames.push({
      messageId: checksum,
      seq: i + 1,
      total,
      frameString: `cg-ur:${checksum}/${i + 1}/${total}:${chunk}`,
    });
  }
  return frames;
}

export class QrFrameAssembler {
  private buckets = new Map<string, { total: number; parts: Map<number, string> }>();

  public feed(frameString: string): ProtocolEnvelope | null {
    const match = /^cg-ur:([0-9a-f]{12})\/(\d+)\/(\d+):([A-Za-z0-9_-]+)$/.exec(frameString.trim());
    if (!match) {
      throw new Error('Invalid CofferGuard QR frame format');
    }
    const [, msgId, seqStr, totalStr, chunk] = match;
    const seq = Number(seqStr);
    const total = Number(totalStr);

    let bucket = this.buckets.get(msgId);
    if (!bucket) {
      bucket = { total, parts: new Map() };
      this.buckets.set(msgId, bucket);
    }
    bucket.parts.set(seq, chunk);

    if (bucket.parts.size < bucket.total) {
      return null;
    }

    let b64 = '';
    for (let i = 1; i <= bucket.total; i++) {
      b64 += bucket.parts.get(i) ?? '';
    }
    this.buckets.delete(msgId);

    const rawBytes = fromBase64Url(b64);
    const actualChecksum = sha256Hex(rawBytes).slice(0, 12);
    if (actualChecksum !== msgId) {
      throw new Error('QR frame checksum mismatch — corrupted scan');
    }

    return JSON.parse(bytesToUtf8(rawBytes)) as ProtocolEnvelope;
  }
}

export class QrAirGapTransport implements TransportAdapter {
  public readonly kind = 'qr-airgap' as const;
  private assembler = new QrFrameAssembler();
  private handlers = new Set<(env: ProtocolEnvelope) => void>();

  constructor(private readonly onOutgoingFrames: (frames: QrFrame[]) => void) {}

  public async send(envelope: ProtocolEnvelope): Promise<void> {
    const frames = encodeEnvelopeToQrFrames(envelope);
    this.onOutgoingFrames(frames);
  }

  public scanFrame(frameString: string): boolean {
    const env = this.assembler.feed(frameString);
    if (!env) return false;
    for (const h of this.handlers) {
      h(env);
    }
    return true;
  }

  public onReceive(handler: (envelope: ProtocolEnvelope) => void): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  public async close(): Promise<void> {
    this.handlers.clear();
  }
}
