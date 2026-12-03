import { WebSocketServer, WebSocket } from 'ws';
import type { ProtocolEnvelope } from '@cofferguard/pats-core';
import type { TransportAdapter } from './interface.js';

/**
 * Zero-trust local LAN / WebSocket bulletin-board relay.
 * Never decrypts, inspects secrets, or learns shares — purely forwards opaque ProtocolEnvelopes
 * by ceremonyId and stores nothing sensitive.
 */
export class LocalBlindRelayServer {
  private wss: WebSocketServer | null = null;
  private rooms = new Map<string, Set<WebSocket>>();
  private history = new Map<string, string[]>();

  public async start(port = 0, host = '127.0.0.1'): Promise<{ url: string; port: number }> {
    return new Promise((resolve, reject) => {
      const wss = new WebSocketServer({ port, host });
      this.wss = wss;

      wss.on('error', reject);
      wss.on('listening', () => {
        const addr = wss.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : port;
        resolve({ url: `ws://${host}:${actualPort}`, port: actualPort });
      });

      wss.on('connection', (ws, req) => {
        const reqUrl = new URL(req.url ?? '/', 'http://localhost');
        const ceremonyId = reqUrl.searchParams.get('ceremonyId') ?? 'default';

        let peers = this.rooms.get(ceremonyId);
        if (!peers) {
          peers = new Set();
          this.rooms.set(ceremonyId, peers);
        }
        peers.add(ws);

        // Replay prior opaque envelopes so late joiners catch up seamlessly
        const past = this.history.get(ceremonyId) ?? [];
        for (const msg of past) {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(msg);
          }
        }

        ws.on('message', (raw) => {
          const text = raw.toString('utf8');
          const roomHist = this.history.get(ceremonyId) ?? [];
          roomHist.push(text);
          this.history.set(ceremonyId, roomHist);

          for (const peer of this.rooms.get(ceremonyId) ?? []) {
            if (peer !== ws && peer.readyState === WebSocket.OPEN) {
              peer.send(text);
            }
          }
        });

        ws.on('close', () => {
          this.rooms.get(ceremonyId)?.delete(ws);
        });
      });
    });
  }

  public getOpaqueTranscriptCount(ceremonyId: string): number {
    return this.history.get(ceremonyId)?.length ?? 0;
  }

  public async stop(): Promise<void> {
    if (!this.wss) return;
    await new Promise<void>((resolve) => {
      for (const peers of this.rooms.values()) {
        for (const ws of peers) ws.close();
      }
      this.rooms.clear();
      this.wss!.close(() => resolve());
    });
    this.wss = null;
  }
}

export class WebSocketTransport implements TransportAdapter {
  public readonly kind = 'ws-p2p' as const;
  private ws: WebSocket;
  private handlers = new Set<(env: ProtocolEnvelope) => void>();
  private openPromise: Promise<void>;

  constructor(relayUrl: string, ceremonyId: string) {
    const sep = relayUrl.includes('?') ? '&' : '?';
    this.ws = new WebSocket(`${relayUrl}${sep}ceremonyId=${encodeURIComponent(ceremonyId)}`);
    this.openPromise = new Promise((resolve, reject) => {
      this.ws.once('open', () => resolve());
      this.ws.once('error', reject);
    });
    this.ws.on('message', (raw) => {
      try {
        const env = JSON.parse(raw.toString('utf8')) as ProtocolEnvelope;
        for (const h of this.handlers) {
          h(env);
        }
      } catch {
        // Ignore malformed non-envelope frames
      }
    });
  }

  public async send(envelope: ProtocolEnvelope): Promise<void> {
    await this.openPromise;
    this.ws.send(JSON.stringify(envelope));
  }

  public onReceive(handler: (envelope: ProtocolEnvelope) => void): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  public async close(): Promise<void> {
    this.handlers.clear();
    if (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING) {
      this.ws.close();
    }
  }
}
