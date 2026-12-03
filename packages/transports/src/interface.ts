import {
  PatsCeremonySession,
  PatsError,
  type ProtocolEnvelope,
  type SealedShare,
} from '@cofferguard/pats-core';

export type TransportKind = 'webrtc-p2p' | 'ws-p2p' | 'qr-airgap' | 'ble-local' | 'blind-relay' | 'memory';

export interface TransportAdapter {
  readonly kind: TransportKind;
  send(envelope: ProtocolEnvelope): Promise<void>;
  onReceive(handler: (envelope: ProtocolEnvelope) => void): () => void;
  close(): Promise<void>;
}

/**
 * Runs a PatsCeremonySession over any TransportAdapter, buffering out-of-order
 * future-round envelopes automatically (essential for async P2P / WebSocket / QR).
 */
export async function runCeremonyOverTransport(
  session: PatsCeremonySession,
  ceremonyPassphrase: string,
  transport: TransportAdapter,
  timeoutMs = 30_000
): Promise<SealedShare> {
  return new Promise<SealedShare>((resolve, reject) => {
    const pendingByRound = new Map<number, ProtocolEnvelope[]>();
    let currentExpectedRound = 1;
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        unsub();
        reject(new Error(`Ceremony ${session.config.ceremonyId} timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    const finish = (err?: unknown, share?: SealedShare) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      unsub();
      if (err) reject(err);
      else resolve(share!);
    };

    const processEnvelope = async (env: ProtocolEnvelope) => {
      if (settled) return;
      if (env.ceremonyId !== session.config.ceremonyId) return;
      if (env.senderId === session.selfId) return;
      if (env.recipientId && env.recipientId !== session.selfId) return;

      if (env.round > currentExpectedRound) {
        const list = pendingByRound.get(env.round) ?? [];
        list.push(env);
        pendingByRound.set(env.round, list);
        return;
      }

      try {
        const { outgoing, status } = session.receive(env);
        for (const out of outgoing) {
          await transport.send(out);
        }
        if (outgoing.length > 0 && outgoing[0].round > currentExpectedRound) {
          currentExpectedRound = outgoing[0].round;
          const queued = pendingByRound.get(currentExpectedRound) ?? [];
          pendingByRound.delete(currentExpectedRound);
          for (const q of queued) {
            await processEnvelope(q);
          }
        }
        if (status === 'complete') {
          finish(undefined, session.exportSealedShare());
        }
      } catch (err) {
        if (err instanceof PatsError && err.code === 'INVALID_ROUND') {
          const list = pendingByRound.get(env.round) ?? [];
          list.push(env);
          pendingByRound.set(env.round, list);
          return;
        }
        finish(err);
      }
    };

    const unsub = transport.onReceive((env) => {
      void processEnvelope(env);
    });

    Promise.resolve()
      .then(async () => {
        const initial = session.start(ceremonyPassphrase);
        for (const out of initial) {
          await transport.send(out);
        }
      })
      .catch((err) => finish(err));
  });
}
