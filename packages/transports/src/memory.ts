import type { ProtocolEnvelope } from '@cofferguard/pats-core';
import type { TransportAdapter } from './interface.js';

function cloneEnvelope(env: ProtocolEnvelope): ProtocolEnvelope {
  return JSON.parse(JSON.stringify(env)) as ProtocolEnvelope;
}

export class InMemoryP2PBus {
  private subscribers = new Set<(env: ProtocolEnvelope) => void>();

  public createAdapter(): TransportAdapter {
    const localHandlers = new Set<(env: ProtocolEnvelope) => void>();
    const dispatch = (env: ProtocolEnvelope) => {
      for (const h of localHandlers) {
        Promise.resolve().then(() => h(cloneEnvelope(env)));
      }
    };
    this.subscribers.add(dispatch);

    return {
      kind: 'memory',
      send: async (env: ProtocolEnvelope) => {
        for (const sub of this.subscribers) {
          sub(env);
        }
      },
      onReceive: (handler) => {
        localHandlers.add(handler);
        return () => localHandlers.delete(handler);
      },
      close: async () => {
        localHandlers.clear();
        this.subscribers.delete(dispatch);
      },
    };
  }
}
