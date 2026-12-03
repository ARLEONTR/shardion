import type { ProtocolEnvelope } from '@cofferguard/pats-core';
import type { TransportAdapter } from './interface.js';

export interface SupabaseLikeClient {
  from(table: string): {
    insert(row: Record<string, unknown>): Promise<{ error: { message: string } | null }>;
    select(columns: string): {
      eq(col: string, val: string): Promise<{ data: Array<{ envelope_json: ProtocolEnvelope }> | null; error: { message: string } | null }>;
    };
  };
  channel(name: string): {
    on(
      event: string,
      filter: Record<string, unknown>,
      callback: (payload: { new: { envelope_json: ProtocolEnvelope } }) => void
    ): unknown;
    subscribe(): unknown;
    unsubscribe(): Promise<unknown>;
  };
}

/**
 * Zero-knowledge Blind Relay adapter for Supabase Realtime + Postgres RLS.
 * Only sends and subscribes to opaque ZKP-protected ProtocolEnvelopes.
 */
export class SupabaseBlindRelayTransport implements TransportAdapter {
  public readonly kind = 'blind-relay' as const;
  private handlers = new Set<(env: ProtocolEnvelope) => void>();
  private channel: ReturnType<SupabaseLikeClient['channel']>;

  constructor(
    private readonly client: SupabaseLikeClient,
    private readonly ceremonyId: string
  ) {
    this.channel = this.client.channel(`ceremony:${ceremonyId}`);
    this.channel.on(
      'postgres_changes',
      {
        event: 'INSERT',
        schema: 'public',
        table: 'protocol_envelopes',
        filter: `ceremony_id=eq.${ceremonyId}`,
      },
      (payload) => {
        if (payload?.new?.envelope_json) {
          for (const h of this.handlers) {
            h(payload.new.envelope_json);
          }
        }
      }
    );
    this.channel.subscribe();
  }

  public async syncExisting(): Promise<void> {
    const { data, error } = await this.client
      .from('protocol_envelopes')
      .select('envelope_json')
      .eq('ceremony_id', this.ceremonyId);
    if (error) throw new Error(error.message);
    for (const row of data ?? []) {
      for (const h of this.handlers) {
        h(row.envelope_json);
      }
    }
  }

  public async send(envelope: ProtocolEnvelope): Promise<void> {
    const { error } = await this.client.from('protocol_envelopes').insert({
      ceremony_id: envelope.ceremonyId,
      round: envelope.round,
      sender_id: envelope.senderId,
      recipient_id: envelope.recipientId ?? null,
      envelope_json: envelope,
    });
    if (error) throw new Error(`Blind relay insert failed: ${error.message}`);
  }

  public onReceive(handler: (envelope: ProtocolEnvelope) => void): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  public async close(): Promise<void> {
    this.handlers.clear();
    await this.channel.unsubscribe();
  }
}
