import { describe, it, expect } from 'vitest';
import { PATS_PROTOCOL_VERSION, type ProtocolEnvelope } from '@cofferguard/pats-core';
import { QrFrameAssembler, parseJoinUri } from '@cofferguard/transports';
import { renderCeremonyBeaconQr, renderEnvelopeQrSequence } from '../src/index.js';

describe('Sprint P2: Optical Air-Gap QR CLI Bridge', () => {
  it('renders scannable terminal QR codes for cg-join:// beacons and chunked cg-ur: envelopes', async () => {
    const beacon = await renderCeremonyBeaconQr({
      version: 'cg-join-v1',
      ceremonyId: 'qr-cli-001',
      cofferId: 'coffer-scif',
      threshold: 2,
      participants: ['laptop', 'phone1', 'phone2'],
      hostId: 'laptop',
      transports: ['qr-airgap'],
    });

    expect(beacon.asciiQr.length).toBeGreaterThan(100);
    expect(parseJoinUri(beacon.uri).cofferId).toBe('coffer-scif');

    const env: ProtocolEnvelope = {
      version: PATS_PROTOCOL_VERSION,
      ceremonyId: 'qr-cli-001',
      round: 1,
      senderId: 'laptop',
      payload: { g1Hex: '02' + 'aa'.repeat(32), g2Hex: '03' + 'bb'.repeat(32) },
      transcriptHash: 'cc'.repeat(32),
    };

    const qrFrames = await renderEnvelopeQrSequence(env);
    expect(qrFrames.length).toBeGreaterThanOrEqual(2);
    expect(qrFrames[0].asciiQr.length).toBeGreaterThan(100);

    const assembler = new QrFrameAssembler();
    let decoded: ProtocolEnvelope | null = null;
    for (const f of qrFrames) {
      decoded = assembler.feed(f.frameString);
    }
    expect(decoded).toEqual(env);
  });
});
