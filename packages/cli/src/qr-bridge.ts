import QRCode from 'qrcode';
import {
  encodeJoinUri,
  encodeEnvelopeToQrFrames,
  type CeremonyDiscoveryBeacon,
} from '@cofferguard/transports';
import type { ProtocolEnvelope } from '@cofferguard/pats-core';

/**
 * Renders a scannable terminal ASCII QR code for air-gapped Phone <-> Laptop ceremonies.
 */
export async function renderTerminalQr(text: string): Promise<string> {
  return QRCode.toString(text, { type: 'terminal', small: true, errorCorrectionLevel: 'M' });
}

export async function renderCeremonyBeaconQr(beacon: CeremonyDiscoveryBeacon): Promise<{
  uri: string;
  asciiQr: string;
}> {
  const uri = encodeJoinUri(beacon);
  const asciiQr = await renderTerminalQr(uri);
  return { uri, asciiQr };
}

export async function renderEnvelopeQrSequence(envelope: ProtocolEnvelope): Promise<
  Array<{ seq: number; total: number; frameString: string; asciiQr: string }>
> {
  const frames = encodeEnvelopeToQrFrames(envelope, 200);
  const out = [];
  for (const f of frames) {
    out.push({
      seq: f.seq,
      total: f.total,
      frameString: f.frameString,
      asciiQr: await renderTerminalQr(f.frameString),
    });
  }
  return out;
}
