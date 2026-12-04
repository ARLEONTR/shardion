import { describe, expect, it } from 'vitest';
import {
  decryptLocalShareVault,
  encryptLocalShareVault,
  handleDappRpcMessage,
} from '../background.js';
import { EXT_MESSAGES, detectExtensionLocale } from '../popup.js';

describe('@cofferguard/extension — MV3 Threshold Wallet & WebCrypto Vault', () => {
  it('encrypts and decrypts browser-local Share #1 using AES-256-GCM + PBKDF2', async () => {
    const sharePayload = JSON.stringify({ participantId: 'browser-ext', shareHex: '0123abcd' });
    const vault = await encryptLocalShareVault(sharePayload, 'strong-browser-pass');
    expect(vault.schema).toBe('shardion.mv3.vault.v1');
    expect(vault.ciphertextB64).not.toContain('0123abcd');

    const restored = await decryptLocalShareVault(vault, 'strong-browser-pass');
    expect(restored).toBe(sharePayload);
    await expect(decryptLocalShareVault(vault, 'wrong-password')).rejects.toThrow();
  });

  it('intercepts EIP-6963 eth_sendTransaction and creates a Shardion quorum approval', async () => {
    const res = await handleDappRpcMessage(
      {
        origin: 'https://app.uniswap.org',
        method: 'eth_sendTransaction',
        params: [{ to: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F', value: '0x100' }],
      },
      {
        apiBase: 'https://api.shardion.net',
        bearerToken: 'tok_test',
        fetchImpl: async () => ({
          ok: true,
          status: 201,
          json: async () => ({ approvalId: 'apr-mv3-1' }),
        }),
      }
    );
    expect(res.result.status).toBe('quorum_escalation_created');
    expect(res.result.approveUrl).toBe('https://shardion.com/approve/apr-mv3-1');
  });

  it('supports EN and TR localization in the extension popup', () => {
    expect(detectExtensionLocale('tr')).toBe('tr');
    expect(detectExtensionLocale('en')).toBe('en');
    expect(EXT_MESSAGES.tr.freezeBtn).toContain('Acil Dondur');
    expect(EXT_MESSAGES.en.freezeBtn).toContain('Emergency Freeze');
  });
});
