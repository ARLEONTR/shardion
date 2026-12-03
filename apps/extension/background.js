// Shardion MV3 Background Service Worker & WebCrypto Vault Helpers
export const DEFAULT_API_BASE = 'https://api.shardion.net';

/**
 * Encrypts a browser-local PATS Share #1 using WebCrypto PBKDF2-SHA256 (200k) + AES-256-GCM.
 * Plaintext secret share NEVER leaves the browser extension sandbox.
 */
export async function encryptLocalShareVault(plaintextJson, passphrase) {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Vault passphrase must be at least 8 characters');
  }
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 200_000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, enc.encode(plaintextJson));
  const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  return {
    schema: 'shardion.mv3.vault.v1',
    saltB64: toB64(salt),
    ivB64: toB64(iv),
    ciphertextB64: toB64(ct),
  };
}

export async function decryptLocalShareVault(vault, passphrase) {
  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: fromB64(vault.saltB64), iterations: 200_000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(vault.ivB64) },
    aesKey,
    fromB64(vault.ciphertextB64)
  );
  return new TextDecoder().decode(pt);
}

/**
 * Intercepts dApp EIP-6963 signing calls and routes them through Shardion's 2-of-3 Quorum API.
 */
export async function handleDappRpcMessage(msg, config = {}) {
  const apiBase = config.apiBase || DEFAULT_API_BASE;
  const token = config.bearerToken || '';
  const fetcher = config.fetchImpl || fetch;

  if (msg.method === 'eth_requestAccounts' || msg.method === 'eth_accounts') {
    if (!token) {
      return { error: 'Sign in inside Shardion Extension Popup first to bind your threshold wallet.' };
    }
    const r = await fetcher(`${apiBase}/api/wallet/addresses`, {
      headers: { authorization: `Bearer ${token}` },
    });
    if (!r.ok) return { error: `Shardion auth required (${r.status})` };
    const data = await r.json();
    return { result: [data.addresses.evmAddress] };
  }

  if (
    msg.method === 'eth_sendTransaction' ||
    msg.method === 'personal_sign' ||
    msg.method === 'eth_signTypedData_v4'
  ) {
    if (!token) return { error: 'Shardion Extension not authenticated' };
    const summary = `Browser dApp (${msg.origin}) requests ${msg.method}: ${JSON.stringify(msg.params).slice(0, 140)}`;
    const r = await fetcher(`${apiBase}/api/approvals/request`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({
        summary,
        actionType: 'agent_tool_exec',
        toolName: msg.method,
        toolParams: { origin: msg.origin, params: msg.params },
      }),
    });
    const out = await r.json();
    if (!r.ok) return { error: out.error || `Blocked by Shardion (${r.status})` };
    return {
      result: {
        status: 'quorum_escalation_created',
        approvalId: out.approvalId,
        approveUrl: `https://shardion.com/approve/${out.approvalId}`,
      },
    };
  }

  return { error: `Method ${msg.method} requires explicit Shardion quorum handler` };
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === 'SHARDION_DAPP_RPC') {
      chrome.storage.local.get(['apiBase', 'bearerToken']).then((cfg) => {
        handleDappRpcMessage(msg, cfg).then(sendResponse).catch((e) => sendResponse({ error: e.message }));
      });
      return true;
    }
  });
}
