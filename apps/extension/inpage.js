// Shardion MV3 EIP-6963 + window.ethereum Threshold Provider (injected into dApp page context)
(() => {
  if (window.__SHARDION_PROVIDER__) return;

  const listeners = new Map();
  const pending = new Map();
  let reqCounter = 0;

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.data?.source !== 'shardion-content') return;
    const { id, result, error } = event.data;
    const slot = pending.get(id);
    if (!slot) return;
    pending.delete(id);
    if (error) slot.reject(new Error(error));
    else slot.resolve(result);
  });

  function sendToExtension(method, params = []) {
    return new Promise((resolve, reject) => {
      const id = `shd_rpc_${Date.now()}_${++reqCounter}`;
      pending.set(id, { resolve, reject });
      window.postMessage(
        {
          source: 'shardion-inpage',
          id,
          origin: window.location.origin,
          method,
          params,
        },
        '*'
      );
    });
  }

  const provider = {
    isShardion: true,
    isMetaMask: false,
    request: async ({ method, params }) => {
      if (method === 'eth_chainId') return '0x14a34'; // Base Sepolia (84532) safe testnet default
      if (method === 'net_version') return '84532';
      return sendToExtension(method, params ?? []);
    },
    on(event, fn) {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(fn);
    },
    removeListener(event, fn) {
      listeners.get(event)?.delete(fn);
    },
  };

  window.__SHARDION_PROVIDER__ = provider;

  // Announce via EIP-6963 Multi Injected Provider Discovery (modern dApp standard)
  const info = Object.freeze({
    uuid: '7f2a8c14-9e42-4b65-a1d8-3c8e90f4b211',
    name: 'Shardion Threshold Wallet (ARLEON)',
    icon: 'data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="%230b102d"/><path d="M32 14L46 19V32C46 42 40 49 32 53C24 49 18 42 18 32V19Z" fill="%23da2035"/></svg>',
    rdns: 'com.shardion.wallet',
  });

  const announce = () => {
    window.dispatchEvent(
      new CustomEvent('eip6963:announceProvider', {
        detail: Object.freeze({ info, provider }),
      })
    );
  };
  window.addEventListener('eip6963:requestProvider', announce);
  announce();

  if (!window.ethereum) {
    Object.defineProperty(window, 'ethereum', { value: provider, writable: false, configurable: true });
  }
})();
