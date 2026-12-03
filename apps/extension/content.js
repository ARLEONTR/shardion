// Shardion MV3 Content Script — bridges page EIP-6963 requests to background service worker
(() => {
  const script = document.createElement('script');
  script.src = chrome.runtime.getURL('inpage.js');
  script.onload = () => script.remove();
  (document.head || document.documentElement).appendChild(script);

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.data?.source !== 'shardion-inpage') return;
    chrome.runtime.sendMessage(
      {
        type: 'SHARDION_DAPP_RPC',
        origin: event.data.origin,
        method: event.data.method,
        params: event.data.params,
      },
      (resp) => {
        window.postMessage(
          {
            source: 'shardion-content',
            id: event.data.id,
            result: resp?.result,
            error: resp?.error,
          },
          '*'
        );
      }
    );
  });
})();
