const apiEl = document.getElementById('apiBase');
const tokEl = document.getElementById('token');
const statusOut = document.getElementById('statusOut');
const pendingOut = document.getElementById('pendingOut');

if (typeof chrome !== 'undefined' && chrome.storage?.local) {
  chrome.storage.local.get(['apiBase', 'bearerToken']).then((cfg) => {
    if (cfg.apiBase) apiEl.value = cfg.apiBase;
    if (cfg.bearerToken) tokEl.value = cfg.bearerToken;
  });
}

document.getElementById('saveBtn').onclick = async () => {
  await chrome.storage.local.set({ apiBase: apiEl.value.trim(), bearerToken: tokEl.value.trim() });
  statusOut.textContent = 'Connection saved locally.';
};

document.getElementById('freezeBtn').onclick = async () => {
  const r = await fetch(`${apiEl.value.trim()}/api/policy/freeze`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${tokEl.value.trim()}` },
    body: JSON.stringify({ reason: 'Triggered from Shardion MV3 Browser Extension' }),
  });
  const d = await r.json();
  statusOut.textContent = r.ok ? `EMERGENCY FREEZE ACTIVE (${d.auditEntryHash?.slice(0, 14)}...)` : `Error: ${d.error}`;
};

document.getElementById('pendingBtn').onclick = async () => {
  const headers = { authorization: `Bearer ${tokEl.value.trim()}` };
  const [pRes, tRes] = await Promise.all([
    fetch(`${apiEl.value.trim()}/api/approvals/pending`, { headers }),
    fetch(`${apiEl.value.trim()}/api/totp/live`, { headers }),
  ]);
  const p = await pRes.json();
  const t = await tRes.json();
  pendingOut.textContent = pRes.ok
    ? `Pending: ${p.pending?.length ?? 0} | TOTP: ${t.code ?? 'n/a'} (${t.remainingSeconds ?? 0}s)`
    : `Auth required (${pRes.status})`;
};
