export const EXT_MESSAGES = {
  en: {
    sub: 'by ARLEON · EIP-6963 Threshold Wallet & 2FA Vault',
    apiLabel: 'Shardion API Base',
    tokLabel: 'Bearer Token / Cognito JWT',
    tokPlaceholder: 'Paste token from shardion.com',
    saveBtn: 'Save Connection',
    freezeBtn: '❄️ Emergency Freeze Org',
    pendingBtn: 'Check Pending Approvals & TOTP',
    ready: 'Ready. Zero secret shares leave this browser.',
    saved: 'Connection saved locally.',
    frozen: 'EMERGENCY FREEZE ACTIVE',
    pendingFmt: (n, code, rem) => `Pending: ${n} | TOTP: ${code} (${rem}s)`,
    authReq: (s) => `Auth required (${s})`,
  },
  tr: {
    sub: 'ARLEON · EIP-6963 Eşikli Cüzdan ve 2FA Kasası',
    apiLabel: 'Shardion API Adresi',
    tokLabel: 'Bearer Anahtarı / Cognito JWT',
    tokPlaceholder: 'shardion.com belirtecini yapıştırın',
    saveBtn: 'Bağlantıyı Kaydet',
    freezeBtn: '❄️ Kurumu Acil Dondur',
    pendingBtn: 'Bekleyen Onayları ve TOTP Kontrol Et',
    ready: 'Hazır. Hiçbir gizli anahtar payı tarayıcıdan dışarı çıkmaz.',
    saved: 'Bağlantı yerel olarak kaydedildi.',
    frozen: 'ACİL DONDURMA ETKİN',
    pendingFmt: (n, code, rem) => `Bekleyen: ${n} | TOTP: ${code} (${rem}sn)`,
    authReq: (s) => `Kimlik doğrulama gerekli (${s})`,
  },
};

export function detectExtensionLocale(storedLang) {
  if (storedLang === 'tr' || storedLang === 'en') return storedLang;
  if (typeof navigator !== 'undefined' && navigator.language?.toLowerCase().startsWith('tr')) return 'tr';
  return 'en';
}

if (typeof document !== 'undefined') {
  const apiEl = document.getElementById('apiBase');
  const tokEl = document.getElementById('token');
  const statusOut = document.getElementById('statusOut');
  const pendingOut = document.getElementById('pendingOut');
  let lang = detectExtensionLocale();

  function applyLang(nextLang) {
    lang = nextLang === 'tr' ? 'tr' : 'en';
    const t = EXT_MESSAGES[lang];
    document.documentElement.lang = lang;
    document.getElementById('subLabel').textContent = t.sub;
    document.getElementById('apiLabel').textContent = t.apiLabel;
    document.getElementById('tokLabel').textContent = t.tokLabel;
    tokEl.placeholder = t.tokPlaceholder;
    document.getElementById('saveBtn').textContent = t.saveBtn;
    document.getElementById('freezeBtn').textContent = t.freezeBtn;
    document.getElementById('pendingBtn').textContent = t.pendingBtn;
    statusOut.textContent = t.ready;
    document.getElementById('langEn').classList.toggle('active', lang === 'en');
    document.getElementById('langTr').classList.toggle('active', lang === 'tr');
  }

  document.getElementById('langEn').onclick = async () => {
    applyLang('en');
    if (typeof chrome !== 'undefined' && chrome.storage?.local) await chrome.storage.local.set({ lang: 'en' });
  };
  document.getElementById('langTr').onclick = async () => {
    applyLang('tr');
    if (typeof chrome !== 'undefined' && chrome.storage?.local) await chrome.storage.local.set({ lang: 'tr' });
  };

  applyLang(lang);

  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    chrome.storage.local.get(['apiBase', 'bearerToken', 'lang']).then((cfg) => {
      if (cfg.apiBase) apiEl.value = cfg.apiBase;
      if (cfg.bearerToken) tokEl.value = cfg.bearerToken;
      applyLang(detectExtensionLocale(cfg.lang));
    });
  }

  document.getElementById('saveBtn').onclick = async () => {
    await chrome.storage.local.set({ apiBase: apiEl.value.trim(), bearerToken: tokEl.value.trim(), lang });
    statusOut.textContent = EXT_MESSAGES[lang].saved;
  };

  document.getElementById('freezeBtn').onclick = async () => {
    const r = await fetch(`${apiEl.value.trim()}/api/policy/freeze`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${tokEl.value.trim()}` },
      body: JSON.stringify({ reason: 'Triggered from Shardion MV3 Browser Extension' }),
    });
    const d = await r.json();
    statusOut.textContent = r.ok
      ? `${EXT_MESSAGES[lang].frozen} (${d.auditEntryHash?.slice(0, 14)}...)`
      : `Error: ${d.error}`;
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
      ? EXT_MESSAGES[lang].pendingFmt(p.pending?.length ?? 0, t.code ?? 'n/a', t.remainingSeconds ?? 0)
      : EXT_MESSAGES[lang].authReq(pRes.status);
  };
}
