import { DEFAULT_SETTINGS } from '../shared/settings.js';

const $ = (id) => document.getElementById(id);

async function load() {
  const stored = await chrome.storage.sync.get(DEFAULT_SETTINGS);
  const s = { ...DEFAULT_SETTINGS, ...stored };
  $('verificationAddress').value = s.verificationAddress || '';
  $('serverEndpoint').value = s.serverEndpoint || '';
  $('serverScanAttachments').checked = !!s.serverScanAttachments;
  $('rdapEnabled').checked = s.rdapEnabled !== false;
  $('autoAnalyze').checked = s.autoAnalyze !== false;
  $('trustedSenders').value = (s.trustedSenders || []).join('\n');
  $('trustedPeople').value = (s.trustedPeople || []).join('\n');
  renderIntel(s.intel || []);
}

function renderIntel(list) {
  const box = $('intelList');
  box.innerHTML = '';
  for (const [i, e] of list.entries()) {
    const row = document.createElement('div');
    row.className = 'intel-row';
    row.innerHTML = `<span>${e.kind}:${e.value} → ${e.verdict === 'malicious' ? 'malveillant' : 'légitime'}</span>`;
    const del = document.createElement('button');
    del.className = 'secondary';
    del.textContent = '✕';
    del.addEventListener('click', async () => {
      const stored = await chrome.storage.sync.get(DEFAULT_SETTINGS);
      const cur = { ...DEFAULT_SETTINGS, ...stored };
      cur.intel = (cur.intel || []).filter((_, idx) => idx !== i);
      await chrome.storage.sync.set({ intel: cur.intel });
      renderIntel(cur.intel);
    });
    row.append(del);
    box.append(row);
  }
}

async function save() {
  const lines = (id) => $(id).value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  const settings = {
    verificationAddress: $('verificationAddress').value.trim() || DEFAULT_SETTINGS.verificationAddress,
    serverEndpoint: $('serverEndpoint').value.trim(),
    serverScanAttachments: $('serverScanAttachments').checked,
    rdapEnabled: $('rdapEnabled').checked,
    autoAnalyze: $('autoAnalyze').checked,
    trustedSenders: lines('trustedSenders'),
    trustedPeople: lines('trustedPeople'),
  };
  const stored = await chrome.storage.sync.get(DEFAULT_SETTINGS);
  const intel = (stored.intel || []);
  await chrome.storage.sync.set({ ...settings, intel });
  $('pa-status').textContent = 'Enregistré ✔';
  setTimeout(() => { $('pa-status').textContent = ''; }, 2500);
}

$('save').addEventListener('click', save);

$('intelAdd').addEventListener('click', async () => {
  const kind = $('intelKind').value;
  const value = $('intelValue').value.trim();
  const verdict = $('intelVerdict').value;
  if (!value) return;
  const stored = await chrome.storage.sync.get(DEFAULT_SETTINGS);
  const cur = { ...DEFAULT_SETTINGS, ...stored };
  cur.intel = [...(cur.intel || []), { kind, value, verdict }];
  await chrome.storage.sync.set({ intel: cur.intel });
  $('intelValue').value = '';
  renderIntel(cur.intel);
});

$('grantHost').addEventListener('click', async () => {
  const endpoint = $('serverEndpoint').value.trim();
  if (!endpoint) { $('pa-status').textContent = 'Indiquez d\'abord l\'URL du serveur.'; return; }
  try {
    const origin = new URL(endpoint).origin + '/*';
    const granted = await chrome.permissions.request({ origins: [origin] });
    $('pa-status').textContent = granted ? `Hôte autorisé : ${origin}` : 'Autorisation refusée — le serveur ne pourra pas être appelé.';
  } catch (err) {
    $('pa-status').textContent = `Erreur : ${err.message}`;
  }
});

load();
