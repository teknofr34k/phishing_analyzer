import { RISK_LEVEL_LABELS } from '../shared/types.js';

const LEVEL_COLORS = { faible: '#1a7f37', 'modéré': '#9a6700', 'élevé': '#bc4c00', critique: '#a40e26' };

const providerEl = document.getElementById('pa-provider');
const analyzeBtn = document.getElementById('pa-analyze');
const resultEl = document.getElementById('pa-result');

// Webmails supportés : détection locale de l'URL (indépendante du content script).
const WEBMAIL_RE = /mail\.google\.com|outlook\.(live|office|office365)\.com|mail\.yahoo\.com|ssl0\.ovh\.net/i;

/**
 * Message vers le CONTENT SCRIPT de l'onglet actif.
 * chrome.runtime.sendMessage ne va PAS dans les onglets : il faut chrome.tabs.sendMessage.
 */
function sendToTab(tabId, message) {
  return new Promise((resolve) => {
    try {
      chrome.tabs.sendMessage(tabId, message, (resp) => {
        if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
        else resolve(resp || { ok: false });
      });
    } catch (err) {
      resolve({ ok: false, error: String(err?.message || err) });
    }
  });
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function refreshProvider() {
  const tab = await activeTab();
  if (!tab?.url || !WEBMAIL_RE.test(tab.url)) {
    providerEl.textContent = 'Ouvrez un email dans Gmail, Outlook, Yahoo ou un webmail Roundcube (ex. OVH).';
    analyzeBtn.disabled = true;
    analyzeBtn.style.cursor = 'not-allowed';
    return;
  }
  // Sonde le content script ; s'il ne répond pas, la page a été chargée avant l'installation.
  const resp = await sendToTab(tab.id, { action: 'pa:provider' });
  if (resp?.ok) {
    providerEl.textContent = `Webmail détecté : ${resp.provider} — prêt à analyser.`;
    analyzeBtn.disabled = false;
    analyzeBtn.style.cursor = 'pointer';
  } else {
    providerEl.textContent = `Webmail reconnu, mais l'extension n'y est pas encore chargée : rechargez l'onglet (F5).`;
    analyzeBtn.disabled = false; // on laisse cliquable : le clic affichera la même consigne
    analyzeBtn.style.cursor = 'pointer';
  }
}

analyzeBtn.addEventListener('click', async () => {
  analyzeBtn.disabled = true;
  analyzeBtn.style.cursor = 'wait';
  analyzeBtn.textContent = '⏳ Analyse en cours…';
  resultEl.classList.remove('hidden');
  resultEl.textContent = 'Analyse de l\'email ouvert dans la page…';
  try {
    const tab = await activeTab();
    const resp = await sendToTab(tab.id, { action: 'pa:analyze-tab' });
    if (resp?.ok && resp.busy) {
      resultEl.textContent = 'Une analyse est déjà en cours dans la page : regardez le panneau latéral.';
    } else if (resp?.ok && resp.report) {
      const r = resp.report;
      resultEl.innerHTML = '';
      const level = document.createElement('span');
      level.className = 'level';
      level.style.background = LEVEL_COLORS[r.level] || '#57606a';
      level.textContent = RISK_LEVEL_LABELS[r.level] || r.level;
      resultEl.append(level, document.createElement('br'));
      resultEl.append(`Score indicatif : ${r.score}/100 — ${r.alerts.length} alerte(s). Le rapport détaillé s'affiche dans la page.`);
    } else {
      resultEl.textContent = 'Le module d\'analyse n\'est pas chargé sur cette page : rechargez l\'onglet du webmail (F5), rouvrez l\'email, puis réessayez.';
    }
  } finally {
    analyzeBtn.disabled = false;
    analyzeBtn.style.cursor = 'pointer';
    analyzeBtn.textContent = '🛡 Analyser l\'email ouvert';
  }
});

document.getElementById('pa-options').addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

refreshProvider();
