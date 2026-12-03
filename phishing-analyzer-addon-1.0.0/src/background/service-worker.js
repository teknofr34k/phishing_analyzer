/**
 * Service worker MV3 (module) :
 *  - lookup RDAP de l'âge d'enregistrement du domaine (source fiable, standardisée, en lecture seule) ;
 *  - appel optionnel à un serveur d'analyse (réputation + antivirus sur empreinte SHA-256,
 *    contrat documenté dans docs/server-api.md) ;
 *  - téléchargements (soumission .eml, rapport .json) ;
 *  - ouverture d'URL (fenêtre de rédaction du webmail) ;
 *  - lecture des réglages (chrome.storage.sync).
 *
 * Rien ici n'ouvre de lien de l'email analysé, ni n'exécute de pièce jointe.
 */

import { DEFAULT_SETTINGS } from '../shared/settings.js';

// Fonctions sérialisables injectées dans le MONDE MAIN des onglets webmail (voir le commentaire
// des modules : aucun import, aucune closure — chrome.scripting sérialise leur source).
import { mainWorldFetchOne, mainWorldFetchViaIframe } from '../shared/main-world-fetch.js';

import { mainWorldProbeGmail, mainWorldInstallHarvest, mainWorldReadHarvest } from '../shared/main-world-probe.js';

/** Fonctions du monde MAIN appelables par nom depuis le content script. */
const MAIN_FNS = {
  fetchOne: mainWorldFetchOne,
  fetchViaIframe: mainWorldFetchViaIframe,
  probeGmail: mainWorldProbeGmail,
  installHarvest: mainWorldInstallHarvest,
  readHarvest: mainWorldReadHarvest,
};

/** Exécute une fonction sérialisable dans le monde MAIN de l'onglet. */
async function execMainFn(tabId, fn, args) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    world: 'MAIN',
    func: fn,
    args: args || [],
  });
  return results?.[0]?.result ?? null;
}

export { DEFAULT_SETTINGS };

/* ---------------- Exécution dans le monde MAIN de l'onglet ----------------
 * Depuis Chrome ~73, les fetch des content scripts passent par la CSP de la page et peuvent
 * être refusés par le webmail. chrome.scripting avec world:'MAIN' exécute le fetch DANS la
 * page, où le same-origin est autorisé — c'est la voie principale pour récupérer le vrai
 * .eml brut (Gmail view=om) depuis la vue normale. */

async function execMain(tabId, url) {
  const r = await execMainFn(tabId, mainWorldFetchOne, [url, 10000]);
  if (!r) return { ok: false, status: 0, text: '', error: 'aucun résultat du monde MAIN' };
  return r;
}

async function getSettings() {
  const stored = await chrome.storage.sync.get(DEFAULT_SETTINGS);
  return { ...DEFAULT_SETTINGS, ...stored };
}

/* ---------------- RDAP : âge du domaine ---------------- */

/** fetch avec timeout : aucun appel réseau ne doit traîner indéfiniment dans le worker. */
async function fetchWithTimeout(url, options = {}, ms = 10000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Interroge RDAP (via l'agrégateur rdap.org) pour la date d'enregistrement du domaine.
 * Lecture seule, jamais bloquante : en cas d'échec, on renvoie { available: false }.
 * @returns {Promise<{available: boolean, ageDays?: number, registrationDate?: string, reason?: string}>}
 */
async function rdapDomainAge(domain) {
  try {
    const resp = await fetchWithTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { Accept: 'application/rdap+json, application/json' } }, 10000);
    if (!resp.ok) return { available: false, reason: `RDAP HTTP ${resp.status}` };
    const json = await resp.json();
    const events = Array.isArray(json.events) ? json.events : [];
    const reg = events.find((e) => e.eventAction === 'registration')?.eventDate
      || events.find((e) => /registration/i.test(e.eventAction || ''))?.eventDate;
    if (!reg) return { available: false, reason: 'date d\'enregistrement absente de la réponse RDAP' };
    const regDate = new Date(reg);
    if (Number.isNaN(regDate.getTime())) return { available: false, reason: 'date RDAP illisible' };
    const ageDays = Math.max(0, Math.floor((Date.now() - regDate.getTime()) / 86400000));
    return { available: true, ageDays, registrationDate: regDate.toISOString(), source: 'RDAP (rdap.org)' };
  } catch (err) {
    return { available: false, reason: `RDAP indisponible (${err?.message || err})` };
  }
}

/* ---------------- Serveur d'analyse (réputation / AV) ---------------- */

/**
 * Envoie les indicateurs au serveur configuré. Contrat : docs/server-api.md.
 * On n'envoie JAMAIS le contenu du message, ni les pièces jointes en clair ;
 * seulement domaines, URL, IP, expéditeur et empreintes SHA-256 (si activé).
 */
async function serverScan(settings, payload) {
  if (!settings.serverEndpoint) return { enabled: false, reason: 'aucun serveur configuré' };
  try {
    const resp = await fetchWithTimeout(settings.serverEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }, 20000);
    if (!resp.ok) return { enabled: true, error: `HTTP ${resp.status}` };
    return { enabled: true, verdicts: await resp.json() };
  } catch (err) {
    return { enabled: true, error: `serveur injoignable (${err?.message || err})` };
  }
}

/* ---------------- Téléchargements ---------------- */

async function downloadBlob({ fileName, base64, mimeType }) {
  // Blob + objectURL : plus fiable que les URL data: pour chrome.downloads selon les moteurs.
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const blob = new Blob([bytes], { type: mimeType || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  try {
    const id = await chrome.downloads.download({ url, filename: fileName, saveAs: true });
    return { downloadId: id };
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }
}

/* ---------------- Routeur de messages ---------------- */

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  const action = message?.action;
  (async () => {
    const settings = await getSettings();
    switch (action) {
      case 'pa:get-tab-id':
        sendResponse({ ok: true, tabId: _sender?.tab?.id ?? null });
        return;
      case 'pa:main-call': {
        const fn = MAIN_FNS[message.fn];
        if (!fn || !message.tabId) { sendResponse({ ok: false, error: 'fn inconnue ou tabId manquant' }); return; }
        try {
          sendResponse({ ok: true, result: await execMainFn(message.tabId, fn, message.args) });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return;
      }
      case 'pa:exec-main': {
        if (!message.tabId || typeof message.url !== 'string') {
          sendResponse({ ok: false, error: 'tabId ou url manquant' });
          return;
        }
        try {
          const r = await execMain(message.tabId, message.url);
          sendResponse({ ok: true, result: r });
        } catch (err) {
          sendResponse({ ok: false, error: String(err?.message || err) });
        }
        return;
      }
      case 'pa:get-settings':
        sendResponse({ ok: true, settings });
        return;
      case 'pa:rdap': {
        if (!settings.rdapEnabled) { sendResponse({ ok: true, result: { available: false, reason: 'RDAP désactivé dans les réglages' } }); return; }
        const result = await rdapDomainAge(message.domain);
        sendResponse({ ok: true, result });
        return;
      }
      case 'pa:server-scan': {
        const payload = {
          indicators: message.indicators || {},
          attachment: settings.serverScanAttachments ? message.attachment || null : null,
          meta: { provider: message.provider, url: message.url, at: new Date().toISOString() },
        };
        sendResponse({ ok: true, result: await serverScan(settings, payload) });
        return;
      }
      case 'pa:download':
        sendResponse({ ok: true, result: await downloadBlob(message) });
        return;
      case 'pa:open-url': {
        await chrome.tabs.create({ url: message.url });
        sendResponse({ ok: true });
        return;
      }
      default:
        sendResponse({ ok: false, error: `action inconnue: ${action}` });
    }
  })().catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
  return true; // réponse asynchrone
});
