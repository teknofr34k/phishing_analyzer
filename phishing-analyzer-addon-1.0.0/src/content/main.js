/**
 * Content script principal : injecte le bouton « Analyser cet email », orchestre
 * extraction -> analyse -> affichage du panneau, et la soumission pour vérification humaine.
 *
 * Le panneau est rendu dans un Shadow DOM (isolé du CSS de la page webmail).
 * Aucun lien de l'email n'est jamais ouvert ; aucune pièce jointe jamais exécutée.
 */

import { extractEmailData, detectProvider, openMessageKey } from '../shared/extract/index.js';
import { buildGmailRawViewUrl } from '../shared/extract/gmail.js';
import { buildReport } from '../shared/analyzer/report.js';
import { domainOf } from '../shared/analyzer/sender.js';
import { buildSubmission, webmailComposeUrl, suggestedComposeService, reportAsText, DEFAULT_VERIFICATION_ADDRESS } from '../shared/submission.js';
import { toBase64 } from '../shared/eml.js';
import { COMPLETENESS_LABELS, RISK_LEVEL_LABELS, Severity } from '../shared/types.js';
import { renderPanel, showPanel, hidePanel, renderLoading, renderError, renderBanner, renderBannerLoading, renderBannerError, hideBanner } from './panel.js';

const BUTTON_ID = 'pa-floating-button';
const state = {
  lastEmailData: null,
  lastReport: null,
  busy: false,
  settings: null,
  lastMainIds: null,
};

/* ---------------- Sondes du monde MAIN (P0 : trouver ik/th dans Gmail) ----------------
 * Le Gmail actuel ne laisse plus ik dans le DOM scanné : on demande au service worker
 * d'exécuter les sondes sérialisables dans le MONDE MAIN de l'onglet (état JS interne,
 * performance entries, storage, data-*) + un filet passif qui récolte les URL ik=/th=/view=om
 * émises par la page elle-même (fetch/XHR/window.open wrappés côté page). */

async function callMain(fnName, args = []) {
  try {
    const tabId = await getTabId();
    if (tabId == null) return null;
    const resp = await withTimeout(
      sendToBackground({ action: 'pa:main-call', tabId, fn: fnName, args }),
      10000,
      { ok: false },
    );
    return resp?.ok ? (resp.result ?? null) : null;
  } catch {
    return null;
  }
}

/** Installe le filet passif dans le monde MAIN (une seule fois par page). */
function installMainHarvest() {
  callMain('installHarvest').catch(() => {});
}

/** Extrait les identifiants ik/th d'une liste d'URL récoltées. */
function parseIdsFromUrls(urls) {
  const ik = [];
  const th = [];
  const seen = {};
  const push = (arr, value, source) => {
    if (value && !seen[value]) { seen[value] = 1; arr.push({ value, source }); }
  };
  const ikRe = /[?&]ik=([A-Za-z0-9_%\-]+)/g;
  const thRe = /[?&]th=([A-Za-z0-9_-]{11,})/g;
  for (const u of urls || []) {
    let m;
    while ((m = ikRe.exec(String(u))) !== null) { try { push(ik, decodeURIComponent(m[1]), 'harvest:?ik='); } catch { push(ik, m[1], 'harvest:?ik='); } }
    while ((m = thRe.exec(String(u))) !== null) push(th, m[1], 'harvest:?th=');
  }
  return { ik, th };
}

/**
 * Sonde le monde MAIN + le filet, fusionne les identifiants trouvés.
 * @returns {Promise<{ik: object|null, ikAll: object[], ths: object[], probe: object}|null>}
 */
async function probeMainIds() {
  const probe = await callMain('probeGmail');
  const harvest = await callMain('readHarvest');
  const fromHarvest = parseIdsFromUrls(harvest?.urls);
  const ikAll = [...(probe?.ik || []), ...fromHarvest.ik].slice(0, 8);
  const ths = [...(probe?.th || []), ...fromHarvest.th].slice(0, 12);
  if (!ikAll.length && !ths.length && !probe) return null;
  return {
    ik: ikAll[0] || null,
    ikAll,
    ths,
    probe: {
      ikSources: ikAll.map((e) => e.source),
      thCount: ths.length,
      harvestUrls: (harvest?.urls || []).length,
      notes: probe?.notes || [],
    },
  };
}

function sendToBackground(message) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(message, (resp) => {
        if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
        else resolve(resp || { ok: false });
      });
    } catch (err) {
      resolve({ ok: false, error: String(err) });
    }
  });
}

/** Timeout de sécurité : un appel réseau bloqué ne doit jamais figer l'interface. */
function withTimeout(promise, ms, fallback) {
  return Promise.race([
    promise,
    new Promise((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);
}

/* ---------------- Pont fetch via le monde MAIN de la page ----------------
 * Depuis Chrome ~73, les fetch des content scripts passent par la CSP de la page :
 * Gmail peut donc bloquer notre fetch direct du .eml brut. On injecte page-hook.js
 * dans le monde MAIN (script de la page) : là, le fetch same-origin est autorisé
 * ('self'), exactement comme les XHR propres à Gmail. Réponse par postMessage. */
let pageHookReady = false;

function injectPageHook() {
  if (pageHookReady || document.getElementById('pa-page-hook')) return;
  try {
    const s = document.createElement('script');
    s.id = 'pa-page-hook';
    s.src = chrome.runtime.getURL('src/content/page-hook.js');
    s.onload = () => { s.remove(); pageHookReady = true; };
    (document.documentElement || document.head || document.body).appendChild(s);
  } catch { /* page sans <html> encore : on réessaiera à la prochaine analyse */ }
}

/** fetch exécuté dans la page via le hook ; renvoie une réponse normalisée {ok,status,text()}. */
function fetchViaPage(url, timeoutMs = 10000) {
  return new Promise((resolve) => {
    if (!pageHookReady) { resolve(null); return; }
    const id = Math.random().toString(36).slice(2) + Date.now().toString(36);
    const onMsg = (ev) => {
      const d = ev.data;
      if (d && d.type === 'PA_FETCH_RESULT' && d.id === id) {
        window.removeEventListener('message', onMsg);
        clearTimeout(timer);
        if (!d.ok) resolve({ ok: false, status: d.status || 0, error: d.error, text: async () => '' });
        else resolve({ ok: true, status: d.status, text: async () => d.text });
      }
    };
    window.addEventListener('message', onMsg);
    const timer = setTimeout(() => {
      window.removeEventListener('message', onMsg);
      resolve(null);
    }, timeoutMs);
    try {
      window.postMessage({ type: 'PA_FETCH', id, url }, '*');
    } catch {
      clearTimeout(timer);
      window.removeEventListener('message', onMsg);
      resolve(null);
    }
  });
}

/* ---------------- Monde MAIN via chrome.scripting ----------------
 * Voie PRINCIPALE quand la CSP bloque le fetch direct : le service worker exécute
 * mainWorldFetchOne dans le monde MAIN de l'onglet (chrome.scripting, world:'MAIN'),
 * où le fetch same-origin vers le webmail est autorisé comme ceux de la page elle-même. */

let cachedTabId = null;

async function getTabId() {
  if (cachedTabId != null) return cachedTabId;
  const resp = await sendToBackground({ action: 'pa:get-tab-id' });
  if (resp?.ok && resp.tabId != null) cachedTabId = resp.tabId;
  return cachedTabId;
}

/** fetch exécuté dans le monde MAIN de la page par le service worker ; réponse normalisée. */
async function fetchViaMainWorld(url) {
  try {
    const tabId = await getTabId();
    if (tabId == null) return null;
    const resp = await withTimeout(
      sendToBackground({ action: 'pa:exec-main', tabId, url }),
      12000,
      { ok: false },
    );
    const r = resp?.result;
    if (!r) return null;
    return {
      ok: !!r.ok,
      status: r.status || 0,
      via: 'main',
      error: r.error,
      text: async () => r.text || '',
    };
  } catch {
    return null;
  }
}

/** Repli iframe : navigation document same-origin exécutée en monde MAIN (fetch bloqué ?). */
async function fetchViaMainIframe(url) {
  try {
    const r = await callMain('fetchViaIframe', [url, 10000]);
    if (!r) return null;
    return { ok: !!r.ok, status: r.status || 0, via: 'iframe', error: r.error, text: async () => r.text || '' };
  } catch {
    return null;
  }
}

/**
 * fetchImpl pour l'extracteur, chaîne de replis :
 *   1. fetch direct (content script) ;
 *   2. monde MAIN via chrome.scripting (CSP de la page) ;
 *   3. pont postMessage page-hook.js (dernier recours).
 * Chaque réponse porte `via` pour le diagnostic.
 */
async function fetchRaw(url, opts) {
  try {
    const r = await fetch(url, opts);
    r.via = 'direct';
    return r;
  } catch { /* CSP / réseau : replis ci-dessous */ }
  const viaMain = await fetchViaMainWorld(url);
  if (viaMain) return viaMain;
  const viaPage = await fetchViaPage(url);
  if (viaPage) { viaPage.via = 'page'; return viaPage; }
  return { ok: false, status: 0, via: 'none', text: async () => '' };
}

async function getSettings() {
  const resp = await sendToBackground({ action: 'pa:get-settings' });
  return resp?.settings || { verificationAddress: DEFAULT_VERIFICATION_ADDRESS, serverEndpoint: '', serverScanAttachments: false, rdapEnabled: true, intel: [], autoAnalyze: true, trustedSenders: [], trustedPeople: [] };
}

/**
 * Analyse complète : extraction + moteur local + RDAP + serveur optionnel.
 * opts.auto : analyse déclenchée automatiquement à l'ouverture du message →
 * seule la bannière de verdict s'affiche (le panneau s'ouvre au clic sur la bannière).
 */
async function analyzeCurrentEmail(opts = {}) {
  const auto = !!opts.auto;
  if (state.busy) {
    if (!auto) showPanel();
    return;
  }
  state.busy = true;
  if (auto) renderBannerLoading();
  else { setButtonBusy(true); showPanel(); renderLoading(); }
  try {
    const ctx = { document, location, fetchImpl: fetchRaw };
    // P0 : si Gmail, sonder le monde MAIN pour ik/th AVANT l'extraction (alimente view=om)
    if (detectProvider(location) === 'gmail') {
      ctx.mainIds = await probeMainIds();
      state.lastMainIds = ctx.mainIds;
      if (ctx.mainIds) ctx.mainProbe = ctx.mainIds.probe;
      ctx.fetchIframe = fetchViaMainIframe; // repli navigation iframe en monde MAIN
    }
    const emailData = await extractEmailData(ctx);
    state.lastEmailData = emailData;

    const settings = await getSettings();
    state.settings = settings;

    // Âge du domaine via RDAP (source fiable), si activé et domaine connu — avec timeout 10 s
    let domainAgeDays = null;
    let domainAgeSource = 'indisponible';
    const senderDomain = domainOf(emailData.sender.value?.address);
    if (settings.rdapEnabled && senderDomain) {
      const rdap = await withTimeout(sendToBackground({ action: 'pa:rdap', domain: senderDomain }), 10000, { ok: false });
      if (rdap?.ok && rdap.result?.available) {
        domainAgeDays = rdap.result.ageDays;
        domainAgeSource = rdap.result.source || 'RDAP';
      } else if (rdap?.ok) {
        domainAgeSource = 'indisponible';
      }
    }

    // Verdicts serveur optionnels (réputation domaines/URL + AV sur SHA-256 des PJ)
    let serverVerdicts = null;
    if (settings.serverEndpoint) {
      const links = emailData.links.value || [];
      const indicators = {
        domains: [...new Set([senderDomain, domainOf(emailData.replyTo.value?.address), ...links.map((l) => { try { return new URL(l.url).hostname; } catch { return null; } }).filter(Boolean)])].filter(Boolean),
        urls: links.map((l) => l.url),
        senders: [emailData.sender.value?.address].filter(Boolean),
      };
      const attachments = (emailData.attachments.value || []).filter((a) => a.sha256).map((a) => ({ filename: a.filename, sizeBytes: a.sizeBytes, sha256: a.sha256 }));
      const scan = await withTimeout(sendToBackground({
        action: 'pa:server-scan',
        provider: emailData.provider,
        url: emailData.url,
        indicators,
        attachment: attachments.length ? attachments : null,
      }), 15000, { ok: false });
      if (scan?.ok && scan.result?.enabled && scan.result.verdicts) serverVerdicts = scan.result.verdicts;
    }

    const report = buildReport(emailData, {
      domainAgeDays,
      domainAgeSource,
      intel: settings.intel || [],
      serverVerdicts,
      trustedSenders: settings.trustedSenders || [],
      trustedPeople: settings.trustedPeople || [],
    });
    state.lastReport = report;
    // Plan B Gmail : si le .eml brut n'a pas été récupéré, proposer d'ouvrir
    // « Afficher l'original » (view=om) dans un onglet — la page contiendra le brut.
    const extras = {};
    if (emailData.provider === 'gmail' && emailData.originalEml.completeness !== 'complete') {
      extras.rawViewUrl = buildGmailRawViewUrl({ document, location, mainIds: state.lastMainIds });
    }
    const handlers = {
      onSubmit: handleSubmit,
      onDownloadReport: handleDownloadReport,
      onCopyReport: handleCopyReport,
      onCopyDiag: handleCopyDiag,
      onClose: hidePanel,
      onOpenOriginal: handleOpenOriginal,
    };
    // Bannière de verdict toujours mise à jour (clic → panneau complet)
    renderBanner(report, {
      onOpen: () => { showPanel(); renderPanel(report, emailData, handlers, extras); },
      onDismiss: hideBanner,
    });
    if (!auto) renderPanel(report, emailData, handlers, extras);
  } catch (err) {
    if (auto) renderBannerError(String(err?.message || err));
    else renderError(String(err?.stack || err));
  } finally {
    state.busy = false;
    if (!auto) setButtonBusy(false);
  }
}

/** « Transmettre cet email pour vérification humaine » : .eml original préservé si disponible. */
async function handleSubmit() {
  if (!state.lastEmailData || !state.lastReport) return;
  const settings = await getSettings();
  const address = settings.verificationAddress || DEFAULT_VERIFICATION_ADDRESS;
  const submission = buildSubmission({ report: state.lastReport, emailData: state.lastEmailData, verificationAddress: address });

  // 1. Télécharger le .eml de soumission (original embarqué tel quel, ou rapport d'extraction marqué)
  const resp = await sendToBackground({
    action: 'pa:download',
    fileName: submission.fileName,
    base64: toBase64(submission.emlBytes),
    mimeType: 'message/rfc822',
  });

  // 2. Ouvrir la fenêtre de rédaction pré-remplie du webmail de l'utilisateur
  const service = suggestedComposeService(state.lastEmailData.provider);
  const composeUrl = webmailComposeUrl(service, submission.draft);
  await sendToBackground({ action: 'pa:open-url', url: composeUrl });

  return {
    mode: submission.mode,
    instructions: submission.instructions,
    downloadOk: resp?.ok === true,
    composeUrl,
    composeService: service,
  };
}

/** Ouvre « Afficher l'original » (view=om) dans un nouvel onglet : le brut y est lisible directement. */
async function handleOpenOriginal() {
  const url = buildGmailRawViewUrl({ document, location, mainIds: state.lastMainIds });
  if (url) await sendToBackground({ action: 'pa:open-url', url });
  return url;
}

async function handleDownloadReport() {
  if (!state.lastReport || !state.lastEmailData) return;
  const payload = { report: state.lastReport, emailData: state.lastEmailData, exportedAt: new Date().toISOString() };
  await sendToBackground({
    action: 'pa:download',
    fileName: `rapport_phishing_${(state.lastEmailData.subject.value || 'email').replace(/[^\w.-]+/g, '_').slice(0, 60)}.json`,
    base64: toBase64(new TextEncoder().encode(JSON.stringify(payload, null, 2))),
    mimeType: 'application/json',
  });
}

async function handleCopyReport() {
  if (!state.lastReport || !state.lastEmailData) return;
  const text = reportAsText(state.lastReport, state.lastEmailData);
  try {
    await navigator.clipboard.writeText(text);
    return { copied: true };
  } catch {
    return { copied: false };
  }
}

/** Copie le diagnostic brut (debug.rawFetch : ik, candidats th, tentatives via/status) — pour le support. */
async function handleCopyDiag() {
  const dbg = state.lastEmailData?.debug;
  if (!dbg) return { copied: false };
  try {
    await navigator.clipboard.writeText(JSON.stringify(dbg, null, 2));
    return { copied: true };
  } catch {
    return { copied: false };
  }
}

/* ---------------- Bouton flottant ---------------- */

let floatingBtn = null;

function setButtonBusy(busy) {
  if (!floatingBtn) return;
  floatingBtn.disabled = busy;
  floatingBtn.style.cursor = busy ? 'wait' : 'pointer';
  floatingBtn.style.opacity = busy ? '0.75' : '1';
  floatingBtn.textContent = busy ? '⏳ Analyse en cours…' : '🛡 Analyser cet email';
}

function injectButton() {
  if (document.getElementById(BUTTON_ID)) return;
  const host = document.createElement('div');
  host.id = BUTTON_ID;
  host.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483647;';
  const btn = document.createElement('button');
  btn.textContent = '🛡 Analyser cet email';
  btn.title = 'Phishing Analyzer — analyser l\'email ouvert dans ce webmail (aucun lien ne sera ouvert)';
  btn.style.cssText = [
    'background:#1a73e8;color:#fff;border:none;border-radius:24px;padding:10px 18px;',
    'font:600 14px/1.2 system-ui,sans-serif;cursor:pointer;box-shadow:0 2px 8px rgba(0,0,0,.3);',
  ].join('');
  btn.addEventListener('click', () => { analyzeCurrentEmail(); });
  host.appendChild(btn);
  floatingBtn = btn;
  (document.body || document.documentElement).appendChild(host);
}

/* ---------------- Messages depuis la popup ---------------- */

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.action === 'pa:analyze-tab') {
    if (state.busy) {
      sendResponse({ ok: true, busy: true, report: state.lastReport, emailData: state.lastEmailData });
      return false;
    }
    analyzeCurrentEmail().then(() => sendResponse({ ok: true, report: state.lastReport, emailData: state.lastEmailData }));
    return true;
  }
  if (message?.action === 'pa:provider' || message?.action === 'pa:ping') {
    sendResponse({ ok: true, provider: detectProvider(location) });
    return false;
  }
  return false;
});

/* ---------------- Analyse automatique à l'ouverture d'un message ----------------
 * Dès qu'un email est ouvert en lecture (la clé openMessageKey change), une analyse est
 * lancée automatiquement et une bannière de verdict s'affiche en haut de la page ;
 * le clic sur la bannière ouvre le panneau détaillé. Désactivable (autoAnalyze=false). */
let autoTimer = null;
let lastAutoKey = null;

function scheduleAutoAnalyze() {
  if (autoTimer) clearTimeout(autoTimer);
  autoTimer = setTimeout(autoAnalyzeIfMessageOpen, 1200);
}

async function autoAnalyzeIfMessageOpen() {
  if (state.busy) return;
  try {
    const settings = state.settings || await getSettings();
    if (settings.autoAnalyze === false) return;
    const key = openMessageKey({ document, location });
    if (!key) { lastAutoKey = null; return; } // vue liste : on réarme pour le prochain message
    if (key === lastAutoKey) return;           // ce message a déjà été analysé
    lastAutoKey = key;
    await analyzeCurrentEmail({ auto: true });
  } catch { /* l'analyse auto ne doit jamais casser la page webmail */ }
}

// Bouton + ré-injection si le webmail recharge son DOM (SPA) + déclenchement auto
injectButton();
injectPageHook();
installMainHarvest(); // filet passif monde MAIN : récolte les URL ik=/th=/view=om de la page
const observer = new MutationObserver(() => { injectButton(); scheduleAutoAnalyze(); });
observer.observe(document.documentElement, { childList: true, subtree: true });
if (typeof window.addEventListener === 'function') window.addEventListener('hashchange', scheduleAutoAnalyze);
scheduleAutoAnalyze();

// Exposé pour le débogage (lecture seule)
window.__phishingAnalyzer = {
  get lastReport() { return state.lastReport; },
  get lastEmailData() { return state.lastEmailData; },
  analyze: () => analyzeCurrentEmail(),
  openMessageKey: () => openMessageKey({ document, location }),
  COMPLETENESS_LABELS, RISK_LEVEL_LABELS, Severity,
};
