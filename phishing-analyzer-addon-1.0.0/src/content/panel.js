/**
 * Panneau de résultats (Shadow DOM) : score + niveau, alertes avec leurs raisons,
 * explications SPF/DKIM/DMARC, liens analysés (JAMAIS cliquables), pièces jointes,
 * complétude de l'extraction, recommandations, et le bouton
 * « Transmettre cet email pour vérification humaine ».
 */

import { COMPLETENESS_LABELS, RISK_LEVEL_LABELS } from '../shared/types.js';

const SEVERITY_COLORS = {
  info: '#57606a', low: '#9a6700', medium: '#bc4c00', high: '#cf222e', critical: '#a40e26',
};
const LEVEL_COLORS = {
  faible: '#1a7f37', 'modéré': '#9a6700', 'élevé': '#bc4c00', critique: '#a40e26',
};

let root = null;      // hôte shadow
let shadow = null;

async function loadCss() {
  try {
    const resp = await fetch(chrome.runtime.getURL('src/content/panel.css'));
    return await resp.text();
  } catch {
    return '';
  }
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (v != null) node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c == null) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return node;
}

function ensureRoot() {
  if (root && document.body.contains(root)) return;
  root = document.createElement('div');
  root.id = 'pa-panel-host';
  shadow = root.attachShadow({ mode: 'open' });
  // Le conteneur est créé SYNCHRONEMENT : le CSS est injecté ensuite, dès qu'il est chargé,
  // pour ne jamais bloquer renderLoading/renderPanel (le fetch du CSS est asynchrone).
  const container = document.createElement('div');
  container.id = 'pa-panel';
  shadow.append(container);
  document.body.appendChild(root);
  loadCss().then((css) => {
    if (!css || !shadow) return;
    const style = document.createElement('style');
    style.textContent = css;
    shadow.insertBefore(style, container);
  }).catch(() => { /* pas de CSS = panneau non stylé mais fonctionnel */ });
}

function panelContainer() {
  ensureRoot();
  return shadow ? shadow.getElementById('pa-panel') : null;
}

export function showPanel() {
  ensureRoot();
  if (root) root.style.display = 'block';
}

export function hidePanel() {
  if (root) root.style.display = 'none';
}

export function renderLoading() {
  const c = panelContainer();
  if (!c) return;
  c.innerHTML = '<div class="pa-loading">Analyse de l\'email en cours…<br><span class="pa-sub">Extraction depuis le webmail, puis analyse locale. Aucun lien n\'est ouvert.</span></div>';
}

export function renderError(message) {
  const c = panelContainer();
  if (!c) return;
  c.innerHTML = '';
  c.append(el('div', { class: 'pa-error', text: `Erreur pendant l'analyse : ${message}` }));
}

/** Échappe le HTML : les URL et textes issus de l'email ne sont JAMAIS injectés en HTML. */
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function severityBadge(sev) {
  return el('span', { class: 'pa-sev', style: `background:${SEVERITY_COLORS[sev] || '#57606a'}`, text: sev.toUpperCase() });
}

function completenessChip(level) {
  const colors = { complete: '#1a7f37', partial: '#9a6700', insufficient: '#a40e26' };
  return el('span', { class: 'pa-chip', style: `background:${colors[level] || '#57606a'}`, text: COMPLETENESS_LABELS[level] || level });
}

export function renderPanel(report, emailData, handlers, extras = {}) {
  const c = panelContainer();
  if (!c) return;
  c.innerHTML = '';

  const levelLabel = RISK_LEVEL_LABELS[report.level] || report.level;
  const levelColor = LEVEL_COLORS[report.level] || '#57606a';

  // --- En-tête : score + niveau ---
  const header = el('div', { class: 'pa-header' },
    el('div', { class: 'pa-title' }, '🛡 Phishing Analyzer'),
    el('div', { class: 'pa-close', title: 'Fermer', onclick: handlers.onClose }, '✕'),
  );
  const gaugeWrap = el('div', { class: 'pa-gauge-wrap' },
    el('div', { class: 'pa-score', text: `${report.score}` }),
    el('div', {},
      el('div', { class: 'pa-level', style: `background:${levelColor}`, text: levelLabel }),
      el('div', { class: 'pa-conf', text: `confiance d'analyse : ${report.confidence}% (distincte du risque)` }),
      el('div', { class: 'pa-provider', text: `webmail : ${esc(emailData.provider)} — ${esc(emailData.extractedAt)}` }),
    ),
  );
  const disclaimer = el('div', { class: 'pa-disclaimer', text: report.scoreDisclaimer });

  // --- Alertes ---
  const alertsBox = el('div', { class: 'pa-section' },
    el('h3', { text: `Alertes (${report.alerts.length}) — pourquoi cet email est signalé` }),
  );
  if (!report.alerts.length) {
    alertsBox.append(el('p', { class: 'pa-muted', text: 'Aucune alerte levée par les règles d\'analyse.' }));
  }
  for (const a of report.alerts) {
    alertsBox.append(el('div', { class: 'pa-alert' },
      el('div', { class: 'pa-alert-head' }, severityBadge(a.severity), el('strong', { text: a.title })),
      el('div', { class: 'pa-alert-detail', text: a.detail }),
      a.technical ? el('div', { class: 'pa-alert-tech', text: `technique : ${a.technical}` }) : null,
    ));
  }

  // --- Authentification ---
  const authBox = el('div', { class: 'pa-section' },
    el('h3', { text: 'Authentification email (SPF / DKIM / DMARC)' }),
    ...report.authExplanations.map((e) => el('div', { class: 'pa-auth-row' },
      el('span', { class: 'pa-auth-mech', text: e.mechanism }),
      el('span', { class: `pa-auth-result pa-auth-${esc(e.result)}`, text: e.result }),
      el('span', { class: 'pa-auth-expl', text: e.explanation }),
    )),
    el('div', { class: 'pa-disclaimer', text: report.authDisclaimer }),
  );

  // --- Liens analysés (NON cliquables) ---
  const linksBox = el('div', { class: 'pa-section' },
    el('h3', { text: `Liens analysés (${report.linkReports.length}) — affichés en texte, jamais ouverts ni cliquables` }),
  );
  for (const l of report.linkReports) {
    linksBox.append(el('div', { class: 'pa-link' },
      el('div', { class: 'pa-link-url', text: l.url }),
      l.displayText ? el('div', { class: 'pa-link-text', text: `texte affiché : ${l.displayText}` }) : null,
      el('div', { class: 'pa-link-meta', text: `domaine : ${esc(l.domain || 'inconnu')}${l.redirectTarget ? ` — redirection décodée (non ouverte) : ${l.redirectTarget}` : ''}` }),
      l.flags.length ? el('div', { class: 'pa-flags' }, ...l.flags.map((f) => el('span', { class: 'pa-flag', text: f }))) : null,
    ));
  }

  // --- Pièces jointes ---
  const attBox = el('div', { class: 'pa-section' },
    el('h3', { text: `Pièces jointes (${report.attachmentReports.length}) — jamais ouvertes ni exécutées` }),
  );
  if (!report.attachmentReports.length) attBox.append(el('p', { class: 'pa-muted', text: 'Aucune pièce jointe détectée.' }));
  for (const a of report.attachmentReports) {
    attBox.append(el('div', { class: 'pa-att' },
      el('div', { class: 'pa-att-name', text: `${esc(a.filename || '(sans nom)')} — ${a.sizeBytes} o${a.sha256 ? ` — sha256 ${a.sha256.slice(0, 16)}…` : ''}` }),
      a.flags.length ? el('div', { class: 'pa-flags' }, ...a.flags.map((f) => el('span', { class: 'pa-flag', text: f }))) : null,
    ));
  }

  // --- Complétude de l'extraction ---
  const compBox = el('div', { class: 'pa-section' },
    el('h3', { text: 'Complétude de l\'extraction' }),
    el('div', { class: 'pa-completeness' },
      ...Object.entries(report.completeness).map(([k, v]) =>
        el('div', { class: 'pa-comp-row' }, el('span', { class: 'pa-comp-key', text: k }), completenessChip(v))),
    ),
    emailData.originalEml.value?.available
      ? el('p', { class: 'pa-ok', text: `✔ Vrai fichier .eml original disponible (${esc(emailData.originalEml.value.fileName)}, ${emailData.originalEml.value.sizeBytes} o) — en-têtes, HTML, texte, pièces jointes et MIME issus du brut ; il sera transmis tel quel.` })
      : el('p', { class: 'pa-warn', text: `✖ Vrai .eml non récupéré automatiquement (${esc(emailData.originalEml.note || '')}). Aucun .eml reconstruit ne sera présenté comme original. Deux solutions : le bouton ci-dessous (Gmail), ou « Transférer en tant que pièce jointe » de votre webmail pour la soumission.` }),
    extras.rawViewUrl
      ? el('button', {
          class: 'pa-btn pa-rawview',
          text: '🔎 Ouvrir « Afficher l\'original » dans un onglet, puis cliquez 🛡 là-bas',
          onclick: async (ev) => {
            ev.target.textContent = 'Ouverture de l\'onglet « original »…';
            const url = await handlers.onOpenOriginal?.();
            ev.target.textContent = url
              ? '✔ Onglet ouvert : le message brut y est affiché. Cliquez sur 🛡 Analyser cet email DANS CE nouvel onglet.'
              : '✖ Impossible de construire l\'URL « original » (ik ou id de message introuvable) — ouvrez le message dans Gmail, pas seulement la liste.';
          },
        })
      : null,
  );

  // --- Facteurs techniques ---
  const techBox = el('div', { class: 'pa-section' },
    el('h3', { text: 'Éléments techniques ayant contribué au résultat' }),
    el('ul', { class: 'pa-tech' }, ...report.technicalFactors.map((t) => el('li', { text: t }))),
  );

  // --- Recommandations ---
  const recBox = el('div', { class: 'pa-section' },
    el('h3', { text: 'Recommandations' }),
    el('ul', { class: 'pa-recs' }, ...report.recommendations.map((r) => el('li', { text: r }))),
  );

  // --- Actions ---
  const submitBtn = el('button', { class: 'pa-submit', text: '📨 Transmettre cet email pour vérification humaine' });
  const submitStatus = el('div', { class: 'pa-submit-status' });
  submitBtn.addEventListener('click', async () => {
    submitBtn.disabled = true;
    submitBtn.textContent = 'Préparation de la soumission…';
    try {
      const res = await handlers.onSubmit();
      if (res?.mode === 'original-eml') {
        submitStatus.innerHTML = esc(`✔ Soumission prête : le VRAI .eml original est embarqué tel quel dans « ${res.downloadOk ? 'le fichier téléchargé' : 'le brouillon'} ». La fenêtre de rédaction de votre webmail s'ouvre : glissez le .eml téléchargé en pièce jointe, puis envoyez.`);
      } else {
        submitStatus.innerHTML = esc(`⚠ Le vrai .eml n'était pas accessible : aucun faux .eml fabriqué. ${res?.instructions || ''}`);
      }
    } catch (err) {
      submitStatus.textContent = `Erreur : ${err?.message || err}`;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = '📨 Transmettre cet email pour vérification humaine';
    }
  });

  const actions = el('div', { class: 'pa-section pa-actions' },
    submitBtn,
    submitStatus,
    el('div', { class: 'pa-actions-row' },
      el('button', { class: 'pa-btn', text: '💾 Télécharger le rapport (.json)', onclick: handlers.onDownloadReport }),
      el('button', {
        class: 'pa-btn', text: '📋 Copier le rapport',
        onclick: async (ev) => {
          const r = await handlers.onCopyReport();
          ev.target.textContent = r?.copied ? '✔ Copié !' : '✖ Presse-papiers indisponible';
          setTimeout(() => { ev.target.textContent = '📋 Copier le rapport'; }, 2000);
        },
      }),
      el('button', {
        class: 'pa-btn', text: '🔧 Copier le diagnostic',
        title: 'Copie le diagnostic de récupération du .eml brut (ik, th, tentatives) pour le support',
        onclick: async (ev) => {
          const r = await handlers.onCopyDiag?.();
          ev.target.textContent = r?.copied ? '✔ Copié !' : '✖ Indisponible';
          setTimeout(() => { ev.target.textContent = '🔧 Copier le diagnostic'; }, 2000);
        },
      }),
    ),
    el('div', { class: 'pa-muted', text: `Liens ouverts automatiquement : ${report.linksOpened ? 'OUI (ne devrait jamais arriver)' : 'NON — analyse 100 % statique'}. Pièces jointes exécutées : ${report.attachmentsExecuted ? 'OUI (ne devrait jamais arriver)' : 'NON'}.` }),
    emailData.debug?.rawFetch
      ? el('details', { class: 'pa-diag' },
          el('summary', { text: '🔧 Diagnostic : récupération du .eml brut (Gmail view=om)' }),
          el('pre', { class: 'pa-diag-pre', text: JSON.stringify(emailData.debug.rawFetch, null, 2) }),
        )
      : null,
  );

  c.append(header, gaugeWrap, disclaimer, alertsBox, authBox, linksBox, attBox, compBox, techBox, recBox, actions);
  c.scrollTop = 0;
}

/* ---------------- Bannière de verdict (analyse automatique à l'ouverture) ----------------
 * Shadow DOM dédié, fixé en haut de la page : score + niveau + nb d'alertes.
 * Clic sur la bannière → handlers.onOpen() (ouvre le panneau détaillé). Jamais de lien
 * de l'email rendu cliquable ici. */

let bannerRoot = null;
let bannerShadow = null;

function ensureBannerRoot() {
  if (bannerRoot && document.body.contains(bannerRoot)) return;
  bannerRoot = document.createElement('div');
  bannerRoot.id = 'pa-banner-host';
  bannerRoot.style.cssText = 'position:fixed;top:0;left:50%;transform:translateX(-50%);z-index:2147483647;max-width:92vw;';
  bannerShadow = bannerRoot.attachShadow({ mode: 'open' });
  const container = document.createElement('div');
  container.id = 'pa-banner';
  bannerShadow.append(container);
  document.body.appendChild(bannerRoot);
  loadCss().then((css) => {
    if (!css || !bannerShadow) return;
    const style = document.createElement('style');
    style.textContent = css;
    bannerShadow.insertBefore(style, container);
  }).catch(() => { /* sans CSS la bannière reste fonctionnelle */ });
}

function bannerContainer() {
  ensureBannerRoot();
  if (bannerRoot) bannerRoot.style.display = 'block';
  return bannerShadow ? bannerShadow.getElementById('pa-banner') : null;
}

export function renderBannerLoading() {
  const c = bannerContainer();
  if (!c) return;
  c.innerHTML = '';
  c.append(el('div', { class: 'pa-banner pa-banner-loading', text: '🛡 Phishing Analyzer — analyse de l\'email en cours…' }));
}

export function renderBannerError(message) {
  const c = bannerContainer();
  if (!c) return;
  c.innerHTML = '';
  c.append(el('div', { class: 'pa-banner pa-banner-error', text: `🛡 Phishing Analyzer — analyse interrompue : ${message}` }));
}

export function renderBanner(report, handlers = {}) {
  const c = bannerContainer();
  if (!c) return;
  c.innerHTML = '';
  const color = LEVEL_COLORS[report.level] || '#57606a';
  const levelLabel = RISK_LEVEL_LABELS[report.level] || report.level;
  const bar = el('div', { class: 'pa-banner', style: `background:${color}` },
    el('strong', { text: `🛡 ${report.score}/100 — ${levelLabel}` }),
    el('span', { class: 'pa-banner-sub', text: ` ${report.alerts.length} alerte(s) — cliquez pour le rapport` }),
    el('button', {
      class: 'pa-banner-close', text: '✕', title: 'Masquer la bannière',
      onclick: (ev) => { ev.stopPropagation(); handlers.onDismiss?.(); },
    }),
  );
  bar.addEventListener('click', () => handlers.onOpen?.());
  c.append(bar);
}

export function hideBanner() {
  if (bannerRoot) bannerRoot.style.display = 'none';
}
