/**
 * Extracteur Gmail (mail.google.com).
 *
 * Stratégie défensive : plusieurs sélecteurs candidats (le DOM de Gmail évolue), on enregistre
 * ceux qui ont fonctionné, et chaque champ du modèle EmailData reçoit sa complétude.
 *
 * LE VRAI .eml BRUT est récupéré comme à l'ouverture de « ⋮ → Afficher l'original » :
 *   https://mail.google.com/mail/?view=om&ik=<IK>&th=<ID_MESSAGE>
 * (fetch same-origin depuis le content script, cookies inclus). Un second endpoint
 * (téléchargement .eml, view=att) sert de repli. Plusieurs candidats ik/th sont essayés :
 * l'URL de Gmail contient des ids base64url longs modernes, plus les anciens ids hex ;
 * les deux sont acceptés. Si tout échoue : complétude 'insufficient', AUCUN .eml reconstruit.
 *
 * Quand le brut est obtenu, l'analyse s'appuie DESSUS (comme « l'original » ouvert) :
 * en-têtes complets, SPF/DKIM/DMARC, corps texte/HTML extraits du MIME, pièces jointes
 * avec SHA-256, Message-ID — et le .eml est préservé tel quel pour la soumission.
 */

import { Completeness, field, fieldInsufficient, makeEmailData } from '../types.js';
import { query, queryAll, textOf, attrOf, parseAddressHeader, visibleText, parseSizeToBytes } from './common.js';
import {
  parseEmlHeaders, parseEmlAttachments, parseEmlBodies, headerValue, decodeMimeWord,
  toBase64, bytesToUtf8, utf8ToBytes,
} from '../eml.js';
import { parseAuthFromHeaders } from '../analyzer/auth.js';

const SUBJECT_SELECTORS = ['h2.hP', 'div[role="main"] h2', 'div[role="dialog"] h2', '[data-testid="message-subject"]'];
const BODY_SELECTORS = ['div.a3s.aiL', 'div.a3s', '[role="main"] .a3s', 'div[dir="ltr"]'];
const FROM_SELECTORS = ['span[email]', 'div[role="main"] [email]', '[data-hovercard-id]'];
const DATE_SELECTORS = ['span.g3[title]', 'div[role="main"] span[title]', '[data-tooltip*="202"]'];

/* ------------------------------------------------------------------ */
/* Découverte de ik / th (identifiants internes Gmail)                  */
/* ------------------------------------------------------------------ */

/** Paramètre « ik » embarqué dans la page (plusieurs formes selon les versions de Gmail). */
export function findGmailIk(ctx) {
  // Priorité : identifiants trouvés dans le MONDE MAIN de la page (sonde + filet harvest)
  const mi = ctx.mainIds?.ik || ctx.mainIds?.ikAll?.[0];
  if (mi && mi.value) return { ik: mi.value, source: `main-world:${mi.source || 'probe'}` };
  const doc = ctx.document;
  const input = doc.querySelector?.('input[name="ik"]');
  if (input?.value) return { ik: input.value, source: 'input[name=ik]' };
  const html = doc.documentElement?.innerHTML || '';
  let m = /"ik"\s*:\s*"([A-Za-z0-9_-]+)"/.exec(html);
  if (m) return { ik: m[1], source: 'page "ik" (JSON)' };
  m = /[?&]ik=([A-Za-z0-9_%\-]+)/.exec(html);
  if (m) return { ik: decodeURIComponent(m[1]), source: 'page ?ik= (HTML)' };
  // pattern générique : ik:"..." ou ik=... dans n'importe quel texte de la page
  m = /\bik["']?\s*[:=]\s*["']([A-Za-z0-9_-]{8,})["']/.exec(html);
  if (m) return { ik: m[1], source: 'page ik (générique)' };
  // scan des href/action/src de tous les éléments
  for (const el of doc.querySelectorAll?.('a[href], form[action], script[src], iframe[src], link[href]') || []) {
    const v = el.getAttribute('href') || el.getAttribute('action') || el.getAttribute('src') || '';
    const mm = /[?&]ik=([A-Za-z0-9_%\-]+)/.exec(v);
    if (mm) return { ik: decodeURIComponent(mm[1]), source: 'attribut href/action/src' };
  }
  return null;
}

/**
 * Candidats « th » (identifiant du message pour view=om), du plus fiable au moins :
 * data-legacy-message-id / data-message-id du message ouvert, hash de l'URL (ids modernes
 * base64url OU anciens ids hex), ids de thread, puis th= embarqué dans la page.
 * @returns {Array<{id: string, source: string}>}
 */
export function findGmailMessageIds(ctx) {
  const doc = ctx.document;
  const candidates = [];
  const push = (id, source) => {
    if (id && /^[A-Za-z0-9_-]{11,}$/.test(id) && !candidates.some((c) => c.id === id)) {
      candidates.push({ id, source });
    }
  };
  // Priorité : candidats th venus du monde MAIN (sonde + filet harvest)
  for (const t of ctx.mainIds?.ths || []) push(t.value, `main-world:${t.source || 'probe'}`);
  const main = doc.querySelector?.('div[role="main"]') || doc.querySelector?.('div[role="dialog"]') || doc;
  // data-legacy-message-id (hex 16) d'abord — c'est ce que view=om attend historiquement
  for (const el of [...(main.querySelectorAll?.('[data-legacy-message-id]') || [])].reverse()) {
    push(el.getAttribute('data-legacy-message-id'), 'dom:data-legacy-message-id');
  }
  // puis les ids modernes longs
  for (const el of [...(main.querySelectorAll?.('[data-message-id]') || [])].reverse()) {
    push(el.getAttribute('data-message-id'), 'dom:data-message-id');
  }
  // puis le hash de l'URL (#inbox/<id> — ancien hex ou nouveau base64url)
  const hash = ctx.location?.hash || '';
  const hm = /#(?:[^/?#]*\/)?([A-Za-z0-9_-]{11,})(?:[/?#]|$)/.exec(hash);
  if (hm) push(hm[1], 'location.hash');
  // puis les ids de thread (view=om accepte aussi l'id de conversation)
  for (const sel of ['[data-legacy-thread-id]', '[data-thread-id]']) {
    for (const el of [...(main.querySelectorAll?.(sel) || [])].reverse()) {
      push(el.getAttribute(sel.slice(1, -1)), `dom:${sel}`);
    }
  }
  // puis tout th= embarqué dans la page
  const html = doc.documentElement?.innerHTML || '';
  const thRe = /[?&]th=([A-Za-z0-9_-]{11,})/g;
  let mm;
  while ((mm = thRe.exec(html)) !== null) push(mm[1], 'page ?th=');
  return candidates;
}

/** Premier candidat (compatibilité avec le code appelant). */
export function findGmailMessageId(ctx) {
  return findGmailMessageIds(ctx)[0] || null;
}

/* ------------------------------------------------------------------ */
/* Récupération du .eml brut                                            */
/* ------------------------------------------------------------------ */

/** Extrait le message brut d'une réponse view=om (HTML avec <pre>) ou d'un téléchargement. */
export function extractRawMessage(text) {
  if (!text || typeof text !== 'string') return null;
  let raw = text;
  const pre = /<pre[^>]*>([\s\S]*?)<\/pre>/i.exec(text);
  if (pre) raw = htmlUnescape(pre[1]);
  // Un vrai .eml commence par des en-têtes RFC822 puis une ligne vide avant le corps.
  const headerRe = /^(Received|Return-Path|Delivered-To|Authentication-Results|DKIM-Signature|From|Reply-To|To|Cc|Subject|Date|Message-ID|MIME-Version|Content-Type|X-[A-Za-z0-9-]+):/mi;
  const head = raw.split(/\r?\n/).slice(0, 100).join('\n');
  if (!headerRe.test(head)) return null; // page d'erreur, login, HTML sans <pre>…
  if (!/\r?\n\r?\n/.test(raw)) return null; // pas de séparation en-têtes/corps
  return raw;
}

function htmlUnescape(s) {
  return s
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&');
}

/**
 * Les endpoints Gmail qui servent le message brut, du plus classique au repli :
 * 1. /mail/u/0/?view=om (ce que « ⋮ → Afficher l'original » ouvre) ;
 * 2. /mail/?view=om (sans /u/N/ : laisse Gmail choisir le bon compte) ;
 * 3. /mail/u/0/?ui=2&view=att… (téléchargement .eml).
 */
/** Chemin de compte Gmail courant (`/mail/u/N/`) d'après l'URL de la page — sinon null. */

function gmailAccountPath(ctx) {
  const m = /\/mail\/(u\/\d+)\//.exec(ctx.location?.pathname || '');
  return m ? `/mail/${m[1]}/` : null;
}

function rawEndpoints(ik, th, acct) {
  const e = encodeURIComponent;
  const base = 'https://mail.google.com';
  const u = acct || '/mail/u/0/';
  const list = [
    `${base}${u}?view=om&ik=${e(ik)}&th=${e(th)}`,
    `${base}/mail/?view=om&ik=${e(ik)}&th=${e(th)}`,
    `${base}${u}?ui=2&ik=${e(ik)}&view=att&th=${e(th)}&attid=0.1&disp=attd&zw`,
  ];
  // si le compte courant n'est pas u/0, garder u/0 en dernier repli
  if (acct && acct !== '/mail/u/0/') {
    list.push(`${base}/mail/u/0/?view=om&ik=${e(ik)}&th=${e(th)}`);
  }
  return list;
}

/** URL « Afficher l'original » à ouvrir dans un onglet (plan B si le fetch direct échoue). */
export function buildGmailRawViewUrl(ctx) {
  const ik = findGmailIk(ctx);
  const th = findGmailMessageId(ctx);
  if (!ik || !th) return null;
  const u = gmailAccountPath(ctx) || '/mail/u/0/';
  return `https://mail.google.com${u}?view=om&ik=${encodeURIComponent(ik.ik)}&th=${encodeURIComponent(th.id)}`;
}

async function tryFetchRaw(fetchImpl, url, debug, ikValue) {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), 10000) : null;
  const masked = url.replace(ikValue, '***');
  try {
    const resp = await fetchImpl(url, {
      credentials: 'include',
      signal: controller?.signal,
      headers: { Accept: 'message/rfc822, text/plain, text/html, */*' },
    });
    const text = resp.ok ? await resp.text() : '';
    const raw = resp.ok ? extractRawMessage(text) : null;
    if (debug) debug.attempts.push({ url: masked, status: resp.status, brutObtenu: !!raw, via: resp.via || 'direct' });
    return raw;
  } catch (err) {
    if (debug) debug.attempts.push({ url: masked, erreur: String(err?.message || err).slice(0, 120), via: 'exception' });
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Tente de télécharger le .eml BRUT du message ouvert (équivalent « Afficher l'original »).
 * Essaie plusieurs candidats ik/th et 3 endpoints, avec timeout et diagnostic.
 * @param {object} [debug]  collecteur optionnel : reçoit ik trouvé, candidats th, tentatives.
 * @returns {Promise<{raw: string, bytes: Uint8Array, base64: string, fileName: string, messageId: string}|null>}
 */
export async function fetchGmailRawEml(ctx, debug = null) {
  const ik = findGmailIk(ctx);
  const ths = findGmailMessageIds(ctx);
  if (debug) {
    debug.ik = ik ? { source: ik.source, valeur: ik.ik.slice(0, 4) + '…' } : null;
    debug.candidatsTh = ths.map((t) => ({ id: t.id, source: t.source }));
    debug.attempts = [];
    if (ctx.mainProbe) debug.mainProbe = ctx.mainProbe;
  }
  if (!ik || !ths.length) {
    if (debug) debug.result = !ik ? 'ik introuvable dans la page' : 'aucun identifiant de message (message non ouvert ?)';
    return null;
  }
  const acct = gmailAccountPath(ctx);
  const fetchImpl = ctx.fetchImpl || fetch;
  const toResult = (raw, th) => {
    const bytes = utf8ToBytes(raw);
    return { raw, bytes, base64: toBase64(bytes), fileName: `message-${th.id}.eml`, messageId: th.id };
  };
  let attempts = 0;
  let capAtteint = false;
  for (const th of ths.slice(0, 3)) {
    for (const url of rawEndpoints(ik.ik, th.id, acct)) {
      if (attempts++ >= 4) { capAtteint = true; break; }
      const raw = await tryFetchRaw(fetchImpl, url, debug, ik.ik);
      if (raw) {
        if (debug) debug.result = `brut obtenu via ${url.replace(ik.ik, '***').slice(0, 90)}`;
        return toResult(raw, th);
      }
    }
    if (capAtteint) break;
  }
  // Repli iframe monde MAIN : navigation document dans une iframe cachée same-origin
  // (reproduit le chargement de « Afficher l'original » quand les fetch sont bloqués).
  if (ctx.fetchIframe) {
    const url = rawEndpoints(ik.ik, ths[0].id, acct)[0];
    try {
      const r = await ctx.fetchIframe(url);
      const text = r && r.ok ? await r.text() : '';
      const raw = extractRawMessage(text);
      if (debug) debug.attempts.push({ url: url.replace(ik.ik, '***'), status: r?.status || 0, brutObtenu: !!raw, via: 'iframe', erreur: r?.error });
      if (raw) {
        if (debug) debug.result = `brut obtenu via iframe (monde MAIN) : ${url.replace(ik.ik, '***').slice(0, 90)}`;
        return toResult(raw, ths[0]);
      }
    } catch (err) {
      if (debug) debug.attempts.push({ url: url.replace(ik.ik, '***'), erreur: String(err?.message || err).slice(0, 120), via: 'iframe' });
    }
  }
  if (debug) debug.result = capAtteint ? 'nombre max de tentatives atteint' : 'aucune réponse valide (voir attempts)';
  return null;
}

/**
 * Plan B : si la page COURANTE est déjà la vue « Afficher l'original » (view=om),
 * le message brut est le contenu du <pre> de la page — on le lit directement.
 */
export function readRawFromPage(ctx) {
  const search = ctx.location?.search || '';
  if (!/[?&]view=(om|att)\b/.test(search)) return null;
  const pre = ctx.document.querySelector?.('pre');
  const text = pre?.textContent || pre?.innerText || '';
  const raw = extractRawMessage(text) || extractRawMessage(pre?.innerHTML || '');
  if (!raw) return null;
  const th = /[?&]th=([A-Za-z0-9_-]+)/.exec(search)?.[1] || 'message';
  const bytes = utf8ToBytes(raw);
  return { raw, bytes, base64: toBase64(bytes), fileName: `message-${th}.eml`, messageId: th, via: 'page view=om (pre)' };
}

/* ------------------------------------------------------------------ */
/* Extraction complète depuis la page Gmail                             */
/* ------------------------------------------------------------------ */

export async function extractGmail(ctx) {
  const doc = ctx.document;
  const data = makeEmailData('gmail', ctx.location?.href || '');

  // --- Objet ---
  const subj = query(doc, SUBJECT_SELECTORS);
  data.subject = subj ? field(textOf(subj.el) || null, Completeness.COMPLETE, `gmail:${subj.selector}`) : fieldInsufficient('gmail', 'objet introuvable dans le DOM');

  // --- Expéditeur (premier [email] de l'en-tête du message ouvert) ---
  const main = query(doc, ['div[role="main"]', 'div[role="dialog"]'])?.el || doc.body;
  const fromEl = query(main, FROM_SELECTORS);
  if (fromEl) {
    const addr = attrOf(fromEl.el, 'email');
    const name = textOf(fromEl.el);
    data.sender = field(
      { address: addr || parseAddressHeader(name).address, displayName: name && name !== addr ? name : parseAddressHeader(name).displayName },
      Completeness.PARTIAL, `gmail:${fromEl.selector}[email]`,
      'nom/adresse lus dans le DOM ; le Reply-To et les en-têtes complets viennent du .eml brut',
    );
  } else {
    data.sender = fieldInsufficient('gmail', 'aucun élément [email] trouvé — le message est-il ouvert ?');
  }

  // --- Destinataires (autres [email] de l'en-tête, expéditeur exclu) ---
  const allEmails = queryAll(main, ['[email]']);
  const fromAddr = data.sender.value?.address?.toLowerCase();
  const recipients = allEmails.els
    .map((el) => attrOf(el, 'email'))
    .filter(Boolean)
    .filter((a) => a.toLowerCase() !== fromAddr);
  data.recipient = recipients.length
    ? field(recipients, recipients.length > 1 ? Completeness.PARTIAL : Completeness.COMPLETE, `gmail:${allEmails.selector || '[email]'}`, 'liste des destinataires visibles dans l\'en-tête')
    : fieldInsufficient('gmail', 'destinataires non exposés dans le DOM');

  // --- Date ---
  const dateEl = query(main, DATE_SELECTORS);
  if (dateEl) {
    const raw = attrOf(dateEl.el, 'title') || textOf(dateEl.el);
    let iso = null;
    const parsed = raw ? new Date(raw) : null;
    if (parsed && !Number.isNaN(parsed.getTime())) iso = parsed.toISOString();
    data.date = field({ raw, iso }, iso ? Completeness.COMPLETE : Completeness.PARTIAL, `gmail:${dateEl.selector}`, iso ? undefined : 'date affichée mais non parsable en ISO');
  } else {
    data.date = fieldInsufficient('gmail', 'date introuvable dans le DOM');
  }

  // --- Corps (DOM d'abord ; le .eml brut écrasera ensuite si disponible) ---
  const bodyEl = query(doc, BODY_SELECTORS);
  if (bodyEl) {
    data.bodyHtml = field(bodyEl.el.innerHTML || null, Completeness.COMPLETE, `gmail:${bodyEl.selector}`);
    data.bodyText = field(visibleText(bodyEl.el), Completeness.COMPLETE, `gmail:${bodyEl.selector} innerText`);
  } else {
    data.bodyHtml = fieldInsufficient('gmail', 'corps introuvable — le message est-il ouvert en lecture ?');
    data.bodyText = fieldInsufficient('gmail', 'corps introuvable — le message est-il ouvert en lecture ?');
  }

  // --- Liens : extraits des corps par le moteur (ancres + texte) ---
  data.links = field([], Completeness.PARTIAL, 'gmail: extrait des corps par le moteur', 'extraction déléguée à analyzeLinks depuis bodyHtml/bodyText');

  // --- Pièces jointes (vignettes DOM : nom + taille affichés) ---
  const attEls = queryAll(main, ['[data-tooltip]', '[aria-label]']).els;
  const attachments = [];
  for (const el of attEls) {
    const tip = attrOf(el, 'data-tooltip') || attrOf(el, 'aria-label') || '';
    const fileMatch = /([\w\-. ]+\.(?:pdf|docx?|xlsx?|pptx?|zip|rar|7z|exe|scr|js|vbs|html?|htm|png|jpe?g|gif|csv|txt|iso|img|lnk|msi))\s*\(([\d.,]+\s*(?:Ko|Mo|Go|KB|MB|GB))\)/i.exec(tip);
    if (fileMatch) {
      attachments.push({ filename: fileMatch[1].trim(), contentType: null, sizeBytes: parseSizeToBytes(fileMatch[2]), sha256: null, source: 'dom' });
    }
  }
  if (attachments.length) {
    data.attachments = field(attachments, Completeness.PARTIAL, 'gmail:[data-tooltip] vignettes de pièces jointes', 'métadonnées visibles uniquement ; SHA-256 disponibles seulement via le .eml brut');
  } else {
    data.attachments = field([], Completeness.INSUFFICIENT, 'gmail', 'aucune pièce jointe détectée dans le DOM (ou aucune)');
  }

  // --- En-têtes / auth / identifiants / .eml BRUT (équivalent « Afficher l'original ») ---
  // 1) si la page courante EST la vue brute (view=om ouvert dans un onglet), on lit le <pre> ;
  // 2) sinon on fetch le brut en same-origin (view=om / view=att) avec diagnostic.
  const debug = { attempts: [] };
  const fromPage = readRawFromPage(ctx);
  const raw = fromPage || await fetchGmailRawEml(ctx, debug);
  if (fromPage) debug.result = 'brut lu directement dans le <pre> de la page view=om (aucun fetch nécessaire)';
  data.debug = { rawFetch: debug };
  const msg = findGmailMessageId(ctx);
  if (msg) {
    data.messageIds = field(
      { messageId: null, threadId: null, providerMessageId: msg.id },
      Completeness.PARTIAL, `gmail:${msg.source}`, 'identifiant interne Gmail ; le Message-ID RFC vient du .eml brut',
    );
  }
  if (raw) {
    const headers = parseEmlHeaders(raw.raw);
    data.headers = field(headers, Completeness.COMPLETE, 'gmail:view=om — .eml BRUT (vrai message)');
    data.auth = field(parseAuthFromHeaders(headers), Completeness.COMPLETE, 'gmail: Authentication-Results / Received-SPF du .eml brut');
    const fromH = headerValue(headers, 'From');
    if (fromH) data.sender = field({ ...parseAddressHeader(fromH) }, Completeness.COMPLETE, 'gmail: en-tête From du .eml brut');
    const replyToH = headerValue(headers, 'Reply-To');
    data.replyTo = field(replyToH ? parseAddressHeader(replyToH) : null, replyToH ? Completeness.COMPLETE : Completeness.PARTIAL, 'gmail: en-tête Reply-To du .eml brut', replyToH ? undefined : 'aucun Reply-To déclaré');
    const subjH = headerValue(headers, 'Subject');
    if (subjH) data.subject = field(decodeMimeWord(subjH), Completeness.COMPLETE, 'gmail: en-tête Subject du .eml brut');
    const dateH = headerValue(headers, 'Date');
    if (dateH) { const p = new Date(dateH); data.date = field({ raw: dateH, iso: Number.isNaN(p.getTime()) ? null : p.toISOString() }, Completeness.COMPLETE, 'gmail: en-tête Date du .eml brut'); }
    const mid = headerValue(headers, 'Message-ID');
    data.messageIds = field({ messageId: mid, threadId: null, providerMessageId: raw.messageId || msg?.id || null }, Completeness.COMPLETE, 'gmail: en-têtes du .eml brut');
    // Corps extraits du MIME du vrai message (comme à l'ouverture de « l'original »)
    const bodies = parseEmlBodies(raw.raw);
    if (bodies.html) data.bodyHtml = field(bodies.html, Completeness.COMPLETE, 'gmail: partie text/html du .eml brut');
    if (bodies.text) data.bodyText = field(bodies.text, Completeness.COMPLETE, 'gmail: partie text/plain du .eml brut');
    const att = await parseEmlAttachments(raw.raw);
    if (att.length) data.attachments = field(att.map(({ filename, contentType, sizeBytes, sha256 }) => ({ filename, contentType, sizeBytes, sha256, source: 'eml' })), Completeness.COMPLETE, 'gmail: MIME du .eml brut (SHA-256 calculés, fichiers jamais ouverts)');
    data.originalEml = field(
      { available: true, fileName: raw.fileName, sizeBytes: raw.bytes.length, base64: raw.base64 },
      Completeness.COMPLETE, 'gmail:view=om — VRAI .eml téléchargé (jamais reconstruit)',
    );
  } else {
    data.headers = fieldInsufficient('gmail', 'en-têtes non exposés dans le DOM — le .eml brut (view=om) n\'a pas pu être récupéré automatiquement (voir le diagnostic en bas du rapport)');
    data.auth = fieldInsufficient('gmail', 'SPF/DKIM/DMARC lisibles uniquement dans le .eml brut (Authentication-Results / Received-SPF) — voir le diagnostic + le bouton « Afficher l\'original » dans le rapport');
    data.replyTo = fieldInsufficient('gmail', 'Reply-To non exposé dans le DOM Gmail');
    data.originalEml = field(
      { available: false, fileName: null, sizeBytes: 0, base64: null },
      Completeness.INSUFFICIENT, 'gmail:view=om',
      `vrai .eml non récupéré (${debug.result || 'échec des requêtes'}) — aucun .eml reconstruit ne sera présenté comme original ; utilisez le bouton « Afficher l'original » du rapport`,
    );
  }
  return data;
}
