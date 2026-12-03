/**
 * Extracteur Yahoo Mail (mail.yahoo.com).
 *
 * Yahoo propose « Afficher le message brut » (raw) via son menu « … » ; on tente de trouver
 * un lien/une URL correspondante dans le DOM, sinon le .eml brut est marqué 'insufficient'.
 * Comme toujours : aucun .eml reconstruit présenté comme original.
 */

import { Completeness, field, fieldInsufficient, makeEmailData } from '../types.js';
import { query, queryAll, textOf, attrOf, parseAddressHeader, visibleText, parseSizeToBytes } from './common.js';

const SUBJECT_SELECTORS = ['[data-testid="message-subject"]', 'h1.subject', '[class*="subject"]'];
const BODY_SELECTORS = ['[data-testid="message-body"]', 'div[role="document"]', '[class*="message-body"]'];
const FROM_SELECTORS = ['[data-testid="message-from"]', '[class*="sender"]', 'span[title*="@"]'];

export async function extractYahoo(ctx) {
  const doc = ctx.document;
  const data = makeEmailData('yahoo', ctx.location?.href || '');

  const subj = query(doc, SUBJECT_SELECTORS);
  data.subject = subj ? field(textOf(subj.el) || null, Completeness.PARTIAL, `yahoo:${subj.selector}`) : fieldInsufficient('yahoo', 'objet introuvable');

  const fromEl = query(doc, FROM_SELECTORS);
  if (fromEl) {
    const label = attrOf(fromEl.el, 'title') || textOf(fromEl.el) || '';
    data.sender = field(parseAddressHeader(label), Completeness.PARTIAL, `yahoo:${fromEl.selector}`);
  } else {
    data.sender = fieldInsufficient('yahoo', 'expéditeur introuvable');
  }

  data.recipient = fieldInsufficient('yahoo', 'destinataires non exposés dans cette vue');

  const bodyEl = query(doc, BODY_SELECTORS);
  if (bodyEl) {
    data.bodyHtml = field(bodyEl.el.innerHTML || null, Completeness.PARTIAL, `yahoo:${bodyEl.selector}`);
    data.bodyText = field(visibleText(bodyEl.el), Completeness.PARTIAL, `yahoo:${bodyEl.selector}`);
  } else {
    data.bodyHtml = fieldInsufficient('yahoo', 'corps introuvable');
    data.bodyText = fieldInsufficient('yahoo', 'corps introuvable');
  }

  data.links = field([], Completeness.PARTIAL, 'yahoo: extrait des corps par le moteur');

  const atts = [];
  for (const el of queryAll(doc, ['[aria-label]', '[data-testid*="attachment"]', '[title]']).els) {
    const tip = attrOf(el, 'aria-label') || attrOf(el, 'title') || '';
    const m = /([\w\-. ]+\.(?:pdf|docx?|xlsx?|pptx?|zip|rar|7z|exe|scr|js|vbs|html?|png|jpe?g|gif|csv|txt|iso|img|lnk|msi))\s*\(?([\d.,]+\s*(?:Ko|Mo|Go|KB|MB|GB))\)?/i.exec(tip);
    if (m) atts.push({ filename: m[1].trim(), contentType: null, sizeBytes: parseSizeToBytes(m[2]), sha256: null, source: 'dom' });
  }
  data.attachments = atts.length ? field(atts, Completeness.PARTIAL, 'yahoo:vignettes', 'métadonnées visibles uniquement') : field([], Completeness.INSUFFICIENT, 'yahoo', 'aucune pièce jointe détectée (ou aucune)');

  // Tentative de lien « message brut » (raw)
  const rawLink = [...doc.querySelectorAll('a[href*="raw"], [role="menuitem"][aria-label*="brut"], [aria-label*="raw" i]')].find((el) => /raw|brut/i.test(el.getAttribute('href') || el.getAttribute('aria-label') || ''));
  if (rawLink) {
    data.headers = fieldInsufficient('yahoo:lien brut détecté', 'le brut Yahoo s\'ouvre dans une fenêtre séparée ; non suivi automatiquement — à ouvrir manuellement si besoin');
  } else {
    data.headers = fieldInsufficient('yahoo', 'en-têtes bruts non exposés dans cette vue');
  }
  data.auth = fieldInsufficient('yahoo', 'SPF/DKIM/DMARC non exposés dans le DOM');
  data.replyTo = fieldInsufficient('yahoo', 'Reply-To non exposé dans le DOM');
  data.date = fieldInsufficient('yahoo', 'en-tête Date brut indisponible');
  data.messageIds = field({ messageId: null, threadId: null, providerMessageId: null }, Completeness.INSUFFICIENT, 'yahoo', 'identifiant non exposé');
  data.originalEml = field({ available: false, fileName: null, sizeBytes: 0, base64: null }, Completeness.INSUFFICIENT, 'yahoo', 'vrai .eml non accessible automatiquement — aucun .eml reconstruit présenté comme original');
  return data;
}
