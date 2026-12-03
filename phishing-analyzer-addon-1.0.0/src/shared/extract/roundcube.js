/**
 * Extracteur générique pour les webmails de type Roundcube (ex. ssl0.ovh.net) et vues
 * inconnues : sélecteurs usuels des clients Roundcube + repli sur le contenu principal.
 */

import { Completeness, field, fieldInsufficient, makeEmailData } from '../types.js';
import { query, queryAll, textOf, attrOf, parseAddressHeader, visibleText, parseSizeToBytes } from './common.js';

const SUBJECT_SELECTORS = ['#messageheader .subject', '.message-headers .subject', 'h1.subject', '[class*="subject"]'];
const BODY_SELECTORS = ['#messagebody', '.messagebody', '[class*="message-body"]', '#messagecontent'];
const FROM_SELECTORS = ['#messageheader .from', '.message-headers .from', 'td.from', '[class*="from"]'];

export async function extractRoundcube(ctx) {
  const doc = ctx.document;
  const data = makeEmailData('roundcube', ctx.location?.href || '');

  const subj = query(doc, SUBJECT_SELECTORS);
  data.subject = subj ? field(textOf(subj.el) || null, Completeness.PARTIAL, `roundcube:${subj.selector}`) : fieldInsufficient('roundcube', 'objet introuvable');

  const fromEl = query(doc, FROM_SELECTORS);
  if (fromEl) {
    data.sender = field(parseAddressHeader(textOf(fromEl.el) || attrOf(fromEl.el, 'title') || ''), Completeness.PARTIAL, `roundcube:${fromEl.selector}`);
  } else {
    data.sender = fieldInsufficient('roundcube', 'expéditeur introuvable');
  }

  // Roundcube expose parfois les en-têtes dans un tableau
  const headerRows = queryAll(doc, ['#messageheader td', '.message-headers tr']).els;
  const headers = [];
  for (const row of headerRows) {
    const cells = [...row.querySelectorAll('td, th')].map((c) => textOf(c));
    if (cells.length >= 2 && cells[0]) headers.push([cells[0].replace(/:$/, ''), cells.slice(1).join(' ')]);
  }
  if (headers.length) {
    data.headers = field(headers, Completeness.PARTIAL, 'roundcube: tableau d\'en-têtes', 'en-têtes visibles dans la vue détaillée du message');
    const replyTo = headers.find(([k]) => k.toLowerCase() === 'reply-to');
    if (replyTo) data.replyTo = field(parseAddressHeader(replyTo[1]), Completeness.PARTIAL, 'roundcube: en-tête Reply-To');
  } else {
    data.headers = fieldInsufficient('roundcube', 'en-têtes non ouverts (vue « en-têtes » non déployée)');
    data.replyTo = fieldInsufficient('roundcube', 'Reply-To non exposé');
  }
  data.auth = fieldInsufficient('roundcube', 'SPF/DKIM/DMARC non exposés dans le DOM (sauf .eml brut)');

  const bodyEl = query(doc, BODY_SELECTORS);
  if (bodyEl) {
    data.bodyHtml = field(bodyEl.el.innerHTML || null, Completeness.PARTIAL, `roundcube:${bodyEl.selector}`);
    data.bodyText = field(visibleText(bodyEl.el), Completeness.PARTIAL, `roundcube:${bodyEl.selector}`);
  } else {
    data.bodyHtml = fieldInsufficient('roundcube', 'corps introuvable');
    data.bodyText = fieldInsufficient('roundcube', 'corps introuvable');
  }

  data.links = field([], Completeness.PARTIAL, 'roundcube: extrait des corps par le moteur');
  data.recipient = fieldInsufficient('roundcube', 'destinataires non exposés dans cette vue');
  data.date = fieldInsufficient('roundcube', 'en-tête Date brut indisponible dans cette vue');

  const atts = [];
  for (const el of queryAll(doc, ['.attachment a', 'ul.attachments a', '[class*="attachment"] a']).els) {
    const name = textOf(el);
    const href = attrOf(el, 'href') || '';
    if (name && /\.[a-z0-9]{1,5}$/i.test(name)) {
      const sizeText = textOf(el.parentElement) || '';
      atts.push({ filename: name, contentType: null, sizeBytes: parseSizeToBytes(sizeText), sha256: null, source: 'dom' });
    }
    void href;
  }
  data.attachments = atts.length ? field(atts, Completeness.PARTIAL, 'roundcube: liste des pièces jointes', 'noms lus dans le DOM ; tailles quand affichées') : field([], Completeness.INSUFFICIENT, 'roundcube', 'aucune pièce jointe détectée (ou aucune)');

  data.messageIds = field({ messageId: null, threadId: null, providerMessageId: null }, Completeness.INSUFFICIENT, 'roundcube', 'identifiant non exposé');
  data.originalEml = field({ available: false, fileName: null, sizeBytes: 0, base64: null }, Completeness.INSUFFICIENT, 'roundcube',
    'Roundcube propose « Télécharger (.eml) » côté webmail, non accessible au DOM — aucun .eml reconstruit présenté comme original');
  return data;
}
