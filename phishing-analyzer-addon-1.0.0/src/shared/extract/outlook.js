/**
 * Extracteur Outlook Web (outlook.live.com, outlook.office.com, outlook.office365.com).
 *
 * Outlook Web n'expose PAS le .eml brut dans le DOM (pas de « view=om » équivalent accessible) :
 * les en-têtes complets, SPF/DKIM/DMARC et le vrai .eml sont donc marqués 'insufficient' avec
 * une note indiquant à l'utilisateur la fonction « … → Afficher les détails du message » /
 * « Télécharger le message » de son webmail. RIEN n'est reconstruit.
 */

import { Completeness, field, fieldInsufficient, makeEmailData } from '../types.js';
import { query, queryAll, textOf, attrOf, parseAddressHeader, visibleText, parseSizeToBytes } from './common.js';

const SUBJECT_SELECTORS = ['[role="article"] [role="heading"]', '[data-app-section="ReadingPane"] h1', 'h1[aria-label]', '.ms-FocusIndicator'];
const BODY_SELECTORS = ['[role="article"] .BodyContent', '[data-app-section="ReadingPane"] div[dir="ltr"]', '.ReadingPane .BodyContent', '[class*="bodyContent"]'];
const FROM_SELECTORS = ['[role="article"] [aria-label*="@"]', '.PersonaCard [title]', '[class*="PersonaCard"] span[title]', 'button[aria-label*="@"]'];

export async function extractOutlook(ctx) {
  const doc = ctx.document;
  const data = makeEmailData('outlook', ctx.location?.href || '');

  const article = query(doc, ['[role="article"]', '[data-app-section="ReadingPane"]'])?.el || doc.body;

  const subj = query(article, SUBJECT_SELECTORS);
  data.subject = subj ? field(textOf(subj.el) || attrOf(subj.el, 'aria-label') || null, Completeness.PARTIAL, `outlook:${subj.selector}`) : fieldInsufficient('outlook', 'objet introuvable');

  const fromEl = query(article, FROM_SELECTORS);
  if (fromEl) {
    const label = attrOf(fromEl.el, 'aria-label') || textOf(fromEl.el) || '';
    data.sender = field(parseAddressHeader(label), Completeness.PARTIAL, `outlook:${fromEl.selector}`, 'expéditeur lu dans le DOM (nom + adresse)');
  } else {
    data.sender = fieldInsufficient('outlook', 'expéditeur introuvable — le message est-il ouvert ?');
  }

  const recipients = queryAll(article, ['[aria-label*="@"]']).els.map((el) => attrOf(el, 'aria-label')).filter((v) => v && v.includes('@'));
  data.recipient = recipients.length ? field(recipients, Completeness.PARTIAL, 'outlook:[aria-label]', 'destinataires visibles dans l\'en-tête') : fieldInsufficient('outlook', 'destinataires non exposés');

  const bodyEl = query(article, BODY_SELECTORS);
  if (bodyEl) {
    data.bodyHtml = field(bodyEl.el.innerHTML || null, Completeness.PARTIAL, `outlook:${bodyEl.selector}`, 'HTML du volet de lecture');
    data.bodyText = field(visibleText(bodyEl.el), Completeness.PARTIAL, `outlook:${bodyEl.selector}`);
  } else {
    data.bodyHtml = fieldInsufficient('outlook', 'corps introuvable — volet de lecture non détecté');
    data.bodyText = fieldInsufficient('outlook', 'corps introuvable — volet de lecture non détecté');
  }

  data.links = field([], Completeness.PARTIAL, 'outlook: extrait des corps par le moteur');

  // Pièces jointes : vignettes avec nom + taille dans le volet de lecture
  const atts = [];
  for (const el of queryAll(article, ['[aria-label]', '[data-tooltip]', '[title]']).els) {
    const tip = attrOf(el, 'aria-label') || attrOf(el, 'data-tooltip') || attrOf(el, 'title') || '';
    const m = /([\w\-. ]+\.(?:pdf|docx?|xlsx?|pptx?|zip|rar|7z|exe|scr|js|vbs|html?|png|jpe?g|gif|csv|txt|iso|img|lnk|msi))\s*[,·]\s*([\d.,]+\s*(?:Ko|Mo|Go|KB|MB|GB))/i.exec(tip);
    if (m) atts.push({ filename: m[1].trim(), contentType: null, sizeBytes: parseSizeToBytes(m[2]), sha256: null, source: 'dom' });
  }
  data.attachments = atts.length
    ? field(atts, Completeness.PARTIAL, 'outlook:vignettes de pièces jointes', 'métadonnées visibles uniquement')
    : field([], Completeness.INSUFFICIENT, 'outlook', 'aucune pièce jointe détectée (ou aucune)');

  // Outlook Web : pas de .eml brut accessible depuis le DOM de l'extension.
  data.headers = fieldInsufficient('outlook', 'en-têtes bruts non exposés par Outlook Web — utiliser « … → Afficher les détails du message » côté webmail');
  data.auth = fieldInsufficient('outlook', 'SPF/DKIM/DMARC non exposés dans le DOM Outlook Web');
  data.replyTo = fieldInsufficient('outlook', 'Reply-To non exposé dans le DOM');
  data.date = fieldInsufficient('outlook', 'date affichée mais en-tête Date brut indisponible');
  data.messageIds = field({ messageId: null, threadId: null, providerMessageId: null }, Completeness.INSUFFICIENT, 'outlook', 'identifiant de message non exposé utilisable');
  data.originalEml = field({ available: false, fileName: null, sizeBytes: 0, base64: null }, Completeness.INSUFFICIENT, 'outlook',
    'Outlook Web ne fournit pas le .eml brut au DOM — l\'utilisateur peut joindre l\'original via « … → Télécharger le message » ; aucun .eml reconstruit ne sera présenté comme original');
  return data;
}
