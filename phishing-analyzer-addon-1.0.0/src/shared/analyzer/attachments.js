/**
 * Analyse des pièces jointes (critère E).
 *
 * RÈGLES ABSOLUES :
 *  - aucune pièce jointe n'est jamais téléchargée, ouverte ou exécutée automatiquement ;
 *  - dans le navigateur, on ne lit que les métadonnées visibles (nom, type, taille) et,
 *    si le .eml brut est disponible, les en-têtes MIME + le SHA-256 ;
 *  - l'analyse antivirus / sandbox se fait UNIQUEMENT côté serveur, via le point d'extension
 *    documenté (docs/server-api.md), sur empreinte SHA-256 — jamais en exécutant le fichier ici.
 */

import {
  ARCHIVE_EXTENSIONS,
  DANGEROUS_EXTENSIONS,
  IMAGE_EXTENSIONS,
  MACRO_DOCUMENT_EXTENSIONS,
} from '../brands.js';

/** Extension finale d'un nom de fichier (minuscules), '' si absent. */
export function extensionOf(filename) {
  const name = (filename || '').toLowerCase();
  const dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(dot + 1) : '';
}

/**
 * Détecte une double extension trompeuse : « facture.pdf.exe », « photo.jpg.scr »…
 * Le dernier segment est exécutable/dangereux et le segment précédent ressemble à un
 * document ou une image affichable.
 */
export function hasDoubleExtension(filename) {
  const name = (filename || '').toLowerCase();
  const parts = name.split('.');
  if (parts.length < 3) return false;
  const last = parts[parts.length - 1];
  const middle = parts[parts.length - 2];
  if (!last || !middle) return false;
  const middleLooksHarmless = /^(pdf|docx?|xlsx?|pptx?|txt|csv|jpg|jpeg|png|gif|html?)$/.test(middle);
  return middleLooksHarmless && (DANGEROUS_EXTENSIONS.has(last) || MACRO_DOCUMENT_EXTENSIONS.has(last) || last === 'exe');
}

/**
 * Analyse une pièce jointe à partir de ses métadonnées.
 * @param {{filename: string|null, contentType: string|null, sizeBytes?: number, sha256?: string|null}} att
 * @returns {{filename, contentType, sizeBytes: number, sha256: string|null, flags: string[], dangerous: boolean}}
 */
export function analyzeAttachment(att) {
  const flags = [];
  const name = (att.filename || '').toLowerCase();
  const ext = extensionOf(att.filename);
  if (!name) flags.push('piece_jointe_sans_nom');
  if (DANGEROUS_EXTENSIONS.has(ext)) flags.push('extension_dangereuse');
  if (MACRO_DOCUMENT_EXTENSIONS.has(ext)) flags.push('document_a_macros');
  if (ext === 'html' || ext === 'htm' || att.contentType === 'text/html') flags.push('page_html_attachee');
  if (ARCHIVE_EXTENSIONS.has(ext)) flags.push('archive');
  if (IMAGE_EXTENSIONS.has(ext) || (att.contentType || '').startsWith('image/')) flags.push('image');
  if (hasDoubleExtension(att.filename)) flags.push('double_extension');
  if (ext === 'svg' || att.contentType === 'image/svg+xml') flags.push('svg_scriptable');
  const dangerous = flags.some((f) => ['extension_dangereuse', 'document_a_macros', 'page_html_attachee', 'double_extension', 'svg_scriptable'].includes(f));
  return {
    filename: att.filename || null,
    contentType: att.contentType || null,
    sizeBytes: att.sizeBytes || 0,
    sha256: att.sha256 || null,
    flags,
    dangerous,
  };
}

const FLAG_ALERTS = {
  extension_dangereuse: { weight: 8, severity: 'critical', title: 'Pièce jointe exécutable' },
  double_extension: { weight: 6, severity: 'high', title: 'Double extension trompeuse' },
  document_a_macros: { weight: 7, severity: 'high', title: 'Document à macros' },
  page_html_attachee: { weight: 6, severity: 'high', title: 'Page HTML jointe (page d\'hameçonnage locale)' },
  svg_scriptable: { weight: 4, severity: 'medium', title: 'Image SVG potentiellement scriptable' },
  archive: { weight: 1.5, severity: 'low', title: 'Archive jointe (contenu non inspecté ici)' },
  piece_jointe_sans_nom: { weight: 1, severity: 'low', title: 'Pièce jointe sans nom de fichier' },
};

/** Produit les alertes pour une liste de pièces jointes analysées. */
export function attachmentAlerts(attachments) {
  const alerts = [];
  const reports = [];
  for (const att of attachments || []) {
    const report = analyzeAttachment(att);
    reports.push(report);
    for (const flag of report.flags) {
      const spec = FLAG_ALERTS[flag];
      if (!spec) continue;
      alerts.push({
        id: `attachment_${flag}_${(report.filename || 'sansnom').slice(0, 40)}`,
        category: 'attachments',
        severity: spec.severity,
        weight: spec.weight,
        title: spec.title + (report.filename ? ` : ${report.filename}` : ''),
        detail: describeAttachmentFlag(flag, report),
        technical: `fichier=${report.filename || '(sans nom)'} type=${report.contentType || 'inconnu'} taille=${report.sizeBytes} sha256=${report.sha256 || 'non disponible'}`,
      });
    }
  }
  return { alerts, reports };
}

function describeAttachmentFlag(flag, report) {
  const name = report.filename || '(sans nom)';
  switch (flag) {
    case 'extension_dangereuse':
      return `« ${name} » a une extension exécutable (${extensionOf(name)}). Ne l'ouvrez jamais : aucune pièce jointe n'est exécutée par cet addon.`;
    case 'double_extension':
      return `« ${name} » cumule deux extensions : Windows masque souvent la seconde (.exe, .scr…). C'est une technique classique pour faire croire à un PDF ou une image.`;
    case 'document_a_macros':
      return `« ${name} » est un document Office prenant en charge les macros, vecteur fréquent de malwares.`;
    case 'page_html_attachee':
      return `« ${name} » est une page HTML : ouvrir ce fichier hors navigateur affichera une fausse page de connexion.`;
    case 'svg_scriptable':
      return `« ${name} » est un SVG, format qui peut embarquer du JavaScript.`;
    case 'archive':
      return `« ${name} » est une archive : son contenu n'est pas inspecté localement. Si un serveur d'analyse est configuré, son empreinte SHA-256 y est envoyée (le fichier n'est jamais exécuté).`;
    case 'piece_jointe_sans_nom':
      return 'Pièce jointe sans nom de fichier : comportement inhabituel.';
    default:
      return `Pièce jointe signalée : ${name}`;
  }
}
