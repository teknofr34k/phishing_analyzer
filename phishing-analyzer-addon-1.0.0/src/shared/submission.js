/**
 * Soumission pour vérification humaine (« Transmettre cet email pour vérification humaine »).
 *
 * RÈGLES :
 *  - on privilégie TOUJOURS le vrai fichier .eml obtenu depuis le webmail (Gmail « Afficher
 *    l'original » / téléchargement) : en-têtes originaux, HTML, texte, pièces jointes et MIME
 *    préservés, joints tels quels en message/rfc822 dans le .eml de soumission ;
 *  - si le vrai .eml n'est PAS accessible, on ne reconstruit JAMAIS un faux .eml présenté comme
 *    original : on prépare un brouillon prérempli + un rapport d'extraction explicitement marqué
 *    « extraction partielle », et l'utilisateur joint lui-même l'original via la fonction
 *    « Transférer en tant que pièce jointe » / « Télécharger le message » de SON webmail ;
 *  - l'envoi ne part jamais automatiquement : on ouvre seulement la fenêtre de rédaction.
 */

import { buildSubmissionEml, buildExtractionReportEml, utf8ToBytes } from './eml.js';
import { RISK_LEVEL_LABELS } from './types.js';

export const DEFAULT_VERIFICATION_ADDRESS = 'provide@email.com';

export const WEBMAILS = {
  gmail: 'Gmail (mail.google.com)',
  outlook: 'Outlook Web (outlook.live.com / office.com)',
  yahoo: 'Yahoo Mail',
  mailto: 'Lien mailto générique',
};

/** URL de rédaction préremplie du webmail (destinataire, objet, corps). Aucune pièce jointe via URL. */
export function webmailComposeUrl(service, draft) {
  // On garde le @ lisible dans l'URL (les webmails l'acceptent) : conforme à l'app desktop.
  const to = encodeURIComponent(draft.to).replace(/%40/gi, '@');
  const subject = encodeURIComponent(draft.subject);
  const body = encodeURIComponent(draft.body);
  if (service === 'gmail') return `https://mail.google.com/mail/?view=cm&fs=1&to=${to}&su=${subject}&body=${body}`;
  if (service === 'outlook') return `https://outlook.live.com/mail/0/deep-link/compose?to=${to}&subject=${subject}&body=${body}`;
  if (service === 'yahoo') return `https://compose.mail.yahoo.com/?to=${to}&subject=${subject}&body=${body}`;
  return `mailto:${to}?subject=${subject}&body=${body}`;
}

/** Service de rédaction à suggérer selon le webmail courant. */
export function suggestedComposeService(provider) {
  if (provider === 'gmail') return 'gmail';
  if (provider === 'outlook') return 'outlook';
  if (provider === 'yahoo') return 'yahoo';
  return 'mailto';
}

/**
 * Construit le brouillon (destinataire, objet, corps) à partir du rapport.
 * @param {object} report  AnalysisReport
 * @param {import('./types.js').EmailData} emailData
 * @param {string} verificationAddress
 */
export function buildDraft(report, emailData, verificationAddress) {
  const eml = emailData.originalEml.value;
  const originalName = eml?.available ? (eml.fileName || 'email-original.eml') : 'non disponible depuis cette vue webmail';
  const levelLabel = RISK_LEVEL_LABELS[report.level] || report.level;
  const subject = emailData.subject.value || '(sans objet)';
  const body = [
    'Bonjour,',
    '',
    'Je transmets un email suspect pour vérification humaine.',
    '',
    `Webmail : ${emailData.provider} (${emailData.url})`,
    `Objet du message : ${subject}`,
    `Expéditeur affiché : ${emailData.sender.value?.displayName || ''} <${emailData.sender.value?.address || 'inconnu'}>`,
    `Fichier .eml original : ${originalName}`,
    `Date d'analyse : ${new Date().toISOString()}`,
    `Score de risque indicatif : ${report.score}/100 (indicatif, pas une probabilité) — niveau : ${levelLabel}`,
    `Alertes (${report.alerts.length}) :`,
    ...report.alerts.map((a) => `  - [${a.severity}] ${a.title}`),
    '',
    eml?.available
      ? 'Le VRAI fichier .eml original est joint à ce message tel quel (aucune modification : en-têtes, HTML, texte, pièces jointes, MIME préservés).'
      : 'ATTENTION : le vrai .eml n\'a pas pu être obtenu depuis le navigateur. Merci de joindre vous-même l\'email original via « Transférer en tant que pièce jointe » ou « Télécharger le message » de votre webmail. La pièce jointe « extraction-partielle.json » ne contient que les données extraites de la page (ce n\'est PAS l\'email original).',
    '',
    'Cordialement,',
  ].join('\n');
  return {
    to: verificationAddress,
    subject: `[PhishingAnalyzer] Vérification — ${subject.slice(0, 80)} — ${levelLabel}`,
    body,
  };
}

/**
 * Construit la soumission complète.
 * @returns {{mode: 'original-eml'|'extraction-partielle', emlBytes: Uint8Array, fileName: string, instructions: string}}
 */
export function buildSubmission({ report, emailData, verificationAddress }) {
  const draft = buildDraft(report, emailData, verificationAddress);
  const eml = emailData.originalEml.value;
  const levelLabel = RISK_LEVEL_LABELS[report.level] || report.level;

  if (eml?.available && eml.base64) {
    const originalBytes = (typeof Buffer !== 'undefined')
      ? new Uint8Array(Buffer.from(eml.base64, 'base64'))
      : (() => { const bin = atob(eml.base64); const a = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; })();
    const fileName = eml.fileName || 'email-original.eml';
    const emlBytes = buildSubmissionEml({
      to: draft.to,
      subject: draft.subject,
      body: draft.body,
      originalEmlBytes: originalBytes,
      originalFileName: fileName,
      meta: { level: report.level, score: report.score, provider: emailData.provider },
    });
    return {
      mode: 'original-eml',
      emlBytes,
      fileName: `Soumission_${fileName.replace(/\.eml$/i, '') || 'email'}.eml`,
      draft,
      instructions:
        'Le vrai fichier .eml original est embarqué tel quel dans ce message de soumission (pièce jointe message/rfc822). ' +
        'Ouvrez la fenêtre de rédaction pré-remplie, puis glissez-déposez ce fichier .eml dans la zone de pièces jointes, et envoyez.',
    };
  }

  // Pas de vrai .eml : rapport d'extraction EXPLICITEMENT non-original.
  const extractionJson = JSON.stringify({
    avertissement: 'Ce fichier contient les données EXTRAITES de la page webmail. Ce n\'est PAS l\'email original.',
    emailData: sanitizeForJson(emailData),
    report: { score: report.score, level: report.level, alerts: report.alerts, recommendations: report.recommendations },
  }, null, 2);
  const emlBytes = buildExtractionReportEml({
    to: draft.to,
    subject: draft.subject,
    body: draft.body,
    extractionJson,
    meta: { level: report.level },
  });
  return {
    mode: 'extraction-partielle',
    emlBytes,
    fileName: `Rapport_extraction_${(emailData.subject.value || 'email').replace(/[^\w.-]+/g, '_').slice(0, 60)}.eml`,
    draft,
    instructions:
      'Le vrai .eml n\'a pu être obtenu depuis cette vue webmail : AUCUN faux .eml n\'a été fabriqué. ' +
      '1) Ouvrez la rédaction pré-remplie ; 2) joignez vous-même l\'email original via « Transférer en tant que pièce jointe » ' +
      '(Gmail) ou « Télécharger le message » puis joindre le .eml ; 3) vous pouvez aussi glisser le fichier rapport généré ' +
      '(extraction-partielle.json marqué comme tel) ; 4) envoyez.',
  };
}

/** Retire les gros contenus base64 du JSON de rapport (on garde les métadonnées). */
function sanitizeForJson(emailData) {
  const clone = { ...emailData };
  if (clone.originalEml?.value?.base64) {
    clone.originalEml = { ...clone.originalEml, value: { ...clone.originalEml.value, base64: undefined } };
  }
  if (clone.bodyHtml?.value && clone.bodyHtml.value.length > 20000) {
    clone.bodyHtml = { ...clone.bodyHtml, value: clone.bodyHtml.value.slice(0, 20000) + '…[tronqué]' };
  }
  return clone;
}

/** Corps du rapport copiable dans le presse-papiers. */
export function reportAsText(report, emailData) {
  const lines = [
    `=== Rapport Phishing Analyzer (${report.provider}) ===`,
    `Score indicatif : ${report.score}/100 — Niveau : ${RISK_LEVEL_LABELS[report.level] || report.level} — Confiance d'analyse : ${report.confidence}%`,
    report.scoreDisclaimer,
    '',
    `Objet : ${emailData.subject.value || '(sans objet)'}`,
    `Expéditeur : ${emailData.sender.value?.displayName || ''} <${emailData.sender.value?.address || 'inconnu'}>`,
    '',
    'Alertes :',
    ...report.alerts.map((a) => `- [${a.severity}] ${a.title} — ${a.detail}`),
    '',
    'Facteurs techniques :',
    ...report.technicalFactors.map((t) => `- ${t}`),
    '',
    'Recommandations :',
    ...report.recommendations.map((r) => `- ${r}`),
  ];
  return lines.join('\n');
}
