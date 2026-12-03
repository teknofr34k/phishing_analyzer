/**
 * Modèle de données unifié EmailData — contrat partagé entre les extracteurs webmail,
 * le moteur d'analyse et le panneau d'affichage.
 *
 * CHAQUE extraction porte son niveau de complétude :
 *   - 'complete'     : donnée obtenue en totalité, depuis une source fiable (ex. .eml brut) ;
 *   - 'partial'      : donnée obtenue partiellement (ex. lecture du DOM du webmail) ;
 *   - 'insufficient' : donnée non disponible dans le navigateur (ex. en-têtes techniques
 *                      absents du DOM) — AUCUNE donnée n'est jamais inventée pour remplir.
 */

export const Completeness = Object.freeze({
  COMPLETE: 'complete',
  PARTIAL: 'partial',
  INSUFFICIENT: 'insufficient',
});

export const COMPLETENESS_LABELS = Object.freeze({
  complete: 'Complète',
  partial: 'Partielle',
  insufficient: 'Insuffisante',
});

/**
 * @typedef {'complete'|'partial'|'insufficient'} Completeness
 * @typedef {{ value: any, completeness: Completeness, source: string, note?: string }} FieldMeta
 */

/** Construit un FieldMeta. */
export function field(value, completeness, source, note) {
  const meta = { value, completeness, source };
  if (note) meta.note = note;
  return meta;
}

/** Champ non disponible : jamais de valeur fabriquée. */
export function fieldInsufficient(source, note) {
  return field(null, Completeness.INSUFFICIENT, source, note);
}

/**
 * @typedef {Object} EmailAddress
 * @property {string|null} address   adresse email (partie après @)
 * @property {string|null} displayName nom affiché
 */

/**
 * @typedef {Object} ExtractedLink
 * @property {string} url            destination réelle (href)
 * @property {string|null} displayText texte affiché du lien
 * @property {'html'|'text'} source origine de l'extraction
 */

/**
 * @typedef {Object} ExtractedAttachment
 * @property {string|null} filename
 * @property {string|null} contentType
 * @property {number} sizeBytes      0 si inconnu
 * @property {string|null} sha256    uniquement si le .eml brut était disponible (jamais calculé sinon)
 * @property {string} source         'eml' | 'dom'
 */

/**
 * @typedef {Object} AuthResult
 * @property {'pass'|'fail'|'softfail'|'none'|'neutral'|'temperror'|'permerror'|'unknown'} result
 * @property {string|null} detail   extrait brut de l'en-tête
 */

/**
 * @typedef {Object} OriginalEml
 * @property {boolean} available     le VRAI fichier .eml a pu être obtenu (jamais reconstruit)
 * @property {string|null} fileName
 * @property {number} sizeBytes
 * @property {string|null} base64    contenu brut encodé (transféré au besoin vers le service worker)
 */

/**
 * Le modèle unifié. Tous les champs sont des FieldMeta<...>.
 *
 * @typedef {Object} EmailData
 * @property {string} provider        'gmail' | 'outlook' | 'yahoo' | 'roundcube' | 'generic'
 * @property {string} url             URL de la page webmail au moment de l'extraction
 * @property {string} extractedAt     ISO 8601
 * @property {FieldMeta<EmailAddress>} sender
 * @property {FieldMeta<string[]>} recipient
 * @property {FieldMeta<EmailAddress|null>} replyTo
 * @property {FieldMeta<string|null>} subject
 * @property {FieldMeta<{raw: string|null, iso: string|null}>} date
 * @property {FieldMeta<string|null>} bodyText
 * @property {FieldMeta<string|null>} bodyHtml
 * @property {FieldMeta<ExtractedLink[]>} links
 * @property {FieldMeta<ExtractedAttachment[]>} attachments
 * @property {FieldMeta<Array<[string, string]>>} headers        en-têtes techniques bruts
 * @property {FieldMeta<{spf: AuthResult|null, dkim: AuthResult|null, dmarc: AuthResult|null}>} auth
 * @property {FieldMeta<{messageId: string|null, threadId: string|null, providerMessageId: string|null}>} messageIds
 * @property {FieldMeta<OriginalEml>} originalEml
 * @property {object|null} debug  diagnostic interne (ex. rawFetch : pourquoi le .eml brut n'a pas été obtenu)
 */

/** Crée un EmailData vierge (tous champs 'insufficient'), prêt à être rempli par un extracteur. */
export function makeEmailData(provider, url) {
  const ins = (source, note) => fieldInsufficient(source, note);
  return {
    provider,
    url,
    extractedAt: new Date().toISOString(),
    sender: ins('initial', 'En attente d\'extraction'),
    recipient: ins('initial', 'En attente d\'extraction'),
    replyTo: ins('initial', 'En attente d\'extraction'),
    subject: ins('initial', 'En attente d\'extraction'),
    date: ins('initial', 'En attente d\'extraction'),
    bodyText: ins('initial', 'En attente d\'extraction'),
    bodyHtml: ins('initial', 'En attente d\'extraction'),
    links: ins('initial', 'En attente d\'extraction'),
    attachments: ins('initial', 'En attente d\'extraction'),
    headers: ins('initial', 'En attente d\'extraction'),
    auth: ins('initial', 'En attente d\'extraction'),
    messageIds: ins('initial', 'En attente d\'extraction'),
    originalEml: ins('initial', 'En attente d\'extraction'),
    debug: null,
  };
}

/* ------------------------------------------------------------------ */
/* Rapport d'analyse                                                   */
/* ------------------------------------------------------------------ */

export const RiskLevel = Object.freeze({
  LOW: 'faible',
  MODERATE: 'modéré',
  HIGH: 'élevé',
  CRITICAL: 'critique',
});

export const RISK_LEVEL_LABELS = Object.freeze({
  faible: 'FAIBLE',
  'modéré': 'MODÉRÉ',
  'élevé': 'ÉLEVÉ',
  critique: 'CRITIQUE',
});

export const Severity = Object.freeze({
  INFO: 'info',
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
});

/**
 * @typedef {Object} Alert
 * @property {string} id            identifiant stable de la règle
 * @property {'sender'|'trust'|'links'|'auth'|'content'|'attachments'|'intel'|'data'} category
 * @property {Severity} severity
 * @property {number} weight        poids dans le score de risque (explicite, documenté)
 * @property {string} title         raison lisible de l'alerte
 * @property {string} detail        explication complète
 * @property {string|null} technical élément technique contribué (header, flag, valeur)
 */

/**
 * @typedef {Object} AnalysisReport
 * @property {number} score            0–100, score de risque INDICATIF (jamais une probabilité)
 * @property {string} scoreDisclaimer  mention affichée à côté du score
 * @property {RiskLevel} level
 * @property {number} confidence       0–100, confiance dans l'ANALYSE (distincte du risque)
 * @property {Alert[]} alerts
 * @property {string[]} technicalFactors  éléments techniques ayant contribué au résultat
 * @property {string[]} recommendations
 * @property {Array<{mechanism: string, result: string, explanation: string}>} authExplanations
 * @property {Object<string, Completeness>} completeness  complétude par champ d'extraction
 * @property {boolean} linksOpened      toujours false : aucun lien n'a été ouvert
 * @property {boolean} attachmentsExecuted toujours false : aucune pièce jointe exécutée
 * @property {string} provider
 * @property {string|null} generatedAt
 */

/** Mention légale affichée avec le score : le score n'est PAS une probabilité de fraude. */
export const SCORE_DISCLAIMER =
  'Score indicatif de vigilance (0–100), calculé à partir de règles explicites et pondérées. ' +
  'Ce n\'est PAS une probabilité statistique de fraude : il mesure seulement le nombre et la force ' +
  'des signaux suspects détectés. Consultez toujours les alertes ci-dessous pour comprendre POURQUOI.';
