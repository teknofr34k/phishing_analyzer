/**
 * Assemblage du rapport final : combine les 5 critères (expéditeur, liens, authentification,
 * contenu, pièces jointes) + intel locale + verdicts serveur optionnels, puis produit :
 *   - un SCORE DE RISQUE INDICATIF 0–100 (jamais présenté comme une probabilité de fraude) ;
 *   - un NIVEAU de risque : faible / modéré / élevé / critique ;
 *   - les ALERTES avec la raison précise de chacune ;
 *   - les FACTEURS TECHNIQUES ayant contribué ;
 *   - les RECOMMANDATIONS.
 *
 * Pondérations : chaque alerte porte un poids explicite (voir chaque module). Le score vaut
 * min(100, max(0, danger*8 + legit*4)) où les poids négatifs (auth pass, intel « légitime »)
 * allègent sans jamais conclure seuls. Si les données clés sont insuffisantes, le score est
 * planché à 25 (modéré) avec une alerte dédiée : l'absence de données n'est pas une preuve de sûreté.
 */

import { Completeness, RiskLevel, SCORE_DISCLAIMER } from '../types.js';
import { FREE_MAIL_DOMAINS } from '../brands.js';
import { registrableBase } from '../suffixes.js';
import { analyzeSender, domainOf } from './sender.js';

import { analyzeTrust, normalizeName } from '../trust.js';
import { analyzeLinks, extractLinks, detectHtmlRedirects } from './links.js';
import { analyzeAuth, parseAuthFromHeaders, AUTH_DISCLAIMER } from './auth.js';
import { scanContent, contentAlerts } from './content.js';
import { attachmentAlerts } from './attachments.js';

export const LEVEL_THRESHOLDS = { MODERATE: 25, HIGH: 50, CRITICAL: 75 };

export function levelFromScore(score) {
  if (score >= LEVEL_THRESHOLDS.CRITICAL) return RiskLevel.CRITICAL;
  if (score >= LEVEL_THRESHOLDS.HIGH) return RiskLevel.HIGH;
  if (score >= LEVEL_THRESHOLDS.MODERATE) return RiskLevel.MODERATE;
  return RiskLevel.LOW;
}

const RECOMMENDATIONS = {
  [RiskLevel.CRITICAL]: [
    'Ne cliquez sur aucun lien, ne scannez aucun code QR, n\'ouvrez aucune pièce jointe de cet email.',
    'Supprimez cet email. Si vous avez déjà saisi un mot de passe ou un code, prévenez votre banque et changez vos identifiants immédiatement.',
    'Vous pouvez transmettre cet email pour vérification humaine via le bouton dédié en bas du rapport.',
  ],
  [RiskLevel.HIGH]: [
    'Ne cliquez sur aucun lien et n\'ouvrez aucune pièce jointe de cet email.',
    'Vérifiez l\'expéditeur par un autre canal (site officiel, application officielle) avant toute action.',
    'En cas de doute, transmettez cet email pour vérification humaine.',
  ],
  [RiskLevel.MODERATE]: [
    'Des signaux de vigilance existent ou l\'analyse manque de données : restez prudent.',
    'Une banque ou une administration ne demande jamais un mot de passe, un code de validation ou un changement de RIB par email.',
    'Vérifiez toute demande urgente par un autre canal avant d\'agir.',
  ],
  [RiskLevel.LOW]: [
    'Aucun élément franchement suspect n\'a été détecté selon les règles affichées dans les alertes.',
    'L\'absence de détection n\'est jamais une preuve d\'authenticité : en cas de doute, transmettez l\'email pour vérification humaine.',
  ],
};

const COMPLETENESS_WEIGHT = { complete: 1, partial: 0.5, insufficient: 0 };

/**
 * @param {import('../types.js').EmailData} emailData
 * @param {object} [opts]
 * @param {number|null} [opts.domainAgeDays]
 * @param {string} [opts.domainAgeSource]
 * @param {Array<{kind: string, value: string, verdict: 'malicious'|'legitimate'}>} [opts.intel]
 * @param {string[]} [opts.trustedSenders]  emails ou domaines de confiance (allègent sans conclure)
 * @param {string[]} [opts.trustedPeople]   lignes « Nom <email> » — anti-usurpation de personnes
 * @param {object} [opts.serverVerdicts]  {domains:{}, urls:{}, sha256:{}, ips:{}} -> {malicious, detail}
 */
export function buildReport(emailData, opts = {}) {
  const alerts = [];
  const technicalFactors = [];

  /* --- A. Expéditeur --- */
  const senderValue = emailData.sender.value || { address: null, displayName: null };
  const senderAnalysis = analyzeSender(
    {
      address: senderValue.address,
      displayName: senderValue.displayName,
      replyTo: emailData.replyTo.value?.address || null,
      returnPath: null, // le Return-Path n'est lisible que dans le .eml brut (géré ci-dessous)
    },
    { domainAgeDays: opts.domainAgeDays ?? null, domainAgeSource: opts.domainAgeSource || '' },
  );
  alerts.push(...senderAnalysis.alerts.map((a) => ({ ...a, category: 'sender' })));
  technicalFactors.push(...senderAnalysis.technical);

  // Return-Path depuis les en-têtes bruts si disponibles
  const headers = emailData.headers.completeness !== Completeness.INSUFFICIENT ? (emailData.headers.value || []) : [];
  const headerValue = (name) => {
    const lname = name.toLowerCase();
    const hit = headers.find(([k]) => (k || '').toLowerCase() === lname);
    return hit ? hit[1] : null;
  };
  const returnPath = headerValue('Return-Path');
  if (returnPath) {
    const rpAddr = /<([^>]+)>/.exec(returnPath)?.[1] || returnPath;
    const rpDomain = domainOf(rpAddr);
    const fromDomain = senderAnalysis.fromDomain;
    if (rpDomain && fromDomain) {
      const rpBase = registrableBase(rpDomain) || rpDomain;
      const fromBase = registrableBase(fromDomain) || fromDomain;
      if (rpBase !== fromBase) {
        alerts.push({
          id: 'return_path_mismatch', category: 'sender', severity: 'medium', weight: 2,
          title: 'Le Return-Path diffère du domaine d\'expédition',
          detail: `L'enveloppe technique pointe vers ${rpDomain}, dont la base registrable diffère de ${fromBase} : possible falsification de l'expéditeur.`,
          technical: `Return-Path=${returnPath}`,
        });
      } else {
        technicalFactors.push(`Return-Path=${returnPath} (sous-domaine de bounce du même domaine ${fromBase} — normal)`);
      }
    }
  }

  /* --- A2. Confiance utilisateur (expéditeurs/personnes de confiance) --- */
  const trustAnalysis = analyzeTrust(
    { address: senderValue.address, displayName: senderValue.displayName },
    { trustedSenders: opts.trustedSenders || [], trustedPeople: opts.trustedPeople || [] },
  );
  alerts.push(...trustAnalysis.alerts);
  technicalFactors.push(...trustAnalysis.technical);

  /* --- A3. Usurpation de l'identité du destinataire (From affiché = vous-même) --- */
  const recipList = Array.isArray(emailData.recipient.value) ? emailData.recipient.value : [];
  const dispNorm = normalizeName(senderValue.displayName);
  if (dispNorm && dispNorm.length >= 4) {
    for (const r of recipList) {
      const local = normalizeName(String(r || '').split('@')[0]);
      const recipDom = domainOf(r);
      if (local && (dispNorm === local || dispNorm.includes(local) || local.includes(dispNorm))
          && senderAnalysis.fromDomain && recipDom && senderAnalysis.fromDomain !== recipDom) {
        alerts.push({
          id: 'usurpation_destinataire', category: 'sender', severity: 'critical', weight: 7,
          title: 'Le nom affiché usurpe votre propre identité',
          detail: `L'expéditeur affiche « ${senderValue.displayName} » — qui ressemble à votre propre nom/adresse (${r}) — mais l'email part réellement de ${senderValue.address} (domaine ${senderAnalysis.fromDomain}). C'est le schéma classique du faux « message envoyé depuis votre propre compte ».`,
          technical: `display="${senderValue.displayName}" from=${senderValue.address} destinataire=${r}`,
        });
        break;
      }
    }
  }

  /* --- B. Liens (statique uniquement, aucun lien ouvert) --- */
  const rawLinks = emailData.links.completeness !== Completeness.INSUFFICIENT ? (emailData.links.value || []) : [];
  const bodyHtml = emailData.bodyHtml.value || null;
  const bodyText = emailData.bodyText.value || null;
  // Si l'extracteur n'a pas déjà extrait les liens, on le fait depuis les corps.
  const linksToAnalyze = rawLinks.length ? rawLinks : extractLinks({ html: bodyHtml, text: bodyText });
  const htmlRedirects = detectHtmlRedirects(bodyHtml);
  const linkAnalysis = analyzeLinks(linksToAnalyze, htmlRedirects);
  alerts.push(...linkAnalysis.alerts);
  technicalFactors.push(`${linkAnalysis.reports.length} lien(s) analysé(s) statiquement — aucun ouvert`);

  /* --- C. Authentification --- */
  let authData = null;
  let authAvailable = emailData.auth.completeness !== Completeness.INSUFFICIENT;
  if (authAvailable) {
    authData = emailData.auth.value;
  } else if (headers.length) {
    authData = parseAuthFromHeaders(headers);
    authAvailable = true;
  }
  const authAnalysis = analyzeAuth(authData, authAvailable);
  alerts.push(...authAnalysis.alerts);
  technicalFactors.push(AUTH_DISCLAIMER);
  if (authAvailable) {
    for (const [mech, check] of Object.entries(authAnalysis.checks)) {
      if (check) technicalFactors.push(`${mech.toUpperCase()}=${check.result} (${(check.detail || '').slice(0, 120)})`);
    }
  }

  /* --- D. Contenu --- */
  const contentFindings = scanContent({ subject: emailData.subject.value, text: bodyText, html: bodyHtml });
  alerts.push(...contentAlerts(contentFindings));
  // Boîte gratuite + contenu financier = couple typique des arnaques 419
  const fromDomain = senderAnalysis.fromDomain;
  if (contentFindings.some((f) => f.category === 'scam') && fromDomain && FREE_MAIL_DOMAINS.has(registrableBase(fromDomain) || '')) {
    alerts.push({
      id: 'scam_freemail', category: 'content', severity: 'medium', weight: 2,
      title: `Boîte gratuite (${fromDomain}) sur un message à visée financière`,
      detail: 'Un expéditeur sur boîte gratuite (Gmail, Outlook…) qui promet de l\'argent est le schéma classique des arnaques.',
      technical: `domaine=${fromDomain}`,
    });
  }
  if (contentFindings.length) technicalFactors.push(`motifs de contenu: ${contentFindings.map((f) => f.patternId).join(', ')}`);

  /* --- E. Pièces jointes --- */
  const rawAttachments = emailData.attachments.completeness !== Completeness.INSUFFICIENT ? (emailData.attachments.value || []) : [];
  const attAnalysis = attachmentAlerts(rawAttachments);
  alerts.push(...attAnalysis.alerts);
  if (attAnalysis.reports.length) {
    technicalFactors.push(`pièces jointes: ${attAnalysis.reports.map((r) => `${r.filename || '(sans nom)'} [${r.flags.join(',') || 'rien'}]`).join(' | ')}`);
  }

  /* --- Intel locale (avis utilisateur) --- */
  const intel = opts.intel || [];
  const intelChecks = [
    ['sender', senderValue.address],
    ['domain', fromDomain],
    ['domain', domainOf(emailData.replyTo.value?.address)],
    ...linkAnalysis.reports.map((r) => ['domain', r.domain]),
    ...linkAnalysis.reports.map((r) => ['url', r.url]),
    ...attAnalysis.reports.filter((r) => r.sha256).map((r) => ['sha256', r.sha256]),
  ];
  for (const [kind, value] of intelChecks) {
    if (!value) continue;
    const hit = intel.find((e) => e.kind === kind && e.value.toLowerCase() === String(value).toLowerCase());
    if (!hit) continue;
    if (hit.verdict === 'malicious') {
      alerts.push({ id: `intel_malicious_${kind}`, category: 'intel', severity: 'critical', weight: 8, title: `Indicateur signalé malveillant par vos soins (${kind})`, detail: `${value} a été marqué « malveillant » dans votre base locale d'avis.`, technical: `intel ${kind}:${value} -> malicious` });
    } else {
      alerts.push({ id: `intel_legitimate_${kind}`, category: 'intel', severity: 'info', weight: -3, title: `Indicateur confirmé légitime par vos soins (${kind})`, detail: `${value} a été marqué « légitime » dans votre base locale. Cela allège le score sans le rendre nul.`, technical: `intel ${kind}:${value} -> legitimate` });
    }
  }

  /* --- Verdicts serveur optionnels (réputation / AV) --- */
  const sv = opts.serverVerdicts || null;
  if (sv) {
    const VERDICT_KEY = { domain: 'domains', url: 'urls', sha256: 'sha256', ip: 'ips', sender: 'senders' };
    const checkVerdict = (kind, value) => {
      const v = sv[VERDICT_KEY[kind] || kind]?.[String(value).toLowerCase()];
      if (!v) return;
      technicalFactors.push(`serveur ${kind} ${value} -> ${v.malicious ? 'MALVEILLANT' : 'non signalé'} ${v.detail || ''}`.trim());
      if (v.malicious) {
        alerts.push({ id: `server_malicious_${kind}`, category: 'intel', severity: 'critical', weight: 9, title: `Le serveur d'analyse signale ${kind} comme malveillant`, detail: `${value} : ${v.detail || 'signalé malveillant'}`, technical: `server ${kind}:${value}` });
      }
    };
    checkVerdict('domain', fromDomain);
    for (const r of linkAnalysis.reports) { checkVerdict('domain', r.domain); checkVerdict('url', r.url); }
    for (const r of attAnalysis.reports) { if (r.sha256) checkVerdict('sha256', r.sha256); }
  }

  /* --- Complétude des données --- */
  const completeness = {};
  for (const key of ['sender', 'recipient', 'replyTo', 'subject', 'date', 'bodyText', 'bodyHtml', 'links', 'attachments', 'headers', 'auth', 'messageIds', 'originalEml']) {
    completeness[key] = emailData[key]?.completeness || Completeness.INSUFFICIENT;
  }
  const keyFields = ['sender', 'subject', 'bodyText', 'bodyHtml'];
  const keyInsufficient = keyFields.every((k) => completeness[k] === Completeness.INSUFFICIENT)
    || completeness.sender === Completeness.INSUFFICIENT;
  if (keyInsufficient) {
    alerts.push({
      id: 'data_insuffisante', category: 'data', severity: 'medium', weight: 0,
      title: 'Données insuffisantes pour une analyse complète',
      detail: 'Certaines données clés (expéditeur, corps) n\'ont pas pu être extraites de cette page webmail. L\'absence de données n\'est pas une preuve de sûreté : le score est planché au niveau modéré par prudence. Consultez la section « Complétude de l\'extraction ».',
      technical: `complétude=${JSON.stringify(completeness)}`,
    });
  }

  /* --- Score, niveau, confiance --- */
  const danger = alerts.reduce((sum, a) => sum + (a.weight > 0 ? a.weight : 0), 0);
  const legit = alerts.reduce((sum, a) => sum + (a.weight < 0 ? a.weight : 0), 0);
  let score = Math.round(Math.min(100, Math.max(0, danger * 8 + legit * 4)));
  if (keyInsufficient) score = Math.max(score, LEVEL_THRESHOLDS.MODERATE);
  const level = levelFromScore(score);

  const ratio = Object.values(completeness).reduce((s, c) => s + (COMPLETENESS_WEIGHT[c] || 0), 0) / Object.keys(completeness).length;
  const confidence = Math.min(95, Math.round(20 + 75 * ratio));

  if (emailData.originalEml.completeness === Completeness.COMPLETE) {
    technicalFactors.push(`fichier .eml ORIGINAL disponible (${emailData.originalEml.value?.fileName || 'sans nom'}, ${emailData.originalEml.value?.sizeBytes || 0} octets) — en-têtes, corps et pièces jointes issus du vrai message`);
  } else {
    technicalFactors.push('fichier .eml original NON disponible depuis cette vue webmail — aucune reconstruction présentée comme originale');
  }

  return {
    score,
    scoreDisclaimer: SCORE_DISCLAIMER,
    level,
    confidence,
    alerts,
    technicalFactors,
    recommendations: RECOMMENDATIONS[level],
    authExplanations: authAnalysis.explanations,
    authDisclaimer: AUTH_DISCLAIMER,
    linkReports: linkAnalysis.reports,
    attachmentReports: attAnalysis.reports,
    contentFindings,
    completeness,
    linksOpened: false,          // aucun lien n'a été ouvert, jamais
    attachmentsExecuted: false,  // aucune pièce jointe exécutée, jamais
    provider: emailData.provider,
    generatedAt: new Date().toISOString(),
  };
}
