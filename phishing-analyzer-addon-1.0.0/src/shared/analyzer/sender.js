/**
 * Analyse de l'expéditeur (critère A) :
 *  - cohérence entre le nom affiché et l'adresse email ;
 *  - analyse du domaine (base registrable, sous-domaines, IP littérale, punycode) ;
 *  - domaines ressemblant à des marques connues (lookalikes, homoglyphes, chiffres pour lettres) ;
 *  - fautes d'orthographe / caractères trompeurs ;
 *  - âge du domaine (si une source fiable — RDAP — a pu être interrogée ; sinon on le dit) ;
 *  - écarts Reply-To / Return-Path.
 */

import { FREE_MAIL_DOMAINS, isPunycode, hasNonAscii, normalizeLabel, spoofedBrandFor, brandMentionedInText } from '../brands.js';
import { registrableBase } from '../suffixes.js';

const EMAIL_RE = /[a-z0-9._%+~-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,}/iu;
const IPV4_HOST_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

/** Domaine d'une adresse email (ou d'une chaîne en contenant une), ou null. */
export function domainOf(address) {
  if (!address) return null;
  const m = EMAIL_RE.exec(address);
  if (!m) return null;
  return m[0].split('@').pop().trim().toLowerCase() || null;
}

/** Extrait une adresse email embarquée dans un texte (ex. nom affiché contenant une autre adresse). */
export function emailInside(text) {
  if (!text) return null;
  const m = EMAIL_RE.exec(text);
  return m ? m[0] : null;
}

/**
 * Analyse le domaine d'expédition : drapeaux statiques.
 * @returns {{flags: string[], brand: string|null}}
 */
export function analyzeDomain(domain) {
  const flags = [];
  if (!domain) return { flags: ['domaine_absent'], brand: null };
  if (IPV4_HOST_RE.test(domain)) flags.push('domaine_ip_litterale');
  if (isPunycode(domain)) flags.push('punycode');
  if (hasNonAscii(domain)) flags.push('caracteres_non_ascii');
  const base = registrableBase(domain) || domain;
  if (FREE_MAIL_DOMAINS.has(base)) flags.push('boite_gratuite');
  const brand = spoofedBrandFor(domain);
  if (brand) flags.push(`usurpation_${brand}`);
  // Lettres répétées à l'identique (gooogle, faceboook) : faute volontaire pour réserver un lookalike.
  for (const label of domain.split('.')) {
    if (/(.)\1{2,}/.test(normalizeLabel(label))) flags.push('lettres_repetees');
    // Chiffres mêlés aux lettres (leet : B00yK00, p4ypal) : typique des domaines jetables/lookalikes
    if (/\d/.test(label) && /[a-z]/i.test(label)) flags.push('chiffres_dans_domaine');
    // Label d'apparence aléatoire : peu de voyelles par rapport à sa longueur (bbfyg, xkqzw…)
    const letters = label.replace(/[^a-zà-ÿ]/gi, '');
    const vowels = (letters.match(/[aeiouyàâäéèêëîïôöùûüÿ]/gi) || []).length;
    if (letters.length >= 5 && vowels / letters.length < 0.25) flags.push('domaine_aleatoire');
  }
  // Tiret inséré dans un mot courant (ex. face-book, credit-agricole vs creditagricole) : géré via les tokens de marque.
  return { flags, brand };
}

/**
 * Cohérence nom affiché / adresse email.
 * Détecte : nom affiché contenant une adresse différente, nom affiché portant une marque
 * dont le domaine d'envoi n'est pas officiel, nom affiché vide alors que l'adresse est générique.
 */
export function checkDisplayNameCoherence(displayName, address) {
  const alerts = [];
  if (!displayName) return alerts;
  const inner = emailInside(displayName);
  if (inner && address && inner.toLowerCase() !== address.toLowerCase()) {
    alerts.push({
      id: 'displayname_adresse_differente',
      weight: 6,
      severity: 'high',
      title: 'Le nom affiché contient une adresse email différente de l\'expéditeur réel',
      detail: `Le nom affiché mentionne « ${inner} » mais l'email part réellement de « ${address} ». Technique classique pour faire croire à un envoi depuis une autre adresse.`,
      technical: `display="${displayName}" from=${address}`,
    });
  }
  const fromDomain = domainOf(address);
  const base = fromDomain ? registrableBase(fromDomain) : null;
  const mentioned = brandMentionedInText(displayName);
  if (mentioned && base && !mentioned.legitBases.includes(normalizeLabel(base))) {
    alerts.push({
      id: 'displayname_marque_usurpee',
      weight: 7,
      severity: 'critical',
      title: `Le nom affiché revendique la marque ${mentioned.name} depuis un domaine qui ne lui appartient pas`,
      detail: `« ${displayName} » prétend venir de ${mentioned.name}, mais le domaine d'envoi ${fromDomain} n'est pas un domaine officiel de cette marque.`,
      technical: `display="${displayName}" domaine=${fromDomain}`,
    });
  }
  return alerts;
}

/**
 * Analyse complète de l'expéditeur.
 * @param {{address: string|null, displayName: string|null, replyTo: string|null, returnPath: string|null}} sender
 * @param {{domainAgeDays?: number|null, domainAgeSource?: string}} [extra]
 */
export function analyzeSender(sender, extra = {}) {
  const alerts = [];
  const technical = [];
  const address = sender.address || null;
  const fromDomain = domainOf(address);

  if (!address) {
    alerts.push({
      id: 'sender_absent', category: 'sender', severity: 'medium', weight: 2,
      title: 'Adresse d\'expéditeur introuvable dans la page',
      detail: 'L\'extraction n\'a pas pu lire l\'adresse From depuis le DOM du webmail.',
      technical: 'From non extrait',
    });
  }

  alerts.push(...checkDisplayNameCoherence(sender.displayName, address));

  const dom = analyzeDomain(fromDomain);
  technical.push(`domaine=${fromDomain || 'inconnu'}`);
  for (const flag of dom.flags) {
    if (flag.startsWith('usurpation_')) {
      const brand = flag.slice('usurpation_'.length);
      alerts.push({
        id: 'sender_usurpation_marque', category: 'sender', severity: 'critical', weight: 8,
        title: `Le domaine d'expédition usurpe la marque ${brand}`,
        detail: `Le domaine ${fromDomain} contient des éléments de la marque ${brand} sans être un domaine officiel de cette marque (base registrable officielle différente).`,
        technical: `domaine=${fromDomain} marque=${brand}`,
      });
    } else if (flag === 'domaine_ip_litterale') {
      alerts.push({ id: 'sender_ip', category: 'sender', severity: 'high', weight: 5, title: 'L\'expéditeur utilise une adresse IP comme domaine', detail: `Le domaine « ${fromDomain} » est une adresse IP brute, souvent signe d'une infrastructure jetable.`, technical: `from=${address}` });
    } else if (flag === 'punycode') {
      alerts.push({ id: 'sender_punycode', category: 'sender', severity: 'high', weight: 5, title: 'Domaine en punycode (homoglyphes)', detail: `Le domaine ${fromDomain} est encodé en punycode (xn--), technique d'homoglyphie pour imiter une marque (ex. rnicrosoft.com).`, technical: `domaine=${fromDomain}` });
    } else if (flag === 'caracteres_non_ascii') {
      alerts.push({ id: 'sender_non_ascii', category: 'sender', severity: 'high', weight: 4, title: 'Domaine contenant des caractères non-ASCII', detail: `Le domaine ${fromDomain} contient des caractères étrangers à l'alphabet latin, souvent utilisés pour des imitateurs (homoglyphes).`, technical: `domaine=${fromDomain}` });
    } else if (flag === 'lettres_repetees') {
      alerts.push({ id: 'sender_lettres_repetees', category: 'sender', severity: 'medium', weight: 2, title: 'Lettres répétées dans le domaine (lookalike)', detail: `Le domaine ${fromDomain} répète des lettres (ex. « gooogle »), variante orthographique d'une marque connue.`, technical: `domaine=${fromDomain}` });
    } else if (flag === 'chiffres_dans_domaine') {
      alerts.push({ id: 'sender_chiffres_domaine', category: 'sender', severity: 'low', weight: 2, title: 'Chiffres mêlés aux lettres dans le domaine (style « leet »)', detail: `Le domaine ${fromDomain} mélange chiffres et lettres (ex. « B00yK00 »), une technique courante pour imiter une marque ou réserver un domaine jetable.`, technical: `domaine=${fromDomain}` });
    } else if (flag === 'domaine_aleatoire') {
      alerts.push({ id: 'sender_domaine_aleatoire', category: 'sender', severity: 'medium', weight: 3, title: 'Domaine d\'apparence aléatoire (probablement généré)', detail: `Le domaine ${fromDomain} ne ressemble à aucun mot prononçable (peu de voyelles, consonnes serrées) : typique des domaines enregistrés en masse pour des campagnes de phishing.`, technical: `domaine=${fromDomain}` });
    } else if (flag === 'boite_gratuite') {
      technical.push(`boîte gratuite (${fromDomain})`);
      alerts.push({ id: 'sender_boite_gratuite', category: 'sender', severity: 'info', weight: 0, title: `Expéditeur sur une boîte gratuite (${fromDomain})`, detail: 'Une adresse Gmail/Outlook/etc. n\'est pas suspecte en soi, mais elle est très utilisée pour l\'usurpation. Le poids n\'est renforcé que si le contenu est financier.', technical: `domaine=${fromDomain}` });
    }
  }

  // Reply-To / Return-Path : on compare les BASES REGISTrables, pas les domaines bruts
  // (un sous-domaine de bounce « m.ghost.io » pour un From « ghost.io » est normal).
  const fromBase = fromDomain ? (registrableBase(fromDomain) || fromDomain) : null;
  const replyDomain = domainOf(sender.replyTo);
  const replyBase = replyDomain ? (registrableBase(replyDomain) || replyDomain) : null;
  if (replyDomain && fromDomain && replyBase && fromBase && replyBase !== fromBase) {
    // Un Reply-To vers un autre domaine est très courant avec les ESP/newsletters :
    // signal FAIBLE, renforcé seulement si boîte gratuite ou domaine lookalike d'une marque.
    const freemail = FREE_MAIL_DOMAINS.has(replyBase);
    const lookalike = spoofedBrandFor(replyDomain);
    const severe = freemail || !!lookalike;
    alerts.push({
      id: 'reply_to_mismatch', category: 'sender', severity: severe ? 'medium' : 'low', weight: severe ? 3 : 1,
      title: 'L\'adresse de réponse (Reply-To) diffère du domaine d\'expédition',
      detail: `Les réponses partiront vers ${replyDomain} alors que l'email semble venir de ${fromDomain}.` + (severe
        ? ' Le domaine de réponse est une boîte gratuite ou ressemble à une marque : signal renforcé, classique pour rediriger la conversation vers une boîte contrôlée par l\'attaquant.'
        : ' Un Reply-To vers un autre domaine est très fréquent avec les plateformes d\'envoi (ESP/newsletter) : ce signal est FAIBLE seul.'),
      technical: `reply-to=${sender.replyTo} from=${address}`,
    });
  }
  const pathDomain = domainOf(sender.returnPath);
  const pathBase = pathDomain ? (registrableBase(pathDomain) || pathDomain) : null;
  if (pathDomain && fromDomain && pathBase && fromBase && pathBase !== fromBase) {
    alerts.push({
      id: 'return_path_mismatch', category: 'sender', severity: 'medium', weight: 2,
      title: 'Le Return-Path diffère du domaine d\'expédition',
      detail: `L'enveloppe technique (Return-Path) pointe vers ${pathDomain}, dont la base registrable diffère de ${fromBase} : possible falsification de l'expéditeur.`,
      technical: `return-path domaine=${pathDomain} from domaine=${fromDomain}`,
    });
  }

  // Âge du domaine (source fiable : RDAP, interrogé par le service worker)
  if (extra.domainAgeDays != null) {
    const days = extra.domainAgeDays;
    technical.push(`âge du domaine=${days} jours (source : ${extra.domainAgeSource || 'RDAP'})`);
    if (days <= 30) {
      alerts.push({ id: 'domaine_tres_recent', category: 'sender', severity: 'high', weight: 6, title: `Domaine enregistré il y a seulement ${days} jour(s)`, detail: `Le domaine ${fromDomain} a été enregistré très récemment (${days} j). Les domaines fraîchement créés sont très sur-représentés dans le phishing.`, technical: `rdap: âge=${days}j domaine=${fromDomain}` });
    } else if (days <= 180) {
      alerts.push({ id: 'domaine_recent', category: 'sender', severity: 'medium', weight: 2, title: `Domaine enregistré il y a ${days} jours (moins de 6 mois)`, detail: `Le domaine ${fromDomain} est récent (${days} j). Signal défavorable modéré.`, technical: `rdap: âge=${days}j domaine=${fromDomain}` });
    }
  } else if (extra.domainAgeSource === 'indisponible') {
    technical.push('âge du domaine : source RDAP indisponible (hors-ligne ou TLD non couvert) — aucune hypothèse faite');
  }

  return { alerts, technical, fromDomain, displayName: sender.displayName || null };
}
