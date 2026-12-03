/**
 * Analyse des liens (critère B).
 *
 * RÈGLE ABSOLUE : aucun lien n'est jamais ouvert, ni suivi, ni téléchargé automatiquement.
 * Toute l'analyse est STATIQUE : on lit le href, le texte affiché, les paramètres d'URL,
 * les balises <meta refresh> et les redirections JS du HTML — on ne contacte jamais la cible.
 * Les redirections sont détectées en décodant localement les paramètres connus
 * (SafeLinks Outlook, google.com/url, l.facebook.com/l.php, etc.).
 */

import {
  REDIRECT_QUERY_PARAMS,
  REDIRECTOR_HOSTS,
  RISKY_TLDS,
  URL_SHORTENERS,
  FREE_HOSTING_HOSTS,
  isPunycode,
  hasNonAscii,
  spoofedBrandFor,
  urlsInText,
} from '../brands.js';
import { registrableBase } from '../suffixes.js';

// Tout « userinfo » avant le @ (avec ou sans mot de passe) : http://paypal.com@evil.tld
const CRED_IN_URL_RE = /https?:\/\/[^/\s?#]+@/i;
const IPV4_HOST_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

/** Parse une URL sans lancer d'erreur. */
export function safeParseUrl(url) {
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

/**
 * Extrait les liens d'un corps HTML + texte.
 * Dans le navigateur, on préfère DOMParser ; en secours (et dans les tests Node),
 * une extraction par expression régulière des balises <a>/<area>.
 * @returns {Array<{url: string, displayText: string|null, source: 'html'|'text'}>}
 */
export function extractLinks({ html, text } = {}) {
  const out = [];
  const seen = new Set();
  const push = (url, displayText, source) => {
    if (!url) return;
    const clean = url.trim();
    if (!/^https?:\/\//i.test(clean)) return;
    if (seen.has(clean)) return;
    seen.add(clean);
    out.push({ url: clean, displayText: displayText || null, source });
  };

  if (html) {
    if (typeof DOMParser !== 'undefined') {
      const doc = new DOMParser().parseFromString(html, 'text/html');
      for (const tag of ['a', 'area', 'link']) {
        for (const el of doc.querySelectorAll(tag)) {
          const href = el.getAttribute('href');
          if (!href) continue;
          const label = tag === 'a' || tag === 'area' ? (el.textContent || '').replace(/\s+/g, ' ').trim() : null;
          push(href, label || null, 'html');
        }
      }
    } else {
      // Fallback regex (Node, tests) : <a href="...">texte</a>
      const anchorRe = /<(?:a|area)\b[^>]*?href\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
      let m;
      while ((m = anchorRe.exec(html)) !== null) {
        const href = m[2] || m[3] || m[4] || '';
        const inner = (m[5] || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
        push(href, inner || null, 'html');
      }
    }
  }

  for (const url of urlsInText(text || '')) {
    push(url.replace(/[.,;:!?'")\]]+$/, ''), null, 'text');
  }
  return out;
}

/**
 * Signale les caractéristiques à risque d'une URL, SANS l'ouvrir.
 * @returns {{url: string, displayText: string|null, host: string|null, domain: string|null, flags: string[], redirectTarget: string|null}}
 */
export function flagUrl(url, displayText) {
  const flags = [];
  const parsed = safeParseUrl(url);
  if (!parsed) {
    return { url, displayText: displayText || null, host: null, domain: null, flags: ['url_invalide'], redirectTarget: null };
  }
  const host = (parsed.hostname || '').toLowerCase();
  const domain = registrableBase(host) || host || null;

  if (!host) {
    flags.push('url_sans_hote');
  } else {
    if (CRED_IN_URL_RE.test(url)) flags.push('identifiants_dans_l_url'); // http://paypal.com@evil.tld
    if (IPV4_HOST_RE.test(host)) flags.push('url_en_adresse_ip');
    if (isPunycode(host)) flags.push('punycode');
    if (hasNonAscii(host)) flags.push('caracteres_non_ascii');
    if (parsed.port && !['80', '443', '21', '25'].includes(parsed.port)) flags.push('port_non_standard');
    if (domain && URL_SHORTENERS.has(domain)) flags.push('raccourcisseur');

    // Hébergement gratuit (bucket GCS, site statique…) : classique pour les pages de phishing
    if (FREE_HOSTING_HOSTS.has(host) || (domain && FREE_HOSTING_HOSTS.has(domain))) flags.push('hebergement_gratuit');
    const tld = host.split('.').pop() || '';
    if (RISKY_TLDS.has(tld)) flags.push('extension_a_risque');
    const brand = spoofedBrandFor(host);
    if (brand) flags.push(`usurpation_${brand}`);
    // Le texte affiché est lui-même une URL pointant ailleurs : le classique appât.
    if (displayText) {
      const textUrls = urlsInText(decodeURIComponentSafe(displayText));
      if (textUrls.length) {
        const textHost = (safeParseUrl(textUrls[0])?.hostname || '').toLowerCase();
        const textBase = registrableBase(textHost);
        if (textBase && domain && textBase !== domain) flags.push('texte_affiche_trompeur');
      } else {
        // Le texte affiché ressemble à un domaine connu mais le href va ailleurs.
        const looksLikeDomain = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(displayText.trim());
        if (looksLikeDomain) {
          const textBase = registrableBase(displayText.trim().toLowerCase());
          if (textBase && domain && textBase !== domain) flags.push('texte_affiche_trompeur');
        }
      }
    }
  }

  // Redirection connue : on décode la cible embarquée SANS ouvrir le lien.
  const redirectTarget = decodeKnownRedirector(url, parsed);
  if (redirectTarget) flags.push('redirection_detectee');

  // Open redirect générique : un paramètre de query contient une URL complète.
  if (!redirectTarget) {
    for (const [key, value] of parsed.searchParams) {
      if (REDIRECT_QUERY_PARAMS.includes(key.toLowerCase()) && /^https?:\/\//i.test(value)) {
        flags.push('parametre_redirect');
        break;
      }
    }
  }

  return { url, displayText: displayText || null, host: host || null, domain, flags, redirectTarget };
}

/** Décode la cible d'un service de redirection connu, localement. */
export function decodeKnownRedirector(url, parsed) {
  parsed = parsed || safeParseUrl(url);
  if (!parsed) return null;
  const host = (parsed.hostname || '').toLowerCase();
  for (const r of REDIRECTOR_HOSTS) {
    const hostMatches = r.host ? host === r.host : host.endsWith(r.hostSuffix);
    const pathMatches = r.pathPrefix ? parsed.pathname.startsWith(r.pathPrefix) : true;
    if (hostMatches && pathMatches && r.param) {
      const target = parsed.searchParams.get(r.param);
      if (target && /^https?:\/\//i.test(target)) return target;
    }
  }
  return null;
}

/**
 * Détection STATIQUE des redirections dans le HTML : balises <meta http-equiv="refresh">,
 * assignations JS (location.href / location.replace / window.open) avec une URL littérale.
 * Aucun de ces liens n'est ouvert.
 * @returns {Array<{kind: string, target: string, domain: string|null}>}
 */
export function detectHtmlRedirects(html) {
  const findings = [];
  if (!html) return findings;
  const metaRe = /<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*>/gi;
  let m;
  while ((m = metaRe.exec(html)) !== null) {
    const content = /content\s*=\s*["']([^"']*)["']/i.exec(m[0]);
    if (!content) continue;
    const urlMatch = /url\s*=\s*(.+)$/i.exec(content[1]);
    const target = urlMatch ? urlMatch[1].trim().replace(/^["']|["']$/g, '') : null;
    if (target && /^https?:\/\//i.test(target)) {
      findings.push({ kind: 'meta_refresh', target, domain: registrableBase(safeParseUrl(target)?.hostname || '') });
    }
  }
  const jsRe = /(?:location(?:\.(?:href|replace|assign))?|window\.open)\s*(?:=\s*)?\(?\s*["'](https?:\/\/[^"']+)["']/gi;
  while ((m = jsRe.exec(html)) !== null) {
    findings.push({ kind: 'script_redirect', target: m[1], domain: registrableBase(safeParseUrl(m[1])?.hostname || '') });
  }
  return findings;
}

function decodeURIComponentSafe(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/* ------------------------------------------------------------------ */
/* Production des alertes                                              */
/* ------------------------------------------------------------------ */

const FLAG_ALERTS = {
  identifiants_dans_l_url: { weight: 8, severity: 'critical', title: 'Lien avec identifiants embarqués dans l\'URL' },
  usurpation: { weight: 7, severity: 'high', title: 'Lien vers un domaine qui usurpe une marque connue' },
  texte_affiche_trompeur: { weight: 6, severity: 'high', title: 'Le texte affiché du lien ne correspond pas à sa destination réelle' },
  url_en_adresse_ip: { weight: 5, severity: 'high', title: 'Lien vers une adresse IP brute' },
  punycode: { weight: 5, severity: 'high', title: 'Lien en punycode (homoglyphes possibles)' },
  caracteres_non_ascii: { weight: 4, severity: 'high', title: 'Lien contenant des caractères non-ASCII (homoglyphes possibles)' },
  redirection_detectee: { weight: 3, severity: 'medium', title: 'Lien passant par un service de redirection' },
  parametre_redirect: { weight: 3, severity: 'medium', title: 'Paramètre de redirection détecté dans l\'URL' },
  extension_a_risque: { weight: 2, severity: 'medium', title: 'Extension de domaine (TLD) à risque' },
  hebergement_gratuit: { weight: 5, severity: 'high', title: 'Lien hébergé sur une plateforme gratuite (souvent utilisée pour des pages de phishing)' },
  port_non_standard: { weight: 1.5, severity: 'low', title: 'Port inhabituel dans le lien' },
  raccourcisseur: { weight: 1, severity: 'low', title: 'Lien raccourci (destination masquée)' },
  url_sans_hote: { weight: 1, severity: 'low', title: 'URL sans hôte identifiable' },
  url_invalide: { weight: 1, severity: 'low', title: 'URL mal formée' },
};

/**
 * Analyse la liste des liens extraits et produit les alertes + le détail par lien.
 * @param {Array<{url: string, displayText: string|null, source: string}>} links
 * @param {Array<{kind: string, target: string, domain: string|null}>} [htmlRedirects]
 */
export function analyzeLinks(links, htmlRedirects = []) {
  const alerts = [];
  const reports = [];
  for (const link of links || []) {
    const flagged = flagUrl(link.url, link.displayText);
    reports.push({ ...flagged, source: link.source });
    for (const flag of flagged.flags) {
      const base = flag.startsWith('usurpation_') ? 'usurpation' : flag;
      const spec = FLAG_ALERTS[base];
      if (!spec) continue;
      const brand = flag.startsWith('usurpation_') ? flag.slice('usurpation_'.length) : null;
      alerts.push({
        id: `link_${flag}_${reports.length}`,
        category: 'links',
        severity: spec.severity,
        weight: spec.weight,
        title: brand ? `${spec.title} : ${brand}` : spec.title,
        detail: describeLinkFlag(flag, brand, flagged),
        technical: flagged.url,
      });
    }
  }
  for (const r of htmlRedirects) {
    alerts.push({
      id: `link_htmlredirect_${r.kind}_${r.target.slice(0, 40)}`,
      category: 'links',
      severity: 'medium',
      weight: 2,
      title: r.kind === 'meta_refresh' ? 'Redirection <meta refresh> dans le HTML du message' : 'Redirection par script dans le HTML du message',
      detail: `Le message déclenche une redirection vers ${r.target} (domaine ${r.domain || 'inconnu'}) sans clic. Cette cible n'a PAS été ouverte.`,
      technical: r.target,
    });
  }
  return { alerts, reports };
}

function describeLinkFlag(flag, brand, flagged) {
  const u = flagged.url;
  switch (flag) {
    case 'identifiants_dans_l_url':
      return `L'URL « ${u} » embarque des identifiants avant le @ : tout ce qui précède @ est un leurre, le vrai hôte est après.`;
    case 'hebergement_gratuit':
      return `L'URL « ${u} » pointe vers une plateforme d'hébergement gratuite (bucket/cloud public). N'importe qui peut y déposer une page : c'est un vecteur très courant pour héberger de fausses pages de connexion. Ne cliquez pas.`;
    case 'texte_affiche_trompeur':
      return `Le texte affiché « ${flagged.displayText} » ne pointe pas vers ${flagged.domain} : le lien est maquillé.`;
    case 'url_en_adresse_ip':
      return `L'URL « ${u} » vise une adresse IP brute, pratique courante pour dissimuler un serveur.`;
    case 'punycode':
      return `Le domaine ${flagged.host} est en punycode (xn--), utilisé pour les homoglyphes (ex. « paypa1 » pour « paypal »).`;
    case 'caracteres_non_ascii':
      return `Le domaine ${flagged.host} contient des caractères non-ASCII, souvent utilisés pour imiter une marque.`;
    case 'redirection_detectee':
      return `Ce lien passe par un service de redirection ; la destination décodée localement est : ${flagged.redirectTarget} (non ouverte).`;
    case 'parametre_redirect':
      return `L'URL « ${u} » contient un paramètre de redirection classique (url, goto, next…).`;
    case 'extension_a_risque':
      return `Le TLD « .${flagged.host.split('.').pop()} » du domaine ${flagged.domain} est fréquemment utilisé pour des abus.`;
    case 'raccourcisseur':
      return `« ${u} » est un lien raccourci : la destination réelle est masquée.`;
    case 'port_non_standard':
      return `Le lien utilise un port inhabituel.`;
    case 'url_sans_hote':
    case 'url_invalide':
      return `L'URL « ${u} » est mal formée.`;
    default:
      if (brand) return `Le domaine ${flagged.domain} ressemble à la marque ${brand} sans être un domaine officiel de cette marque.`;
      return `Lien signalé : ${u}`;
  }
}
