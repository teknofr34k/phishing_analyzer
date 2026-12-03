/**
 * Connaissances de domaine partagées par tous les analyseurs : marques connues, raccourcisseurs
 * d'URL, TLD à risque, extensions dangereuses, gestion des caractères trompeurs (homoglyphes).
 *
 * Portage fidèle de packages/py/analyzer/src/analyzer/brands.py de l'application phishing-analyzer.
 * Un domaine « usurpe » une marque quand un jeton de la marque apparaît dans le domaine sans que
 * la base registrable soit celle de la marque. Les jetons ne sont comparés QU'aux domaines,
 * jamais au corps du message (où « apple » ou « ups » créeraient des faux positifs).
 */

import { registrableBase } from './suffixes.js';

/** Repli des caractères trompeurs courants : chiffres et accents -> lettre latine de base. */
const CONFUSABLES = {
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b',
  'à': 'a', 'â': 'a', 'ä': 'a', 'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
  'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i', 'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o',
  'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ç': 'c',
};

/** Normalise un label pour comparer malgré les homoglyphes : 'paypa1' et 'paypal' deviennent égaux. */
export function normalizeLabel(label) {
  return (label || '').toLowerCase().split('').map((ch) => CONFUSABLES[ch] || ch).join('');
}

/** Vrai si le domaine contient des caractères non-ASCII (souvent des homoglyphes exotiques). */
export function hasNonAscii(domain) {
  return /[^\x00-\x7F]/.test(domain || '');
}

/** Vrai si le domaine est en punycode (xn--...), typique d'homoglyphie. */
export function isPunycode(domain) {
  return /(^|\.)xn--/i.test(domain || '');
}

class Brand {
  constructor(name, legitBases, tokens) {
    this.name = name;
    this.legitBases = legitBases.map(normalizeLabel);
    this.tokens = tokens.map(normalizeLabel);
  }

  /** Vrai quand le domaine évoque cette marque sans en être un domaine officiel. */
  spoofedBy(domain) {
    if (!domain) return false;
    const rawHost = domain.trim().replace(/\.$/, '').toLowerCase();
    // 1) Le domaine brut est un domaine officiel de la marque -> pas d'usurpation.
    //    (Vérification sur le brut : sinon « paypa1.com » se replierait en « paypal.com"
    //    et serait pris pour le vrai domaine.)
    const rawBase = registrableBase(rawHost);
    // Comparaison sur le brut en minuscules (PAS de repli des chiffres : « paypa1.com »
    // ne doit pas devenir « paypal.com » avant ce test).
    if (rawBase && this.legitBases.includes(rawBase)) return false;
    // 2) Sinon, on compare les labels APRÈS repli des caractères trompeurs.
    const host = normalizeLabel(rawHost);
    const labels = host.split('.');
    return labels.some((label) => this.tokens.some((token) => label.includes(token)));
  }
}

export const BRANDS = [
  new Brand('PayPal', ['paypal.com', 'paypal.me'], ['paypal', 'paypa', 'payp4l', 'paypol']),
  new Brand('Microsoft', ['microsoft.com', 'outlook.com', 'office.com', 'live.com', 'microsoftonline.com', 'sharepoint.com'],
    ['microsoft', 'outlook', 'office365', 'office-365', 'msn']),
  new Brand('Apple', ['apple.com', 'icloud.com', 'me.com'], ['apple', 'icloud', 'app1e']),
  new Brand('Amazon', ['amazon.com', 'amzn.to', 'amazon.fr'], ['amazon', 'amazor', 'amazonn']),
  new Brand('Google', ['google.com', 'gmail.com', 'youtube.com', 'googleapis.com'], ['google', 'gmall', 'gooogle', 'g00gle']),
  new Brand('Netflix', ['netflix.com'], ['netflix', 'netf1ix']),
  new Brand('Facebook', ['facebook.com', 'fb.com'], ['facebook', 'faceb00k', 'face-book']),
  new Brand('Instagram', ['instagram.com'], ['instagram', 'instagrarn']),
  new Brand('WhatsApp', ['whatsapp.com'], ['whatsapp', 'whatapp']),
  new Brand('LinkedIn', ['linkedin.com'], ['linkedin', 'linledin']),
  new Brand('DHL', ['dhl.com', 'dhl.fr'], ['dhl']),
  new Brand('FedEx', ['fedex.com'], ['fedex', 'fed-ex']),
  new Brand('UPS', ['ups.com'], ['ups']),
  new Brand('La Poste', ['laposte.fr', 'laposte.net'], ['laposte']),
  new Brand('Chronopost', ['chronopost.fr'], ['chronopost']),
  new Brand('Colissimo', ['colissimo.fr'], ['colissimo']),
  new Brand('SFR', ['sfr.fr', 'sfr.net', 'sfr.com'], ['sfr']),
  new Brand('Orange', ['orange.fr', 'orange.com'], ['orange']),
  new Brand('Free', ['free.fr', 'freemail.org'], ['free-mobile', 'freemobile']),
  new Brand('BNP Paribas', ['bnpparibas.com'], ['bnp', 'bnpparibas']),
  new Brand('Société Générale', ['societegenerale.com'], ['societegenerale', 'societe-generale', 'socgen']),
  new Brand('Crédit Agricole', ['credit-agricole.fr', 'ca-paris.fr', 'ca.fr'], ['credit-agricole', 'creditagricole']),
  new Brand('La Banque Postale', ['labanquepostale.fr'], ['labanquepostale', 'banquepostale']),
  new Brand('Caisse d\'Épargne', ['caisse-epargne.fr'], ['caisse-epargne', 'caisseepargne']),
  new Brand('Crédit Mutuel', ['creditmutuel.fr', 'cmb.fr'], ['creditmutuel', 'credit-mutuel']),
  new Brand('LCL', ['lcl.fr'], ['lcl']),
  new Brand('Boursorama', ['boursorama.com'], ['boursorama']),
  new Brand('Revolut', ['revolut.com'], ['revolut', 'rev0lut']),
  new Brand('N26', ['n26.com'], ['n26']),
  new Brand('Ameli (Assurance Maladie)', ['ameli.fr'], ['ameli', 'ame1i']),
  new Brand('Impots.gouv', ['impots.gouv.fr'], ['impots', 'impot', 'impot-gouv', 'impots-gouv']),
  new Brand('CAF', ['caf.fr'], ['caf']),
  new Brand('France Travail', ['francetravail.fr', 'pole-emploi.fr'], ['francetravail', 'pole-emploi', 'poleemploi']),
  new Brand('service-public.fr', ['service-public.fr'], ['service-public', 'servicepublic']),
  new Brand('URSSAF', ['urssaf.fr'], ['urssaf']),
  new Brand('ANTS', ['ants.gouv.fr'], ['ants']),
];

/** Marque usurpée par ce domaine, ou null. */
export function spoofedBrandFor(domain) {
  for (const brand of BRANDS) {
    if (brand.spoofedBy(domain || '')) return brand.name;
  }
  return null;
}

/**
 * Marque dont un jeton apparaît dans un TEXTE (ex. nom affiché « Support PayPal »).
 * Contrairement aux domaines, on exige ici des frontières de mot pour éviter les faux
 * positifs (« café » ne contient pas le jeton « caf »).
 * @returns {Brand|null}
 */
export function brandMentionedInText(text) {
  if (!text) return null;
  const normalized = ' ' + normalizeLabel(text) + ' ';
  for (const brand of BRANDS) {
    for (const token of brand.tokens) {
      if (!/^[a-z0-9-]+$/.test(token)) continue;
      const re = new RegExp(`(^|[^a-z0-9])${token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z0-9]|$)`);
      if (re.test(normalized)) return brand;
    }
  }
  return null;
}

/** Raccourcisseurs d'URL : la destination réelle est masquée. */
export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd', 'cutt.ly', 'ow.ly',
  'shorturl.at', 'rebrand.ly', 'tiny.cc', 'shorte.st', 'rb.gy', 'shorturl.gy',
]);

/** TLD sur-représentés dans les abus (dont .zip/.mov qui servent aussi d'extensions de fichier). */
export const RISKY_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'icu', 'click', 'link', 'work', 'rest', 'live',
  'country', 'stream', 'gq', 'tk', 'ml', 'cf', 'buzz', 'monster', 'cyou', 'sbs',
]);

/** Extensions qui s'exécutent ou sont exécutées par double-clic : jointes = drapeau rouge. */
export const DANGEROUS_EXTENSIONS = new Set([
  'exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse',
  'wsf', 'wsh', 'hta', 'msi', 'msp', 'jar', 'lnk', 'iso', 'img', '7z', 'msc', 'cpl', 'reg', 'dll',
]);

/** Documents Office capables de macros. */
export const MACRO_DOCUMENT_EXTENSIONS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xlam', 'xltm']);

/** Extensions d'images (peuvent embarquer un QR code — qishing). */
export const IMAGE_EXTENSIONS = new Set(['png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'svg']);

/** Extensions d'archives (peuvent cacher une double extension ou un exécutable). */
export const ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'gz', 'tar', 'bz2', 'xz']);

/** Fournisseurs de boîtes mail gratuites. */
export const FREE_MAIL_DOMAINS = new Set([
  'gmail.com', 'outlook.com', 'hotmail.com', 'hotmail.fr', 'yahoo.com', 'yahoo.fr',
  'icloud.com', 'aol.com', 'live.com', 'live.fr', 'gmx.com', 'gmx.net', 'protonmail.com',
  'proton.me', 'mail.ru', 'yandex.com', 'yandex.ru', 'orange.fr', 'sfr.fr', 'free.fr', 'wanadoo.fr',
]);

/**
 * Services de redirection connus : on décode leur paramètre d'URL STATIQUEMENT
 * (sans jamais ouvrir le lien) pour révéler la vraie destination.
 */
export const REDIRECTOR_HOSTS = [
  // Microsoft SafeLinks (Outlook) : https://xxx.safelinks.protection.outlook.com/?url=<url-encodée>
  { hostSuffix: 'safelinks.protection.outlook.com', param: 'url' },
  // Google : https://www.google.com/url?q=<url>
  { host: 'www.google.com', pathPrefix: '/url', param: 'q' },
  // Facebook : https://l.facebook.com/l.php?u=<url-encodée>
  { host: 'l.facebook.com', pathPrefix: '/l.php', param: 'u' },
  // LinkedIn : https://www.linkedin.com/slink?url=<url-encodée>
  { host: 'www.linkedin.com', pathPrefix: '/slink', param: 'url' },
  // YouTube : https://www.youtube.com/redirect?q=<url>
  { host: 'www.youtube.com', pathPrefix: '/redirect', param: 'q' },
];

/** Paramètres de query classiques des redirections ouvertes (open redirect). */
export const REDIRECT_QUERY_PARAMS = [
  'url', 'u', 'link', 'redirect', 'redir', 'redirect_uri', 'return', 'returnto', 'return_to',
  'target', 'goto', 'next', 'continue', 'out', 'to', 'dest', 'destination', 'r', 'forward',
];

const URL_RE = /https?:\/\/[^\s<>"\)\]]+/gi;

/** Toutes les URL présentes dans un texte brut (ponctuation finale retirée). */
export function urlsInText(text) {
  return ((text || '').match(URL_RE) || []).map((u) => u.replace(/[.,;:!?'")\]]+$/, ''));
}


/**
 * Hôtes / bases registrable de plateformes d'hébergement GRATUITES couramment utilisées
 * pour héberger des pages de phishing (bucket GCS, site statique, etc.).
 * Correspondance sur le host complet OU la base registrable.
 */
export const FREE_HOSTING_HOSTS = new Set([
  'storage.googleapis.com', 'firebasestorage.googleapis.com', 'blob.core.windows.net',
  'appspot.com', 'firebaseapp.com', 'web.app', 'herokuapp.com', 'github.io', 'pages.dev',
  'netlify.app', 'vercel.app', 'surge.sh', 'blogspot.com', 'wixsite.com', 'weebly.com',
  '000webhostapp.com', 'dropboxusercontent.com', 'sites.google.com',
]);
