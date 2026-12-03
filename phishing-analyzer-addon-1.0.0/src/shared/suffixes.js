/**
 * Liste compacte de suffixes publics ("Public Suffix List" allégée, hors-ligne).
 *
 * Le moteur Python embarque un snapshot complet de la PSL via tldextract ; ici, pas de réseau,
 * pas de dépendance : on couvre les suffixes multi-niveaux les plus courants (co.uk, com.au,
 * gouv.fr, co.jp…). Pour un domaine dont le suffixe n'est pas dans la liste, on retombe sur
 * le dernier label comme TLD — ce qui reste correct pour l immense majorité des cas usuels.
 * Un suffixe inconnu ne provoque JAMAIS d'erreur, seulement une base registrable parfois trop large.
 */

const MULTI_SUFFIXES = new Set([
  // Royaume-Uni
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'net.uk', 'sch.uk', 'ltd.uk', 'plc.uk', 'me.uk',
  // France
  'gouv.fr', 'asso.fr', 'nom.fr', 'com.fr', 'org.fr', 'net.fr', 'presse.fr', 'tm.fr',
  // Australie / NZ
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  // Japon
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'ed.jp',
  // Amérique latine
  'com.br', 'net.br', 'org.br', 'gov.br', 'com.mx', 'com.ar', 'com.co', 'com.pe', 'com.cl', 'com.uy', 'com.ve',
  // Europe diverses
  'co.in', 'net.in', 'org.in', 'com.pl', 'com.ua', 'com.ru', 'net.ru', 'org.ru', 'co.za', 'com.tr',
  'com.gr', 'com.pt', 'com.es', 'com.uy', 'gov.it', 'edu.it', 'co.il', 'org.il', 'com.sa', 'com.eg',
  'com.ng', 'co.ke', 'com.pk', 'com.bd', 'com.ph', 'com.vn', 'co.th', 'com.my', 'com.sg', 'com.hk',
  'com.tw', 'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'co.kr', 'or.kr', 'go.kr',
  // Allemagne / autres
  'co.de', 'com.se', 'co.ch', 'co.at', 'or.at', 'com.nl', 'co.nl', 'com.be', 'com.dk', 'co.no',
  // Brésil / Russie fédérations
  'com.br', 'spb.ru', 'msk.ru',
  // États-Unis secondaires
  'com.us', 'edu.us', 'gov.us', 'co.us',
  // Inde
  'co.in',
  // Espagne
  'com.es', 'gob.es', 'edu.es',
]);

/**
 * Suffixe public d'un domaine (plusieurs labels si connu), ex. 'co.uk' pour 'bbc.co.uk'.
 * Retourne toujours au moins le dernier label.
 * @param {string} domain
 * @returns {string}
 */
export function publicSuffix(domain) {
  const labels = (domain || '').toLowerCase().replace(/^\.|\.$/g, '').split('.').filter(Boolean);
  if (labels.length <= 1) return labels[0] || '';
  const last2 = labels.slice(-2).join('.');
  if (MULTI_SUFFIXES.has(last2)) return last2;
  const last3 = labels.slice(-3).join('.');
  if (labels.length >= 3 && MULTI_SUFFIXES.has(last3)) return last3;
  return labels[labels.length - 1];
}

/**
 * Base registrable : ce qu'une organisation peut réellement enregistrer.
 * 'a.b.paypal.co.uk' -> 'paypal.co.uk' ; 'evil.xyz' -> 'evil.xyz'.
 * @param {string} domain
 * @returns {string|null}
 */
export function registrableBase(domain) {
  if (!domain) return null;
  const host = domain.toLowerCase().replace(/^\.|\.$/g, '');
  if (!host) return null;
  const labels = host.split('.');
  const suffix = publicSuffix(host);
  const k = suffix ? suffix.split('.').length : 1;
  if (labels.length <= k) return host;
  return labels.slice(labels.length - k - 1).join('.');
}
