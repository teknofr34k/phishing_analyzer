/**
 * Analyse du contenu (critère D) : motifs de phishing et d'arnaque sur l'objet et les corps.
 *
 * Portage des SCAM_PATTERNS / PHISH_CONTENT_PATTERNS de l'application (packages/py/analyzer)
 * + les catégories exigées pour l'addon : demandes urgentes, de paiement, changement de
 * coordonnées bancaires (RIB/IBAN), de mots de passe ou codes de validation, usurpation
 * d'identité, menaces de suspension, faux messages administratifs ou commerciaux.
 * Français d'abord, un peu d'anglais. Chaque motif a un libellé lisible pour l'utilisateur.
 */

/**
 * Frontière de mot Unicode-correcte : en JS, \b ne considère PAS les lettres accentuées
 * comme des « word chars » (é, è, à…), ce qui ferait échouer tout motif finissant par
 * une lettre accentuée. On utilise des lookarounds explicites sur lettres/chiffres.
 */
const word = (body) => new RegExp(`(?<![\\p{L}\\p{N}])(?:${body})(?![\\p{L}\\p{N}])`, 'iu');

export const CONTENT_PATTERNS = [
  // --- Arnaques (scam) ---
  { id: 'loterie_gains', category: 'scam', label: 'promesse de loterie / gains', re: word('lot[ée]rie|gagn(?:é|e|ez|ant)|prix|jackpot|grand jeu|tirage|récompense|f[ée]licitations?') },
  { id: 'heritage', category: 'scam', label: 'thème de l\'héritage / succession', re: word('h[ée]ritage|h[ée]riti(?:er|è)|succession|d[ée]fun(?:t|ci)|notaire|testament') },
  { id: 'transfert_argent', category: 'scam', label: 'demande de transfert d\'argent (Western Union, mandat…)', re: word('western union|money ?gram|mandat cash|virement international|assurance d(?:e|\')envoi') },
  { id: 'cartes_cadeaux', category: 'scam', label: 'demande de cartes cadeaux', re: word('carte[sz] cadeaux?|gift ?cards?|paysafecard|ticket ?cadhoc') },
  { id: 'investissement_crypto', category: 'scam', label: 'placement / crypto « garanti »', re: word('bitcoin|crypto(?:monnaie|actif)|trading|investissement garanti|rendement garanti|doubler votre (?:argent|mise|capital)') },
  { id: 'pret_garanti', category: 'scam', label: 'prêt garanti sans justificatif', re: word('cr[ée]dit garanti|pr[êe]t entre particuliers|financement rapide|sans justificatif') },
  { id: 'colis_bloque', category: 'scam', label: 'colis bloqué / frais de livraison à payer', re: word('colis (?:est )?(?:bloqu[ée]|en attente|non livr[ée])|frais de (?:livraison|d[ée]douanement) (?:à payer|impay[ée]s)') },
  { id: 'histoire_pretexte', category: 'scam', label: 'récit prétexte typique des arnaques 419', re: word('commission d(?:e|\')audit|refugi[ée]i?s|crise (?:humanitaire|financi[èe]re)|fonds bloqu[ée]i?s') },
  { id: 'voyage_inconnu', category: 'scam', label: 'message d\'un inconnu « qui vous veut du bien »', re: word('vous ne me connaissez pas|inconnu qui vous (?:veux|veut) du bien|s[ée]lectionn[ée]i?s au hasard') },

  // --- Phishing ---
  { id: 'suspension_compte', category: 'phishing', label: 'menace de suspension / fermeture de compte', re: word('compte (?:suspendu|bloqu[ée]|d[ée]sactiv[ée])|acc[èe]s (?:restreint|suspendu)|sera (?:ferm[ée]|cl[oô]tur[ée]|suspendu)|(?:suspension|cl[oô]ture|d[ée]sactivation) (?:imminente|sous \\d+ ?h)|(?:votre )?compte sera (?:bloqu[ée]|supprim[ée]|suspendu|cl[oô]tur[ée])') },
  { id: 'demande_identifiants', category: 'phishing', label: 'demande de vérification d\'identifiants ou de données bancaires', re: word('confirmez vos (?:identif|coordonn[ée])|v[ée]rifiez?(?:z)? (?:votre compte|vos informations|mises? à jour)|mettez? à jour (?:votre|vos) (?:paiement|carte|informations bancaires)') },
  { id: 'relance_paiement', category: 'phishing', label: 'relance de paiement fictive', re: word('semble (?:ne pas avoir fonctionn)|paiement (?:refus[ée]|[ée]chou[ée])|facture impay[ée]e') },

  // --- Catégories exigées pour l'addon ---
  { id: 'urgence_inhabituelle', category: 'phishing', label: 'demande urgente ou inhabituelle', re: word('dernier (?:rappel|d[ée]lai)|avant (?:demain|48 ?h|24 ?h)|sous 24 ?h(?: heures)?|dans les plus brefs d[ée]lais|agissez maintenant|action requise|imm[ée]diatement|dans l[\'’]heure|sans d[ée]lai|offre limit[ée]|r[ée]ponse sous \\d+ ?h|urgence') },
  { id: 'demande_paiement', category: 'phishing', label: 'demande de paiement', re: word('effectuez (?:le |un )?paiement|r[èe]glement (?:de|du|des)|facture (?:n[o°]|impay[ée]e|en attente)|virement (?:à effectuer|imm[ée]diat)|versement|acompte|pay(?:er|ez) (?:les frais|la facture|en ligne)|paiement en ligne|solde impay[ée]') },
  { id: 'changement_rib', category: 'phishing', label: 'changement de coordonnées bancaires (RIB/IBAN)', re: word('nouveau (?:rib|iban|compte)|changement de (?:coordonn[ée]es bancaires|rib|iban)|(?:rib|iban|coordonn[ée]es bancaires) (?:a chang[ée]|modifi[ée]|mis(e)? à jour|nouveau)|veuillez (?:utiliser|prendre en compte) (?:le nouveau|ces nouvelles)') },
  { id: 'demande_mot_de_passe', category: 'phishing', label: 'demande de mot de passe ou de code de validation', re: word('mot de passe|code de validation|code otp|code à \\d+ chiffres|code de s[ée]curit[ée]|identifiants (?:de connexion|bancaires)|confirmez votre (?:mot de passe|code)|saisissez votre code') },
  { id: 'usurpation_identite', category: 'phishing', label: 'tentative d\'usurpation d\'identité', re: word('de la part de|au nom de|c[\'’]est (?:moi|nous)|je suis (?:m\\.|mme|madame)|usurpe|se fait passer pour|(?:message|email) envoy[ée] (?:depuis|par) (?:mon|ce) (?:t[ée]l[ée]phone|autre appareil)') },
  { id: 'faux_administratif', category: 'phishing', label: 'faux message administratif (impôts, amende, mise en demeure…)', re: word('avis de (?:non-paiement|imposition|redressement)|amende|contravention|taxe (?:fonci[èe]re|d[\']habitation)|dossier fiscal|mise en demeure|huissier|tr[ée]sor public|recouvrement|impay[ée]s? (?:d[ée]clar[ée]s?)?|p[ée]nalit[ée]s?|saisie|expulsion') },
  { id: 'faux_commercial', category: 'scam', label: 'faux message commercial (livraison, offre, remboursement)', re: word('remboursement (?:demand[ée]|en attente)|offre expire|remise exceptionnell?e|bon d[\'’]achat|colis (?:retenu|en attente)|livraison (?:gratuite|offerte)|statut de (?:votre )?commande|exp[ée]di[ée] (?:gratuitement|aujourd\'hui)') },

  // --- Motifs anglais (phishing anglophone très répandu) ---
  { id: 'quota_stockage', category: 'phishing', label: 'quota de stockage plein / espace insuffisant (EN)', re: word('storage (?:is |was |at )?(?:full|100 ?%|almost full|maxed out)|quota (?:exceeded|full|reached)|mailbox (?:full|almost full)|bo[îi]te mail pleine|espace de stockage (?:plein|insuffisant)|free up (?:some )?space|not enough (?:storage|space)|running out of (?:storage|space)|clean up (?:your )?(?:storage|space|mailbox)') },
  { id: 'suspension_compte_en', category: 'phishing', label: 'menace de suspension de compte (EN)', re: word('account (?:will be|is being|has been) (?:suspended|closed|terminated|deactivated|limited|restricted)|suspend(?:ed|ing) your account|your account (?:is|has been) (?:locked|suspended)|deactivat(?:e|ed|ing) your account|unusual sign-?in|new (?:sign-?in|login)|security alert|verify your (?:account|identity)|confirm your (?:account|identity)|reactivate your account|account (?:closure|suspension) (?:notice|in \\d+ ?h)') },
  { id: 'identifiants_en', category: 'phishing', label: 'demande d\'identifiants / code (EN)', re: word('verify your (?:password|credentials|login)|enter your (?:password|code)|(?:two-?factor|2 ?f ?a|one-?time) (?:code|password|authentication)|otp|login (?:details|credentials)|confirm your (?:card|bank(?:ing)? (?:details|information))|update your (?:password|credentials)') },
  { id: 'paiement_en', category: 'phishing', label: 'relance de paiement / moyen de paiement (EN)', re: word('payment (?:failed|declined|unsuccessful|was not processed)|invoice (?:unpaid|overdue|outstanding)|update your (?:payment|billing) (?:method|details|information)|your (?:subscription|payment) (?:will be|is) (?:cancel(?:led|ed)|declined)|pay (?:now|online|the (?:fee|balance))|outstanding (?:balance|invoice|payment)|billing (?:issue|problem|update)') },
  { id: 'urgence_en', category: 'phishing', label: 'demande urgente (EN)', re: word('act now|act immediately|immediately|within \\d+ ?h(?:ours?|rs?)?|24 ?h(?:ours?|rs?)?|48 ?h(?:ours?|rs?)?|last (?:chance|notice|warning)|deadline|expire[sd]? (?:soon|today)|urgent|as soon as possible|right away|final (?:notice|reminder)|do not (?:ignore|delay)|action required') },
  { id: 'faux_admin_en', category: 'phishing', label: 'faux message administratif (EN)', re: word('tax (?:notice|bill|invoice)|fine|penalt(?:y|ies)|legal (?:action|notice)|court (?:summons|order)|law enforcement|irs|government (?:notice|alert)|outstanding (?:tax|fine)|account review|compliance (?:required|notice)|verify your (?:tax|social security)') },
];

/** Extrait le texte visible d'un HTML (DOM si dispo, sinon regex). */
export function stripHtml(html) {
  if (!html) return '';
  if (typeof DOMParser !== 'undefined') {
    return new DOMParser().parseFromString(html, 'text/html').body?.textContent || '';
  }
  return html
    .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Scanne le contenu et renvoie les motifs trouvés.
 * @param {{subject?: string|null, text?: string|null, html?: string|null}} input
 * @returns {Array<{patternId: string, category: string, label: string, sample: string}>}
 */
export function scanContent({ subject, text, html } = {}) {
  let haystack = [subject, text, stripHtml(html)].filter(Boolean).join('\n');
  if (!haystack.trim()) return [];
  // Normalise les espaces pour ne pas rater un motif coupé par un saut de ligne.
  haystack = haystack.replace(/\s+/g, ' ');
  const findings = [];
  for (const p of CONTENT_PATTERNS) {
    const m = p.re.exec(haystack);
    if (m) findings.push({ patternId: p.id, category: p.category, label: p.label, sample: m[0] });
  }
  return findings;
}

const CATEGORY_WEIGHTS = { scam: 2.5, phishing: 2.5 };

/** Transforme les motifs trouvés en alertes pondérées. */
export function contentAlerts(findings) {
  return findings.map((f, i) => ({
    id: `content_${f.patternId}_${i}`,
    category: 'content',
    severity: f.category === 'phishing' ? 'medium' : 'medium',
    weight: CATEGORY_WEIGHTS[f.category] || 2,
    title: f.category === 'scam' ? `Schéma d'arnaque détecté : ${f.label}` : `Marqueur de phishing : ${f.label}`,
    detail: `Le contenu du message correspond au motif « ${f.label} » (exemple trouvé : « ${f.sample} »).`,
    technical: `motif=${f.patternId} extrait="${f.sample}"`,
  }));
}
