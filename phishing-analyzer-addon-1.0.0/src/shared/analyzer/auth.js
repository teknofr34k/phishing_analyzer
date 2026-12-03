/**
 * Analyse de l'authentification email (critère C) : SPF, DKIM, DMARC.
 *
 * RÈGLE : on explique clairement chaque résultat, et on ne conclut JAMAIS qu'un email est
 * légitime UNIQUEMENT parce que ces mécanismes passent. Un "pass" n'authentifie que le
 * domaine technique, pas l'intention de l'expéditeur affiché (usurpation de marque possible
 * même avec DMARC pass si le domaine usurpant a son propre DMARC valide).
 *
 * Dans un webmail, ces en-têtes ne sont visibles que via le .eml brut (« Afficher l'original »)
 * ou le panneau d'en-têtes ; sinon l'extraction est marquée 'insufficient' et aucun résultat
 * n'est inventé.
 */

export const AUTH_RESULTS = ['pass', 'fail', 'softfail', 'none', 'neutral', 'temperror', 'permerror', 'unknown'];

/**
 * Domaines d'envoi de plateformes connues (ESP/newsletter). Un DKIM « pass » sur l'un d'eux
 * avec un DMARC « fail » traduit le plus souvent un simple défaut d'ALIGNEMENT (le From est
 * sur le domaine du client, la signature sur celui de l'ESP) — pas forcément une usurpation.
 */
const KNOWN_ESP_DOMAINS = [
  'mailgun.org', 'sendgrid.net', 'mandrillapp.com', 'sparkpostmail.com', 'constantcontact.com',
  'amazonses.com', 'getresponse.com', 'brevo.com', 'smtp2go.com', 'mailchimp.com', 'ghost.io',
];

const AUTH_RE = /\b(spf|dkim|dmarc)\s*=\s*([a-z]+)/gi;

/** Explications pédagogiques, affichées telles quelles dans le rapport. */
export const AUTH_EXPLANATIONS = {
  spf: {
    pass: 'SPF : pass — le serveur d\'envoi est autorisé par le domaine de l\'expéditeur à envoyer des emails.',
    fail: 'SPF : fail — le serveur d\'envoi N\'est PAS autorisé par le domaine affiché : l\'email est probablement forgé.',
    softfail: 'SPF : softfail — le serveur d\'envoi n\'est pas explicitement autorisé, sans interdiction ferme. Signal défavorable.',
    none: 'SPF : none — le domaine de l\'expéditeur ne publie aucun enregistrement SPF : aucune vérification possible.',
    neutral: 'SPF : neutral — le domaine ne se prononce ni pour ni contre ce serveur. Aucune information.',
    temperror: 'SPF : temperror — erreur temporaire lors de la vérification SPF. Résultat non concluant.',
    permerror: 'SPF : permerror — l\'enregistrement SPF du domaine est invalide. Impossible de vérifier.',
    unknown: 'SPF : résultat indisponible dans cet email.',
  },
  dkim: {
    pass: 'DKIM : pass — la signature cryptographique du message est valide : le contenu n\'a pas été altéré en transit.',
    fail: 'DKIM : fail — la signature DKIM est invalide ou absente : le message a pu être modifié ou forgé.',
    none: 'DKIM : none — le message n\'est signé par aucun domaine.',
    neutral: 'DKIM : neutral — aucun avis.',
    temperror: 'DKIM : temperror — erreur temporaire de vérification. Résultat non concluant.',
    permerror: 'DKIM : permerror — erreur permanente (clé introuvable ou enregistrement invalide).',
    unknown: 'DKIM : résultat indisponible dans cet email.',
  },
  dmarc: {
    pass: 'DMARC : pass — le domaine de l\'adresse affichée revendique ce message (alignement SPF ou DKIM). C\'est le signal le plus fort… mais il ne prouve pas que l\'expéditeur est digne de confiance : un domaine frauduleux peut avoir son propre DMARC valide.',
    fail: 'DMARC : fail — le domaine affiché n\'authentifie pas ce message : usurpation probable de l\'adresse d\'expédition.',
    none: 'DMARC : none — le domaine ne publie pas de politique DMARC. Aucune protection déclarée.',
    quarantine: 'DMARC : quarantine — la politique du domaine demande la mise en quarantaine de ce message.',
    reject: 'DMARC : reject — la politique du domaine demande le rejet de ce message.',
    unknown: 'DMARC : résultat indisponible dans cet email.',
  },
};

/** Mention affichée avec les résultats d'authentification. */
export const AUTH_DISCLAIMER =
  'Un SPF/DKIM/DMARC « pass » n\'est PAS une preuve de légitimité : il indique seulement que le domaine technique derrière l\'envoi est cohérent. ' +
  'Un fraudeur peut usurper une marque depuis son propre domaine correctement authentifié. Ne concluez jamais qu\'un email est sûr sur ce seul critère.';

/**
 * Extrait SPF/DKIM/DMARC d'une liste d'en-têtes [nom, valeur][].
 * Source principale : Authentication-Results ; repli SPF : Received-SPF.
 * @param {Array<[string, string]>} headers
 * @returns {{spf: object|null, dkim: object|null, dmarc: object|null, raw: string[]}}
 */
export function parseAuthFromHeaders(headers) {
  const found = {};
  const raw = [];
  for (const [name, value] of headers || []) {
    if (!name || !value) continue;
    const lname = name.toLowerCase();
    if (lname === 'authentication-results') {
      raw.push(value.replace(/\s+/g, ' ').trim());
      for (const m of value.matchAll(AUTH_RE)) {
        const mech = m[1].toLowerCase();
        if (!(mech in found)) {
          const result = AUTH_RESULTS.includes(m[2].toLowerCase()) ? m[2].toLowerCase() : 'unknown';
          found[mech] = { result, detail: value.replace(/\s+/g, ' ').trim().slice(0, 300) };
        }
      }
    } else if (lname === 'received-spf' && !('spf' in found)) {
      raw.push(value.replace(/\s+/g, ' ').trim());
      const m = /\b(pass|fail|softfail|neutral|none|temperror|permerror)\b/i.exec(value);
      found.spf = { result: m ? m[1].toLowerCase() : 'unknown', detail: value.replace(/\s+/g, ' ').trim().slice(0, 300) };
    }
  }
  return {
    spf: found.spf || null,
    dkim: found.dkim || null,
    dmarc: found.dmarc || null,
    raw,
  };
}

/**
 * Produit les explications + alertes d'authentification.
 * @param {{spf: object|null, dkim: object|null, dmarc: object|null}|null} auth
 * @param {boolean} available  false si les en-têtes n'étaient pas disponibles
 */
export function analyzeAuth(auth, available) {
  const explanations = [];
  const alerts = [];
  if (!available || !auth) {
    explanations.push({
      mechanism: 'SPF/DKIM/DMARC',
      result: 'unknown',
      explanation: 'Les en-têtes d\'authentification ne sont pas accessibles depuis cette vue webmail. ' +
        'Ouvrez « Afficher l\'original » / « Télécharger le message » dans votre webmail pour les voir. Aucun résultat n\'a été supposé.',
    });
    alerts.push({
      id: 'auth_indisponible',
      category: 'auth',
      severity: 'low',
      weight: 0.5,
      title: 'Authentification non vérifiable depuis le navigateur',
      detail: 'SPF/DKIM/DMARC indisponibles dans le DOM du webmail. L\'absence de preuve n\'est pas une preuve d\'authenticité : restez prudent.',
      technical: 'Authentication-Results absent du DOM',
    });
    return { explanations, alerts, checks: { spf: null, dkim: null, dmarc: null } };
  }

  const checks = {};
  const weights = { spf: { pass: -1.0, fail: 5, softfail: 3, none: 1, neutral: 1 }, dkim: { pass: -1.0, fail: 4 }, dmarc: { pass: -1.5, fail: 6 } };
  for (const mech of ['spf', 'dkim', 'dmarc']) {
    const res = auth[mech];
    if (!res) {
      checks[mech] = null;
      explanations.push({ mechanism: mech.toUpperCase(), result: 'unknown', explanation: AUTH_EXPLANATIONS[mech].unknown });
      if (mech === 'dmarc') {
        alerts.push({
          id: 'auth_dmarc_absent', category: 'auth', severity: 'low', weight: 1,
          title: 'DMARC : aucun résultat présent',
          detail: 'Aucun résultat DMARC dans l\'en-tête Authentication-Results : le domaine de l\'expéditeur ne publie peut-être aucune politique DMARC (ou le récepteur ne l\'a pas évalué). Signal faible.',
          technical: 'dmarc absent de Authentication-Results',
        });
      }
      continue;
    }
    checks[mech] = res;
    explanations.push({ mechanism: mech.toUpperCase(), result: res.result, explanation: AUTH_EXPLANATIONS[mech][res.result] || AUTH_EXPLANATIONS[mech].unknown });
    const w = weights[mech][res.result];
    if (res.result === 'pass') {
      alerts.push({
        id: `auth_${mech}_pass`,
        category: 'auth',
        severity: 'info',
        weight: w, // négatif : allège le score, sans jamais conclure à la légitimité
        title: `${mech.toUpperCase()} : pass`,
        detail: AUTH_EXPLANATIONS[mech].pass + ' — ce point réduit légèrement le score de risque, mais ne rend pas l\'email « sûr » pour autant.',
        technical: res.detail || null,
      });
    } else if (res.result === 'fail' || res.result === 'softfail') {
      // Nuance DMARC : fail + DKIM valide = défaut d'alignement (souvent ESP), pas preuve d'usurpation.
      const dmarcFailAvecDkimValide = mech === 'dmarc' && res.result === 'fail' && auth?.dkim?.result === 'pass';
      if (dmarcFailAvecDkimValide) {
        const detail = String(res.detail || '');
        const esp = KNOWN_ESP_DOMAINS.find((d) => detail.toLowerCase().includes(d));
        alerts.push({
          id: 'auth_dmarc_fail',
          category: 'auth',
          severity: 'medium',
          weight: esp ? 3 : 4,
          title: 'DMARC : fail (alignement) — DKIM valide mais non aligné avec le domaine affiché',
          detail: AUTH_EXPLANATIONS.dmarc.fail + (esp
            ? ` La signature DKIM est valide via une plateforme d'envoi connue (${esp}) : il s'agit le plus souvent d'un envoi légitime par ESP avec alignement DMARC rompu, pas d'une usurpation. Prudence maintenue.`
            : ' La signature DKIM est valide mais signée par un autre domaine que le From : alignement DMARC rompu. Usurpation moins probable, prudence maintenue.'),
          technical: res.detail || null,
        });
      } else {
        alerts.push({
          id: `auth_${mech}_${res.result}`,
          category: 'auth',
          severity: res.result === 'fail' ? 'high' : 'medium',
          weight: w,
          title: `${mech.toUpperCase()} : ${res.result}`,
          detail: AUTH_EXPLANATIONS[mech][res.result],
          technical: res.detail || null,
        });
      }
    } else if (res.result === 'none' || res.result === 'neutral') {
      alerts.push({
        id: `auth_${mech}_${res.result}`,
        category: 'auth',
        severity: 'low',
        weight: w,
        title: `${mech.toUpperCase()} : ${res.result}`,
        detail: AUTH_EXPLANATIONS[mech][res.result],
        technical: res.detail || null,
      });
    }
    // temperror / permerror / unknown : aucun poids, l'absence d'avis ne pèse pas.
  }
  return { explanations, alerts, checks };
}
