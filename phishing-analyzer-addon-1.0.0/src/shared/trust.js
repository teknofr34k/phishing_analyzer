/**
 * Confiance utilisateur (contexte personnel, inspiré de ce que propose Peeky) :
 *  - trustedSenders : adresses email ou domaines que VOUS considérez comme sûrs ;
 *  - trustedPeople  : personnes de votre entourage (boss, comptable…) au format
 *    « Nom Prénom <email@x.fr> » — pour détecter l'usurpation d'identité (BEC).
 *
 * RÈGLE ABSOLUE : un expéditeur de confiance allège LÉGÈREMENT le score, mais ne rend
 * jamais l'email « sûr » à lui seul ; à l'inverse, un nom de personne de confiance porté
 * par une adresse qui n'est PAS la sienne est un signal critique.
 */

/** Normalise un nom : minuscules, sans diacritiques, espaces collapsés. */
export function normalizeName(s) {
  return String(s || '')
    .normalize('NFD').replace(/[̀-ͯ]/g, '')
    .toLowerCase().replace(/\s+/g, ' ').trim();
}

/**
 * Classe une entrée de liste de confiance.
 * @returns {{type: 'email'|'domain', value: string}|null}
 */
export function classifyTrustEntry(line) {
  const v = String(line || '').trim().toLowerCase().replace(/^[@*]+/, '');
  if (!v) return null;
  if (v.includes('@') && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) return { type: 'email', value: v };
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(v)) return { type: 'domain', value: v };
  return null;
}

/** Parse le textarea des expéditeurs de confiance (un par ligne). */
export function parseTrustedSenders(text) {
  return String(text || '').split(/\r?\n/).map(classifyTrustEntry).filter(Boolean);
}

/**
 * Parse le textarea des personnes de confiance, ligne au format « Nom Prénom <email> »
 * (l'email est optionnel ; une ligne réduite à une adresse est aussi acceptée).
 * @returns {Array<{name: string, email: string}>}
 */
export function parseTrustedPeople(text) {
  const out = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const m = /^(.*?)\s*<([^<>@\s]+@[^<>@\s]+)>\s*$/.exec(line);
    if (m) out.push({ name: m[1].trim(), email: m[2].toLowerCase() });
    else if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(line.toLowerCase())) out.push({ name: '', email: line.toLowerCase() });
    else out.push({ name: line, email: '' });
  }
  return out;
}

/** Reconstruit le texte du textarea depuis la liste stockée (aller-retour stable). */
export function formatTrustedSenders(list) {
  return (list || []).map((e) => (typeof e === 'string' ? e : `${e.type}:${e.value}`)).join('\n');
}

export function formatTrustedPeople(list) {
  return (list || []).map((p) => (typeof p === 'string' ? p : (p.email ? `${p.name ? p.name + ' ' : ''}<${p.email}>` : p.name))).join('\n');
}

/**
 * L'adresse correspond-elle à la liste de confiance (email exact ou domaine, sous-domaines inclus) ?
 * @param {string[]|Array} trustedSenders entrées brutes ou {type,value}
 */
export function matchTrustedSender(address, trustedSenders) {
  if (!address || !Array.isArray(trustedSenders) || !trustedSenders.length) return null;
  const addr = String(address).toLowerCase().trim();
  const at = addr.lastIndexOf('@');
  const domain = at >= 0 ? addr.slice(at + 1) : '';
  for (const raw of trustedSenders) {
    const e = typeof raw === 'string' ? classifyTrustEntry(raw) : raw;
    if (!e) continue;
    if (e.type === 'email' && e.value === addr) return e;
    if (e.type === 'domain' && domain && (domain === e.value || domain.endsWith('.' + e.value))) return e;
  }
  return null;
}

/**
 * Le nom affiché correspond-il à une personne de confiance ?
 * @returns {{person: {name: string, email: string}, exactEmail: boolean}|null}
 */
export function matchTrustedPerson(displayName, address, trustedPeople) {
  const name = normalizeName(displayName);
  if (!name || !Array.isArray(trustedPeople) || !trustedPeople.length) return null;
  const addr = String(address || '').toLowerCase().trim();
  for (const raw of trustedPeople) {
    const p = typeof raw === 'string' ? parseTrustedPeople(raw)[0] : raw;
    if (!p) continue;
    const pn = normalizeName(p.name);
    if (!pn) continue;
    // correspondance : nom identique, ou le nom affiché contient le nom de confiance
    if (name === pn || name.includes(pn) || pn.includes(name)) {
      const exactEmail = !!(p.email && addr && p.email === addr);
      return { person: p, exactEmail };
    }
  }
  return null;
}

/**
 * Produit les alertes de confiance.
 * @param {{address: string|null, displayName: string|null}} sender
 * @param {{trustedSenders?: Array, trustedPeople?: Array}} [opts]
 */
export function analyzeTrust(sender, opts = {}) {
  const alerts = [];
  const technical = [];
  const address = sender.address || null;
  const displayName = sender.displayName || null;

  const hitSender = matchTrustedSender(address, opts.trustedSenders || []);
  if (hitSender) {
    technical.push(`expéditeur ${address} présent dans votre liste de confiance (${hitSender.type}:${hitSender.value}) — allège légèrement le score, ne conclut pas seul`);
    alerts.push({
      id: 'trust_sender_trusted', category: 'trust', severity: 'info', weight: -4,
      title: 'Expéditeur présent dans votre liste de confiance',
      detail: `${address} a été ajouté par vos soins comme expéditeur de confiance. Ce signal allège le score, mais ne rend pas l'email « sûr » : un compte compromis envoie aussi depuis cette adresse.`,
      technical: `liste de confiance: ${hitSender.type}:${hitSender.value}`,
    });
  }

  const hitPerson = matchTrustedPerson(displayName, address, opts.trustedPeople || []);
  if (hitPerson) {
    const p = hitPerson.person;
    if (hitPerson.exactEmail) {
      technical.push(`nom affiché « ${displayName} » = personne de confiance « ${p.name} » avec la bonne adresse ${p.email}`);
      alerts.push({
        id: 'trust_person_exact', category: 'trust', severity: 'info', weight: -3,
        title: `Correspondance exacte avec une personne de votre entourage (${p.name || p.email})`,
        detail: `Le nom affiché et l'adresse correspondent à « ${p.name || p.email} », que vous avez ajouté comme personne de confiance. Signal rassurant, sans conclure seul.`,
        technical: `personne de confiance: ${p.name || ''} <${p.email}>`,
      });
    } else {
      alerts.push({
        id: 'trust_person_impersonation', category: 'trust', severity: 'critical', weight: 8,
        title: `Usurpation probable de « ${p.name || p.email} » (personne de votre entourage)`,
        detail: `Le nom affiché « ${displayName || '(vide)'} » correspond à ${p.name || 'une personne de votre liste'} (${p.email || 'adresse inconnue'}), mais l'email part réellement de « ${address} ». C'est le schéma classique du faux « boss » / faux fournisseur (BEC).`,
        technical: `display="${displayName}" from=${address} attendu=${p.email || '?'}`, 
      });
    }
  }

  return { alerts, technical };
}
