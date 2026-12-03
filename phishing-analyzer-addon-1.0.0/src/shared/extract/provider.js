/** Détection du fournisseur de webmail à partir de l'hôte. */

export function detectProvider(locationLike) {
  const host = (locationLike?.hostname || '').toLowerCase();
  const href = (locationLike?.href || '').toLowerCase();
  if (host === 'mail.google.com' || href.includes('mail.google.com')) return 'gmail';
  if (['outlook.live.com', 'outlook.office.com', 'outlook.office365.com'].some((h) => host === h || host.endsWith('.' + h))) return 'outlook';
  if (host === 'mail.yahoo.com' || host.endsWith('.mail.yahoo.com')) return 'yahoo';
  if (host === 'ssl0.ovh.net' || href.includes('roundcube') || href.includes('ovh.net')) return 'roundcube';
  return 'generic';
}

/* Sélecteurs « un message est ouvert en lecture » par fournisseur (listes exclues). */

const MESSAGE_VIEW_SELECTORS = {
  gmail: ['div[role="main"] h2.hP', 'div[role="dialog"] h2', 'div[role="main"] [data-legacy-message-id]', 'div[role="main"] [data-message-id]'],
  outlook: ['[role="article"] [role="heading"]', '[data-app-section="ReadingPane"] h1', '[role="article"]'],
  yahoo: ['[data-testid="message-subject"]', '[data-testid="message-body"]', 'div[role="document"]'],
  roundcube: ['#messagebody', '.messagebody', '#messageheader .subject', '[class*="message-body"]'],
  generic: ['[role="article"]', '[role="document"]', '#messagebody', '[class*="message-body"]'],
};

/**
 * Clé identifiant le message actuellement ouvert en lecture (null si on est sur une liste).
 * Sert à l'analyse automatique : on ne ré-analyse que quand la clé change.
 * @param {{document: Document, location: Location}} ctx
 * @returns {string|null}
 */
export function openMessageKey(ctx) {
  const doc = ctx?.document;
  if (!doc || typeof doc.querySelector !== 'function') return null;
  const provider = detectProvider(ctx.location);
  const sels = MESSAGE_VIEW_SELECTORS[provider] || MESSAGE_VIEW_SELECTORS.generic;
  let el = null;
  for (const s of sels) {
    try { el = doc.querySelector(s); } catch { el = null; }
    if (el) break;
  }
  if (!el) return null;
  const subject = (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 120);
  return `${provider}|${(ctx.location?.href || '').split('#')[0]}|${(ctx.location?.hash || '')}|${subject}`;
}
