/**
 * Point d'entrée de l'extraction : détecte le webmail, délègue à l'extracteur dédié,
 * puis enrichit le modèle avec le .eml brut quand il a pu être obtenu.
 */

import { detectProvider, openMessageKey } from './provider.js';
import { extractGmail } from './gmail.js';
import { extractOutlook } from './outlook.js';
import { extractYahoo } from './yahoo.js';
import { extractRoundcube } from './roundcube.js';

/**
 * @param {object} ctx  { document, location, fetchImpl? }
 * @returns {Promise<import('../types.js').EmailData>}
 */
export async function extractEmailData(ctx) {
  const provider = detectProvider(ctx.location);
  switch (provider) {
    case 'gmail': return extractGmail(ctx);
    case 'outlook': return extractOutlook(ctx);
    case 'yahoo': return extractYahoo(ctx);
    case 'roundcube': return extractRoundcube(ctx);
    default: return extractRoundcube({ ...ctx, location: ctx.location }); // repli générique
  }
}

export { detectProvider, openMessageKey };
