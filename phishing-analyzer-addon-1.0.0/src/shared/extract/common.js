/**
 * Helpers communs aux extracteurs webmail : lecture DOM défensive, complétude, parsing
 * d'adresses, tailles affichées en français, décodage MIME.
 *
 * Principe : on essaie plusieurs sélecteurs (les DOM des webmails changent souvent), on
 * enregistre CE QUI A FONCTIONNÉ (champ `source`), et on ne fabrique jamais une valeur :
 * un champ introuvable reste 'insufficient' avec une note explicite.
 */

import { Completeness, field, fieldInsufficient } from '../types.js';
import { decodeMimeWord } from '../eml.js';

/** Premier élément correspondant à l'un des sélecteurs, dans root. */
export function query(root, selectors) {
  for (const sel of selectors) {
    try {
      const el = root.querySelector(sel);
      if (el) return { el, selector: sel };
    } catch { /* sélecteur invalide, on ignore */ }
  }
  return null;
}

/** Tous les éléments correspondant à l'un des sélecteurs. */
export function queryAll(root, selectors) {
  for (const sel of selectors) {
    try {
      const els = [...root.querySelectorAll(sel)];
      if (els.length) return { els, selector: sel };
    } catch { /* ignore */ }
  }
  return { els: [], selector: null };
}

export function textOf(el) {
  return el ? (el.textContent || '').replace(/\s+/g, ' ').trim() : null;
}

export function attrOf(el, name) {
  return el ? (el.getAttribute(name) || null) : null;
}

/**
 * Parse un en-tête d'adresse « Nom <a@b.tld> » ou « a@b.tld ».
 * @returns {{displayName: string|null, address: string|null}}
 */
export function parseAddressHeader(value) {
  if (!value) return { displayName: null, address: null };
  const decoded = decodeMimeWord(value);
  const m = /^(?:"([^"]*)"|([^<]*?))?\s*<([^>]+)>\s*$/.exec(decoded.trim());
  if (m) {
    const name = (m[1] || m[2] || '').trim();
    return { displayName: name || null, address: (m[3] || '').trim() || null };
  }
  const bare = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.exec(decoded);
  if (bare) return { displayName: null, address: bare[0] };
  return { displayName: decoded.trim() || null, address: null };
}

/** Convertit une taille affichée en français (« 1,2 Mo », « 340 Ko », « 2.5 MB ») en octets. */
export function parseSizeToBytes(text) {
  if (!text) return 0;
  const m = /([\d.,]+)\s*(ko|mo|go|kb|mb|gb|o|b)?/i.exec(text.replace(/\s/g, ' '));
  if (!m) return 0;
  const value = parseFloat(m[1].replace(',', '.'));
  if (Number.isNaN(value)) return 0;
  const unit = (m[2] || 'o').toLowerCase();
  const mult = { o: 1, b: 1, ko: 1024, kb: 1024, mo: 1024 ** 2, mb: 1024 ** 2, go: 1024 ** 3, gb: 1024 ** 3 }[unit] || 1;
  return Math.round(value * mult);
}

/** Extrait le texte visible d'un élément DOM (innerText si dispo, sinon textContent). */
export function visibleText(el) {
  if (!el) return null;
  const t = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
  return t || null;
}

/**
 * Complétude d'un champ texte : complete si non vide, partial si tronqué/limité, insufficient sinon.
 */
export function textCompleteness(value, source, note) {
  if (value && value.length > 0) return field(value, Completeness.COMPLETE, source, note);
  return fieldInsufficient(source, note || 'introuvable dans le DOM');
}

export { Completeness, field, fieldInsufficient };
