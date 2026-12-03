/**
 * Utilitaires EML / MIME minimaux, sans dépendance.
 *
 * RÈGLE D'OR : on ne RECONSTRUIT JAMAIS un .eml à partir du texte visible dans le navigateur
 * en le présentant comme l'email original. Ce module sert à :
 *   1. LIRE le vrai .eml brut (quand le webmail permet de l'obtenir) : en-têtes, auth,
 *      pièces jointes (métadonnées + SHA-256) ;
 *   2. PRODUIRE le message de SOUMISSION (brouillon + vrai .eml en pièce jointe message/rfc822),
 *      clairement identifié comme tel par ses en-têtes X-Phishing-Analyzer-*.
 */

/* ---------- base64 / hash, compatibles navigateur et Node ---------- */

export function toBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== 'undefined') return Buffer.from(arr).toString('base64');
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < arr.length; i += chunk) {
    bin += String.fromCharCode.apply(null, arr.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function fromBase64(b64) {
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

export function bytesToUtf8(bytes) {
  return new TextDecoder('utf-8').decode(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
}

export function utf8ToBytes(str) {
  return new TextEncoder().encode(str);
}

export async function sha256Hex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', arr);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/* ---------- lecture d'un .eml brut ---------- */

/**
 * Découpe un texte brut d'email en en-têtes [(nom, valeur)] (lignes dépliées).
 * @param {string} raw
 * @returns {Array<[string, string]>}
 */
export function parseEmlHeaders(raw) {
  const headers = [];
  const head = (raw || '').split(/\r?\n\r?\n/)[0] || '';
  let current = null;
  for (const line of head.split(/\r?\n/)) {
    if (/^\s/.test(line) && current) {
      headers[headers.length - 1][1] += ' ' + line.trim(); // ligne repliée
    } else {
      const idx = line.indexOf(':');
      if (idx > 0) {
        current = [line.slice(0, idx).trim(), line.slice(idx + 1).trim()];
        headers.push(current);
      }
    }
  }
  return headers;
}

export function headerValue(headers, name) {
  const lname = name.toLowerCase();
  const hit = headers.find(([k]) => (k || '').toLowerCase() === lname);
  return hit ? hit[1] : null;
}

/** Décode les mots MIME encodés (=?UTF-8?B?...?= / =?UTF-8?Q?...?=). */
export function decodeMimeWord(value) {
  if (!value) return value;
  return value.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (m, charset, enc, data) => {
    try {
      if (enc.toUpperCase() === 'B') return bytesToUtf8(fromBase64(data));
      // Q-encoding : décoder octet par octet (les =XX sont des octets, pas des caractères)
      const s = data.replace(/_/g, ' ');
      const bytes = [];
      for (let i = 0; i < s.length; i++) {
        if (s[i] === '=' && /[0-9A-Fa-f]{2}/.test(s.slice(i + 1, i + 3))) {
          bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
          i += 2;
        } else {
          bytes.push(s.charCodeAt(i) & 0xff);
        }
      }
      return new TextDecoder(charset || 'utf-8', { fatal: false }).decode(new Uint8Array(bytes));
    } catch {
      return m;
    }
  });
}

/**
 * Extrait les métadonnées des pièces jointes d'un .eml brut (MIME multipart) :
 * nom, type, taille, SHA-256. Le contenu est décodé en mémoire, JAMAIS exécuté.
 * @param {string} raw  texte brut du .eml
 * @returns {Promise<Array<{filename: string|null, contentType: string|null, sizeBytes: number, sha256: string}>>}
 */
export async function parseEmlAttachments(raw) {
  const headers = parseEmlHeaders(raw);
  const contentType = headerValue(headers, 'Content-Type') || '';
  const boundaryMatch = /boundary="?([^";]+)"?/i.exec(contentType);
  if (!boundaryMatch) return [];
  const boundary = boundaryMatch[1];
  const body = raw.split(/\r?\n\r?\n/).slice(1).join('\n\n');
  const parts = body.split(new RegExp(`--${escapeRe(boundary)}`)).slice(1);
  const out = [];
  for (const part of parts) {
    if (part.startsWith('--')) break;
    const [head, ...rest] = part.split(/\r?\n\r?\n/);
    const partHeaders = parseEmlHeaders(head + '\n\n');
    const ct = headerValue(partHeaders, 'Content-Type') || 'application/octet-stream';
    const disp = headerValue(partHeaders, 'Content-Disposition') || '';
    const filenameRaw = /filename\*?="?([^";]+)"?/i.exec(disp)?.[1] || null;
    const filename = filenameRaw ? decodeMimeWord(filenameRaw) : null;
    const isAttachment = /attachment/i.test(disp) || !!filename;
    const isInlineImage = /^image\//i.test(ct) && !isAttachment;
    if (!isAttachment && !isInlineImage) continue;
    if (/^(text\/plain|text\/html)\b/i.test(ct) && !isAttachment) continue;
    const enc = (headerValue(partHeaders, 'Content-Transfer-Encoding') || '').toLowerCase();
    const data = rest.join('\n\n');
    let bytes;
    if (enc === 'base64') {
      bytes = fromBase64(data.replace(/\s+/g, ''));
    } else if (enc === 'quoted-printable') {
      bytes = qpToBytes(data); // octet par octet : SHA-256 correct même en UTF-8
    } else {
      bytes = utf8ToBytes(data.replace(/\r?\n$/, ''));
    }
    out.push({
      filename: filename || (isInlineImage ? '(image en ligne)' : null),
      contentType: ct.split(';')[0].trim(),
      sizeBytes: bytes.length,
      sha256: await sha256Hex(bytes),
      inline: isInlineImage,
    });
  }
  return out;
}

/** Décode le quoted-printable en OCTETS (les =XX sont des octets, pas des caractères). */
function qpToBytes(s) {
  const cleaned = s.replace(/=\r?\n/g, '');
  const bytes = [];
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned[i] === '=' && /[0-9A-Fa-f]{2}/.test(cleaned.slice(i + 1, i + 3))) {
      bytes.push(parseInt(cleaned.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(cleaned.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function decodeQuotedPrintable(s) {
  return s.replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/=\r?\n/g, '');
}

/** Décode une partie MIME (texte) selon son Content-Transfer-Encoding + charset. */
function decodeTextPart(data, enc, contentType) {
  const charset = /charset="?([^";]+)"?/i.exec(contentType || '')?.[1] || 'utf-8';
  try {
    if (enc === 'base64') return bytesToUtf8(fromBase64(data.replace(/\s+/g, '')));
    if (enc === 'quoted-printable') return new TextDecoder(charset, { fatal: false }).decode(qpToBytes(data));
    return data.replace(/\r?\n$/, '');
  } catch {
    return data;
  }
}

/**
 * Extrait les corps texte et HTML d'un .eml brut (premières parties text/plain et
 * text/html non-attachment). Permet d'analyser le HTML TEL QU'ENVOYÉ, comme à
 * l'ouverture de « l'original », plutôt que le DOM re-rendu du webmail.
 * @param {string} raw
 * @returns {{text: string|null, html: string|null}}
 */
export function parseEmlBodies(raw) {
  const headers = parseEmlHeaders(raw);
  const contentType = headerValue(headers, 'Content-Type') || '';
  const boundary = /boundary="?([^";]+)"?/i.exec(contentType)?.[1];
  const enc = (headerValue(headers, 'Content-Transfer-Encoding') || '').toLowerCase();
  if (!boundary) {
    const body = (raw || '').split(/\r?\n\r?\n/).slice(1).join('\n\n');
    const decoded = decodeTextPart(body, enc, contentType);
    if (/text\/html/i.test(contentType)) return { text: null, html: decoded };
    return { text: decoded, html: null };
  }
  const parts = (raw || '').split(/\r?\n\r?\n/).slice(1).join('\n\n')
    .split(new RegExp(`--${escapeRe(boundary)}`)).slice(1);
  let text = null;
  let html = null;
  for (const part of parts) {
    if (part.startsWith('--')) break;
    const [head, ...rest] = part.split(/\r?\n\r?\n/);
    const partHeaders = parseEmlHeaders(head + '\n\n');
    const ct = headerValue(partHeaders, 'Content-Type') || '';
    const disp = (headerValue(partHeaders, 'Content-Disposition') || '').toLowerCase();
    if (disp.includes('attachment')) continue;
    const penc = (headerValue(partHeaders, 'Content-Transfer-Encoding') || '').toLowerCase();
    const decoded = decodeTextPart(rest.join('\n\n'), penc, ct);
    if (/text\/html/i.test(ct) && html == null) html = decoded;
    else if (/text\/plain/i.test(ct) && text == null) text = decoded;
  }
  return { text, html };
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/* ---------- écriture du message de SOUMISSION ---------- */

/** Encode un en-tête non-ASCII en mot MIME (=?UTF-8?B?...?=). */
export function encodeHeaderValue(value) {
  if (!value) return '';
  if (/^[\x20-\x7E]*$/.test(value)) return value;
  return `=?UTF-8?B?${toBase64(utf8ToBytes(value))}?=`;
}

function randomBoundary() {
  return '----=_PhishingAnalyzer_' + toBase64(globalThis.crypto.getRandomValues(new Uint8Array(12))).replace(/[+/=]/g, (c) => ({ '+': '-', '/': '_', '=': '' }[c]));
}

function formatHeaderDate(d = new Date()) {
  return d.toUTCString().replace('GMT', '+0000');
}

/**
 * Construit le .eml de SOUMISSION : un vrai message MIME multipart/mixed contenant
 *   1. le corps du brouillon (texte) ;
 *   2. le FICHIER .eml ORIGINAL en pièce jointe message/rfc822 (bytes intègres, base64).
 *
 * Ce wrapper n'est JAMAIS présenté comme l'email original : ses en-têtes X-Phishing-Analyzer-*
 * disent explicitement qu'il s'agit d'une soumission pour vérification humaine, avec le
 * .eml original joint tel quel (en-têtes, HTML, texte, pièces jointes, MIME préservés).
 *
 * @param {object} args
 * @param {string} args.to
 * @param {string} args.subject
 * @param {string} args.body
 * @param {Uint8Array} args.originalEmlBytes  bytes INTÈGRES du vrai .eml
 * @param {string} args.originalFileName
 * @param {object} [args.meta]  {score, level, provider, generatedAt, analysisId}
 * @returns {Uint8Array}
 */
export function buildSubmissionEml({ to, subject, body, originalEmlBytes, originalFileName, meta = {} }) {
  const boundary = randomBoundary();
  const lines = [];
  lines.push('From: '); // l'utilisateur complètera son adresse à l'envoi
  lines.push(`To: ${to}`);
  lines.push(`Subject: ${encodeHeaderValue(subject)}`);
  lines.push(`Date: ${formatHeaderDate()}`);
  lines.push(`Message-ID: <submission-${Date.now()}-${Math.random().toString(36).slice(2)}@phishing-analyzer.local>`);
  lines.push('MIME-Version: 1.0');
  lines.push('X-Phishing-Analyzer-Submission: true');
  lines.push('X-Phishing-Analyzer-Original-Preserved: true'); // le .eml original est joint tel quel
  if (meta.level) lines.push(`X-Phishing-Analyzer-Risk-Level: ${meta.level}`);
  if (meta.score != null) lines.push(`X-Phishing-Analyzer-Risk-Score: ${meta.score}`);
  if (meta.provider) lines.push(`X-Phishing-Analyzer-Provider: ${meta.provider}`);
  lines.push(`Content-Type: multipart/mixed; boundary="${boundary}"`);
  lines.push('');
  lines.push(`--${boundary}`);
  lines.push('Content-Type: text/plain; charset="utf-8"');
  lines.push('Content-Transfer-Encoding: base64');
  lines.push('');
  lines.push(toBase64(utf8ToBytes(body)));
  lines.push('');
  lines.push(`--${boundary}`);
  lines.push('Content-Type: message/rfc822; name="' + encodeHeaderValue(originalFileName || 'email-original.eml') + '"');
  lines.push(`Content-Disposition: attachment; filename="${encodeHeaderValue(originalFileName || 'email-original.eml')}"`);
  lines.push('Content-Transfer-Encoding: base64');
  lines.push('X-Phishing-Analyzer-Note: fichier .eml original, non modifié, tel que téléchargé depuis le webmail');
  lines.push('');
  lines.push(toBase64(originalEmlBytes));
  lines.push('');
  lines.push(`--${boundary}--`);
  lines.push('');
  return utf8ToBytes(lines.join('\r\n'));
}

/**
 * Construit un .eml de RAPPORT D'EXTRACTION — utilisé UNIQUEMENT quand le vrai .eml n'a PAS
 * pu être obtenu. Il est explicitement marqué comme tel et ne se fait JAMAIS passer pour
 * l'email original : la pièce jointe est un JSON des données extraites, nommée
 * « extraction-partielle.json ».
 */
export function buildExtractionReportEml({ to, subject, body, extractionJson, meta = {} }) {
  const boundary = randomBoundary();
  const lines = [];
  lines.push('From: ');
  lines.push(`To: ${to}`);
  lines.push(`Subject: ${encodeHeaderValue(subject)}`);
  lines.push(`Date: ${formatHeaderDate()}`);
  lines.push(`Message-ID: <extraction-${Date.now()}-${Math.random().toString(36).slice(2)}@phishing-analyzer.local>`);
  lines.push('MIME-Version: 1.0');
  lines.push('X-Phishing-Analyzer-Submission: true');
  lines.push('X-Phishing-Analyzer-Original-Preserved: false'); // PAS d'original disponible
  lines.push('X-Phishing-Analyzer-Warning: NE CONTIENT PAS l\'email original — reconstruction partielle des données extraites du navigateur, à compléter manuellement');
  if (meta.level) lines.push(`X-Phishing-Analyzer-Risk-Level: ${meta.level}`);
  lines.push(`Content-Type: multipart/mixed; boundary="${boundary}"`);
  lines.push('');
  lines.push(`--${boundary}`);
  lines.push('Content-Type: text/plain; charset="utf-8"');
  lines.push('Content-Transfer-Encoding: base64');
  lines.push('');
  lines.push(toBase64(utf8ToBytes(body)));
  lines.push('');
  lines.push(`--${boundary}`);
  lines.push('Content-Type: application/json; name="extraction-partielle.json"');
  lines.push('Content-Disposition: attachment; filename="extraction-partielle.json"');
  lines.push('Content-Transfer-Encoding: base64');
  lines.push('');
  lines.push(toBase64(utf8ToBytes(extractionJson)));
  lines.push('');
  lines.push(`--${boundary}--`);
  lines.push('');
  return utf8ToBytes(lines.join('\r\n'));
}
