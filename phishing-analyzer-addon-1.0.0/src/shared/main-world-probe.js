/**
 * Sondes exécutées dans le MONDE MAIN de la page webmail via chrome.scripting.executeScript.
 *
 * CONTRAINTE CRITIQUE : comme main-world-fetch.js, ce fichier ne doit contenir AUCUN import
 * et les fonctions ne doivent référencer AUCUNE variable externe — chrome.scripting sérialise
 * le SOURCE de chaque fonction et l'injecte tel quel dans la page. Objectif : découvrir où le
 * Gmail actuel stocke `ik` (clé de session) et `th` (id de message) pour construire l'URL
 * view=om du .eml brut, même quand ces identifiants ne figurent plus dans le DOM.
 *
 * - mainWorldProbeGmail()  : collecte ponctuelle (DOM, scripts, performance, storage, data-*)
 * - mainWorldInstallHarvest() : filet passif qui enregistre les URL contenant ik=/th=/view=om
 *   émises par la page elle-même (fetch, XHR, window.open wrappés, appelés normalement ensuite)
 * - mainWorldReadHarvest() : lit les URL récoltées
 */

/* Cherche des identifiants ik/th dans un texte (HTML, JSON, URL, clé storage…). */
function paScanTextForIds(text, out) {
  if (!text || typeof text !== 'string') return;
  var t = text.length > 200000 ? text.slice(0, 200000) : text;
  var m;
  var ikRe = /(?:^|[?&])ik=([A-Za-z0-9_%\-]+)/g;
  while ((m = ikRe.exec(t)) !== null) {
    try { out.ik.push({ value: decodeURIComponent(m[1]), source: 'texte:?ik=' }); } catch (e) {}
  }
  var ikJson = /"ik"\s*:\s*"([A-Za-z0-9_-]+)"/g;
  while ((m = ikJson.exec(t)) !== null) out.ik.push({ value: m[1], source: 'texte:"ik" (JSON)' });
  var ikGen = /\bik\s*[:=]\s*"([A-Za-z0-9_-]{8,})"/g;
  while ((m = ikGen.exec(t)) !== null) out.ik.push({ value: m[1], source: 'texte:ik="…" (générique)' });
  var thRe = /(?:^|[?&])th=([A-Za-z0-9_-]{11,})/g;
  while ((m = thRe.exec(t)) !== null) out.th.push({ value: m[1], source: 'texte:?th=' });
  var thJson = /"th"\s*:\s*"([A-Za-z0-9_-]{11,})"/g;
  while ((m = thJson.exec(t)) !== null) out.th.push({ value: m[1], source: 'texte:"th" (JSON)' });
}

function paDedupe(list, cap) {
  var seen = {};
  var out = [];
  for (var i = 0; i < (list || []).length && out.length < cap; i++) {
    var e = list[i];
    if (!e || !e.value || seen[e.value]) continue;
    seen[e.value] = 1;
    out.push(e);
  }
  return out;
}

/** Sonde ponctuelle de la page : d'où viennent ik et th actuellement ? */
export function mainWorldProbeGmail() {
  var out = { ik: [], th: [], notes: [] };
  try {
    var inp = document.querySelector('input[name="ik"]');
    if (inp && inp.value) out.ik.push({ value: inp.value, source: 'input[name=ik]' });
  } catch (e) { out.notes.push('input ik: ' + e); }
  try {
    var html = document.documentElement ? document.documentElement.innerHTML : '';
    paScanTextForIds(html, out);
  } catch (e) { out.notes.push('innerHTML: ' + e); }
  try {
    if (typeof performance !== 'undefined' && performance.getEntriesByType) {
      var types = ['navigation', 'resource', 'fetch', 'xhr'];
      for (var i = 0; i < types.length; i++) {
        var entries = performance.getEntriesByType(types[i]) || [];
        for (var j = 0; j < entries.length && j < 2000; j++) {
          paScanTextForIds(entries[j] && entries[j].name, out);
        }
      }
      out.notes.push('performance: ' + (performance.getEntriesByType('resource') || []).length + ' resources');
    }
  } catch (e) { out.notes.push('performance: ' + e); }
  try {
    var els = document.querySelectorAll('a[href], area[href], form[action], script[src], iframe[src], link[href], img[src]');
    for (var k = 0; k < els.length && k < 5000; k++) {
      var el = els[k];
      paScanTextForIds(el.getAttribute('href') || '', out);
      paScanTextForIds(el.getAttribute('action') || '', out);
      paScanTextForIds(el.getAttribute('src') || '', out);
    }
  } catch (e) { out.notes.push('attrs: ' + e); }
  try {
    var storages = [];
    try { storages.push(localStorage); } catch (e) {}
    try { storages.push(sessionStorage); } catch (e) {}
    for (var s = 0; s < storages.length; s++) {
      var st = storages[s];
      var n = Math.min(st.length || 0, 500);
      for (var q = 0; q < n; q++) {
        var key = st.key(q);
        paScanTextForIds(String(key), out);
        paScanTextForIds(String(st.getItem(key)).slice(0, 4000), out);
      }
    }
  } catch (e) { out.notes.push('storage: ' + e); }
  try {
    var main = document.querySelector('div[role="main"], div[role="dialog"]');
    if (main) {
      paScanTextForIds(main.innerHTML, out);
      var idEls = main.querySelectorAll('[data-legacy-message-id],[data-message-id],[data-legacy-thread-id],[data-thread-id]');
      for (var w = 0; w < idEls.length; w++) {
        var e2 = idEls[w];
        var v;
        v = e2.getAttribute('data-legacy-message-id'); if (v) out.th.push({ value: v, source: 'dom:data-legacy-message-id' });
        v = e2.getAttribute('data-message-id'); if (v) out.th.push({ value: v, source: 'dom:data-message-id' });
        v = e2.getAttribute('data-legacy-thread-id'); if (v) out.th.push({ value: v, source: 'dom:data-legacy-thread-id' });
        v = e2.getAttribute('data-thread-id'); if (v) out.th.push({ value: v, source: 'dom:data-thread-id' });
      }
    }
  } catch (e) { out.notes.push('main: ' + e); }
  out.ik = paDedupe(out.ik, 8);
  out.th = paDedupe(out.th, 12);
  return out;
}

/** Installe le filet passif : enregistre les URL ik=/th=/view=om émises par la page. */
export function mainWorldInstallHarvest() {
  if (window.__paHarvestInstalled) {
    return { installed: false, reason: 'déjà installé', count: (window.__paHarvested || []).length };
  }
  window.__paHarvestInstalled = true;
  window.__paHarvested = [];
  function record(url) {
    try {
      var u = String(url || '');
      if (/[?&](ik|th)=|view=om/.test(u) && window.__paHarvested.length < 300) {
        window.__paHarvested.push(u.slice(0, 500));
      }
    } catch (e) {}
  }
  try {
    var of = window.fetch;
    if (typeof of === 'function') {
      window.fetch = function (input) {
        record(typeof input === 'string' ? input : (input && input.url));
        return of.apply(this, arguments);
      };
    }
  } catch (e) {}
  try {
    var oo = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      record(url);
      return oo.apply(this, arguments);
    };
  } catch (e) {}
  try {
    var ow = window.open;
    if (typeof ow === 'function') {
      window.open = function (url) {
        record(url);
        return ow.apply(this, arguments);
      };
    }
  } catch (e) {}
  return { installed: true, count: window.__paHarvested.length };
}

/** Lit les URL récoltées par le filet. */
export function mainWorldReadHarvest() {
  return { urls: (window.__paHarvested || []).slice(0, 300) };
}
