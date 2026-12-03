/**
 * Hook monde MAIN (injecté dans la page par main.js) : exécute le fetch du .eml brut
 * DANS la page — là où la CSP de Gmail autorise 'self' — et répond par postMessage.
 *
 * Sécurité : seules les URL dont l'origin == celui de la page (le webmail courant)
 * sont acceptées ; la réponse est de toute façon re-validée (extractRawMessage).
 * Ce fichier tourne dans le monde MAIN : il ne touche à aucune variable de l'addon.
 */
(function () {
  if (window.__paPageHookInstalled) return;
  window.__paPageHookInstalled = true;
  window.addEventListener('message', async (ev) => {
    const d = ev.data;
    if (!d || d.type !== 'PA_FETCH' || typeof d.url !== 'string' || typeof d.id !== 'string') return;
    let origin;
    try {
      origin = new URL(d.url, location.href).origin;
    } catch {
      return;
    }
    if (origin !== location.origin) return; // jamais d'URL hors webmail courant
    let out;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 10000);
      const resp = await fetch(d.url, {
        credentials: 'include',
        signal: ctrl.signal,
        headers: { Accept: 'message/rfc822, text/plain, text/html, */*' },
      });
      const text = await resp.text();
      clearTimeout(timer);
      out = { type: 'PA_FETCH_RESULT', id: d.id, ok: resp.ok, status: resp.status, text };
    } catch (err) {
      out = { type: 'PA_FETCH_RESULT', id: d.id, ok: false, status: 0, error: String((err && err.message) || err).slice(0, 200) };
    }
    window.postMessage(out, '*');
  });
})();
