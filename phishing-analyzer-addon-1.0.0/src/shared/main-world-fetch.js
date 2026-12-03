/**
 * Fonction exécutée dans le MONDE MAIN de la page webmail via chrome.scripting.executeScript.
 *
 * CONTRAINTE CRITIQUE : ce fichier ne doit contenir AUCUN import et la fonction ne doit
 * référencer AUCUNE variable externe — chrome.scripting sérialise le SOURCE de la fonction
 * et l'injecte telle quelle dans la page. C'est justement le but : dans le monde MAIN,
 * le fetch same-origin vers le webmail n'est PAS soumis à la CSP de la page (contrairement
 * aux fetch des content scripts, bloqués par la CSP depuis Chrome ~73), ce qui permet de
 * récupérer le vrai .eml brut (view=om) depuis la vue normale de Gmail.
 *
 * Sécurité : on n'accepte que les URL dont l'origin == origin de la page courante ;
 * la réponse est de toute façon re-validée côté content script (extractRawMessage).
 *
 * @param {string} url URL same-origin à récupérer (jamais ouverte dans un onglet)
 * @param {number} [timeoutMs]
 * @returns {Promise<{ok: boolean, status: number, text: string, error?: string, url: string}>}
 */
export async function mainWorldFetchOne(url, timeoutMs = 10000) {
  var out = { ok: false, status: 0, text: '', url: String(url || '') };
  try {
    var parsed = new URL(out.url, location.href);
    if (parsed.origin !== location.origin) {
      out.error = 'origin étranger refusé';
      return out;
    }
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, timeoutMs) : null;
    var resp = await fetch(parsed.toString(), {
      credentials: 'include',
      signal: ctrl ? ctrl.signal : undefined,
      headers: { Accept: 'message/rfc822, text/plain, text/html, */*' },
    });
    var text = await resp.text();
    if (timer) clearTimeout(timer);
    out.ok = resp.ok;
    out.status = resp.status;
    out.text = text;
    return out;
  } catch (err) {
    out.error = String((err && err.message) || err).slice(0, 200);
    return out;
  }
}

/**
 * Repli « navigation » : charge l'URL dans une IFRAME CACHÉE same-origin du monde MAIN.
 * Un chargement de document (comme le clic manuel sur « Afficher l'original ») n'est pas
 * soumis aux mêmes restrictions qu'un fetch/XHR quand le service worker de Gmail ou la CSP
 * bloque les requêtes programmatiques. L'iframe étant same-origin, son contenu (<pre> du
 * view=om) est lisible directement. L'iframe est retirée aussitôt après lecture.
 *
 * Mêmes contraintes de sérialisation : aucun import, aucune variable externe.
 *
 * @param {string} url URL same-origin (view=om)
 * @param {number} [timeoutMs]
 * @returns {Promise<{ok: boolean, status: number, text: string, error?: string, via: 'iframe'}>}
 */
export async function mainWorldFetchViaIframe(url, timeoutMs = 10000) {
  var out = { ok: false, status: 0, text: '', url: String(url || ''), via: 'iframe' };
  try {
    var parsed = new URL(out.url, location.href);
    if (parsed.origin !== location.origin) {
      out.error = 'origin étranger refusé';
      return out;
    }
    return await new Promise(function (resolve) {
      var done = false;
      var iframe = document.createElement('iframe');
      iframe.style.display = 'none';
      iframe.setAttribute('aria-hidden', 'true');
      // PAS de sandbox : il rendrait l'origin opaque et contentDocument illisible.
      // On ne fait que LIRE le texte du <pre> same-origin ; aucun script de l'iframe n'est exécuté par nous.
      var timer = setTimeout(function () { finish(null, 'timeout iframe'); }, timeoutMs);
      function finish(text, err) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try { iframe.remove(); } catch (e) {}
        if (text != null) { out.ok = true; out.text = text; }
        else { out.error = String((err && err.message) || err).slice(0, 200); }
        resolve(out);
      }
      iframe.onload = function () {
        try {
          var doc = iframe.contentDocument;
          if (!doc) { finish(null, 'contentDocument inaccessible'); return; }
          var pre = doc.querySelector ? doc.querySelector('pre') : null;
          var text = pre ? String(pre.textContent || '') : (doc.body ? String(doc.body.textContent || doc.body.innerText || '') : '');
          // validation minimale : en-têtes RFC822 + ligne vide (comme extractRawMessage)
          var head = text.slice(0, 4000);
          if (/^(Received|Return-Path|Delivered-To|Authentication-Results|DKIM-Signature|From|Reply-To|To|Cc|Subject|Date|Message-ID|MIME-Version|Content-Type|X-[A-Za-z0-9-]+):/mi.test(head) && /\r?\n\r?\n/.test(text)) {
            finish(text, null);
          } else {
            finish(null, 'réponse non EML (page HTML ?)');
          }
        } catch (e) {
          finish(null, (e && e.message) || e);
        }
      };
      iframe.onerror = function () { finish(null, 'iframe onerror'); };
      iframe.src = parsed.toString();
      (document.body || document.documentElement).appendChild(iframe);
    });
  } catch (err) {
    out.error = String((err && err.message) || err).slice(0, 200);
    return out;
  }
}
