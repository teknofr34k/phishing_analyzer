/* Point d'entrée classique (content script) : charge le module ES main.js dans le monde isolé.
   Un seul retry : si la page était en cours de chargement quand le content script a démarré. */
(async () => {
  const url = chrome.runtime.getURL('src/content/main.js');
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      await import(url);
      return;
    } catch (err) {
      console.error(`[PhishingAnalyzer] échec du chargement du module (tentative ${attempt}) :`, err);
      if (attempt === 1) await new Promise((r) => setTimeout(r, 1500));
    }
  }
  console.error('[PhishingAnalyzer] impossible de charger main.js — rechargez la page du webmail (F5).');
})();
