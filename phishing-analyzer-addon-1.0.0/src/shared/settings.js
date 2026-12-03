/** Réglages par défaut de l'addon (chrome.storage.sync). */

import { DEFAULT_VERIFICATION_ADDRESS } from './submission.js';

export const DEFAULT_SETTINGS = {
  verificationAddress: DEFAULT_VERIFICATION_ADDRESS,
  serverEndpoint: '',           // ex. https://analyse.example.com/api/scan — vide = désactivé
  serverScanAttachments: false, // empreintes SHA-256 des pièces jointes envoyées au serveur (jamais les fichiers)
  rdapEnabled: true,            // âge du domaine via RDAP
  intel: [],                    // [{kind, value, verdict}] avis locaux de l'utilisateur
  autoAnalyze: true,            // analyse automatique à l'ouverture d'un email + bannière de verdict
  trustedSenders: [],           // ['paypal.com', 'boss@x.fr'] — emails ou domaines de confiance
  trustedPeople: [],            // ['Jean Dupont <jean@x.fr>'] — personnes de l'entourage (anti-BEC)
};
