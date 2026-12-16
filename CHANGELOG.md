# Journal des versions

## 0.4.0-dev (non publiée)
- Ajout : alerte si un site imite un service connu ou un nom de l'entreprise.
- Ajout : bouton « Signaler à l'informatique », qui prépare un mail.
- Ajout : réglages par GPO (noms protégés, sites interdits, types refusés, adresse de signalement).

## 0.3.0-dev (non publiée)
- Ajout : extension Chrome et Edge, sans accès au contenu des pages.
- Ajout : raccourci Ctrl+Alt+S, avec le lien copié déjà rempli.
- Ajout : fenêtre de décision avec bandeau de couleur ; « Annuler » est choisi par défaut.
- Ajout : DNS filtrant Quad9 dans la sandbox, et blocage du DNS local.
- Ajout : outil de signature et option `-ExigerSignature` à l'installation.
- Ajout : journal Windows, qui peut être centralisé.
- Ajout : étapes visibles et chronométrées dans la sandbox, et message clair si le lien ne s'ouvre pas.
- Sécurité : les caractères cachés d'un nom de fichier sont rendus visibles.
- Changement : 3 minutes d'attente au démarrage de la sandbox au lieu de 90 secondes.

## 0.2.0-dev (non publiée)
- Changement : le projet s'appelle désormais Saspect (anciennement SasSecurise). L'installation retire l'ancienne version.
- Ajout : alerte si une archive contient un fichier capable d'exécuter du code.
- Ajout : tests automatiques et analyse du code sous Windows PowerShell 5.1.
- Changement : analyse et script de la sandbox séparés du programme principal.

## 0.1.0 (2026-12-16)
- Premier prototype, jamais exécuté.
