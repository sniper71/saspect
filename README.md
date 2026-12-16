# Saspect

**Un doute ? Passez par le sas.**

Ouvre une pièce jointe ou un lien douteux dans Windows Sandbox plutôt que sur le PC.

> **État : 0.4.1-dev, non validé.** Ne pas déployer avant la réussite des tests automatiques et d'un essai sur un vrai PC.

Nécessite Windows Pro, Entreprise ou Éducation. Installation et utilisation : [LISEZMOI.txt](LISEZMOI.txt).

| Emplacement | Rôle |
|---|---|
| `src/Saspect.ps1` | Interface et lancement de la sandbox |
| `src/Analyse.psm1` | Analyse des fichiers et des liens, configuration de la sandbox |
| `src/Invite-Lien.ps1` | Script exécuté dans la sandbox pour les liens |
| `src/Hote-Navigateur.ps1` | Reçoit les liens de l'extension |
| `extension/` | Extension Chrome et Edge |
| `gpo/` | Modèle de stratégie de groupe |
| `outils/Signer.ps1` | Crée une copie signée |
| `tests/` | Tests automatiques |
| `SECURITY.md` | Ce que l'outil protège, et ce qu'il ne protège pas |
| `ROADMAP.md` | Renforcements prévus par version |

## Règles du projet

1. Une branche par modification, puis une pull request.
2. Aucune fusion dans `main` si les tests échouent.
3. Toute faille corrigée est accompagnée d'un test qui l'aurait détectée.
4. En cas d'erreur, l'outil n'ouvre rien sur le PC.
5. Jamais de mot de passe, de certificat ni de vrai virus dans le dépôt.

Tests en local : `Invoke-Pester -Path tests` (Pester 5).
