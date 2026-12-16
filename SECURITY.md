# Sécurité

## Signaler une faille

Ne créez pas de ticket public. Utilisez **Security > Report a vulnerability** sur GitHub (à activer dans les réglages du dépôt).

## Menaces prises en compte

| Menace | Protection | Limite restante |
|---|---|---|
| Pièce jointe piégée | Sandbox sans réseau, copie en lecture seule | Faille d'évasion de la sandbox |
| Nom ou lien conçu pour injecter une commande | Nom neutre, lien validé et réencodé | À confirmer par relecture externe |
| Lien vers le réseau interne | Adresses privées refusées, pare-feu dans la sandbox | Un nom public peut pointer vers une adresse privée ; un virus administrateur dans la sandbox peut retirer le pare-feu |
| Site malveillant connu | DNS Quad9, ou celui de l'entreprise, dans la sandbox | Site récent ou inconnu ; adresse IP directe ; en mode Entreprise, filtrage selon ce DNS et port DNS ouvert vers le réseau local |
| Site ou extension qui appelle Saspect | Un seul identifiant autorisé, lien revalidé, confirmation obligatoire | Un programme déjà présent sur le PC peut aussi lancer Saspect |
| Modification de l'outil installé | Program Files, signature vérifiée avec `-ExigerSignature` | Un administrateur compromis ; une GPO autre que `AllSigned` empêche la vérification à chaque lancement |
| Phishing | Vrai nom du site affiché, détection des noms imités | Un mot de passe saisi reste volé |

## Données

- Le journal contient la date, le nom des fichiers et des sites, et l'empreinte des fichiers. Jamais le lien complet. Les utilisateurs doivent être informés de ce journal.
- En mode Quad9, ce service reçoit les noms des sites visités dans la sandbox.

## Hors périmètre

L'outil ne remplace ni l'antivirus, ni les sauvegardes, ni la double authentification. L'absence d'alerte ne prouve pas qu'un élément est sans danger.
