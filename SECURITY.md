# Sécurité

## Signaler une faille

Ne créez pas de ticket public. Utilisez **Security > Report a vulnerability** sur GitHub (à activer dans les réglages du dépôt).

## Menaces prises en compte

| Menace | Protection | Limite restante |
|---|---|---|
| Pièce jointe piégée | Sandbox sans réseau, copie en lecture seule | Faille d'évasion de la sandbox |
| Nom ou lien conçu pour injecter une commande | Nom neutre, lien validé et réencodé | À confirmer par relecture externe |
| Lien vers le réseau interne | Adresses privées refusées, pare-feu dans la sandbox | Un nom public peut pointer vers une adresse privée ; un virus administrateur dans la sandbox peut retirer le pare-feu |
| Modification de l'outil installé | Installation dans Program Files | Un administrateur compromis ; scripts non signés |
| Phishing | Vrai nom du site affiché, avertissement | Un mot de passe saisi reste volé |

## Hors périmètre

L'outil ne remplace ni l'antivirus, ni les sauvegardes, ni la double authentification. L'absence d'alerte ne prouve pas qu'un élément est sans danger.
