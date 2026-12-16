# Feuille de route

Une version n'est publiée que lorsque son critère de sortie est rempli.

| Version | Renforcement | Critère de sortie |
|---|---|---|
| **0.2** Fondations | Code découpé, tests automatiques, détection des programmes dans les archives | Tests GitHub réussis, essai complet sur un PC Windows Pro |
| **0.3** Facilité et intégrité | Extension, raccourci, DNS filtrant, signature, journal Windows | Tests réussis, essai sur un PC, réseau local vérifié inaccessible, script modifié refusé avec une GPO `AllSigned` |
| **0.4** Réseau | Filtrage placé hors de la sandbox (VLAN ou PC dédié) | Le réseau interne reste inaccessible même pour un administrateur de la sandbox |
| **0.5** Documents | Conversion des fichiers Office en PDF sain avec Dangerzone | Un document avec macros est lisible sans Office |
| **0.6** Entreprise | Déploiement par GPO ou Intune, extension distribuée automatiquement | Installation et retrait sans intervention sur plusieurs postes |
| **1.0** Stable | Audit externe | Aucune faille critique ou élevée ouverte |
