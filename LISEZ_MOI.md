# Veille crypto — version cloud (cadeau de Noël)

Agent de veille en LECTURE SEULE : il ne touche à aucun compte et ne passe aucun ordre.
Ce n'est pas un conseil en investissement : il signale, chacun décide.

Ce projet tourne tout seul sur GitHub toutes les 15 minutes (quelques minutes de retard possibles),
même si aucun PC n'est allumé. Les alertes arrivent sur le téléphone via l'appli « ntfy ».

## Ce qu'il fait
- Repère les tout nouveaux tokens (DexScreener, GeckoTerminal) sur Solana, Ethereum, Base, BSC, Arbitrum
- Contrôle anti-arnaque (GoPlus) + note sur 10 (liquidité, volume, achats/ventes, site/réseaux, détenteurs…)
- Suit chaque token à 24 h et 72 h pour mesurer si les notes visent juste
- Portefeuille FICTIF : 100 € de départ, 10 € misés sur chaque token noté 8/10 ou plus, revendus à 72 h
- Surveille « mes cryptos » (liste dans config.json) : alerte sur les gros mouvements
- Actus crypto filtrées (listings, piratages, régulation) traduites en français
- Résumé chaque matin après 8 h, bilan chaque dimanche

## Réglages
Tout est dans `config.json` (modifiable directement sur GitHub : ouvrir le fichier, icône crayon, « Commit changes »).
Le nom du canal ntfy est un SECRET du projet (Settings > Secrets and variables > Actions > NTFY_TOPIC) :
il n'apparaît nulle part dans les fichiers.

## Fichiers mis à jour automatiquement
journal_signaux.csv, journal_suivi.csv, journal_portefeuille.csv, portefeuille_fictif.json…
