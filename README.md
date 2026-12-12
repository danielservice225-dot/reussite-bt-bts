# Réussite BT-BTS — reconstruction indépendante depuis Webflow

Six pages reconstruites à partir des arbres d'éléments Webflow : Accueil, Matières, Quiz, Progression, Espace enseignant et Style guide. Les composants Navigation et Footer ont été réutilisés dans les pages où ils apparaissent. Les styles lisibles de Webflow ont été exportés vers `assets/css/site.css`.

## Limites vérifiées
- La liste des assets Webflow a retourné zéro fichier : les éléments Image sont rendus en placeholders descriptifs plutôt que de pointer vers des fichiers manquants.
- Les styles qui dépendent de variables Webflow ne sont pas tous résolus dans la réponse API.
- Les interactions Webflow complexes, CMS, authentification, formulaires et données dynamiques demandent une réimplémentation spécifique.
- Certains liens source sont configurés sur `#` et restent à raccorder.

Le site Webflow d'origine n'a pas été modifié. ID source : `6b1d7714f2d385517c7ca073`.

Pour activer GitHub Pages : Settings → Pages → Deploy from a branch → main → / (root).
