# Audit de fidélité — Réussite BT-BTS

Date de l'audit : 12 décembre 2026

## Source de référence
- Projet Webflow : Réussite BT-BTS
- Site ID : 6b1d7714f2d385517c7ca073
- Le projet Webflow a été consulté en lecture seule. Aucune page, aucun style, composant, asset ou paramètre Webflow n'a été modifié.

## Inventaire des pages Webflow
| Page | ID | Éléments |
|---|---|---:|
| Home | 6b1d7716f2d385517c7ca076 | 469 |
| Matières | 6b1d7722f2d385517c7ca21c | 87 |
| Quiz | 6b1d7722f2d385517c7ca21d | 281 |
| Progression | 6b1d7722f2d385517c7ca21e | 89 |
| Espace enseignant | 6b1d7722f2d385517c7ca21f | 193 |
| Style guide | 6b1d7718f2d385517c7ca09e | 3 160 |

## Design system et interactions
- 1 296 définitions de styles récupérées via l'API.
- 296 variables récupérées dans les collections Base, Colors, Typography, Sizes, Interactions et Slider.
- Composants partagés : Navigation (249 éléments) et Footer (84 éléments).
- 3 interactions récupérées : déplacement de flèche au survol, effet de survol des cartes, révélation/scale des images au scroll.
- Le code personnalisé global Webflow (head/footer) est vide.

## Défauts identifiés dans la copie GitHub
1. La feuille CSS contenait 27 déclarations `@def_variable` et 107 références `@var_variable`, non converties en propriétés CSS standard.
2. Les variables du design system n'étaient pas définies correctement, ce qui cassait des tailles, espacements, couleurs et dimensions d'icônes.
3. La navigation mobile n'avait pas de comportement fonctionnel complet.
4. Les pages HTML ne contenaient aucun élément `<img>` ; les images avaient été remplacées par des blocs de remplacement.
5. L'API Webflow retourne actuellement zéro asset dans la bibliothèque du site. Les images de la source ne peuvent donc pas être récupérées à partir de cette bibliothèque.

## Corrections appliquées à GitHub
- Régénération de la feuille CSS à partir des 1 296 styles Webflow.
- Conversion des références de variables en propriétés CSS personnalisées.
- Suppression des marqueurs invalides `@def_variable` et `@var_variable`.
- Ajout des comportements responsive de la navigation mobile.
- Réimplémentation JavaScript des trois familles d'interactions Webflow.
- Conservation des six routes et des contenus existants.

## Vérifications effectuées
- CSS final : 0 marqueur `@def_variable`, 0 marqueur `@var_variable`, accolades équilibrées.
- Les six fichiers HTML et leurs chemins sont présents dans le dépôt.
- Les images originales ne sont pas encore restaurées : 35 éléments Image sur les cinq pages de contenu et 43 dans le Style guide ont été détectés dans Webflow, mais l'API Assets renvoie zéro fichier.
- Plusieurs liens `href="#"` sont déjà présents dans la source Webflow ; ils ont été conservés pour ne pas modifier le comportement source sans validation.

## Limite et statut
La correction CSS/JS est poussée sur GitHub. La fidélité visuelle complète n'est pas encore certifiable tant que les fichiers image originaux ne sont pas récupérables. Le statut du nouveau build Cloudflare doit être confirmé dans le tableau de bord Cloudflare après le push.
