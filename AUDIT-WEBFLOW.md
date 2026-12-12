# Audit complet — Réussite BT-BTS

Date : 12 décembre 2026  
Source : projet Webflow « Réussite BT-BTS »  
Site ID : `6b1d7714f2d385517c7ca073`  
Dépôt cible : `danielservice225-dot/reussite-bt-bts`

## 1. Protection du projet Webflow
Audit réalisé en lecture seule. Aucune page, aucun style, composant, asset, variable ou réglage Webflow n'a été modifié. Les corrections ci-dessous concernent uniquement le dépôt GitHub.

## 2. Inventaire vérifié des pages Webflow

| Page | Chemin source | Éléments Webflow | Images |
|---|---|---:|---:|
| Home | / | 469 | 10 |
| Matières | /matieres | 87 | 2 |
| Quiz | /quiz | 281 | 5 |
| Progression | /progression | 89 | 5 |
| Espace enseignant | /espace-enseignant | 193 | 13 |
| Style guide | /style-guide | 3 160 | 43 |

Les six pages existent, ne sont pas archivées et ne sont pas en brouillon. Le site Webflow indique cependant `fullSiteCompiledAt: null`, aucun domaine personnalisé et aucune date de compilation publiée.

## 3. Design system et composants
- 1 296 définitions de styles récupérées.
- 296 variables dans les collections Base, Colors, Typography, Sizes, Interactions et Slider.
- Composants partagés identifiés : Navigation et Footer.
- 3 familles d'interactions détectées : animation de flèche au survol, effet sur les cartes et animation d'image au défilement.
- Les six pages ont leurs titres et descriptions SEO renseignés, à l'exception du Style guide.
- Le site n'a aucune collection CMS (`get_collection_list` renvoie une liste vide).

## 4. Audit des images — blocage de fidélité visuelle

### Pages de contenu
Les cinq pages principales contiennent 35 éléments Image. Aucun n'a de `assetId`. 28 éléments possèdent un attribut `data-aisg-image-id`, les autres n'ont pas de référence de média exploitable dans les données lues.

### Style guide
43 éléments Image sont présents dans l'arbre Webflow. 38 possèdent une ancienne valeur `assetId`, mais la liste officielle des assets du site renvoie zéro résultat. La tentative de résolution d'un identifiant a échoué côté API. Ces références ne donnent donc pas actuellement un fichier image téléchargeable.

### Copie GitHub actuelle
Les six fichiers HTML ne contiennent aucune balise `<img>`. Le rendu d'origine comporte donc des images manquantes et ne peut pas être déclaré identique à Webflow.

La documentation Webflow et la réponse de Webflow AI ne décrivent pas de méthode prise en charge pour convertir `data-aisg-image-id` en URL ou binaire d'image lorsque `assetId` est nul. Aucun URL n'a été inventé et aucune image de substitution n'a été présentée comme l'originale.

## 5. Audit des liens et navigation
Les pages source Webflow comportent de nombreux liens avec `href="#"`, y compris les CTA. Les six pages existent pourtant avec les chemins ci-dessus.

Corrections apportées uniquement dans GitHub :
- liens de préparation et de matières vers `/matieres`;
- liens quiz, examens blancs et CTA « Commencer » vers `/quiz`;
- liens de suivi vers `/progression`;
- liens Espace enseignant vers `/espace-enseignant`;
- liens des cartes « Quiz par chapitre », « Examens blancs », « Défis rapides » et « Suivez vos progrès » dirigés vers leurs pages correspondantes.

Les liens restants sans destination fiable (Blog, À propos, réseaux sociaux, liens de démonstration « Dropdown link », éléments décoratifs) sont laissés sans destination inventée. Des liens `#` persistent donc sur les cinq pages principales.

## 6. Audit fonctionnel
Le dépôt actuel est un site statique HTML/CSS/JS. Le JavaScript présent gère la navigation mobile et les effets visuels. L'audit n'a pas trouvé de moteur de quiz, de système d'authentification, de base de données, de sauvegarde réelle des réponses, de tableau de progression connecté ou de gestion de classe enseignant. Les textes de présentation décrivent ces fonctions, mais elles ne sont pas prouvées comme implémentées dans le dépôt.

La bibliothèque CMS Webflow est vide. Les fonctions métier de quiz et de suivi nécessiteraient un backend séparé si elles doivent devenir opérationnelles.

## 7. Corrections GitHub effectuées
- CSS reconstruit à partir des styles récupérés dans Webflow.
- Conversion des marqueurs de variables en propriétés CSS personnalisées.
- Correction des références invalides `@def_variable` / `@var_variable`.
- Navigation mobile ajoutée pour les petits écrans.
- Interactions visuelles de survol et de défilement réimplémentées en JavaScript.
- Liens internes principaux reconnectés aux cinq pages disponibles.
- Les six pages et leurs chemins ont été conservés.

## 8. Vérifications automatiques du dépôt après corrections

| Fichier | Liens | Liens `#` restants | Balises img | SVG |
|---|---:|---:|---:|---:|
| index.html | 32 | 15 | 0 | 19 |
| matieres/index.html | 30 | 13 | 0 | 20 |
| quiz/index.html | 31 | 14 | 0 | 16 |
| progression/index.html | 32 | 13 | 0 | 16 |
| espace-enseignant/index.html | 32 | 13 | 0 | 20 |
| style-guide/index.html | 113 | 0 | 0 | 21 |

CSS : 271 528 caractères, 0 marqueur `@def_variable`, 0 marqueur `@var_variable`, accolades équilibrées, 282 règles media.  
JavaScript : 3 977 caractères, accolades équilibrées, navigation mobile et IntersectionObserver présents.  
Les six pages référencent bien la feuille CSS et le script JavaScript.

Ces contrôles sont des vérifications statiques du code. Ils ne remplacent pas un test visuel navigateur sur ordinateur, tablette et téléphone.

## 9. Déploiement Cloudflare
Le dépôt est mis à jour sur la branche principale. Cloudflare Workers Builds peut déployer automatiquement à chaque push si le Worker est toujours connecté au dépôt et si ses paramètres Build sont corrects. Le succès du dernier déploiement n'a pas pu être confirmé depuis les outils disponibles ici ; il doit être vérifié dans Cloudflare > Workers & Pages > Déploiements.

## 10. Verdict

- Structure des six pages : récupérée.
- CSS et interactions visuelles : corrections poussées et contrôles statiques passés.
- Navigation interne : améliorée, plusieurs liens source restent volontairement sans cible.
- Images originales : non récupérées par l'API disponible ; fidélité visuelle non validée.
- Fonctionnalités métier quiz / comptes / progression / enseignants : non implémentées ou non démontrées dans ce dépôt.
- Déploiement Cloudflare : non confirmé après les derniers commits.

**Le clone n'est pas certifié identique à Webflow.** Le principal blocage est l'absence des binaires/URLs des images originales dans les données accessibles, suivie de l'absence de backend pour les fonctions métier.
