# PWA

L'interface de MedImage-Trust : une application web installable, en React et TypeScript. Elle parle à deux hôtes, `api` et `iam`.

Le contrat des points d'accès est dans [`openapi/medimage.yaml`](openapi/medimage.yaml). L'application peut tourner sans serveur, avec des
réponses simulées. Les données simulées sont toutes synthétiques.

## Commandes

Il faut Node 24.15 ou plus récent. Depuis `frontend/` :

| Commande | Effet |
|---|---|
| `npm ci --ignore-scripts` | installe les versions exactes, sans exécuter de script d'installation |
| `npm run dev:mock` | démonstration avec serveur simulé : http://localhost:5174 |
| `npm run dev` | développement contre de vrais hôtes `*.medimage.localhost` |
| `npm run lint`, `npm run typecheck` | règles de code, types |
| `npm test` | tests unitaires (Vitest) |
| `npm run build` | version de production, dans `dist/` |
| `npm run build:mock` | version de démonstration, dans `dist-mock/` |
| `npm run test:e2e` | les deux builds, puis les parcours (Playwright) |
| `npm run security:cli` | régénère les en-têtes pour WildFly (`security/`) |

Playwright demande un navigateur : `npx playwright install chromium`, ou `PW_CHANNEL=msedge` (ou `chrome`) pour celui du poste. Contre un vrai
serveur : [banc de bout en bout](../scripts/README.md#banc-de-bout-en-bout).

## Comptes de démonstration

Pour la version simulée seulement. Mot de passe `Synthetique-2026!`, code TOTP `123456`, code de secours `ABCDE-FGHJK`.

| Identifiant | Établissement | Rôle |
|---|---|---|
| `clinicien` | Hôpital H1 (synthétique) | clinicien |
| `specialiste` | Hôpital H2 (synthétique) | spécialiste |
| `chercheur` | Laboratoire L1 (synthétique) | chercheur |
| `securite` | Hôpital H1 (synthétique) | responsable sécurité |
| `admin` | Hôpital H1 (synthétique) | administrateur |
| `nouveau` | Hôpital H1 (synthétique) | clinicien ; première connexion, code de secours refusé |

Avec le suffixe `.ancien` (`clinicien.ancien`), la connexion date de 10 minutes : la ré-authentification s'affiche. Un mot en tête du
fichier importé choisit un cas : `sature`, `erreur`, `non-marquable`, `altere`, `falsifie`, `revoquee`, `fuite`, `recadree`, `sans-jeton`.
Détail dans [`apiHandlers.ts`](src/mocks/apiHandlers.ts).

## Contenu

```
src/api/        client HTTP, erreurs, envoi de fichiers
src/auth/       PKCE, jeton en mémoire, rafraîchissement, déconnexion
src/screens/    les écrans
src/ui/         messages, aperçus, sélection de fichier
src/sw/         service worker
src/config/     liste des établissements
src/mocks/      serveur simulé, absent de la version de production
mock-server/    iam simulé
security/       en-têtes de sécurité
openapi/        contrat des points d'accès
tests/, e2e/    tests unitaires, parcours simulés
e2e-iam/        parcours contre le vrai serveur
```

## Écrans selon le rôle

| Écran | Rôles |
|---|---|
| Import, images et zone de marquage | clinicien, spécialiste |
| Émission, export de recherche, extraction du lien | clinicien |
| Boîte de réception | spécialiste, chercheur |
| Vérification | spécialiste, responsable sécurité |
| Analyse de copie, alertes, journal, clés | responsable sécurité |
| Administration | administrateur |
| Activer mon compte (`/activation`) | public |

Une route interdite affiche la même page qu'une route inexistante. C'est un confort : le serveur décide seul
([droits](../middleware/api/docs/droits.md)).

## Sécurité dans le navigateur

- **Jeton** en mémoire seulement : ni `localStorage`, ni `sessionStorage`, ni cache. Rafraîchissement par un cookie que la page ne peut pas
  lire.
- **Une seule exception de stockage** (écart E1) : le vérificateur PKCE et le `state` passent par `sessionStorage` pendant la connexion. Ils
  sont lus une fois, puis effacés, 10 minutes au plus. Raison : [écarts](../docs/ecarts-specification.md#interface).
- **401** : déconnexion complète. Un ancien jeton refusé ne ferme pas une session renouvelée entre-temps.
- **Ré-authentification** avant une action critique si la connexion date de plus de 5 minutes.
- **Service worker** : garde la page, jamais une image ni une réponse d'api.
- **Affichage** : toute valeur DICOM est affichée comme du texte. ESLint interdit d'insérer du HTML.
- **Fichiers** : refusés au-delà de 80 Mio avant lecture. L'empreinte SHA-256 du navigateur est comparée à celle du serveur.
- **En-têtes** : politique stricte (CSP avec Trusted Types), sans script en ligne. Source : [`headers.ts`](security/headers.ts). Ils sont posés sur
  WildFly à chaque déploiement.
- **Établissements** : la version de production lit `/etablissements.json`, fourni au déploiement. La liste synthétique n'y est jamais.

Contrat de connexion, champ par champ : [iam](../middleware/iam/docs/iam.md#contrat-avec-la-pwa). Activation d'un compte :
[iam](../middleware/iam/docs/iam.md#comptes-et-activation).

## Exigences et tests

Tableau tenu à la main : aucun outil ne le contrôle. Les tests sans chemin sont dans `tests/unit/`.

| Exigence | Écran | Tests |
|---|---|---|
| SEC02 | connexion, déconnexion | `auth.test.ts`, `emission.test.tsx`, `e2e/connexion.spec.ts`, `e2e/storage.spec.ts` |
| SEC03 | menus, erreurs | `roles.test.tsx`, `errors.test.tsx`, `extraction.test.tsx` |
| SEC04 | service worker, stockage | `security-headers.test.ts`, `inbox.test.tsx`, `e2e/service-worker.spec.ts` |
| SEC07, SEC-P01, SEC-R01 | messages d'erreur | `errors.test.tsx` |
| SEC08, SEC-F02, SEC-F03 | import | `upload.test.ts`, `errors.test.tsx` |
| SEC10 | administration, alertes, journal | `admin.test.tsx`, `activation.test.tsx`, `readonly.test.tsx`, `e2e/p6-comptes.spec.ts` |
| SEC-D02, SEC-W01 | toutes les pages | `xss.test.tsx`, `config.test.ts`, `e2e/csp.spec.ts` |
| SEC-D04 | analyse de copie | `analysis.test.tsx`, `e2e/p4-fuite.spec.ts` |
| SEC-D06, SEC-M05 | export de recherche | `export.test.tsx`, `e2e/p2-export-recherche.spec.ts` |
| SEC-D08, SEC-M02, SEC-M04 | zone de marquage, émission | `roni.test.tsx`, `emission.test.tsx`, `e2e/p3-non-marquable.spec.ts` |
| SEC-F05 | réception | `inbox.test.tsx`, `contract.test.ts` |
| SEC-K04, SEC-K05 | clés, vérification | `keys.test.tsx`, `verification.test.tsx` |
| SEC-P02 | version simulée | `synthetic.test.ts` |

## Dépendances

Versions exactes dans [`package.json`](package.json), verrouillées par `package-lock.json`. Quatre bibliothèques seulement partent dans le
navigateur :

| Bibliothèque | Licence |
|---|---|
| react, react-dom, react-router | MIT |
| qrcode.react | ISC (contient QR Code Generator, MIT) |

`overrides` impose une version de `glob` sans alerte connue, pour un outil de build.
