# MedImage-Trust — PWA (frontend)

Application monopage installable (PWA) de MedImage-Trust, conforme au dossier de spécification v2.6
(`docs/MedImage-Trust_v2.6_complet.pdf` : §7.4, §3.1 F01–F14, §5 P1–P5, §6.5, §6.6, annexes C, E et G).
Le contrat d'API a été écrit en premier, dans [`openapi/medimage.yaml`](openapi/medimage.yaml) (F01–F14, CU01–CU18) ;
l'application est développée et testée contre des mocks MSW qui suivent ce contrat.

Données : **exclusivement synthétiques** (SEC-P02). Aucun fichier DICOM ni image réelle dans ce dossier ; les
aperçus des mocks sont des PNG calculés (`src/mocks/images.ts`).

## Commandes

| Commande | Effet |
|---|---|
| `npm ci --ignore-scripts` | installe les versions exactes du `package-lock.json`, sans scripts d'installation (Node ≥ 24.15 exigé : `engine-strict=true`) |
| `npm run dev:mock` | serveur de développement avec API (MSW) et iam simulés : http://localhost:5174 |
| `npm run dev` | serveur de développement contre les vrais hôtes (`*.medimage.localhost`) |
| `npm run lint` | ESLint, zéro avertissement toléré |
| `npm run typecheck` | TypeScript (application, tests, configuration) |
| `npm run test` | tests unitaires et de composants (Vitest + Testing Library, MSW en Node) |
| `npm run build` | typage puis build de production (`dist/`, service worker compris, sans mocks) |
| `npm run build:mock` | build de démonstration (`dist-mock/`, mocks compris, sans service worker applicatif) |
| `npm run test:e2e` | les deux builds, puis Playwright (connexion, P1–P5 et CSP sur les mocks ; service worker, Trusted Types et établissements sur la production) |
| `npm run security:cli` | régénère les fichiers jboss-cli des en-têtes (`security/`) depuis `security/headers.ts` et le domaine de `scripts/wildfly/dev.properties` |

Première exécution des e2e : `npx playwright install chromium`, ou `PW_CHANNEL=msedge` (ou `chrome`) pour utiliser
un navigateur déjà installé sur le poste. La CI (job `frontend`) lance toute cette chaîne et publie `frontend-dist`.

### Comptes de démonstration (mode mock uniquement)

Mot de passe `Synthetique-2026!`, TOTP `123456` (code de secours `ABCDE-FGHJK`, au format d'iam) :

| Identifiant | Établissement | Rôle |
|---|---|---|
| `clinicien` | Hôpital H1 (synthétique) | clinicien |
| `specialiste` | Hôpital H2 (synthétique) | spécialiste |
| `chercheur` | Laboratoire L1 (synthétique) | chercheur |
| `securite` | Hôpital H1 (synthétique) | responsable sécurité |
| `admin` | Hôpital H1 (synthétique) | administrateur |
| `nouveau` | Hôpital H1 (synthétique) | clinicien, compte en attente : la première connexion exige le TOTP, un code de secours est refusé |

Suffixe `.ancien` (ex. `clinicien.ancien`) : session dont l'authentification date de 10 min, pour voir la
ré-authentification. Les scénarios de fichier sont choisis par un marqueur ASCII en tête du fichier importé :
`sature` (429 + Retry-After), `erreur` (500), `non-marquable`, `altere` (SHA-256 serveur différent), `falsifie`,
`revoquee`, `fuite`, `recadree`, `sans-jeton` (voir l'en-tête de `src/mocks/apiHandlers.ts`).

## Architecture

```
src/
  api/        client HTTP (Bearer, no-store, 401 sans boucle), erreurs RFC 9457, upload (taille, SHA-256, 120 s)
  auth/       PKCE, jeton en mémoire, rafraîchissement par cookie, ré-authentification, déconnexion
  screens/    un écran par cas d'utilisation (voir le tableau SEC → écran → test)
  ui/         Notice (opération, résultat, erreur, avertissement), aperçus, sélection de fichier, libellés
  sw/         service worker (précache de l'app shell seul, réseau seul pour /api et les images), Trusted Types
  config/     établissements : liste synthétique (mock, test) ou /etablissements.json fourni au déploiement
  mocks/      MSW (API) et iam simulé, données synthétiques — jamais dans le build de production
mock-server/  iam simulé côté serveur Vite (navigation de formulaire et cookie HttpOnly réels)
security/     en-têtes HTTP (source TypeScript) et fichiers jboss-cli pour Undertow
openapi/      contrat d'API
tests/unit/   Vitest            e2e/   Playwright
```

### Sécurité côté navigateur

- **Connexion** : OAuth 2.1, code + PKCE S256 vers iam, `state` et `tenant` (établissement), puis mot de passe +
  TOTP (ou code de secours). Le mot de passe part tel que saisi, dans le corps d'un formulaire POST, sous TLS ; iam
  applique Argon2id et sa politique. Longueur 12–128 contrôlée avant (confort) ; jamais journalisé, stocké ni placé
  dans une URL. Un refus d'iam revient par redirection (`error`, `state`, `iss`) : la PWA vérifie le `state` et l'`iss`, efface
  le transit PKCE et affiche un message générique.
- **Origines** : api et iam déduites de l'hôte (`www.` → `api.`, `iam.`), toujours en `https:` hors du mode mock ;
  une origine `http:` configurée est refusée.
- **Établissements** : liste synthétique dans les builds mock et test seulement ; le build de production lit
  `/etablissements.json`, fourni par `scripts/deploy.sh` et validé (UUID, libellé).
- **Jeton** PASETO v4.public (5 min) en mémoire du module `auth/tokenStore.ts` seulement : ni localStorage, ni
  sessionStorage, ni IndexedDB, ni Cache Storage. Rafraîchissement 60 s avant l'expiration par le cookie HttpOnly
  (`fetch` avec `credentials: 'include'`), une seule requête à la fois, sans nouvel essai. `__Secure-Fgp` n'est
  jamais lu (il est HttpOnly).
- **401** : déconnexion complète (révocation par iam, cookie de rafraîchissement compris, puis purge), sans tentative
  de rafraîchissement ; un rechargement ne rétablit pas la session. Une réponse tardive à un ancien jeton (session
  fermée ou jeton renouvelé entre-temps) fait échouer l'appel sans fermer la session en cours. Seul le 401
  `urn:medimage:problem:reauthentication-required` ouvre la fenêtre de ré-authentification.
- **Ré-authentification** (RFC 9470) avant une action critique si la dernière authentification date de plus de
  5 min : émission (CU03), export de recherche (CU04), extraction du lien (CU05), analyse (CU08), administration
  (CU09), clés (CU17). L'action est rejouée une seule fois.
- **Déconnexion** : `POST /oauth/revoke` à iam, toujours, même sans jeton en mémoire (le cookie de rafraîchissement
  suffit), puis purge de la mémoire, du transit PKCE, des URL `blob:` et des caches hors précache, retour à la
  connexion. L'écran de connexion efface aussi tout transit PKCE resté d'une connexion abandonnée.
- **Service worker** (Workbox `generateSW`, runtime inclus dans `sw.js`) : précache HTML, JS, CSS et manifeste ;
  `/api`, toute autre origine (api, iam) et toute image en `NetworkOnly` avec `cache: 'no-store'` ; rien n'est
  disponible hors ligne. Il est enregistré par une politique Trusted Types qui n'accepte que `/sw.js`.
- **Affichage** : valeurs DICOM et erreurs rendues comme texte par React ; ESLint interdit
  `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `srcDoc`, `eval` et
  les stockages du navigateur. `index.html` ne contient aucun script ni style inline.
- **Fichiers** : refus au-delà de 83 886 080 octets avant toute lecture ; SHA-256 par `crypto.subtle`, envoyé dans
  `Repr-Digest`, comparé au SHA-256 renvoyé par le serveur et affiché ; délai d'envoi de 120 s ; 429/503 :
  délai `Retry-After` affiché.
- **Erreurs** : `application/problem+json` lu, seuls le type et l'identifiant de corrélation sont gardés ; message
  générique affiché, jamais le titre, le détail, une trace, un chemin, un nom de patient ou un attribut DICOM. 403
  et 404 sont traités à l'identique.
- **En-têtes** (`security/headers.ts`, appliqués aussi par `vite preview`) : CSP `default-src 'self'`, sans
  `unsafe-inline` ni `unsafe-eval`, `connect-src` et `form-action` limités aux hôtes api et iam,
  `frame-ancestors 'none'`, `object-src 'none'`, `require-trusted-types-for 'script'` ;
  `X-Content-Type-Options: nosniff` ; `Referrer-Policy: no-referrer` ; `Permissions-Policy` ;
  `Cross-Origin-Opener-Policy: same-origin` ; `Cross-Origin-Resource-Policy: same-origin`.
  `security/www-headers.dev.cli` (domaine lu dans `scripts/wildfly/dev.properties`) et
  `security/www-headers.prod.cli` (`@MIT_DOMAIN@`, remplacé par `MIT_DOMAIN`) les posent sur l'hôte www d'Undertow :
  appliqués par `scripts/install-wildfly.sh` et à chaque `scripts/deploy.sh` ; un filtre existant reçoit la valeur
  courante. Un test vérifie que les fichiers sont à jour ; le test de fumée de `deploy.sh` vérifie la CSP servie.

### Écrans selon le rôle (annexe G)

| Écran | Rôles |
|---|---|
| Import, images et RONI | clinicien, spécialiste |
| Émission clinique, export de recherche, extraction du lien | clinicien |
| Boîte de réception et consultation | spécialiste, chercheur |
| Vérification | spécialiste, responsable sécurité |
| Analyse de copie, alertes, journal, clés | responsable sécurité |
| Administration | administrateur |
| Activer mon compte (`/activation`) | public, sans session |

L'administrateur n'a aucun écran d'images, de clés ni de journal, et aucun autre rôle. Une route interdite au rôle affiche la même
page qu'une route inexistante. L'affichage n'est qu'un confort : l'autorisation reste vérifiée par le serveur.

## Décisions

1. Mot de passe envoyé tel que saisi, en POST, sous TLS, comme iam l'attend (aucun pré-hachage dans le navigateur).
2. Liste des établissements : synthétique (`src/config/etablissements.synthetiques.json`) dans les builds mock et
   test ; en production, `/etablissements.json` fourni au déploiement (`MIT_ETABLISSEMENTS_FILE` de `deploy.sh` ;
   variable `MIT_ETABLISSEMENTS` de l'environnement GitHub « prod »).
3. Pas de ré-authentification pour la décision RONI (non listée comme critique).
4. Export de recherche et extraction proposés à tout clinicien : le serveur refuse par un 404 identique.
5. Une seule PWA (hôte www), écran d'administration compris (écart E6).
6. Hôtes api et iam déduits de l'hôte de la page (`www.` → `api.`, `iam.`), surchargeables par `VITE_API_ORIGIN`
   et `VITE_IAM_ORIGIN` (`self` = origine de la page, utilisé par les mocks) ; `https:` exigé hors du mode mock.
7. Types TypeScript du contrat écrits à la main (`src/api/types.ts`) : openapi-typescript exige TypeScript 5.
   Un test vérifie que chaque chemin appelé par la PWA et chaque chemin simulé existe dans le contrat.
8. Vérification de la signature PASETO : non faite dans le navigateur ; les revendications ne servent qu'à
   l'affichage (rôles, `auth_time`, expiration). Le serveur vérifie le jeton à chaque appel.
9. TOTP à l'enrôlement, création de mot de passe et ALTCHA hors de cette branche.

## Contrat de connexion avec iam

iam (`middleware/iam`) est la référence ; ce tableau est repris dans [`../middleware/iam/docs/iam.md`](../middleware/iam/docs/iam.md), section « Contrat avec la PWA ».

| Élément | La PWA envoie | iam attend (référence) | Écart trouvé → correction |
|---|---|---|---|
| Page de départ | `https://www.<domaine>/connexion` | origine `https://www.<domaine>` seulement (`redirect_uri`, `Origin`, CORS) | PWA ouverte sur le domaine nu : `redirect_uri` étrangère, iam répond `400 invalid_request` sans retour → la PWA redirige d'abord vers `https://www.<domaine>` (`canonicalLocation`, `src/config.ts`) |
| URL, méthode | navigation de formulaire `POST https://iam.<domaine>/oauth/authorize` | idem, `application/x-www-form-urlencoded`, chaque paramètre une fois | aucun |
| `response_type`, `client_id` | `code`, `medimage-pwa` | `code` ; client enregistré | aucun |
| `redirect_uri` | `https://www.<domaine>/connexion/retour` | égalité exacte avec l'adresse enregistrée | domaine nu (ci-dessus) ; le mock acceptait toute adresse finissant par `/connexion/retour` → liste exacte |
| `state` | 43 caractères base64url | `[A-Za-z0-9._~-]{16,128}` | aucun |
| `code_challenge`, `code_challenge_method` | SHA-256 du vérificateur, `S256` | `S256` seulement | aucun |
| `tenant` | `id` choisi dans `etablissements.json` (`MIT_ETABLISSEMENTS`) | UUID canonique en minuscules, tenant connu et actif | la documentation disait « saisir l'identifiant du tenant » : la PWA ne propose que la liste → ajouter le tenant à `MIT_ETABLISSEMENTS`, redéployer |
| `username` | saisie, espaces retirés, minuscules (`normalizeLogin`) | `^[a-z0-9][a-z0-9._-]{2,63}$`, sans normalisation | « Admin » ou « admin » suivi d'un espace refusés par iam → normalisation avant l'envoi, message de format |
| `password` | tel que saisi ; seul contrôle : champ requis | 12 à 128 points de code après NFKC ; hors bornes : refus sans Argon2id | contrôle de longueur retiré de la PWA (iam seul juge) |
| `totp` | 6 chiffres | `[0-9]{6}` ; champ présent, même vide : seul le TOTP est vérifié | aucun |
| `recovery_code` | forme canonique (`canonicalRecoveryCode`) : majuscules, sans espace ni tiret | 10 caractères de `ABCDEFGHJKMNPQRSTUVWXYZ23456789` ; refusé tant que le TOTP n'est pas confirmé | la PWA refusait un code saisi avec espaces ; rien ne disait qu'une première connexion exige un TOTP, et le mock acceptait un code de secours en première connexion → texte fixe à l'écran, mock aligné (compte `nouveau` en attente) |
| Réponse | — | `303` vers la `redirect_uri` enregistrée avec `code`, `state`, `iss`, ou `error` (`access_denied`, `invalid_request`, `temporarily_unavailable` + `Retry-After`), `state`, `iss` ; `400 {"error":"invalid_request"}` si client ou `redirect_uri` inconnus | aucun ; la PWA vérifie `state` puis `iss` (RFC 9207 : une seule valeur, égale à l'origine d'iam) |
| `POST /oauth/token` (code) | `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier`, `client_id` ; `credentials: include` | idem ; pose `__Host-mit-refresh` (iam) et `__Secure-Fgp` (`Domain=<domaine>`) | aucun |
| `POST /oauth/token` (rafraîchissement) | `grant_type=refresh_token`, `client_id`, cookie | cookie `__Host-mit-refresh` seul (jamais dans le corps), `Origin` www | aucun |
| `POST /oauth/revoke` | Bearer, `credentials: include` | `Origin` www exigée ; révoque le jeton et la famille, efface les cookies | aucun |
| Erreur affichée | « Identification refusée. Vérifiez vos informations et réessayez. » pour tout refus | même réponse pour toute cause | aucun |

Le contrat de `POST /oauth/authorize` est aussi un fichier : `frontend/contract/iam-authorize.json` (28 cas : champs,
formats, compte confirmé ou en attente, résultat attendu). Il est joué contre le vrai iam
(`middleware/iam/src/test/java/tn/medimagetrust/iam/rest/IamAuthorizeContractTest.java`) et contre l'iam simulé de la
PWA (`frontend/tests/unit/iam-contract.test.ts`) : si l'un s'écarte, son test échoue. La connexion réelle est prouvée
de bout en bout par le job `e2e-iam` (`scripts/ci/e2e-iam`, scénarios `frontend/e2e-iam`). En local : `bash ../scripts/ci/e2e-iam/run.sh all` (Docker, port 443 libre, WAR et `dist` construits).

Flux de première connexion (compte créé par `CreateAccount`, `add-account.sh` ou `reset-mfa.sh`, TOTP en attente) :

1. la personne enregistre l'URI `otpauth://` dans son application d'authentification, et les codes de secours dans
   un gestionnaire de mots de passe ;
2. sur `https://www.<domaine>/connexion` : établissement, identifiant, mot de passe et **code TOTP** du moment ;
3. iam vérifie le mot de passe puis le TOTP contre le secret en attente ; un code juste confirme le secret
   (`totp_confirmed` passe à vrai) et retient son pas (`totp_last_step`, anti-rejeu) ;
4. un code de secours est refusé tant que le secret n'est pas confirmé (raison `RECOVERY_ON_PENDING`) ; ensuite, il
   sert une seule fois.

Compte créé dans l'écran Administration : l'administrateur remet un code d'activation (24 heures, une seule fois), montré une fois. Sur
`/activation`, la personne donne ce code, scanne le QR code (ou copie la clé TOTP), choisit son mot de passe et note ses codes de secours. Le QR code
est dessiné dans la page, sans appel réseau. Rien n'est stocké dans le navigateur, et la page est vidée quand on la quitte. Mot de
passe oublié : même écran, avec un nouveau code remis par l'administrateur. Détails : [`../middleware/iam/docs/iam.md`](../middleware/iam/docs/iam.md), « Comptes et activation ».

## Écarts avec le contrat, la spécification ou le middleware

Écarts restants. Ceux corrigés après la revue de sécurité de la PR #39 (E2 mot de passe, E3 erreurs de
`/oauth/authorize`, E4 CORS, E9 fichiers jboss-cli, E12 traçabilité) sont décrits dans
[`../docs/revue-coherence.md`](../docs/revue-coherence.md), section « Revue de sécurité de la PWA ».

| # | Écart | Conséquence / action proposée |
|---|---|---|
| E1 | iam répond au `POST /oauth/authorize` par un 303 : `fetch` ne peut pas le suivre (requête redirigée avec `Origin: null`, refus CORS). La connexion est donc une **navigation de formulaire** et le vérificateur PKCE et le `state` transitent par `sessionStorage` (clé `mit.pkce`, lus une fois puis effacés, 10 min au plus, effacés aussi au montage de l'écran de connexion). C'est la seule exception à « aucun stockage », autorisée par ESLint dans `src/auth/pkceTransit.ts` seulement ; ni mot de passe ni jeton n'y passent. | Acceptable (le vérificateur seul ne permet rien sans le code). |
| E5 | Le type `urn:medimage:problem:reauthentication-required` est attendu dans le corps du 401 de ré-authentification. | À implémenter côté api (noté dans le contrat). |
| E6 | §7.1 prévoit un hôte admin distinct ; l'administration est ici un écran de la PWA www. | Un second build ciblé pourra être produit si l'hôte admin est retenu. |
| E7 | Qualification des alertes (CU10) omise : alertes en lecture seule. | À ajouter au contrat si elle est confirmée. |
| E8 | Endpoints métier ajoutés par le contrat, sans équivalent explicite dans la spécification : `GET /destinataires?flux`, `GET /protocoles`, `GET /images/{id}/apercu`, `GET /images/{id}/roni-masque`, `POST /images/{id}/decision-roni`, `GET /reception/{id}/apercu`, `GET /reception/{id}/copie`, `POST /journal/verification`, `GET|PUT /admin/parametres`, `POST /cles/{kid}/renouvellement`, `POST /cles/{kid}/revocation`. Tous existent dans `middleware/api` depuis la phase 4b. | Fait ; le contrat et `AccessMatrixTest` sont comparés à chaque build. |
| E10 | Icône du manifeste en SVG seulement (pas de PNG 192/512). | Certaines plates-formes n'installent pas la PWA sans PNG : à fournir. |
| E11 | Le cookie de rafraîchissement du mock s'appelle `mit-refresh-mock` et n'est pas `Secure` (http://localhost) ; le vrai est `__Host-mit-refresh`. | Sans effet en production. |
| E13 | La PWA saisit l'identifiant, le mot de passe et le TOTP, puis les poste à iam (F-M3 de la revue) : toute XSS sur www pourrait les lire. OAuth 2.1 recommande un écran de connexion servi par le serveur d'autorisation. | Reporté : demande une page de connexion dans iam. Atténué par la CSP stricte avec Trusted Types, appliquée au déploiement. |

## Exigences SEC → écran → test

Exigences liées à l'interface et tests qui les couvrent. Le dépôt ne contient ni liste complète des exigences au
format CSV ni contrôle automatique de traçabilité : ce tableau est tenu à la main.

| Exigence | Écran | Tests (fichiers) |
|---|---|---|
| SEC02 | Connexion, ré-authentification, déconnexion | `T-SEC02` : `tests/unit/auth.test.ts`, `emission.test.tsx`, `e2e/connexion.spec.ts`, `e2e/storage.spec.ts`, `e2e/p5-reidentification.spec.ts` |
| SEC03 | Navigation selon le rôle, erreurs 403/404 | `T-SEC03` : `roles.test.tsx`, `errors.test.tsx`, `extraction.test.tsx` |
| SEC04 | Service worker, stockage, aperçus | `T-SEC04` : `security-headers.test.ts`, `inbox.test.tsx`, `e2e/storage.spec.ts`, `e2e/service-worker.spec.ts` |
| SEC07 | Messages d'erreur (corrélation) | `T-SEC07` : `errors.test.tsx` |
| SEC08 | Import, Retry-After | `T-SEC08` : `upload.test.ts`, `errors.test.tsx`, `emission.test.tsx`, `e2e/csp.spec.ts` |
| SEC10 | Administration ; alertes et journal en lecture | `T-SEC10` : `roles.test.tsx`, `readonly.test.tsx`, `admin.test.tsx`, `activation.test.tsx`, `e2e/p6-comptes.spec.ts` |
| SEC-D02 | Images (libellés DICOM en texte) | `T-SEC-D02` : `xss.test.tsx`, `e2e/csp.spec.ts` |
| SEC-D04 | Analyse de copie | `T-SEC-D04` : `analysis.test.tsx`, `e2e/p4-fuite.spec.ts` |
| SEC-D06 | Export de recherche | `T-SEC-D06` : `export.test.tsx` |
| SEC-D08 | RONI, émission dégradée, export | `T-SEC-D08` : `roni.test.tsx`, `emission.test.tsx`, `export.test.tsx`, `e2e/p3-non-marquable.spec.ts` |
| SEC-F02 | Import (limite de taille) | `T-SEC-F02` : `upload.test.ts` |
| SEC-F03 | Import, vérification, analyse (SHA-256) | `T-SEC-F03` : `upload.test.ts`, `e2e/p1-transmission-clinique.spec.ts` |
| SEC-F05 | Réception et consultation | `T-SEC-F05` : `inbox.test.tsx`, `contract.test.ts` |
| SEC-W01 | Toute la PWA (CSP, Trusted Types, en-têtes, origines https, texte) | `T-SEC-W01` : `security-headers.test.ts`, `config.test.ts`, `xss.test.tsx`, `e2e/csp.spec.ts`, `e2e/service-worker.spec.ts` |
| SEC-P01 | Messages d'erreur | `T-SEC-P01` : `errors.test.tsx`, `synthetic.test.ts` |
| SEC-P02 | Mocks et démonstration | `T-SEC-P02` : `synthetic.test.ts` |
| SEC-K04 | Clés (publiques seulement) | `T-SEC-K04` : `keys.test.tsx` |
| SEC-K05 | Clés ; vérification | `T-SEC-K05` : `keys.test.tsx`, `verification.test.tsx`, `roles.test.tsx` |
| SEC-M02 | Validation RONI | `T-SEC-M02` : `roni.test.tsx` |
| SEC-M04 | Validation RONI (non marquable) | `T-SEC-M04` : `roni.test.tsx` |
| SEC-M05 | Export de recherche (attestation) | `T-SEC-M05` : `export.test.tsx`, `e2e/p2-export-recherche.spec.ts` |
| SEC-R01 | Messages d'indisponibilité | `T-SEC-R01` : `errors.test.tsx` |

Parcours de la spécification (§5), en e2e sur les mocks : P1 `e2e/p1-transmission-clinique.spec.ts`,
P2 `e2e/p2-export-recherche.spec.ts`, P3 `e2e/p3-non-marquable.spec.ts`, P4 `e2e/p4-fuite.spec.ts`,
P5 `e2e/p5-reidentification.spec.ts`.

## Dépendances

Versions exactes (`.npmrc` : `save-exact=true`), verrouillées par `package-lock.json`.

| Paquet | Version | Licence | Usage |
|---|---|---|---|
| react | 19.3.1 | MIT | exécution |
| react-dom | 19.3.1 | MIT | exécution |
| react-router | 8.5.3 | MIT | exécution |
| qrcode.react | 4.2.0 | ISC (contient QR Code Generator, MIT) | exécution (QR code de l'activation, dessiné en SVG dans la page, sans dépendance ni appel réseau) |
| @eslint/js | 9.39.5 | MIT | développement |
| @playwright/test | 1.65.2 | Apache-2.0 | développement |
| @testing-library/dom | 10.4.2 | MIT | développement |
| @testing-library/jest-dom | 8.0.0 | MIT | développement |
| @testing-library/react | 16.3.3 | MIT | développement |
| @testing-library/user-event | 14.6.14 | MIT | développement |
| @types/node | 26.6.11 | MIT | développement |
| @types/react | 19.3.3 | MIT | développement |
| @types/react-dom | 19.3.0 | MIT | développement |
| @vitejs/plugin-react | 6.3.1 | MIT | développement |
| ajv | 8.20.0 | MIT | développement (corps des réponses du vrai serveur comparés aux schémas du contrat) |
| eslint | 9.39.5 | MIT | développement |
| eslint-plugin-jsx-a11y | 6.10.2 | MIT | développement |
| eslint-plugin-react | 7.37.5 | MIT | développement |
| eslint-plugin-react-hooks | 7.1.1 | MIT | développement |
| globals | 17.15.0 | MIT | développement |
| jsdom | 31.0.1 | MIT | développement |
| @noble/hashes | 2.5.0 | MIT | développement (mocks : SHA-256 du PKCE dans l'iam simulé) |
| msw | 3.0.10 | MIT | développement (mocks) |
| typescript | 6.0.3 | Apache-2.0 | développement |
| typescript-eslint | 8.75.0 | MIT | développement |
| vite | 8.4.2 | MIT | développement |
| vite-plugin-pwa | 2.0.0 | MIT | développement (génère le service worker) |
| vitest | 5.1.2 | MIT | développement |
| yaml | 2.9.1 | ISC | développement (lecture du contrat OpenAPI) |

Notes : ESLint reste en 9 (eslint-plugin-react et jsx-a11y ne prennent pas encore ESLint 10) ; TypeScript en 6.0
(typescript-eslint exige < 6.1). jsdom 31 demande Node ≥ 24.15 : `engines` et `engine-strict=true` l'imposent (la
CI utilise Node 24 à jour). `overrides` : `glob` 14.0.9 (avec `minimatch` 11.0.18), au lieu de glob 11 tiré par
`workbox-build` (alertes modérées GHSA-3g3m-2fjr-6pw4, GHSA-c6wh-w8c3-cv3g, GHSA-g3hv-75wg-m249,
GHSA-c859-jr93-m5j4 ; outils de build seulement) ; même API `globSync`, build et tests verts.
`npm audit --package-lock-only` : aucune alerte. `@noble/hashes` ne sert plus qu'aux mocks (devDependencies) ;
`workbox-build` n'est plus une dépendance directe (il vient de `vite-plugin-pwa`). Dependabot suit `frontend/`
chaque semaine.
