# Socle de sécurité

Le même code protège api et iam. Il est dans `core`, embarqué dans les deux WAR.

## Chaîne de traitement d'une requête

| Ordre (priorité) | Composant | Effet |
|---|---|---|
| avant correspondance, `AUTHENTICATION − 100` | `log.CorrelationIdFilter` | reprend `X-Correlation-ID` s'il vérifie `^[A-Za-z0-9-]{8,64}$`, sinon UUID ; propriété de requête, fil courant, en-tête de réponse |
| `AUTHENTICATION` | `security.AuthenticationFilter` | `Authorization: Bearer v4.public.…` → `MedImagePrincipal` ; sans en-tête : contexte anonyme imposé (celui du conteneur est remplacé) ; échec : 401 `Bearer error="invalid_token"` + audit `AUTH_TOKEN_REJECTED`. Décision explicite, refus par défaut ; jamais sur le chemin ni l'URI (`AuthenticationBypassTest`) |
| `AUTHORIZATION` | filtre de rôles RESTEasy | `@RolesAllowed` / `@PermitAll` / `@DenyAll` ; un refus sans principal devient 401 (`WebApplicationExceptionMapper`) |
| `AUTHORIZATION + 10` | `security.AttributeAuthorizationFilter` | `@RequireAttribute` : `etab` (paramètre de chemin) = `tid` du jeton (tenant), sinon **404** uniforme ; `amr` contient `otp`, sinon **403** ; audit `ACCESS_DENIED` |
| `AUTHORIZATION + 20` | `security.RecentAuthenticationFilter` | `@RequireRecentAuth(maxAgeSeconds = 300)` : `auth_time` trop ancien → 401 `Bearer error="insufficient_user_authentication", max_age=300` (RFC 9470) ; audit `REAUTH_REQUIRED` |
| démarrage | `security.SecurityAnnotationsFeature` | une annotation `@RequireAttribute` ou `@RequireRecentAuth` mal formée fait échouer le déploiement |
| erreurs | `error.*ExceptionMapper`, `ThrowableMapper`, `ErrorNoStoreFilter` | `application/problem+json` (RFC 9457), titre générique par statut, `Cache-Control: no-store` ; la cause d'un 500 est journalisée par `SafeLog`, jamais renvoyée |

Dans api, la [matrice des droits](../../api/docs/droits.md) s'ajoute : un rôle interdit reçoit le même 404 qu'une ressource absente.

## Vérification d'un jeton

Dans cet ordre, la moindre erreur donnant `InvalidTokenException` (message unique, sans cause ni trace) :
1. format : en-tête `v4.public.` contrôlé **avant** tout décodage (tout autre en-tête, `v4.local.`, `v3.`… est refusé :
   confusion d'algorithme), base64url canonique, 8 Kio au plus (4 Kio au plus dans l'en-tête HTTP) ;
2. identifiant de clé PASERK (`paserkId`) : pied `{"kid":"k4.pid.…"}` lu avant la signature, seulement pour choisir une
   clé **connue** du jeu d'iam (voir [deux identifiants de clé](../../README.md#deux-identifiants-de-clé)) ;
3. signature Ed25519 (JCA) sur `PAE("v4.public.", m, f, i)`, assertion implicite vide ;
4. `iss` égal à `medimage.iam.issuer` ; 5. `aud` contient `medimage.token.audience` ;
6. `nbf` ≤ maintenant + 30 s et `exp` > maintenant − 30 s ; 7. `exp − iat` ≤ 5 min ;
8. `tid` présent : UUID canonique en minuscules d'un tenant d'établissement (jamais la plateforme) ;
9. `jti` présent et non révoqué **dans la liste du tenant `tid`** (`TokenRevocationList`) ; si le jeton porte une
   famille (`fam`, jetons d'iam), elle n'est pas révoquée non plus (rejeu d'un code ou d'un jeton de rafraîchissement,
   déconnexion).

Puis le filtre compare en temps constant `SHA-256(cookie __Secure-Fgp)` à la revendication `fph` (empreinte
anti-vol ; `FingerprintCookie` fournit à iam la génération et le cookie `HttpOnly; Secure; SameSite=Strict; Path=/`).
Le cookie est lu dans les en-têtes `Cookie` bruts et doit y figurer **une seule fois** : deux valeurs (même identiques,
séparées par `;` ou `,`, ou dans deux en-têtes) donnent 401, le client ne choisit pas celle que le serveur compare.
Le JSON du message et du pied est lu strictement : UTF-8 valide, clé en double refusée, rien après l'objet. `sub` doit
être un identifiant pseudonyme (`[A-Za-z0-9._:-]{1,64}`, jamais un nom ni une adresse).

Dernier contrôle, à chaque requête : le compte est relu en base. Compte désactivé, session fermée (`sessions_from`) ou rôles changés
(`roles_version`) : le jeton est refusé. Un jeton sans `roles_version` est refusé. Détail :
[iam](../../iam/docs/iam.md#comptes-désactivés).

## Échec fermé

| Situation | Effet |
|---|---|
| propriété `medimage.iam.jwks-url`, `medimage.iam.issuer` ou `medimage.token.audience` absente (ou URL non https) | signalé **une fois** au démarrage ; toute requête authentifiée refusée (401) ; `@PermitAll` accessible |
| aucune implémentation de `TokenRevocationList` (`Instance` non résolue) | toute requête authentifiée refusée ; health accessible |
| aucun `AuditSink`, ou écriture d'audit impossible | requête authentifiée refusée ; événement DICOM → fichier rejeté |
| iam injoignable | jeu de clés en cache 5 min, servi jusqu'à 1 h après expiration, puis refus ; relecture sur identifiant de clé PASERK inconnu au plus toutes les 30 s |
| erreur interne dans un filtre | refus |

## Configuration

| Propriété | Rôle | dev | prod |
|---|---|---|---|
| `medimage.iam.jwks-url` | URL **https** du jeu de clés publiques d'iam (JWK Ed25519, RFC 8037) | `https://iam.medimage.localhost/.well-known/jwks.json` | `https://iam.<domaine>/.well-known/jwks.json` |
| `medimage.iam.issuer` | émetteur attendu (`iss`) | `https://iam.medimage.localhost` | `https://iam.<domaine>` (par exemple `https://iam.medimage-trust.dev`) |
| `medimage.token.audience` | audience attendue (`aud`) | `medimage-api` | `medimage-api` |

## Vecteurs officiels

Dans `core/src/test/resources/vectors/`, copies exactes du dépôt `paseto-standard/test-vectors` (licence ISC) :

| Fichier | URL | SHA-256 |
|---|---|---|
| `v4.json` | https://raw.githubusercontent.com/paseto-standard/test-vectors/master/v4.json | `0b72948b65d1f73f574c9ad2aa3481ec27bf8c632f5f6e1596cd41f5b9703387` |
| `k4.pid.json` | https://raw.githubusercontent.com/paseto-standard/test-vectors/master/PASERK/k4.pid.json | `b5735e8734e17afe2da884b7ce76aa79e2d34b6be27834c7f1d6b7c1304d911d` |
| `k4.lid.json` (iam sans état) | https://raw.githubusercontent.com/paseto-standard/test-vectors/master/PASERK/k4.lid.json | `f538636eb121dfa6568f8c71fd567128d1ac29cd6bbdd9849424960c6153741d` |

Tests : `PasetoV4VectorsTest`, `PasetoV4LocalVectorsTest`, `PaserkVectorsTest`, `PaserkLidVectorsTest`.
