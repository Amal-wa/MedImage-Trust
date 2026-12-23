# Middleware MedImage-Trust (3 modules applicatifs et l'outil de migration)

Référence : dossier **v2.4**, [`docs/MedImage-Trust_v2.4_complet.pdf`](../docs/MedImage-Trust_v2.4_complet.pdf).
Le PDF v2.3 est obsolète.

## Arbre

```
middleware/
├── pom.xml          parent  tn.medimage:medimage-middleware:0.1.0-SNAPSHOT (packaging pom ; modules db, core, api, iam)
├── db/              jar     tn.medimage:medimage-db-migrate → db-migrate.jar et lib/ ← outil de migration, hors des WAR
│   ├── flyway.conf          configuration Flyway commune (déploiement, CI, tests)
│   ├── roles.conf           rôles PostgreSQL (bootstrap-postgres.sh, tests)
│   └── src/main/java/tn/medimagetrust/db/DbMigrate.java   validate, migrate, info ; aucune commande clean
├── core/            jar     tn.medimage:medimage-core   ← ce qui est commun aux deux WAR
│   ├── src/main/java/tn/medimagetrust/common/
│   │   ├── web/         NoStore, NoStoreFilter
│   │   ├── token/       PASETO v4.public et v4.local, PAE, PASERK k4.public/k4.pid/k4.lid, pied {"kid"}, JWK Ed25519,
│   │   │                vérification des jetons (jti et famille fam révoqués : refus)
│   │   ├── security/    filtre d'authentification, principal, rôles, ABAC, ré-authentification, révocation et usage
│   │   │                unique (UsedTokenList), empreinte anti-vol
│   │   ├── error/       Problem Details RFC 9457, ExceptionMappers, no-store sur les erreurs
│   │   ├── log/         SafeLog (anti-CRLF, contrôles et bidi échappés, troncature, masquage), corrélation
│   │   ├── audit/       événements d'audit (tenant compris), AuditSink (interface), AuditChainFormat (format de
│   │   │                audit_log pour iam, genèse par tenant)
│   │   ├── tenant/      TenantIds (identifiant canonique d'un tenant, tenant plateforme)
│   │   └── data/        DataSessions (une session Hibernate par opération, tenant de la transaction)
│   ├── src/main/resources/META-INF/beans.xml           archive CDI « annotated »
│   └── src/test/        tests sans serveur ; resources/vectors/ : vecteurs officiels PASETO et PASERK
├── api/             war     tn.medimage:medimage-api    → api-1.0.war   ← TOUT le code développé
│   ├── src/main/java/tn/medimagetrust/
│   │   ├── crypto/          Nour     SHA-256, HMAC, HKDF, AES-GCM, Ed25519, JCS : seul package qui manipule des clés
│   │   ├── embedding/       Amel     RONI (profil 4, par blocs), partitions W/S/F, QIM sur DCT pour F au pas Δ(B), LSB pour S et W, contrôle final
│   │   ├── dicom/           Amel     lecture sûre (dcm4che, échec fermé, délai de 30 s), écriture de la copie reconstruite
│   │   ├── stego/           Amel     jeton S : référence de dossier chiffrée (crypto.sealTokenS) dans la partition S
│   │   ├── fingerprint/     Nourhen  code de Tardos : génération, insertion, analyse des fuites
│   │   ├── watermark/       Nour     preuve W : charge MIT-W-v1 de 208 octets signée Ed25519, vérification en échec fermé
│   │   ├── audit/           Nourhen  journal d'audit chaîné, ancrage quotidien signé, alertes A1 à A7, rétention
│   │   └── api/rest/        Nour     RestApplication (@ApplicationPath("/api")), HealthResource, WhoAmIResource,
│   │                                 AuditChainSink (core → journal chaîné), DicomAuditAdapter (dicom → AuditSink)
│   ├── src/test/java/tn/medimagetrust/…   tous les tests, mêmes packages ; ArchitectureTest (ArchUnit)
│   ├── db/          migration/ (Flyway) : V1__audit_log.sql (journal chaîné), V2__audit_log_multi_tenant.sql
│   │                (registre des tenants, une chaîne par tenant, sécurité au niveau des lignes) ; test/run.sh
│   └── docs/        crypto.md, embedding.md, dicom.md, stego.md, fingerprint.md, watermark.md, audit.md
└── iam/             war     tn.medimage:medimage-iam    → iam-1.0.war   ← fournisseur d'identité (prompt 13)
    ├── src/main/java/tn/medimagetrust/iam/   IamApplication (hôte iam.<domaine>), password, mfa, throttle, keys,
    │                                         store, audit, oauth, rest, web, cli (voir iam/docs/iam.md) ; sans état
    ├── db/          migration/ (Flyway) : V3__iam.sql (comptes, révocations), V4__iam_stateless.sql (iam sans état :
    │                plus de codes ni de jetons stockés, compteurs partagés), V5__iam_multi_tenant.sql (tenant_id,
    │                identifiant unique par tenant, sécurité au niveau des lignes) ; test/run.sh
    └── docs/        iam.md
```

Responsables d'après la répartition du dossier (§10.1 : stéganographie et contrôle DICOM pour Amel).

## Rôle des trois modules

| Module | Packaging | Rôle |
|---|---|---|
| `core` | jar | Code commun aux deux WAR, embarqué dans leur `WEB-INF/lib` : filtre `@NoStore`, et le socle de sécurité (jetons PASETO, authentification, RBAC/ABAC, erreurs RFC 9457, journal sûr, événements d'audit). Voir « Socle de sécurité ». |
| `api` | war (`api-1.0.war`) | Tout le code développé : les cinq anciens modules devenus packages, `dicom` et `stego`, et l'API REST `/api`. |
| `iam` | war (`iam-1.0.war`) | Fournisseur d'identité **sans état** : OAuth 2.1 + PKCE `S256`, Argon2id (politique NIST appliquée par le serveur), TOTP, émission des jetons PASETO `v4.public`, codes et jetons de rafraîchissement PASETO `v4.local`, aucune session HTTP, `jwks.json`, rotation des clés ([`iam/docs/iam.md`](iam/docs/iam.md)). |
| `db` | jar (`db-migrate.jar`, hors des WAR) | Outil d'exploitation, pas un module applicatif : migrations Flyway des bases (`validate`, `migrate`, `info` ; `clean` refusé), lancé par `scripts/lib/db.sh` au déploiement, en CI et dans les tests SQL. Embarque seulement `flyway-core`, `flyway-database-postgresql` et le pilote PostgreSQL (dans `target/lib`), aux versions du POM parent : il figure dans le SBOM et dans la revue des dépendances. |

### Règle : ce qui est partagé par iam et api va dans core

Si iam a besoin plus tard de code d'api (par exemple crypto ou audit), ce code est **déplacé dans core** à ce
moment-là, parce qu'un WAR ne peut pas dépendre d'un autre WAR. On ne le copie jamais. Les règles ArchUnit d'iam
(`IamArchitectureTest`) refusent toute dépendance d'iam vers le code d'api : tout `tn.medimagetrust..` hors de `common` et
d'`iam`, donc aussi un package d'api créé plus tard (prouvé par `IamArchitectureRuleSelfTest`).

## Dépendances entre packages (gardées par ArchUnit)

Maven ne sépare plus les packages d'api : ce sont les tests d'architecture
(`api/src/test/java/tn/medimagetrust/ArchitectureTest.java`, ArchUnit 1.5.1) qui gardent les frontières des anciens
modules. Une violation rend la CI rouge.

```
api.rest           ──► tous les packages et core (rien ne dépend de api.rest)
fingerprint        ──► crypto, embedding
watermark          ──► crypto, embedding
stego              ──► crypto, embedding
dicom              ──► embedding        + org.dcm4che3 (seul package autorisé à utiliser dcm4che)
audit              ──► crypto
embedding          ──► (aucun)
crypto             ──► (aucun)
common.* (core)    ──► common.* seulement (ni api, ni iam) + JCA, Bouncy Castle (BLAKE2b), Jakarta EE
```

`dicom` émet ses événements de sécurité par l'interface `DicomAuditSink`, que la couche REST relie au journal
d'audit : c'est ce qui lui permet de ne dépendre que d'`embedding`.

| # | Règle | Module |
|---|---|---|
| 1 | Refus par défaut : toute méthode publique d'une classe `@Path`, ou annotée `@GET/@POST/@PUT/@DELETE/@PATCH`, porte `@RolesAllowed`, `@PermitAll` ou `@DenyAll` (sur elle ou sa classe). Vérifiée aussi sur une ressource de test volontairement non annotée (`ArchitectureRuleSelfTest`) | api, iam |
| 2 | `embedding` ne dépend d'aucun autre package du projet (il ne connaît aucune clé) | api |
| 3 | `crypto` ne dépend d'aucun autre package du projet | api |
| 4 | `audit` ne dépend que de `crypto` et de `common.audit` (format unique de la chaîne, partagé avec iam), d'aucun autre package de core | api |
| 5 | `fingerprint` et `watermark` ne dépendent que de `crypto` et d'`embedding`, pas l'un de l'autre | api |
| 6 | Seul `api.rest` peut dépendre de tous les packages ; rien ne dépend de `api.rest` ni de `iam` ; `common` (core) ne dépend ni d'api ni d'iam ; `iam` ne dépend que de `common` (tout le reste de `tn.medimagetrust..` est refusé, futur package compris) | api, iam |
| 7 | Aucun `System.out`, `System.err` ni `printStackTrace()` en production | api, iam |
| 8 | `java.util.Random` (et ses sous-classes autres que `SecureRandom`) interdit dans tout le code de production (`tn.medimagetrust..`, core et donc `common` compris) | api, iam |
| 9 | Aucun cycle entre les packages `tn.medimagetrust.*` | api |
| 10 | `dicom` ne dépend que d'`embedding` | api |
| 11 | `stego` ne dépend que de `crypto` et d'`embedding` (ni `watermark`, ni `fingerprint` : le kid et la version du jeton S sont fournis par l'appelant) | api |
| 12 | Seul `dicom` utilise `org.dcm4che3` : tout fichier DICOM passe par la lecture sûre | api |
| 13 | Seul `common.log` utilise `System.Logger` (y compris `System.getLogger`), `java.util.logging` ou `org.jboss.logging` : tout le reste écrit ses journaux par `SafeLog` | api, iam |
| 14 | Aucune classe de production n'utilise `java.sql.DriverManager`, `java.sql.Connection` (donc `prepareStatement`), `java.sql.Statement` (et sous-types) ni `javax.sql.DataSource` : tout accès aux données passe par un dépôt Jakarta Data, outil CLI compris ; ce que JDQL ne sait pas exprimer passe par la session du dépôt. Aucune exception | api, iam |
| 15 | Aucune classe n'appelle `getSession` ni `changeSessionId` d'une requête servlet, ni ne dépend de `HttpSession`, hors de `NoHttpSessionFilter` (qui les rend impossibles) : iam sans état | iam |
| 16 | Aucune classe de production (core compris) n'appelle le constructeur d'`AccessTokenVerifier` sans tenant (`Predicate<String>`) : il est réservé aux tests ; la production passe par `AccessTokenVerifier.ofTenants`, qui lit la liste de révocation dans le tenant du jeton | api, iam |

Les règles 1, 10, 11, 12, 13 et 14 sont aussi vérifiées sur des classes de test qui les violent volontairement
(`ArchitectureRuleSelfTest`) ; les règles 6, 14 et 15 d'iam aussi, sur des classes factices de stego, de dicom, d'un
package futur, d'un accès JDBC direct et d'une session HTTP (`IamArchitectureRuleSelfTest`).

Le simulateur de collusions (`CollusionSimulator`, `SimulationReport`, `SimulationMain`) est dans les **sources de
test** d'api : outil de CI, absent du WAR, ce qui garde les règles 7 et 8 sans exception.

## Socle de sécurité (core)

Le même code protège les deux WAR : les fournisseurs Jakarta REST (`@Provider`) de `medimage-core` sont découverts
dans `WEB-INF/lib`, et `web.xml` (api et iam) active le filtre de rôles de RESTEasy
(`resteasy.role.based.security=true`), qui applique `@RolesAllowed` d'après le `SecurityContext` installé par le jeton.

### Chaîne de traitement d'une requête

| Ordre (priorité) | Composant | Effet |
|---|---|---|
| avant correspondance, `AUTHENTICATION − 100` | `log.CorrelationIdFilter` | reprend `X-Correlation-ID` s'il vérifie `^[A-Za-z0-9-]{8,64}$`, sinon UUID ; propriété de requête, fil courant, en-tête de réponse |
| `AUTHENTICATION` | `security.AuthenticationFilter` | `Authorization: Bearer v4.public.…` → `MedImagePrincipal` ; sans en-tête : contexte anonyme imposé (celui du conteneur est remplacé) ; échec : 401 `Bearer error="invalid_token"` + audit `AUTH_TOKEN_REJECTED`. Décision explicite, refus par défaut ; jamais sur le chemin ni l'URI (`AuthenticationBypassTest`) |
| `AUTHORIZATION` | filtre de rôles RESTEasy | `@RolesAllowed` / `@PermitAll` / `@DenyAll` ; un refus sans principal devient 401 (`WebApplicationExceptionMapper`) |
| `AUTHORIZATION + 10` | `security.AttributeAuthorizationFilter` | `@RequireAttribute` : `etab` (paramètre de chemin) = `tid` du jeton (tenant), sinon **404** uniforme ; `amr` contient `otp`, sinon **403** ; audit `ACCESS_DENIED` |
| `AUTHORIZATION + 20` | `security.RecentAuthenticationFilter` | `@RequireRecentAuth(maxAgeSeconds = 300)` : `auth_time` trop ancien → 401 `Bearer error="insufficient_user_authentication", max_age=300` (RFC 9470) ; audit `REAUTH_REQUIRED` |
| démarrage | `security.SecurityAnnotationsFeature` | une annotation `@RequireAttribute` ou `@RequireRecentAuth` mal formée fait échouer le déploiement |
| erreurs | `error.*ExceptionMapper`, `ThrowableMapper`, `ErrorNoStoreFilter` | `application/problem+json` (RFC 9457), titre générique par statut, `Cache-Control: no-store` ; la cause d'un 500 est journalisée par `SafeLog`, jamais renvoyée |

### Vérification d'un jeton (`token.AccessTokenVerifier`)

Dans cet ordre, la moindre erreur donnant `InvalidTokenException` (message unique, sans cause ni trace) :
1. format : en-tête `v4.public.` contrôlé **avant** tout décodage (tout autre en-tête, `v4.local.`, `v3.`… est refusé :
   confusion d'algorithme), base64url canonique, 8 Kio au plus (4 Kio au plus dans l'en-tête HTTP) ;
2. identifiant de clé PASERK (`paserkId`) : pied `{"kid":"k4.pid.…"}` lu avant la signature, seulement pour choisir une
   clé **connue** du jeu d'iam (voir « Deux identifiants de clé » plus bas) ;
3. signature Ed25519 (JCA) sur `PAE("v4.public.", m, f, i)`, assertion implicite vide ;
4. `iss` égal à `medimage.iam.issuer` ; 5. `aud` contient `medimage.token.audience` ;
6. `nbf` ≤ maintenant + 30 s et `exp` > maintenant − 30 s ; 7. `exp − iat` ≤ 5 min ;
8. `tid` présent : UUID canonique en minuscules d'un tenant d'établissement (jamais la plateforme ; « default » de la
   phase 2 refusé) ;
9. `jti` présent et non révoqué **dans la liste du tenant `tid`** (`TokenRevocationList`) ; si le jeton porte une
   famille (`fam`, jetons d'iam), elle n'est pas révoquée non plus (rejeu d'un code ou d'un jeton de rafraîchissement,
   déconnexion).

Puis le filtre compare en temps constant `SHA-256(cookie __Secure-Fgp)` à la revendication `fph` (empreinte
anti-vol ; `FingerprintCookie` fournit à iam la génération et le cookie `HttpOnly; Secure; SameSite=Strict; Path=/`).
Le cookie est lu dans les en-têtes `Cookie` bruts et doit y figurer **une seule fois** : deux valeurs (même identiques,
séparées par `;` ou `,`, ou dans deux en-têtes) donnent 401, le client ne choisit pas celle que le serveur compare.
Le JSON du message et du pied est lu strictement : UTF-8 valide, clé en double refusée, rien après l'objet. `sub` doit
être un identifiant pseudonyme (`[A-Za-z0-9._:-]{1,64}`, jamais un nom ni une adresse).

### Échec fermé

| Situation | Effet |
|---|---|
| propriété `medimage.iam.jwks-url`, `medimage.iam.issuer` ou `medimage.token.audience` absente (ou URL non https) | signalé **une fois** au démarrage ; toute requête authentifiée refusée (401) ; `@PermitAll` accessible |
| aucune implémentation de `TokenRevocationList` (`Instance` non résolue) | toute requête authentifiée refusée ; health accessible |
| aucun `AuditSink`, ou écriture d'audit impossible | requête authentifiée refusée ; événement DICOM → fichier rejeté |
| iam injoignable | jeu de clés en cache 5 min, servi jusqu'à 1 h après expiration, puis refus ; relecture sur identifiant de clé PASERK inconnu au plus toutes les 30 s |
| erreur interne dans un filtre | refus |

### Configuration (propriétés système)

Posées par `scripts/wildfly/api-properties.cli` à partir de `scripts/wildfly/dev.properties` et `prod.properties`
(prompt 08) :

| Propriété | Rôle | dev | prod |
|---|---|---|---|
| `medimage.iam.jwks-url` | URL **https** du jeu de clés publiques d'iam (JWK Ed25519, RFC 8037) | `https://iam.medimage.localhost/.well-known/jwks.json` | `https://iam.<domaine>/.well-known/jwks.json` |
| `medimage.iam.issuer` | émetteur attendu (`iss`) | `https://iam.medimage.localhost` | `https://iam.<domaine>` (par exemple `https://iam.medimage-trust.dev`) |
| `medimage.token.audience` | audience attendue (`aud`) | `medimage-api` | `medimage-api` |

Propriétés d'iam (prompt 13), posées par `scripts/wildfly/iam-properties.cli` et `iam-keys.cli` ; une propriété
obligatoire absente ou invalide rend toute opération OAuth indisponible (503), sans bloquer le déploiement :

| Propriété | Rôle | Défaut | dev |
|---|---|---|---|
| `medimage.iam.client-id` | identifiant du client PWA (client public, PKCE obligatoire) | obligatoire | `medimage-pwa` |
| `medimage.iam.redirect-uris` | liste **exacte** des `redirect_uri` (virgules, `https`, sans fragment ni joker) | obligatoire | `https://www.medimage.localhost/connexion/retour` |
| `medimage.iam.allowed-origins` | origines permises (`Origin`) pour `/oauth/token` en rafraîchissement, `/oauth/revoke`, `/logout` | obligatoire | `https://www.medimage.localhost` (origine de la PWA seulement ; une origine admin sera ajoutée avec l'interface d'administration) |
| `medimage.iam.cookie-domain` | attribut `Domain` du cookie `__Secure-Fgp` (domaine commun à iam et api, sans point initial) ; l'hôte de l'émetteur, des `redirect_uri` et des origines doit en faire partie | obligatoire | `medimage.localhost` |
| `medimage.iam.access-token-ttl` | durée d'un jeton d'accès, en secondes (300 au plus) | `300` | — |
| `medimage.iam.refresh-idle`, `medimage.iam.refresh-max` | inactivité et durée maximale d'une famille de rafraîchissement, en secondes | `900`, `28800` | — |
| `medimage.iam.trusted-proxies` | mandataires de confiance pour `X-Forwarded-For` (adresses, virgules) | vide (en-tête ignoré) | — |
| `medimage.iam.keystore.path` | magasin PKCS#12 des clés (Ed25519, AES du TOTP) ; mot de passe dans la variable d'environnement `MEDIMAGE_IAM_KEYSTORE_PASSWORD` | obligatoire | `/opt/medimage/iam/iam-keys.p12` |

`medimage.iam.issuer` est commune à api et iam. Sources de données (`scripts/wildfly/iam-datasources.cli`) :
`java:jboss/datasources/MedImageDS` pour api (compte membre de `revocation_reader`, `api_app` et `app_role` ; unité `api` : données métier et audit ; lecture de `revoked_token` par
`common.security.RepositoryTokenRevocationList`, bean CDI de core, sur l'unité de persistance `revocation`) et
`java:jboss/datasources/MedImageIamDS` pour iam (unité `iam` : écriture dans `revoked_token` — révocations, usages
uniques des codes et jetons de rafraîchissement, familles —, comptes, compteurs de ralentissement, audit) :
une seule liste de révocation, lue par le bean de core avec le rôle `revocation_reader` dans api comme dans iam.
Accès aux données par des dépôts Jakarta Data (Hibernate ORM 7.4.13.Final de WildFly 42, `hibernate-processor` de la
même version) : voir `iam/docs/iam.md`, « Accès aux données : Jakarta Data ». Mots de passe :
aléatoires en dev, gardés dans `$MIT_BASE/iam` ; en prod, tirés sur le serveur par `scripts/prod/bootstrap-postgres.sh`
et gardés dans le magasin d'identifiants Elytron `medimage-db` (`scripts/wildfly/iam-datasources-prod.cli`).
`install-wildfly.sh` applique ces scripts, crée le magasin de clés (dev : dans le job CD, jamais commité) et
`deploy.sh` sonde `https://iam.<domaine>/health`, `/.well-known/jwks.json` et
`/.well-known/oauth-authorization-server`.

### Rôles (`security.Roles`)

Repris du dossier v2.6 (§1.4 et §2.1) : `clinicien`, `specialiste`, `chercheur`, `responsable_securite`,
`administrateur`, `service`. Un rôle inconnu présent dans un jeton est ignoré. Aucune autre chaîne de rôle n'est écrite
dans le code.

### Vecteurs de test officiels (`core/src/test/resources/vectors/`)

Téléchargés le 30/11/2026, branche `master` :

| Fichier | URL | SHA-256 |
|---|---|---|
| `v4.json` | https://raw.githubusercontent.com/paseto-standard/test-vectors/master/v4.json | `0b72948b65d1f73f574c9ad2aa3481ec27bf8c632f5f6e1596cd41f5b9703387` |
| `k4.pid.json` | https://raw.githubusercontent.com/paseto-standard/test-vectors/master/PASERK/k4.pid.json | `b5735e8734e17afe2da884b7ce76aa79e2d34b6be27834c7f1d6b7c1304d911d` |
| `k4.lid.json` (iam sans état) | https://raw.githubusercontent.com/paseto-standard/test-vectors/master/PASERK/k4.lid.json | `f538636eb121dfa6568f8c71fd567128d1ac29cd6bbdd9849424960c6153741d` |

Le dépôt `paseto-standard/paserk` ne contient pas de dossier de vecteurs : ses vecteurs sont publiés dans
`paseto-standard/test-vectors`, dossier `PASERK/`. Tous les cas `v4.public` (4-S-1 à 4-S-3, vérifiés et re-signés à
l'identique) et tous les cas `expect-fail` (4-F-1 à 4-F-5) passent, ainsi que les 5 vecteurs `k4.pid`. Pour
`v4.local` (`PasetoV4LocalVectorsTest`) : les 9 cas 4-E-1 à 4-E-9 se déchiffrent et se rechiffrent à l'identique
(nonce du vecteur), les 5 cas `expect-fail` sont refusés ; les 5 vecteurs `k4.lid` passent (`PaserkLidVectorsTest`).
Licence des vecteurs du dépôt `paseto-standard/test-vectors` : ISC.

## Multi-tenant

Un tenant = un établissement. Une seule base partagée ; chaque ligne porte son tenant. Deux niveaux d'isolation,
indépendants : une erreur de l'un est arrêtée par l'autre.

| Niveau | Mécanisme | Où |
|---|---|---|
| 1. Application | Hibernate `@TenantId` sur chaque entité (colonne `tenant_id`, `updatable = false`) : filtre ajouté à toute lecture, valeur posée à toute écriture ; la session est ouverte avec le tenant de l'opération (`DataSessions.inTransaction(tenant, …)`) | `core.data.DataSessions`, entités d'iam et `RevokedToken` |
| 2. Base | Sécurité au niveau des lignes `ENABLE` + `FORCE` (le propriétaire y est soumis) : `tenant_id = medimage_current_tenant()`, en lecture (`USING`) et en écriture (`WITH CHECK`). `DataSessions` pose `set_config('medimage.tenant_id', <uuid>, true)` au début de chaque transaction ; réglage absent : aucune ligne (échec fermé). Aucun rôle d'application n'a `BYPASSRLS` | `api/db/migration/V2__audit_log_multi_tenant.sql`, `iam/db/migration/V5__iam_multi_tenant.sql` |

**D'où vient le tenant.** Côté api : **uniquement** du `tid` du jeton d'accès vérifié (`MedImagePrincipal.tid()`).
Côté iam : du tenant choisi à la connexion (paramètre `tenant` de `/oauth/authorize`), puis du `tid` du code, du
jeton de rafraîchissement ou du jeton d'accès, tous authentifiés. **Jamais** d'un en-tête, d'un paramètre ou d'un
chemin fourni par le client pour une ressource : un paramètre de chemin d'établissement (`@RequireAttribute(name =
"etab", source = PATH_PARAM)`) est comparé au `tid`, et une différence donne le 404 uniforme (comme une ressource
inexistante). Le tenant plateforme (UUID nul, `TenantIds.PLATFORM`) ne porte que ce qui précède l'identification d'un
tenant ou ne lui appartient pas (compteurs de ralentissement par adresse, rotation des clés, jeton refusé) ; aucun
compte ni jeton ne le porte.

**Règle pour toute table, présente ou future (api comprise).** Toute nouvelle table de données d'api ou d'iam :

1. a une colonne `tenant_id UUID NOT NULL REFERENCES tenant (id)` ; ses clés et contraintes d'unicité commencent par
   `tenant_id` quand l'unicité est propre au tenant ;
2. a la sécurité au niveau des lignes `ENABLE` **et** `FORCE`, avec une politique
   `USING (tenant_id = medimage_current_tenant()) WITH CHECK (tenant_id = medimage_current_tenant())` ;
3. est lue et écrite par une entité dont le champ `tenant_id` porte `@TenantId`, par un dépôt ouvert par
   `DataSessions.inTransaction(tenant, …)` avec le tenant du jeton vérifié ;
4. a son test SQL (lignes d'un autre tenant invisibles, écriture dans un autre tenant refusée, aucune ligne sans
   tenant de session) dans `db/test/`.

Seule exception : le registre `tenant` (identifiants opaques, nom, statut), sans sécurité au niveau des lignes,
propriété de `platform_owner` (`NOLOGIN`), lisible par iam, modifiable par `iam_admin` seulement, illisible par api.

**Journal d'audit.** Une chaîne de hachage par tenant : `seq` et `prev_hash` propres au tenant, clé
`(tenant_id, seq)`, genèse `AuditChainFormat.genesis(tenant)` = `audit_genesis(tenant)` (SHA-256 de `MIT-LOG-v1`, d'un
octet nul, de 32 octets nuls et de `{"tid":"<uuid>"}`) : une entrée ne peut pas être déplacée d'une chaîne à une autre.
La chaîne écrite avant la migration reste celle du tenant par défaut (genèse à zéro, `tenant.legacy_chain`). Purge de
rétention : `audit_purge_through(tenant, seq)`.

**Révocations.** Clé `(tenant_id, jti)` de `revoked_token` : une révocation, un usage unique ou une famille révoquée
dans un tenant est sans effet dans un autre. `AccessTokenVerifier.ofTenants` lit la liste dans le tenant du `tid`.

**Migration.** `api/db/migration/V2__audit_log_multi_tenant.sql` puis `iam/db/migration/V5__iam_multi_tenant.sql`,
appliquées par Flyway au déploiement (« Base de données » de `docs/mise-en-production.md`). Les lignes existantes reçoivent le tenant par défaut (le « tid par défaut » de la phase 2 devient ce
vrai tenant, l'exploitant le renomme) ; les jetons portant `tid = default` sont refusés après la mise à jour
(reconnexion). Création d'un tenant : `scripts/iam/create-account.sh --create-tenant <nom> …`
([`iam/docs/iam.md`](iam/docs/iam.md), « Multi-tenant »).

## Commandes

Prérequis : JDK 25 (`JAVA_HOME` doit pointer vers lui) et Maven 3.9. Depuis la racine du dépôt :

```
mvn -B -f middleware/pom.xml clean verify                                  # tout : tests, ArchUnit, deux WAR
mvn -B -f middleware/pom.xml -pl api test -Dtest='tn.medimagetrust.embedding.**'   # un package
mvn -B -f middleware/pom.xml -pl api test -Dgroups=SEC-M01                 # tests liés à une exigence (tags JUnit)
mvn -B -f middleware/pom.xml -pl api test "-Dgroups=memory" "-DargLine=-Xmx300m"   # budget mémoire 36 Mpx
MEDIMAGE_CORPUS_DIR=~/medimage-corpus mvn -B -f middleware/pom.xml -pl api -am verify -Dgroups=corpus   # corpus réel (docs/CORPUS.md)
mvn -B -f middleware/pom.xml -pl api test -Dtest='tn.medimagetrust.Architecture*'  # règles d'architecture
mvn -B -f middleware/pom.xml -DskipTests package                           # api-1.0.war et iam-1.0.war
mvn -B -f middleware/pom.xml -pl api -am test-compile exec:java "-Dexec.args=3000 target/reports"   # simulation SEC-D04 (réacteur, sans install)
```

Les tests `memory` et `corpus` sont exclus par défaut ; un profil activé par `-Dgroups` lève cette exclusion. Les
tests `corpus` sont ignorés si `MEDIMAGE_CORPUS_DIR` est absent ; le corpus se télécharge par
`scripts/corpus/fetch-corpus.sh` (aucun fichier `.dcm` dans le dépôt).

## Les deux WAR

Le script fourni `add-api.cli` déploie `${api.name}-${api.version}.war` :

| WAR | `api.name` | `api.version` | Fichier | Contexte REST |
|---|---|---|---|---|
| api | `api` | `1.0` | `api/target/api-1.0.war` | `/api` |
| iam | `iam` | `1.0` | `iam/target/iam-1.0.war` | racine de l'hôte `iam-host` (`iam.<domaine>`) |

api et iam sont deux **hôtes distincts** (dossier v2.6, §7.1) : `api-host` (`api.<domaine>`) et `iam-host`
(`iam.<domaine>`), créés par `add-api.cli` avec les propriétés `api.*` puis `iam.api.*`. Émetteur
`https://iam.<domaine>` ; cookie `__Secure-Fgp` avec `Domain=<domaine>` (il doit atteindre api), cookie
`__Host-mit-refresh` sans `Domain` (hôte d'iam seulement).

Ces valeurs sont à reprendre dans les futurs fichiers `.properties` de dev et de prod. Les deux WAR embarquent
`WEB-INF/lib/medimage-core-0.1.0-SNAPSHOT.jar`.

## Versions gérées par le parent

| Élément | Version |
|---|---|
| `tn.medimage:medimage-core` | `${project.version}` (0.1.0-SNAPSHOT) |
| `org.junit.jupiter:junit-jupiter` | 5.11.4 (`test`) |
| `jakarta.platform:jakarta.jakartaee-api` | 11.0.0 (`provided`) |
| `com.tngtech.archunit:archunit-junit5` | 1.5.1 (`test`) |
| `org.dcm4che:dcm4che-core` | 5.35.2, dépôt `https://www.dcm4che.org/maven2/` limité au groupe `org.dcm4che` (voir [`api/docs/dicom.md`](api/docs/dicom.md)) |
| `org.slf4j:slf4j-api` | 2.0.18 (`provided`, fourni par WildFly ; exclu de dcm4che-core) |
| `org.bouncycastle:bcprov-jdk18on` | 1.87 (`compile` dans core, donc embarqué dans les deux WAR ; seul `Blake2bDigest` est utilisé, pour `k4.pid`) |
| `org.jboss.resteasy:resteasy-core` | 7.0.6.Final (`test` : `RuntimeDelegate` pour les tests sans serveur ; fourni par WildFly) |
| `org.eclipse.parsson:parsson` | 1.1.9 (`test` : implémentation JSON-P hors serveur ; fournie par WildFly) |
| `maven-surefire-plugin` | 3.5.2 |
| `maven-war-plugin` | 3.4.0 |
| `exec-maven-plugin` | 3.5.0 |

## Documentation des packages

- [`api/docs/droits.md`](api/docs/droits.md) : matrice des droits, ordre des contrôles.
- [`api/docs/schema.md`](api/docs/schema.md) : tables métier, registre des clés, dépôt entre établissements.
- [`api/docs/images.md`](api/docs/images.md) : import, aperçu, masque et décision RONI.
- [`api/docs/emission.md`](api/docs/emission.md) : émission, mode dégradé, export de recherche, réception.
- [`api/docs/controle-copies.md`](api/docs/controle-copies.md) : vérification, extraction du lien, analyse d'une fuite.
- [`api/docs/stockage.md`](api/docs/stockage.md) : KEK, export, fichiers chiffrés, mémoire et file, mode dégradé.
- [`api/docs/crypto.md`](api/docs/crypto.md) : hiérarchie des clés (KEK seule), formats HKDF et AAD, API.
- [`api/docs/embedding.md`](api/docs/embedding.md) : profil 4 (RONI par blocs, argument de stabilité du masque, remplissage), Δ(B), mode signé, condensats, `FBlockChannel`, bilan mémoire, décisions de conception, limites connues.
- [`api/docs/dicom.md`](api/docs/dicom.md) : lecture sûre (ordre des contrôles, motifs de rejet), écriture de la copie, décisions de conception, écarts avec le dossier v2.6.
- [`api/docs/stego.md`](api/docs/stego.md) : format 2 du jeton S (aucun octet en clair), indistinguabilité, extraction en échec fermé, écart avec le dossier v2.6.
- [`api/docs/fingerprint.md`](api/docs/fingerprint.md) : code de Tardos v2.4 sur `FBlockChannel`, simulation SEC-D04.
- [`api/docs/watermark.md`](api/docs/watermark.md) : charge W de 208 octets, cohérence avec embedding, écarts.
- [`api/docs/audit.md`](api/docs/audit.md) : journal chaîné, ancrage quotidien, contrôles quotidiens, alertes.
- [`iam/docs/iam.md`](iam/docs/iam.md) : fournisseur d'identité (points d'accès, mots de passe, TOTP, ralentissement, jetons, clés Elytron, base, tests, limites).

## Comment crypto et fingerprint travaillent ensemble

- `CryptoPrf` (package fingerprint) adapte `CryptoService` : `hmac` → `kfHmac(kid)` ; `commit128` →
  `computeFCommit(kid, ...)`. L'engagement `fCommit` n'a donc qu'une implémentation, celle de crypto.
- Le kid est un entier sur 16 bits (`tn.medimagetrust.crypto.Kid`), le même que dans W, S et les ancrages du journal.

### Deux identifiants de clé, deux noms

| Nom dans le code | Valeur | Où | Format inchangé |
|---|---|---|---|
| `kid` (`crypto.Kid`, `int`) | entier de 16 bits, version de la KEK et des clés dérivées | api : charge W, jeton S (AAD), ancrages du journal, registre des clés publiques | octets 1 et 2 de W, gros-boutiste |
| `paserkId` (`String`) | identifiant PASERK `k4.pid.…` de la clé publique Ed25519 qui signe les jetons d'accès | core : `Footer`, `JwkSet`, `PublicKeyResolver`, `JwksKeyResolver` | champ JSON `kid` du pied PASETO et du JWK |

Les deux ne se convertissent pas l'un dans l'autre et ne désignent pas les mêmes clés : `kid` désigne une version de la
KEK d'un établissement, `paserkId` une clé de signature des jetons d'iam. Le nom JSON `kid` reste imposé par PASETO et
JWK ; seul le code Java porte un nom distinct.
- `FingerprintService.forKid(crypto, kid)` crée un service lié à un kid. Le kid de l'émission doit être enregistré
  avec l'émission (registre SEC06) : pour analyser une ancienne copie après rotation, il faut recréer le service avec
  ce kid.

## Écarts connus avec la v2.4

| Sujet | État actuel | Attendu par la v2.4 | Suite |
|---|---|---|---|
| Watermark ↔ registre | B_eff, clé publique du kid et version du jeton S sont fournis par l'appelant ; le registre réel n'est pas encore branché | lecture du registre à l'étape d'intégration (prompt 14) | Nour, Amel |
| Vérification de W | clé dérivée de la KEK locale, pas le registre des clés publiques | registre des clés publiques (§4.2, SEC-K05) | Nour |
| Production des clés | KEK dans un credential store Elytron (`KekStore`), mot de passe masqué ; le masquage n'est pas une protection (`api/docs/stockage.md`) | credential store ouvert par un mot de passe masqué (§8.2, §8.6) : conforme | Azure Key Vault en v2 |
| Découverte de `NoStoreFilter` | vérifiée sans serveur (`NoStoreFilterPackagingTest`) ; contrôlée sur serveur par le test de fumée de `scripts/deploy.sh` (job CD dev), **pas encore exécuté** | en-tête `Cache-Control: no-store` sur `/api/health` et `/iam/health` | premier passage du job CD dev |
| Test de fumée `/api/whoami` | endpoint livré (`WhoAmIResource`, `@RolesAllowed` tous rôles) : sans jeton, 401 `application/problem+json`. La tolérance du 404 reste dans `scripts/deploy.sh` et `LoadBench` (`TODO(prompt-12)`), hors du périmètre de ce prompt | contrôle strict | retirer la tolérance au prochain passage sur `scripts/` |
| Liste de révocation | `RepositoryTokenRevocationList` (core, table `revoked_token`, dépôt Jakarta Data) : bean CDI sur l'unité `revocation` ; base injoignable : tout jeton est refusé (échec fermé). Une source `MedImageDS` non déclarée fait échouer le déploiement (dépendance de l'unité de persistance) | source de données configurée sur le serveur (`iam-datasources.cli`) | installation |
| Émission des jetons | iam émet les jetons et publie `/.well-known/jwks.json` (prompt 13) ; pas de page de connexion (la PWA poste vers `/oauth/authorize`) ; non exécuté sur un WildFly réel | page de connexion d'iam (EP01) | prompt dédié |
| Journal d'audit | `AuditChainSink` écrit dans la table `audit_log` (`PostgresAuditStore`) ; alertes inscrites dans la chaîne et signalées dans le journal du serveur ; fenêtres de comptage propres à une instance | alertes livrées au responsable sécurité | phase 4b |
| Schéma de la chaîne | `audit.EventType` est la seule liste des types de la chaîne (recopiée dans le `CHECK` SQL) ; chaque type commun y a une image testée (`AuditAdaptersTest`) : `TOKEN_REVOKED` → `LOGOUT`, `DOWNLOAD` → `COPY_DOWNLOADED`, `EMISSION` → `COPY_ISSUED`. Seuls regroupements, figés par le test : `LOGIN_FAILURE` et `MFA_FAILURE` → `AUTH_FAILURE` (alertes A1, A1B), refus → `ACCESS_DENIED`. Pas de champ « motif » : le type exact et le motif (ou la ressource) sont gardés dans `resource` (`TYPE:motif`) | chaîne persistante | prompt 14 |
| TLS du jeu de clés en dev | `JwksKeyResolver` exige https : `tune_dev_trust` (`scripts/lib/common.sh`) fait confiance au certificat autosigné de dev, en dev seulement | lecture du jeu de clés d'iam | fait, vérifié par le banc `e2e-iam` |
| Découverte des fournisseurs de core | filtres, mappers et beans CDI de core vérifiés sans serveur ; leur découverte réelle par WildFly (comme `NoStoreFilter`) n'est **pas encore exécutée** sur serveur | 401 sur `/api/whoami`, `X-Correlation-ID` sur toutes les réponses | premier passage du job CD dev |
| iam | fournisseur d'identité (prompt 13) ; écarts et limites dans `iam/docs/iam.md` (SHA3-224 côté client retiré, ralentissement du dossier, TOTP pour tous les rôles, PKCS#12 plutôt que credential-store) | — | — |

Écarts propres à embedding (B = 16 hors plage, bruit et JPEG Q75 sous 95 % des bits, SEC-M03 c) : voir
[`api/docs/embedding.md`](api/docs/embedding.md), section « Limites connues ».

Déjà corrigés : jeton S (AAD et sous-clé par émission), dérivation de toutes les clés depuis la seule KEK, kid sur
16 bits (crypto) ; code F en DCT/QIM sur `FBlockChannel` au lieu du LSB v2.3 (fingerprint) ; budget mémoire à 36 Mpx,
pas QIM proportionnel à la profondeur Δ(B) et copie en entier signé 16 bits sur fond nul ou saturé (embedding) ; pipeline CI/CD complet, déclenché sur toutes les branches (prompt 08, [`docs/ci-cd.md`](../docs/ci-cd.md)).

## Points tranchés en équipe

| Point | Décision | Source |
|---|---|---|
| Insertion | DCT/QIM pour F, puis LSB pour S et W (implémenté dans `embedding`) | v2.4 §4.1 |
| AAD du jeton S | `MIT-S-v1 ‖ version ‖ emissionId ‖ issuerId ‖ kid` (`CryptoService.sealTokenS`, format 2 : S sans octet en clair, voir `api/docs/stego.md`) | v2.4 §8.2, écart à reporter dans la v2.7 |
| Révocation d'une clé de signature | refus de toutes les copies signées par un kid révoqué, même antérieures à la révocation : la date de W est écrite par le signataire et une clé révoquée est présumée compromise ; exception d'api pour une copie inscrite au registre avant la révocation, avec la même empreinte de W (voir `api/docs/watermark.md`) | v2.6 §8.4 (V4), écart à reporter dans la v2.7 |
| Format de W | charge binaire fixe `MIT-W-v1` de 208 octets, signature Ed25519 sur `MIT-W-v1 ‖ 0x00 ‖ octets 0 à 143` | v2.4 §8.3 |
| Rôles dans `ATTRIBUTION.md` | Nour watermarking, Nourhen fingerprinting, Amel stéganographie | v2.4 §10.1 |
| Structure Maven | trois modules : core, api, iam ; frontières entre packages gardées par ArchUnit | décision d'architecture |
