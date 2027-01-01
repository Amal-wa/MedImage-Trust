# Middleware

Le serveur de MedImage-Trust : deux applications Jakarta EE 11 (Java 25, WildFly 42) et leurs outils.

## Modules

| Module | Produit | Rôle |
|---|---|---|
| [`core`](core/README.md) | jar, dans les deux WAR | jetons, filtres de sécurité, erreurs, journal sûr |
| [`api`](api/README.md) | `api-1.0.war` | images, marques, émission, vérification, audit, clés |
| [`iam`](iam/README.md) | `iam-1.0.war` | connexion, comptes, émission des jetons |
| [`db`](db/README.md) | `db-migrate.jar` | migrations de la base ; outil, hors des WAR |

`api` répond sur `api.<domaine>` sous `/api`. `iam` répond sur `iam.<domaine>`, à la racine. Ce sont deux hôtes distincts.

Un WAR ne peut pas dépendre d'un autre : ce que partagent api et iam va dans `core`, jamais en copie.

## Construire et tester

Prérequis : JDK 25 (`JAVA_HOME`) et Maven 3.9. Depuis la racine du dépôt :

```shell
mvn -B -f middleware/pom.xml clean verify         # tests, règles d'architecture, WAR
mvn -B -f middleware/pom.xml -DskipTests package  # WAR et outils seulement
```

Certains groupes de tests ne tournent pas par défaut :

| Groupe | Commande (depuis la racine) | Il faut |
|---|---|---|
| `postgres` | `mvn -B -f middleware/pom.xml -pl api,iam -am test "-Dgroups=postgres" "-Dsurefire.failIfNoSpecifiedTests=false"` | Docker |
| `memory` | `mvn -B -f middleware/pom.xml -pl api -am test "-Dgroups=memory" "-DargLine=-Xmx300m" "-Dsurefire.failIfNoSpecifiedTests=false"` | — |
| `corpus` | `mvn -B -f middleware/pom.xml -pl api -am verify "-Dgroups=corpus"` | le [corpus](../docs/CORPUS.md) et `MEDIMAGE_CORPUS_DIR` |
| `objectifs` | `mvn -B -f middleware/pom.xml -pl api -am test "-Dgroups=objectifs" "-Dsurefire.failIfNoSpecifiedTests=false"` | Docker, le [corpus](../docs/CORPUS.md) et `MEDIMAGE_CORPUS_DIR` |

Les versions des bibliothèques et des plugins sont dans [`pom.xml`](pom.xml), et nulle part ailleurs. Hibernate et Elytron suivent
WildFly : la CI le contrôle.

## Règles d'architecture

ArchUnit les vérifie à chaque build ([`ArchitectureTest`](api/src/test/java/tn/medimagetrust/ArchitectureTest.java),
[`IamArchitectureTest`](iam/src/test/java/tn/medimagetrust/iam/IamArchitectureTest.java)). Une violation fait échouer la CI. Des classes
fautives, écrites exprès, prouvent que les règles principales détectent bien l'erreur.

```
api.*         → tous les packages d'api et core
fingerprint   → crypto, embedding
watermark     → crypto, embedding
stego         → crypto, embedding
dicom         → embedding, dcm4che
audit         → crypto, common.audit
embedding     → rien
crypto        → rien
common (core) → rien du projet
iam           → core
```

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

## Multi-tenant

Un tenant = un établissement. Une seule base partagée ; chaque ligne porte son tenant. Deux niveaux d'isolation,
indépendants : une erreur de l'un est arrêtée par l'autre.

| Niveau | Mécanisme | Où |
|---|---|---|
| 1. Application | Hibernate `@TenantId` sur chaque entité (colonne `tenant_id`, `updatable = false`) : filtre ajouté à toute lecture, valeur posée à toute écriture ; la session est ouverte avec le tenant de l'opération (`DataSessions.inTransaction(tenant, …)`) | `core.data.DataSessions`, toutes les entités d'api et d'iam, sauf le registre `tenant` |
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

Deux exceptions. `platform_kek` (clés de la plateforme, sans leur contenu) n'appartient à aucun établissement. Le registre `tenant`
(identifiants opaques, nom, statut) n'a pas de sécurité au niveau des lignes ; il est la propriété de `platform_owner` (`NOLOGIN`), lisible par iam, modifiable par `iam_admin` seulement, illisible par le compte de WildFly pour api.

**Journal d'audit.** Une chaîne de hachage par tenant : `seq` et `prev_hash` propres au tenant, clé
`(tenant_id, seq)`, genèse `AuditChainFormat.genesis(tenant)` = `audit_genesis(tenant)` (SHA-256 de `MIT-LOG-v1`, d'un
octet nul, de 32 octets nuls et de `{"tid":"<uuid>"}`) : une entrée ne peut pas être déplacée d'une chaîne à une autre.
La chaîne écrite avant la migration reste celle du tenant par défaut (genèse à zéro, `tenant.legacy_chain`). Purge de
rétention : `audit_purge_through(tenant, seq)`.

**Révocations.** Clé `(tenant_id, jti)` de `revoked_token` : une révocation, un usage unique ou une famille révoquée
dans un tenant est sans effet dans un autre. `AccessTokenVerifier.ofTenants` lit la liste dans le tenant du `tid`.

Créer un tenant : [Mise en production](../docs/mise-en-production.md#étape-3--premier-tenant-et-premier-administrateur).

## Propriétés du serveur

Les scripts posent ces propriétés à partir de `scripts/wildfly/dev.properties` et `prod.properties`.

- Vérification des jetons : [socle de sécurité](core/docs/socle-securite.md#configuration).
- Connexion et clés d'iam : [iam](iam/docs/iam.md#configuration).

## Deux identifiants de clé

| Nom dans le code | Valeur | Désigne |
|---|---|---|
| `kid` | entier de 16 bits | une version de la clé d'un établissement (marques W et S, ancrages) |
| `paserkId` | texte `k4.pid.…` | une clé d'iam qui signe les jetons d'accès |

Ils ne se convertissent pas l'un dans l'autre. Le champ JSON s'appelle `kid` dans les deux cas : PASETO et JWK l'imposent.
