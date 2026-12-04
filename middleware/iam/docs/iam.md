# iam : fournisseur d'identité (prompt 13)

iam authentifie (OAuth 2.1, code d'autorisation + PKCE `S256` ; mot de passe + TOTP) et émet les jetons d'accès
PASETO `v4.public` que vérifient api et iam par `AccessTokenVerifier` de core. Exigences : SEC01, SEC02, SEC07
(dossier v2.6 §7, §8.2, annexe des exigences). Schéma : [`../db/001_iam.sql`](../db/001_iam.sql).

## Packages

```
tn.medimagetrust.iam
├── IamApplication           racine de l'hôte iam-host (iam.<domaine>) : émetteur https://iam.<domaine>
├── HealthResource           GET /health (sonde https://iam.<domaine>/health du test de fumée)
├── IamComponents            assemblage (propriétés système, unité de persistance iam, clés) construit à la première requête
├── IamProducers             AuditSink (audit_log) pour les filtres de core (aucune liste de révocation propre)
├── IamSecurityConfiguration filtre de core dans iam : clés locales publiées, audience medimage-iam
├── password/   PasswordPolicy (NFKC, longueur, liste NCSC, mots du service), PasswordHasher (Argon2id, PHC)
├── mfa/        Totp (RFC 6238), TotpSecretCipher (AES-256-GCM), RecoveryCodes, MfaService (enrôlement)
├── throttle/   ThrottlePolicy, MemoryThrottle (IP, identifiants inconnus), ClientAddress
├── keys/       SigningKeyProvider, KeySchedule (publication puis activation), KeyStoreSigningKeyProvider (PKCS#12)
├── data/       IamPersistence (unité iam hors serveur : CLI, tests), NoJsonFormatMapper
├── store/      Account, IamStore ; data/ : entités, IamRepository (Jakarta Data), RepositoryIamStore
├── audit/      data/ : AuditLogEntry, AuditRepository (Jakarta Data), RepositoryAuditSink (audit_log, AuditChainFormat)
├── oauth/      OAuthSettings, Pkce, LoginService, TokenIssuer, OAuthService, OAuthError
├── rest/       OAuthResource, LogoutResource, ReauthResource, MfaResource, WellKnownResource, HttpSupport
└── cli/        CreateAccount (outil de création de compte, scripts/iam/create-account.sh)
```

## Points d'accès

iam a son propre hôte virtuel, `iam-host`, alias `iam.<domaine>` (dossier v2.6, §7.1), distinct de l'hôte d'api
(`api.<domaine>`). Le WAR y est servi à la racine (`default-web-module` de l'hôte, `scripts/wildfly/add-api.cli`
appliqué avec les propriétés `iam.api.*`) ; il n'a pas de `jboss-web.xml`. Chemins relatifs à
`https://iam.<domaine>` : par exemple `https://iam.<domaine>/oauth/token`. L'émetteur n'a pas de chemin : les
métadonnées RFC 8414 sont à `https://iam.<domaine>/.well-known/oauth-authorization-server` (§3). iam ne répond pas
sur l'hôte d'api ni sur le domaine nu, et api ne répond pas sur l'hôte d'iam : le test de fumée le vérifie (404).

| Méthode et chemin | Accès | Rôle |
|---|---|---|
| `POST /oauth/authorize` | `@PermitAll` | identifiant, `password` (sous TLS), `totp` ou `recovery_code`, `client_id`, `redirect_uri` (égalité exacte), `state`, `code_challenge`, `code_challenge_method=S256` ; 303 vers la `redirect_uri` avec `code`, `state` et `iss` (RFC 9207) |
| `POST /oauth/token` | `@PermitAll` | `authorization_code` (PKCE) ; `refresh_token` (cookie `__Host-mit-refresh`, `Origin` de la liste blanche) ; tout autre `grant_type` : `unsupported_grant_type` |
| `POST /oauth/revoke` (RFC 7009), `POST /logout` | `@PermitAll`, `Origin` exigée | révoquent le `jti` présenté et la famille de rafraîchissement, effacent les deux cookies, émettent `TOKEN_REVOKED` (chaîne : `LOGOUT`) |
| `POST /reauth` | `@RolesAllowed` | mot de passe et TOTP ; nouveau jeton, `auth_time` à jour ; l'ancien est révoqué |
| `POST /mfa/enroll`, `POST /mfa/confirm` | `@RolesAllowed` + `@RequireRecentAuth` | nouveau secret en attente, URI `otpauth://` une fois ; activation après un code juste, 10 codes de secours une fois |
| `GET /.well-known/jwks.json` | `@PermitAll` | clés publiées (`JwkSet` de core), `Cache-Control: public, max-age=300` |
| `GET /.well-known/oauth-authorization-server` | `@PermitAll` | RFC 8414, seulement ce qui est pris en charge |

Erreurs : `{"error":"<code>"}` (RFC 6749 §5.2), jamais de description ; `Cache-Control: no-store`. Identification
refusée, pour toute cause : `400 {"error":"access_denied"}`, mêmes en-têtes, même corps.

## Mots de passe

Chaîne serveur (`PasswordPolicy`, OWASP Password Storage, NIST SP 800-63B) : le serveur reçoit le mot de passe,
protégé par TLS, et applique lui-même toute la politique.

```
mot de passe → NFKC → longueur 12 à 128 points de code (refus au-delà, avant tout calcul)
             → liste NCSC → mots du service → Argon2id (PHC)
```

- **Longueur d'abord.** Une saisie de plus de 1 024 unités UTF-16 est refusée sans même être normalisée ; sinon la
  longueur est comptée en points de code après NFKC. Hors de 12 à 128 : refus, sans Argon2id. À la connexion, ce
  refus ne cherche même pas le compte (il ne dépend que de la saisie, pas du compte : aucune énumération) et compte
  comme un échec pour l'adresse IP ; la réponse est la réponse générique.
- **Liste NCSC.** `common-passwords.sha3-224.txt` ne contient **que des condensats** : un par entrée,
  `SHA3-224(UTF-8(repli de casse(NFKC(entrée))))` (repli : majuscules puis minuscules, `Locale.ROOT`, puis NFKC à
  nouveau), triés, sans doublon, avec source, SHA-256 de la liste source et licence en tête. **Toutes** les entrées y
  sont, sans filtre de longueur (« password » et « 123456 » compris). Le serveur les charge dans un seul tableau
  d'octets (28 octets par entrée, 2,8 Mo pour 100 000 entrées) et les cherche par dichotomie ; un fichier non trié,
  avec doublon ou mal formé fait échouer le démarrage. Source : liste NCSC « PwnedPasswordsTop100k », copie SecLists
  (99 840 entrées, SHA-256 `c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0`, licence MIT), jamais
  versionnée. L'outil `scripts/dev/CommonPasswordDigests.java` et le serveur appellent la même fonction
  (`PasswordPolicy.listDigest`) ; l'outil vérifie le SHA-256 de la liste avant d'écrire.
- **Mots du service** (`medimage`, `imagetrust`), absents d'une liste publiée : règle à part (`CONTEXT_WORD`, NIST
  SP 800-63B : « context-specific words »).
- **Argon2id** (Bouncy Castle `Argon2BytesGenerator`) sur `UTF-8(NFKC(mot de passe))`, 512 octets au plus :
  **m = 19 456 Kio (19 Mio), t = 2, p = 1** (dossier v2.6 §8.2 et SEC02 ; c'est aussi le profil OWASP), sel de
  16 octets `SecureRandom`, condensat de 32 octets, format PHC `$argon2id$v=19$m=19456,t=2,p=1$<sel>$<hash>`.
  Condensat stocké avec des paramètres plus faibles : recalculé à la connexion réussie. Compte inconnu : Argon2id
  sur une entrée factice (mêmes paramètres), même coût ; un mauvais mot de passe est toujours vérifié.

Création d'un mot de passe : `PasswordPolicy.hashNew` (toute la chaîne ; un refus ne calcule aucun Argon2id), appelé
par l'outil `create-account.sh`. Codes de secours : Argon2id sur leurs 10 octets ASCII.

**Écart avec le dossier v2.6 (§8.2, SEC02) : SHA3-224 côté client retiré.** Le dossier prévoit un SHA3-224 calculé
dans le navigateur, le serveur ne recevant que ce condensat. Ce pré-hachage est retiré : le formulaire envoie
`password` (sous TLS). Raisons :

1. Un condensat non salé calculé par le client **devient le mot de passe** : qui l'intercepte ou le lit dans un
   journal se connecte avec, sans connaître le mot de passe. Il n'ajoute rien à TLS, qui protège déjà le transport.
2. Le serveur ne peut appliquer la politique qu'**en voyant le mot de passe** : avec un condensat, ni la longueur ni
   les mots du service ne sont contrôlables, et un client contourné (requête forgée) envoie ce qu'il veut. OWASP
   Password Storage et NIST SP 800-63B §3.1.1.2 placent ces contrôles côté vérificateur.
3. Seul Argon2id est exigé pour le stockage ; la borne d'entrée que donnait le SHA3-224 (28 octets) est remplacée
   par le refus au-delà de 128 caractères, avant tout calcul.

SHA3-224 reste utilisé, mais seulement pour la liste NCSC (le dépôt ne contient aucun mot de passe en clair).

Régénérer la liste (liste source téléchargée hors du dépôt, ou dans un dossier ignoré) :

```
mvn -B -f middleware/pom.xml -pl iam -am -DskipTests compile
java -cp middleware/iam/target/classes scripts/dev/CommonPasswordDigests.java <liste.txt> \
     "NCSC PwnedPasswordsTop100k, copie SecLists (danielmiessler/SecLists, Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt)" \
     c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0 "MIT (SecLists)" \
     middleware/iam/src/main/resources/tn/medimagetrust/iam/password/common-passwords.sha3-224.txt
```

## TOTP

RFC 6238 : HMAC-SHA-1 (JCA), 6 chiffres, pas de 30 s, fenêtre ±1 pas, secret de 20 octets `SecureRandom`, chiffré au
repos en AES-256-GCM (`AAD = "MIT-TOTP-v1" ‖ uuid du compte`, clé `mit-totp-aes` du magasin PKCS#12). Anti-rejeu :
`totp_last_step` mis à jour par un `UPDATE … WHERE totp_last_step < ?` atomique. Codes de secours : 10 × 10 caractères,
Argon2id, usage unique.

**Second facteur obligatoire pour tous les rôles** (dossier v2.6, SEC02). Le secret est créé avec le compte (outil
CLI) et confirmé par le premier code juste de la première connexion ; `/mfa/enroll` sert ensuite à changer d'appareil.

## Ralentissement (dossier v2.6, SEC02)

5 échecs en 5 min : attente de 1 min, doublée à chaque série jusqu'à 15 min, sans verrouillage définitif ; remise à
zéro au succès. Par compte (colonnes `failed_count`, `failure_window_start`, `lockout_level`, `locked_until`) et par
adresse IP (en mémoire, réponse 429 avec `Retry-After`). L'adresse est celle de la connexion ; `X-Forwarded-For`
n'est lu que derrière un mandataire déclaré dans `medimage.iam.trusted-proxies`. Un identifiant inconnu suit les
mêmes compteurs (en mémoire, par condensat). Pendant l'attente, tout essai reçoit la réponse générique.

## Jetons

- Accès : PASETO `v4.public`, clé courante, pied `{"kid": paserkId}`, `iss`, `sub` (uuid du compte), `aud`
  (`medimage-api` et `medimage-iam`), `iat`, `nbf`, `exp ≤ iat + 5 min`, `jti` de 128 bits, `roles`, `auth_time`,
  `amr` (`pwd`, `otp`, `mfa` ; code de secours : `pwd`, `mfa`), `fph`, `etab`.
- Empreinte : cookie `__Secure-Fgp` (`FingerprintCookie` de core), `Domain=<domaine>`, `Path=/`, Secure, HttpOnly,
  SameSite=Strict : posé par `iam.<domaine>`, il doit atteindre `api.<domaine>`. Le domaine vient de
  `medimage.iam.cookie-domain` ; il est obligatoire, et l'émetteur, les `redirect_uri` et les origines doivent en
  faire partie (sinon toute opération OAuth est refusée).
- Rafraîchissement : 256 bits opaques, cookie `__Host-mit-refresh` (HttpOnly, Secure, SameSite=Strict, Path=/,
  sans Domain : envoyé à `iam.<domaine>` seulement), rotation à chaque usage ; famille fermée après 15 min d'inactivité et 8 h au plus.
- Code d'autorisation réutilisé : refus et révocation de ce qu'il a émis ; jeton de rafraîchissement réutilisé :
  révocation de toute la famille et des jetons d'accès qu'elle a émis (RFC 9700).
- Décision à refus par défaut (`LoginService.decide`, `OAuthService` : `CodeDecision`, `TokenDecision`) : tous les
  contrôles sont faits, sans retour anticipé qui en saute un ; le code ou les jetons ne sont émis qu'après un accord.
  À `/oauth/authorize`, la connexion est vérifiée même si le client, la `redirect_uri` ou PKCE sont invalides
  (Argon2id une fois, second facteur non consommé, refus `invalid_request`) ; la redirection part de la
  `redirect_uri` de la configuration. À `/oauth/token`, un code ou un jeton de rafraîchissement bien formé est
  toujours consommé : un essai faux le rend inutilisable ; un jeton de rafraîchissement présenté avec un autre
  client (ou sans client) révoque sa famille.

## Clés (Elytron)

Magasin **PKCS#12** géré par la ressource Elytron `key-store=medimage-iam-keys` (`scripts/wildfly/iam-keys.cli`).
Le `credential-store` d'Elytron a été écarté : son opération `generate-key-pair` ne propose que RSA, DSA et EC (pas
Ed25519). Un PKCS#12 contient des paires Ed25519 (keytool, JDK 15 et plus) et la clé secrète AES du TOTP, et iam le lit
par la JCA seule. Mot de passe : `$MIT_BASE/iam/keystore.pass` (aléatoire, 600), passé à la `credential-reference`
Elytron par le fichier temporaire d'`install-wildfly.sh` (comme le magasin TLS) et à iam par la variable
`MEDIMAGE_IAM_KEYSTORE_PASSWORD` (`$MIT_BASE/iam/iam.env`, lu par `bin/standalone.conf`). Vérifié par le job CD de
dev seulement (aucun WildFly en local).

Rotation (`scripts/wildfly/iam-rotate-key.sh`) : nouvelle paire sous l'alias `mit-sign-<activation>`, activation dans
10 min ; publiée tout de suite, active ensuite ; l'ancienne reste publiée 10 min (durée de vie d'un jeton + 5 min).
Premier jeton signé par une nouvelle clé : événement `KEY_ROTATION` (refus d'émettre si l'audit échoue). Dev :
`scripts/dev/iam-keys.sh` ou `.ps1`, dans `.dev/iam/` (ignoré par git, vérifié par `git check-ignore`).

## Base de données

`iam/db/001_iam.sql` : `account`, `auth_code`, `refresh_token`, `recovery_code`, `revoked_token`, fonction
`iam_purge_expired()` (`SECURITY DEFINER`). Rôles `NOLOGIN` : `iam_owner` (propriétaire), `iam_app` (lecture, mises à
jour des seules colonnes de connexion, aucun `DELETE`), `iam_admin` (création de compte, rôles), `revocation_reader`
(api : lecture de `revoked_token`).

### Accès aux données : Jakarta Data

Tout l'accès aux données passe par des dépôts Jakarta Data 1.0 (`@Repository`), dont `hibernate-processor` génère
l'implémentation à la compilation, sur des entités Jakarta Persistence. Fournisseur : Hibernate ORM de WildFly 42.
Versions, relevées dans les POM de WildFly 42.0.0.Final sur Maven Central :

| Composant | Version | Où |
|---|---|---|
| Hibernate ORM (WildFly 42.0.0.Final) | 7.4.13.Final | `version.org.hibernate.orm` du BOM `org.wildfly.bom:wildfly-ee` |
| `hibernate-processor` (build) | 7.4.13.Final | `hibernate.version` du POM parent : toujours égale à celle de WildFly |
| Jakarta Data (WildFly) | 1.0.2 | `version.jakarta.data` du même BOM (compilation : 1.0.1, apportée par `jakartaee-api` 11.0.0) |
| Jakarta Persistence (WildFly) | 3.2.0 | `version.jakarta.persistence` du même BOM |

| Dépôt | Entités | Utilisé par |
|---|---|---|
| `IamRepository` | `AccountEntity`, `AuthCodeEntity`, `RefreshTokenEntity`, `RecoveryCodeEntity` | `RepositoryIamStore` (WAR et outil CLI) |
| `AuditRepository` | `AuditLogEntry` | `RepositoryAuditSink` |
| `RevokedTokenRepository` (core) | `RevokedToken` | `RepositoryTokenRevocationList` (api, filtres d'iam, écriture par iam) |

- **Requêtes.** JDQL paramétrée (`@Query`, `@Find`, `@Insert`). Les protections contre le rejeu sont des
  `update … where` conditionnels : la seconde transaction attend le verrou de ligne, réévalue la condition et ne
  modifie rien. Ce que JDQL ne sait pas exprimer passe par la méthode d'accès à la ressource du dépôt
  (`StatelessSession session()`) : verrou `pg_advisory_xact_lock(hashtext(:key))` de la chaîne d'audit (SQL natif, clé
  liée) et `insert … on conflict do nothing` de la liste de révocation (HQL). Aucune connexion JDBC ouverte à la main
  (règle ArchUnit 14).
- **Une session par opération.** L'implémentation générée est un bean `@Dependent` qui garde une seule
  `StatelessSession` ; injectée dans un bean `@ApplicationScoped`, elle serait partagée entre les fils de requête.
  `common.data.DataSessions` construit donc le dépôt généré sur une session neuve (`new IamRepository_(session)`),
  dans sa propre transaction, puis la ferme.
- **Unités de persistance** (`META-INF/persistence.xml`, `transaction-type="JTA"`, mêmes sources JNDI qu'avant) :
  `iam` (`java:jboss/datasources/MedImageIamDS`, compte membre de `iam_app` et `app_role` : écriture) et
  `revocation` (`java:jboss/datasources/MedImageDS`, compte membre de `revocation_reader` : lecture seule de
  `revoked_token`, dans api comme dans iam). Les rôles SQL restent distincts. Chaque dépôt nomme son unité
  (`@Repository(dataStore = …)`).
- **Schéma.** Géré par les fichiers SQL versionnés (`db/0xx_*.sql`) : `hibernate.hbm2ddl.auto=none` et
  `jakarta.persistence.schema-generation.database.action=none`. `SchemaValidationTest` valide les entités contre ce
  schéma sur PostgreSQL 18 (`validate`), avec le compte de chaque application.
- **Base absente au démarrage.** Dialecte déclaré, `hibernate.boot.allow_jdbc_metadata_access=false` : l'unité se
  construit sans connexion ; la première requête échoue, et l'opération est refusée (exception, jeton révoqué).
  Une source de données **non déclarée** dans WildFly, elle, fait échouer le déploiement (dépendance de l'unité) :
  les deux sources sont créées par `scripts/wildfly/iam-datasources.cli`.
- **Outil CLI.** `CreateAccount` passe par `RepositoryIamStore`, sur l'unité `iam` décrite par `IamPersistence`
  (transactions locales). Hibernate et les API Jakarta, fournis par WildFly au WAR, sont copiés dans
  `iam/target/cli-lib` par `mvn package` ; `scripts/iam/create-account.sh` les ajoute au classpath.

## Tests

| Classe | Ce qu'elle prouve |
|---|---|
| `PasswordHasherTest` | vecteur Argon2id de la RFC 9106 §5.3 ; PHC ; recalcul après changement de paramètres ; entrée de 1 à 512 octets ; compteur de calculs ; vérification factice au même coût |
| `PasswordPolicyTest` | SHA3-224 : 8 vecteurs NIST CAVP ; repli de casse et NFKC ; 12 à 128 points de code (1 Mio refusé avant NFKC) ; liste NCSC complète, triée, condensats seulement ; « password » et « 123456 » refusés par le serveur sans Argon2id ; liste mal formée refusée ; même fonction pour l'outil et le serveur |
| `TotpTest` | vecteurs SHA-1 de la RFC 6238 annexe B ; fenêtre ±1 et ±2 ; rejeu ; URI `otpauth` |
| `TotpSecretCipherTest` | AES-256-GCM lié au compte ; codes de secours |
| `ThrottleTest` | 1, 2, 4, 8, 15 min ; fenêtre de 5 min ; IP isolée ; adresse de la connexion |
| `KeysTest` | publication avant activation, retrait après 10 min ; PKCS#12 créé par keytool et lu par la JCA ; refus sans mot de passe |
| `EndToEndTest` | chaîne complète et tous les refus génériques ; compte inconnu et mauvais mot de passe : un Argon2id chacun, temps médians < 1,5 ; 130 caractères et 1 Mio refusés sans Argon2id ; « password » et « 123456 » envoyés directement (client contourné) refusés |
| `BypassAttemptsTest` | une méthode par alerte CodeQL `java/user-controlled-bypass` de la PR #27 : paramètres absents, vides, en double, autre casse, compte inconnu ou en attente, second facteur absent, code, verifier, `redirect_uri`, client et cookie modifiés : aucun code ni jeton ; TOTP non consommé par une requête invalide ; code et jeton consommés par un essai faux |
| `PostgresRepositoriesTest` (groupe `postgres`) | dépôts Jakarta Data sur PostgreSQL 18 réel, avec les comptes de chaque rôle : droits, anti-rejeu concurrent (8 transactions simultanées), codes, familles, révocation, audit chaîné ; parcours `/oauth` puis `/logout` vu par api |
| `SchemaValidationTest` (groupe `postgres`) | unités `iam` et `revocation` validées contre le schéma SQL (`validate`) ; une entité fautive fait échouer la validation |
| `PersistenceXmlTest` | `persistence.xml` d'iam et d'api : unités, JTA, sources JNDI, réglages identiques à `IamPersistence` ; toute `@Entity` du code de production est déclarée |
| `NoDatabaseAtStartupTest` | base absente : unités construites sans connexion, puis magasin, audit et révocation refusent |
| `IamArchitectureTest`, `IamArchitectureRuleSelfTest` | règles ArchUnit 1, 6, 7, 8, 13 et 14 d'iam |

`mvn -B -f middleware/pom.xml -pl iam -am test -Dgroups=postgres` : Testcontainers (`postgres:18`), ou la grappe de
`MEDIMAGE_TEST_PG_URL` ; sans l'un ni l'autre, les tests sont sautés avec un message (et le job CI échoue).
SQL : `PGHOST=… PGUSER=postgres middleware/iam/db/test/run.sh`.

## Limites

- Découverte CDI, ressource Elytron, sources de données, hôte `iam-host` et scripts `.cli` d'iam sont branchés dans
  `install-wildfly.sh` et vérifiés sur un WildFly 42 réel par le job CD de dev (sondes `https://iam.<domaine>/health`,
  `/.well-known/jwks.json`, métadonnées RFC 8414, 404 croisés entre les hôtes api et iam). Le parcours OAuth complet
  (connexion, cookies) n'est testé que sans serveur (`EndToEndTest`) et avec PostgreSQL (`PostgresRepositoriesTest`).
- Jakarta Data dans WildFly : **non vérifié sur un serveur réel**. Les dépôts, les entités et le schéma sont testés
  hors serveur (transactions locales, PostgreSQL 18). Restent à voir au premier déploiement : transaction JTA ouverte
  par `StatelessSession.beginTransaction()`, injection des unités (`@PersistenceUnit`), découverte des dépôts générés,
  et déploiement sans base.
- Compteurs par IP et par identifiant inconnu en mémoire : propres à chaque nœud (le dossier ne prévoit qu'un nœud).
- L'alerte au 20e échec en 1 h (A1B) est calculée par le moteur d'alertes d'api, en mémoire : les échecs écrits par
  iam dans `audit_log` ne l'alimentent pas encore (persistance de la chaîne d'api au prompt 14).
- Pas de page de connexion : la PWA (ou une page d'iam à venir) poste vers `/oauth/authorize`.
