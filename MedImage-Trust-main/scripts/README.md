# Scripts

Installation, déploiement et exploitation de WildFly, outils de la base et bancs de la CI. Tout est en bash, plus les fichiers `.cli` de
WildFly. La procédure de production, dans l'ordre, est dans [Mise en production](../docs/mise-en-production.md).

WildFly 42 sert la PWA et les deux WAR par des hôtes distincts :

| Hôte | Rôle | dev | prod |
|---|---|---|---|
| www (par défaut) | PWA, écran d'administration compris | `www.medimage.localhost` | `www.${MIT_DOMAIN}` |
| admin | page de remplacement | `admin.medimage.localhost` | `admin.${MIT_DOMAIN}` |
| api | `api-1.0.war`, sous `/api` | `api.medimage.localhost` | `api.${MIT_DOMAIN}` |
| iam | `iam-1.0.war`, à la racine | `iam.medimage.localhost` | `iam.${MIT_DOMAIN}` |

Un seul alias par hôte (voir [`MODIFICATIONS.md`](wildfly/MODIFICATIONS.md)). Le domaine nu tombe sur www.

## Tester

| Quoi | Commande (depuis la racine) |
|---|---|
| Qualité des scripts | `find scripts middleware -name '*.sh' -not -path '*/target/*' -print0 \| xargs -0 shellcheck -x -P SCRIPTDIR` |
| Scripts fournis intacts | `bash scripts/check-fournis.sh` |
| Déploiement et retour arrière, mise à jour de WildFly, mots de passe de la base | `bash scripts/ci/deploy-rollback-test.sh`, `update-wildfly-test.sh`, `renew-store-test.sh` (Docker) |

## Banc de bout en bout

La vraie PWA contre un vrai WildFly et une vraie base, dans Docker. Comptes et secrets sont tirés au lancement, puis effacés.

Il faut Docker, un JDK 25, Maven, Node 24.15 ou plus, bash (Git Bash sous Windows) et le port 443 libre. Depuis la racine du dépôt :

```shell
mvn -B -f middleware/pom.xml -DskipTests package
npm --prefix frontend ci --ignore-scripts
npm --prefix frontend run build
```

Le navigateur des scénarios s'installe une fois, depuis `frontend/` : `npx playwright install chromium`. Pour utiliser Edge ou Chrome déjà
installé : `export PW_CHANNEL=msedge` (ou `chrome`). Puis, dans bash :

```bash
bash scripts/ci/e2e-iam/run.sh all
```

`up`, `test` et `down` font les étapes une par une.

## Fichiers

| Fichier | Rôle |
|---|---|
| `wildfly/fournis/*.cli` | les trois scripts de base fournis, **jamais modifiés** (sommes figées dans `wildfly/fournis.sha256`) |
| `wildfly/default-host.cli`, `add-host.cli`, `add-api.cli` | nos copies, avec deux corrections (CORS avec cookies ; `reload` final retiré) : voir [`wildfly/MODIFICATIONS.md`](wildfly/MODIFICATIONS.md) |
| `wildfly/tls.cli` | magasin PKCS#12, gestionnaire de clés et `server-ssl-context` Elytron, **TLSv1.3 seulement**, sur l'écouteur HTTPS |
| `wildfly/hsts.cli` | valeur de `Strict-Transport-Security` de l'environnement (`hsts.value` : prod `max-age=31536000;includeSubDomains`, dev valeur des scripts fournis) |
| `wildfly/limits.cli` | `max-post-size` (81 Mio), `read-timeout` (120 s) et `enable-http2` (`false`) de l'écouteur HTTPS ; pool `medimage-imaging` (4 fils, file de 20) |
| `wildfly/api-properties.cli` | propriétés système d'api : `medimage.iam.jwks-url`, `medimage.iam.issuer`, `medimage.token.audience` |
| `wildfly/iam-properties.cli` | propriétés système d'iam : client PWA, `redirect_uri` exactes, origines permises ; domaine du cookie d'empreinte |
| `wildfly/iam-keys.cli` | ressource Elytron `key-store=medimage-iam-keys` (PKCS#12 : clés Ed25519 et clé AES du TOTP) ; mot de passe passé par le fichier temporaire de `install-wildfly.sh`, comme pour `tls.cli` |
| `wildfly/iam-datasources.cli` | pilote `postgresql` (module `org.postgresql`) et sources `MedImageDS` (api et filtres de core : lecture de `revoked_token`) et `MedImageIamDS` (iam) ; mots de passe par le fichier temporaire |
| `wildfly/iam-rotate-key.sh <magasin> [--init]` | rotation des clés d'iam (signature Ed25519 et clé symétrique `v4.local` des codes et jetons de rafraîchissement) : publiées tout de suite, actives dans 10 min (tous les 30 jours, dossier v2.6 §8.2) ; travaille sur une copie du magasin, inscrit l'événement `KEY_ROTATION` dans l'audit d'iam (`IAM_JDBC_URL`, `IAM_DB_USER`, `IAM_DB_PASSWORD_FILE`, `PG_JDBC_JAR`), puis remplace le magasin ; tout échec le laisse inchangé. `--init` : premier magasin, sans audit |
| `wildfly/iam-migrate-keys.sh <magasin>` | migration **idempotente** d'un magasin de clés d'iam antérieur à iam sans état : ajoute seulement la clé symétrique `mit-local-…` et la clé HMAC `mit-throttle-hmac` qui manquent (clés de signature et du TOTP inchangées), un `KEY_ROTATION` par clé ajoutée, renommage atomique ; magasin complet : rien, sans base. Appelée par `install-wildfly.sh` et `deploy.sh` (fonction `migrate_iam_keys`) avant le test de fumée ; audit impossible : magasin inchangé, arrêt |
| `iam/create-account.sh` | création d'un compte iam (premier administrateur) : mots de passe saisis au clavier, TOTP obligatoire à la première connexion |
| `wildfly/iam-datasources-prod.cli` | prod : sources `MedImageDS` et `MedImageIamDS` sur localhost, mots de passe lus dans le magasin d'identifiants Elytron `medimage-db` (`credential-reference`), validation des connexions, tailles des pools de `prod.properties` |
| `prod/bootstrap-postgres.sh [--renew-password <compte>] [--renew-store]` | prod, en root, une fois puis à chaque changement : PostgreSQL 18 (PGDG), écoute locale, `pg_hba` en `scram-sha-256`, rôles de `middleware/db/roles.conf`, fenêtre de migration (`/usr/local/sbin/medimage-db-window`, règle sudo de `deploy` limitée à `open` et `close`, propriétaire des migrations `NOLOGIN` au repos), mots de passe générés sur le serveur (magasin d'identifiants, `/etc/medimage`), sources de données, sauvegarde quotidienne ; idempotent |
| `prod/db-window.sh open\|close` | installé en `/usr/local/sbin/medimage-db-window` par `bootstrap-postgres.sh` ; lancé par `activate.sh` (sudo) : ouvre la fenêtre de migration (minuteur de fermeture de 15 min) ou la ferme ; journal `journalctl -t medimage-db-window` |
| `prod/create-first-admin.sh` | prod, en deploy, dans un terminal : premier tenant et premier administrateur (`CreateAccount --create-tenant`) |
| `prod/add-account.sh --tenant <uuid> --login <id> --etab <code> --roles <rôles>` | prod, en deploy, dans un terminal : compte ajouté à un tenant existant (`CreateAccount --tenant`), mêmes règles que `create-first-admin.sh` ; refus précis (format, rôle, tenant inconnu ou suspendu, identifiant pris) |
| `prod/disable-account.sh --tenant <uuid> --login <id> [--enable]` | prod, en deploy, dans un terminal : compte désactivé (connexion, échange, rafraîchissement, ré-authentification refusés ; famille présentée révoquée) ou réactivé ; audit `ACCOUNT_ADMIN` d'abord (`AccountAdmin`) |
| `prod/reset-mfa.sh --tenant <uuid> --login <id>` | prod, en deploy, dans un terminal : nouveau secret TOTP en attente et 10 nouveaux codes de secours, affichés une fois ; audit `ACCOUNT_ADMIN` (`mfa_reset`) |
| `prod/prepare-api.sh` | prod, en deploy, avant le premier déploiement qui apporte V7 et les suivantes, idempotent : magasin des KEK (dossier, mot de passe, Elytron), répertoire de données, tas mémoire explicite, HTTP/2 désactivé (`limits.cli`), filtre de désérialisation ; redémarre WildFly si quelque chose a changé |
| `prod/api-admin.sh <commande>` | prod, en deploy, dans un terminal : établissement émetteur, KEK (`key-new`, `keys`, `key-export`, `key-restore`), émission dégradée, validation par une deuxième personne, relations d'échange, annuaire, protocoles, habilitations, vérification du journal et des ancrages (`journal-verify`) (`ApiAdmin`) ; audit d'abord ; `--help` |
| `wildfly/api-keys.cli` | credential store Elytron `medimage-api-keks` (lecture seule, mot de passe masqué), propriétés `medimage.api.credential-store.path` et `medimage.data.path` |
| `wildfly/KekStoreInit.java` | crée le magasin des KEK, vide, et son mot de passe masqué (600) ; ne remplace jamais un magasin ; appelé par `prepare_api` |
| `wildfly/serial-filter.txt` | filtre de désérialisation de la JVM de WildFly : classes permises et limites, tout le reste refusé ; voir [Filtre de désérialisation](#filtre-de-désérialisation) |
| `wildfly/WildflySettings.java` | relève, remet et compare les réglages d'une instance (`update-wildfly.sh`) ; nomme les réglages, jamais leur valeur ; testé par `ci/update-wildfly-test.sh` |
| `lib/tool.sh`, `lib/iam-tool.sh`, `lib/api-tool.sh` | contrôles communs (deploy, terminal, version active, base à jour) et lancement des outils Java d'iam et d'api |
| `lib/db.sh` | migrations des bases par l'outil `db-migrate` (module Maven `middleware/db`, livré avec chaque version, lancé par le java du serveur ou du runner) : `validate`, `migrate`, `info`, aucune commande `clean` ; configuration `middleware/db/flyway.conf`, connexion par fichier (600), jamais en argument |
| `ci/check-migrations-immutable.sh <référence>` | CI : migrations publiées inchangées, noms, versions uniques et croissantes |
| `ci/flyway-empty-db.sh <base>` | CI : outil de migration sur une base vide (validate, migrate, second migrate sans effet, validate, info, clean refusé) ; outil construit d'abord (`mvn -pl db package`) |
| `ci/check-hibernate-wildfly.sh [<dossier WildFly installé>]` | CI et CD : `hibernate.version` de `middleware/pom.xml` et `elytron.version` (aucune version d'Hibernate écrite en dur dans les POM) égales à celles de WildFly ; pour Hibernate, égale à la version de `hibernate-core` du module `org.hibernate` de WildFly (`module.xml`, jar présent). Sans argument (job `hibernate-wildfly`) : archive épinglée de `$MIT_BASE/downloads`, téléchargée si absente, somme SHA-256 vérifiée, seul le module extrait ; avec un dossier (`deploy-dev`, `$MIT_BASE/wildfly`) : l'installation, qui doit être la version épinglée |
| `ci/db-window-test.sh <base>` | CI : fenêtre de migration (`db-window.sh` en mode test) : propriétaire sans connexion ni appartenance au repos, aucun pouvoir sur la chaîne d'audit, fenêtre refermée après réussite, échec et interruption, `info` par `migration_reader` |
| `ci/e2e-iam/run.sh <up\|test\|down\|all>` | CI (job `e2e-iam`) et poste local avec Docker : banc PostgreSQL 18 + WildFly 42 (fonctions de `lib/common.sh`, dev), migrations, comptes de test par `CreateAccount`, api, iam et PWA déployés, puis scénarios Playwright contre le vrai serveur (`frontend/e2e-iam` : comptes et activation, connexion, import et RONI, charge) et contrôle du tas ; validation TLS active, sur le seul certificat de dev du banc (`NODE_EXTRA_CA_CERTS`, rien d'installé sur le poste) ; secrets générés au lancement, hors dépôt, supprimés par `down` |
| `dev/iam-keys.sh`, `dev/iam-keys.ps1` | magasin de clés d'iam de **développement** dans `.dev/iam/` (ignoré par git, vérifié avant d'écrire) |
| `wildfly/dev.properties`, `prod.properties` | toutes les propriétés des `.cli` ; en prod, `@MIT_DOMAIN@` est remplacé à l'exécution |
| `wildfly/versions.properties` | versions épinglées et sommes SHA-256 : WildFly (42.0.0.Final), pilote PostgreSQL, PostgreSQL (version majeure) ; Flyway n'y figure plus : sa version est celle du POM (outil de migration) |
| `lib/common.sh` | fonctions communes (journal, jboss-cli, configuration ; démarrage, rechargement et arrêt de WildFly, jugés sur l'état réel du serveur, en `MIT_WILDFLY_TIMEOUT` secondes au plus, 300 par défaut ; aucun script n'envoie `:reload` ou `:shutdown` lui-même ; téléchargement vérifié, passage au service systemd en prod) |
| `lib/prod-checks.sh` | contrôles de prod communs au serveur et au runner : chaîne, SAN, expiration, CAA, DNSSEC ; `/api/whoami` sans jeton |
| `ci/checks-test.sh` | CI et poste, sans serveur : `/api/whoami` (seul un 401 passe) et filtre de désérialisation (liste fermée, objet hors liste refusé par un vrai java, filtre absent signalé) |
| `ci/SerialFilterProbe.java` | preuve du filtre : désérialise des objets dans sa JVM, ou dans celle de WildFly en service (banc) |
| `prod/bootstrap-server.sh` | préparation d'un serveur Ubuntu 24.04 neuf (root, une fois, idempotent) : voir [Mise en production](../docs/mise-en-production.md) |
| `prod/activate.sh <sha>` | sur le serveur : migrations et clés d'iam, bascule de `current` vers `releases/<sha>`, `deploy.sh prod` ; garde 3 versions |
| `prod/rollback.sh <sha>` | sur le serveur : retour à la version précédente après un échec (WildFly redémarré s'il ne répond plus), avec son test de fumée |
| `prod/smoke-public.sh <domaine>` | test de fumée de prod par internet (runner ou poste), tableau markdown des résultats |
| `install-wildfly.sh <env>` | installation et configuration complète |
| `deploy.sh <env>` | migration du magasin de clés d'iam si besoin, déploiement des WAR et de la PWA, rechargement, test de fumée |
| `update-wildfly.sh <env>` | mise à jour automatique de WildFly, réglages propres au serveur conservés, avec retour arrière |
| `check-fournis.sh` | échoue si un script de `wildfly/fournis/` a changé (CI) |
| `ci/maven-preload.sh` | précharge le dépôt Maven local pour le cache commun de la CI et du CD (`.github/actions/maven-cache`) : ensuite, les jobs Maven tournent hors ligne ; voir [CI/CD](../docs/ci-cd.md) |

Les valeurs de `limits.cli` viennent du dossier v2.6 : plafond de fichier de 80 Mio et fichier de 81 Mio rejeté
(§6.2, SEC-F02) ; délai d'upload de 120 s (§6.2) ; pool borné à 4 fils avec file de 20 (§7.3, SEC08) ; délai de
traitement de 30 s (SEC-F04).

## Ordre d'exécution

```
scripts/install-wildfly.sh dev     # une fois : télécharge, vérifie, configure (tls, limits, hôtes, API)
mvn -B -f middleware/pom.xml -DskipTests package
scripts/deploy.sh dev              # à chaque livraison : WAR, PWA, rechargement, test de fumée
scripts/update-wildfly.sh dev      # quand une nouvelle version de WildFly sort
```

`install-wildfly.sh` :
1. télécharge l'archive de `versions.properties` et vérifie sa **somme SHA-256** (arrêt si elle diffère) ;
2. dev : génère un certificat autosigné EC P-256 pour `*.medimage.localhost` avec `keytool` (le rôle que tient mkcert
   sur un poste), et exporte `tls/medimage-dev.crt` (curl) et `tls/truststore.p12` (Java) ; prod : convertit le
   certificat Let's Encrypt en PKCS#12 ;
3. ajoute à `bin/standalone.conf` : `-Djboss.http.port=80` et `-Djboss.https.port=443` (plus d'agrafage OCSP : fin
   d'OCSP chez Let's Encrypt, voir [CI/CD](../docs/ci-cd.md#fin-de-locsp-chez-lets-encrypt)) ;
4. prépare iam dans `$MIT_BASE/iam` (700, fichiers 600, hors dépôt) : mot de passe du magasin de clés, mots de passe
   des comptes de base (aléatoires en dev ; aucun en prod : `prod/bootstrap-postgres.sh` les met dans le magasin
   d'identifiants Elytron), `iam.env`
   lu par `bin/standalone.conf`, magasin PKCS#12 créé par `wildfly/iam-rotate-key.sh --init` ; installe le module
   `org.postgresql` (jar du build, `middleware/db/target/lib/`, sans téléchargement ; somme SHA-256 de `versions.properties`) ; prépare api : `$MIT_BASE/api`
   (magasin des KEK `kek-store.cs`, mot de passe masqué `kek-store.cs.mask`), `$MIT_BASE/data` (700), tas `-Xms1g -Xmx2560m`, filtre `-Djdk.serialFilter` ;
5. démarre WildFly, puis applique `tls.cli`, `limits.cli`, `default-host.cli`, `add-host.cli` (admin), `hsts.cli`,
   les en-têtes de la PWA sur www (`frontend/security/www-headers.<env>.cli` ; prod : `@MIT_DOMAIN@` remplacé par
   `MIT_DOMAIN` ; un filtre existant reçoit la valeur courante), `add-api.cli` (hôtes api et iam), `cors.cli`
   (origine `https://www.<domaine>` seulement sur api et iam, `repr-digest` autorisé, en-têtes exposés),
   `api-properties.cli`, `api-keys.cli`, `iam-datasources.cli` (prod :
   `iam-datasources-prod.cli`), `iam-keys.cli`,
   `iam-properties.cli`, et recharge ;
6. prod : arrête l'instance lancée par `nohup` et confie WildFly au service systemd `medimage-wildfly` (créé par
   `prod/bootstrap-server.sh`), qui le redémarre après un redémarrage de la machine.

`deploy.sh` vérifie d'abord le build de la PWA (`frontend/dist/`, avec `index.html` et `sw.js` ; sinon arrêt) et la
liste des établissements (`MIT_ETABLISSEMENTS_FILE` ; défaut : `scripts/dev/etablissements.json` en dev,
`frontend/etablissements.json` de la version livrée en prod), déploie `api-1.0.war` et `iam-1.0.war`
(`deploy --force`), copie `frontend/dist/` et la liste (`etablissements.json`) dans le site www, réapplique les en-têtes
de la PWA, `cors.cli` et `iam-properties.cli` (idempotents : un serveur installé avant les reçoit aussi, dont
`medimage.iam.allowed-origins`), recharge, puis lance le test de fumée.

### Test de fumée

`deploy.sh` **échoue au premier écart** :

| Vérification | Attendu |
|---|---|
| poignée de main brute, avant tout curl : `openssl s_client -connect 127.0.0.1:443 -servername api.<domaine> -tls1_3 -verify_return_error -verify_hostname api.<domaine> -CAfile …` (prod : `api.<domaine>:443`, magasin système ; dev : certificat autosigné) | code de sortie 0 : TLS 1.3 seul offert, chaîne et nom vérifiés ; puis SAN `<domaine>` et `*.<domaine>` lus par `openssl x509 -ext subjectAltName`. Aucun contrôle ne lit l'affichage de `s_client`, qui change entre OpenSSL 3.0 (serveur Ubuntu 24.04 : pas de ligne `Protocol`) et 3.5 |
| `https://api.<domaine>/api/health`, `https://iam.<domaine>/health` | `{"status":"UP"}` |
| `https://iam.<domaine>/.well-known/jwks.json` | `200`, au moins une clé Ed25519 dont le `kid` est un identifiant `k4.pid`, aucun champ `d`, `Cache-Control: public, max-age=300` |
| `https://iam.<domaine>/.well-known/oauth-authorization-server` (RFC 8414) | `200`, `issuer` exactement `https://iam.<domaine>` (égal à `medimage.iam.issuer` de `<env>.properties`), `authorization_endpoint`, `token_endpoint`, `revocation_endpoint` et `jwks_uri` sur `iam.<domaine>` |
| hôtes distincts | `404` pour les chemins d'iam sur `api.<domaine>` (`/health`, `/.well-known/jwks.json`, `/.well-known/oauth-authorization-server`, `/oauth/token`, `/iam/health`), pour ceux d'api sur `iam.<domaine>` (`/api/health`, `/api/whoami`) et pour les deux sur le domaine nu |
| en-têtes | `Strict-Transport-Security` **exactement** égal à `hsts.value` de `<env>.properties` (api, iam, www, admin) ; `Cache-Control: no-store` (`api.<domaine>/api/health`, `iam.<domaine>/health`) ; sur api, iam, www et admin : `X-Content-Type-Options: nosniff`, ni `X-Powered-By` ni `Server` (durcissements, voir `wildfly/MODIFICATIONS.md`) |
| www (PWA) | `Content-Security-Policy` une seule fois, avec `frame-ancestors 'none'`, `require-trusted-types-for 'script'`, `connect-src` vers api et iam du domaine, sans `unsafe-inline` ni `unsafe-eval` ; `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy` et `Cross-Origin-Resource-Policy: same-origin` ; la vraie PWA (point de montage, script `/assets/index-…`), pas la page de remplacement ; `sw.js` en `200` ; `/etablissements.json` identique à la liste déployée et valide |
| CORS (api : `/api/health`, iam : `/oauth/token`) | préflight `OPTIONS` depuis `https://www.<domaine>` (`POST`, `authorization, content-type, repr-digest`) : `200` ou `204`, `Access-Control-Allow-Origin` égal à l'origine, `Access-Control-Allow-Credentials: true`, `repr-digest` autorisé, `retry-after`, `x-correlation-id` et `www-authenticate` exposés ; depuis `admin.<domaine>`, un sous-domaine voisin ou un site étranger : aucun `Access-Control-Allow-Origin` |
| origines permises par iam (`/oauth/token`, rafraîchissement sans cookie) | depuis `admin.<domaine>` : `403` (origine refusée) ; depuis `https://www.<domaine>` : `400` (origine acceptée, aucun jeton) |
| `http://api.<domaine>/…` | redirection vers `https://` |
| TLS | 1.2 refusé (curl et `openssl s_client -tls1_2`), 1.3 négocié |
| `GET https://api.<domaine>/api/whoami` sans jeton | `401` en `application/problem+json`, sans trace d'appel. Toute autre réponse échoue, `404` compris |
| filtre de désérialisation | la JVM en service a exactement le filtre de `wildfly/serial-filter.txt` : lu dans le processus, pas dans un fichier |
| prod seulement (`lib/prod-checks.sh`) | chaîne vérifiée contre le magasin système (`openssl s_client -verify_return_error -verify_hostname`, api, iam et domaine nu) ; SAN `<domaine>` et `*.<domaine>` (api et iam) ; expiration à plus de 14 jours ; CAA : toutes les étiquettes `issue` et `issuewild` désignent `letsencrypt.org` ; DNSSEC validé (drapeau `ad` de 1.1.1.1). Remplace le contrôle OCSP (fin d'OCSP chez Let's Encrypt, voir [CI/CD](../docs/ci-cd.md#fin-de-locsp-chez-lets-encrypt)) |

En prod, `scripts/prod/smoke-public.sh` refait depuis le runner, par internet, les contrôles visibles d'un client
(santé, jeu de clés, métadonnées RFC 8414, hôtes distincts, HSTS, TLS, redirection, chaîne, SAN, expiration, CAA,
DNSSEC) ; voir `docs/ci-cd.md`.

`update-wildfly.sh` lit la dernière version publiée sur l'API GitHub de `wildfly/wildfly`. Si elle est plus récente :
téléchargement, contrôle de la somme SHA-1 publiée par le projet (seule somme publiée) et calcul de la SHA-256 à
reporter dans `versions.properties` ; installation à côté de l'ancienne ; arrêt de l'ancienne, démarrage de la
nouvelle, **réapplication de toute la configuration par les `.cli`** ; `deploy.sh` et son test de fumée. Si tout
passe, le lien `/opt/medimage/wildfly` bascule ; sinon la nouvelle instance est arrêtée et l'ancienne redémarrée.

Réglages propres au serveur (`wildfly/WildflySettings.java`) : relevés avant l'arrêt de l'ancienne instance, qui doit donc être
démarrée, puis comparés avant la bascule et après le dernier démarrage. Un réglage perdu annule la mise à jour ; le journal
contient « réglage perdu : », suivi de son nom, jamais de sa valeur.

| Réglage | Origine dans la nouvelle instance |
|---|---|
| Propriétés système absentes du dépôt (`medimage.anchors.copy.path`…) | reprises de l'ancienne |
| Magasins d'identifiants, dont `medimage-db` (son mot de passe n'est que dans la configuration de WildFly) | repris de l'ancienne |
| Tas, ports, lignes ajoutées après le premier bloc du projet dans `bin/standalone.conf` | repris de l'ancienne, sauf `MIT_HEAP_*` et `MIT_HTTP*_PORT` donnés |
| Filtre de désérialisation | liste du dépôt ; contrôlé dans la JVM de la nouvelle instance. Absent ou différent : perte |
| Magasin des KEK, sources de données, HTTP/2, CORS, en-têtes, HSTS, TLS, limites | `.cli` du dépôt ; présence contrôlée. HTTP/2 réactivé : perte. Autre valeur différente d'avant : écrite dans le journal |

Non repris : un réglage changé à la main ailleurs dans WildFly (niveaux de journalisation, comptes d'administration).
Journal : `/opt/medimage/logs/update-wildfly.log`.

## Filtre de désérialisation

`jdk.serialFilter` s'applique à toute la JVM de WildFly, en dev, en CI et en prod. La liste, `wildfly/serial-filter.txt`, dit ce qui est
permis ; tout le reste est refusé. Elle remplace celle de WildFly (`bin/jdk.serialFilter`), qui ne refuse que des classes connues.
`tune_serial_filter` (`lib/common.sh`) l'écrit dans `bin/standalone.conf`.

| Permis | Pourquoi |
|---|---|
| `SealedObjectForKeyProtector`, `SealedObject`, `SecretKeySpec`, du module `java.base` | Elytron ouvre ainsi le magasin d'identifiants `medimage-db`, en prod seulement |

Limites : profondeur 4, 32 références, 4 096 octets, tableaux de 2 048 éléments. Le plus grand objet mesuré : 2, 6, 255 et 200.

**Mesurer de nouveau**, à chaque version majeure de WildFly : remplacer le filtre, sur une instance d'essai, par l'enregistreur de la JVM avec le
seul événement `jdk.Deserialization` (`-XX:StartFlightRecording=settings=<fichier .jfc>`), jouer un démarrage, un rechargement et le banc,
puis lire `jfr print --events jdk.Deserialization`. Faire de même avec la configuration de prod (`ci/update-wildfly-test.sh`) : le banc
de dev n'a pas le magasin `medimage-db`. Une classe nouvelle s'ajoute par son nom, après examen ; jamais un paquet.

## TLS 1.3 et `cipher-suite-names`

Dans Elytron, un `server-ssl-context` règle les suites de chiffrement par **deux attributs distincts** :

- `cipher-suite-filter` (valeur par défaut `DEFAULT`) : suites de **TLS 1.2 et antérieures**, en syntaxe de filtre à
  la manière d'OpenSSL ;
- `cipher-suite-names` (aucune valeur par défaut) : suites de **TLS 1.3**, par leurs noms IANA séparés par `:`.

Les suites TLS 1.3 ne sont pas couvertes par `cipher-suite-filter`. Tant que `cipher-suite-names` n'est pas défini,
Elytron n'active **aucune** suite TLS 1.3. Avec `protocols=["TLSv1.3"]` seul, le serveur n'a donc ni protocole
antérieur ni suite TLS 1.3 : il ferme la connexion dès le ClientHello, sans alerte ni certificat. Symptômes :
`curl: (35) … unexpected eof`, `Remote host terminated the handshake` (ZAP, LoadBench), et `openssl s_client` affiche
`New, (NONE), Cipher is (NONE)` et `no peer certificate available`.

`tls.cli` définit donc les trois suites TLS 1.3 sans faiblesse connue, la plus forte d'abord (l'ordre du serveur est
respecté, `use-cipher-suites-order=true` par défaut) :

```
cipher-suite-names="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
```

Si `medimage-ssc` existe déjà (installation créée avant cette correction), `tls.cli` met à jour `protocols` et
`cipher-suite-names` par `write-attribute`, au lieu de recréer le contexte. TLS 1.2 est refusé.

L'avertissement `WFLYELY00023` au démarrage concerne le magasin `applicationKS` (`application.keystore`) de la
configuration par défaut, que l'écouteur HTTPS n'utilise plus : il est sans effet.

## Ports 80 et 443 sans root

Les prédicats des `.cli` fournis testent `%p` (port local) égal à 80 ou 443 : WildFly doit écouter directement sur
ces ports (une redirection 8443 → 443 par iptables laisserait `%p = 8443`). Choix retenu : **`setcap
cap_net_bind_service=+ep` sur le binaire `java`**, plutôt que `sudo`. WildFly tourne alors avec l'utilisateur du
service, sans aucun autre privilège ; avec `sudo`, tout le serveur d'application (et les WAR) tournerait en root.
Effet de bord : un binaire doté de capacités ignore `$ORIGIN` pour trouver `libjli.so` ; on ajoute donc
`$JAVA_HOME/lib` à `/etc/ld.so.conf.d/` puis `ldconfig` (fait dans `cd.yml`).

```
sudo setcap 'cap_net_bind_service=+ep' "$JAVA_HOME/bin/java"
echo "$JAVA_HOME/lib" | sudo tee /etc/ld.so.conf.d/medimage-java.conf && sudo ldconfig
```

En prod, `prod/bootstrap-server.sh` fait les deux : `setcap` (comme ici, pour le premier lancement par
`install-wildfly.sh`, et reposé par un crochet APT après chaque mise à jour du JDK) et, dans le service systemd
`medimage-wildfly`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` avec `CapabilityBoundingSet` réduit à cette seule
capacité (valable même sous `NoNewPrivileges=yes`).

Sur un poste où 80 ou 443 est déjà pris (par exemple par `http.sys` sous Windows), `MIT_HTTP_PORT` et
`MIT_HTTPS_PORT` (défaut 80 et 443), lus par `install-wildfly.sh`, décalent les ports pour un essai local. Les
prédicats `%p` ne s'appliquent alors plus sur le port décalé : pas de redirection HTTP → HTTPS si HTTP n'est pas sur 80,
pas de HSTS si HTTPS n'est pas sur 443. Le test de fumée échoue donc sur ce point, ce qui est attendu. La CI n'utilise
jamais ces variables.

Les consoles de gestion (9990 et 9993) restent sur l'interface `management` (`127.0.0.1` par défaut) : les scripts ne
passent jamais `-bmanagement`. Seule l'interface publique passe à `0.0.0.0` en prod (`-b`).

## Développement local

Les noms `*.medimage.localhost` doivent pointer vers `127.0.0.1` (systemd-resolved le fait, sinon `/etc/hosts`) :

```
127.0.0.1 medimage.localhost www.medimage.localhost admin.medimage.localhost api.medimage.localhost iam.medimage.localhost
```

Le certificat autosigné est dans `/opt/medimage/tls/medimage-dev.crt` : à ajouter aux autorités de confiance du
navigateur pour éviter l'avertissement.

## Limites connues

- Mots de passe des magasins de WildFly : amélioration possible, un credential store Elytron pour tous.
- `default-host.cli` (script fourni) n'est pas idempotent : `install-wildfly.sh` part toujours d'une installation neuve.
- WildFly est lancé par `nohup` (runner, poste de dev) ; en prod, par le service systemd `medimage-wildfly`.
