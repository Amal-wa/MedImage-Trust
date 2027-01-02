# Chaîne CI/CD SecDevOps

Trois workflows GitHub Actions : [`ci.yml`](../.github/workflows/ci.yml) (contrôles), [`cd.yml`](../.github/workflows/cd.yml) (déploiements),
[`liens-externes.yml`](../.github/workflows/liens-externes.yml) (chaque semaine). Les scripts sont dans [`scripts/`](../scripts/README.md).

```mermaid
flowchart LR
    pr["Pull request"] --> CI
    main["Push sur main"] --> CI
    subgraph CI["ci.yml"]
        cache["cache Maven"] --> build["build<br/>tests, ArchUnit"]
        cache --> bases["iam (PostgreSQL)<br/>journal d'audit"]
        cache --> bench["bout en bout<br/>mise à jour de WildFly<br/>mots de passe de la base"]
        build --> marques["robustesse<br/>corpus réel<br/>SBOM"]
        marques --> objectifs["objectifs O1 à O6<br/>images réelles"] --> trace["traçabilité"]
        autres["PWA, CodeQL, gitleaks<br/>dépendances, ShellCheck, actionlint<br/>migrations, Hibernate, scripts fournis<br/>liens internes"]
    end
    pr -- "branche du dépôt seulement" --> dev
    CI -- "réussie, sur main" --> dev
    subgraph CD["cd.yml"]
        dev["deploy-dev<br/>WildFly neuf, test de fumée<br/>charge, ZAP"] --> ok{"approbation"} --> prod["deploy-prod"]
    end
```

## Correspondance exigences → jobs

| Exigence | Où | Bloquant |
|---|---|---|
| Compilation, tests unitaires, règles d'architecture (ArchUnit) | `ci.yml` › `build` (`mvn clean verify`) | oui |
| Vecteurs officiels AES-256-GCM à chaque commit (dossier v2.6 §8.7) | `AesGcmNistVectorsTest` (CAVP `gcmEncryptExtIV256.rsp`, Count 0 et 1), dans `build` | oui |
| Budget mémoire de l'embedding | `build`, étape `-Dgroups=memory -DargLine=-Xmx300m` | oui |
| Aucun secret dans le dépôt | `gitleaks` (historique complet, `.gitleaks.toml` : une seule exception, le PDF du dossier) | oui |
| PWA (frontend/) : dépendances verrouillées installées sans scripts, ESLint (aucune insertion d'HTML, aucun stockage du navigateur), types, tests unitaires, build de production sans donnée synthétique, build mock, Playwright (connexion contre l'iam simulé, P1 à P6, CSP avec Trusted Types, service worker, établissements) | `frontend` (« PWA (lint, types, tests, build, e2e) »), Node 24 ; artefact `frontend-dist` | oui |
| Analyse statique de sécurité | `codeql` (« CodeQL (Java, JavaScript/TypeScript) » : `java-kotlin` et `javascript-typescript`, `build-mode: none`, `security-extended`, résultats dans l'onglet Security) ; modèles du dépôt dans `.github/codeql/extensions/medimage-java-models` (barrière `log-injection` sur `SafeLog.escape` et `SafeLog.value`, CodeQL ≥ 2.25.2, détectés par l'analyse ; le job échoue si le pack manque ; `SafeLogCodeQlModelTest` garde le modèle aligné sur le code) | alertes dans Security |
| Dépendances vulnérables | `dependency-review` (PR, échec dès la gravité `high`, lockfile npm compris) ; Dependabot chaque semaine (Maven, npm de `frontend/`, actions) | oui (PR) |
| Nomenclature logicielle | `sbom` (CycloneDX 2.9.3, épinglé dans le `pluginManagement` de `middleware/pom.xml`, agrégée ; nomenclature npm de la PWA par `npm sbom --package-lock-only`, `frontend/bom.json` ; artefact `sbom-cyclonedx`) | oui |
| Intégrité des dépendances Maven | `middleware/.mvn/maven.config` : `--strict-checksums`, un artefact dont le condensat ne correspond pas fait échouer le build (tous les jobs Maven) | oui |
| Scripts shell propres | `shellcheck` (tous les `*.sh` de `scripts/` et de `middleware/`) | oui |
| Migrations de base immuables : une migration publiée sur `main` ne change plus, n'est ni supprimée ni renommée ; noms `V<n>__<description>.sql`, versions uniques, nouvelle version au-dessus de la dernière publiée | `migrations-immuables` (« migrations immuables ») : `scripts/ci/check-migrations-immutable.sh` contre `main` (pull request) ou le commit d'avant le push (`main`) | oui |
| Liens internes et ancres de la documentation | `liens` (« liens internes (lychee) », hors ligne, version et somme épinglées) | oui |
| Workflows GitHub Actions valides | `actionlint` (binaire officiel `rhysd/actionlint` 1.7.12, somme SHA-256 épinglée dans `ci.yml` ; analyse aussi les blocs `run:` avec ShellCheck) | oui |
| Scripts de base fournis intacts | `fournis` (`scripts/check-fournis.sh`, sommes SHA-256 de `scripts/wildfly/fournis/`) | oui |
| Hibernate ORM du build (`hibernate-core` « provided », `hibernate-processor`) égal à celui que WildFly charge à l'exécution (module `org.hibernate`) ; Dependabot ignore `org.hibernate.orm` | `hibernate-wildfly` (« Hibernate aligné sur WildFly ») : `scripts/ci/check-hibernate-wildfly.sh` sur l'archive épinglée (cache, somme SHA-256 vérifiée) ; `deploy-dev` : le même script sur l'installation réelle, après `install-wildfly.sh dev` | oui |
| Banc de robustesse (SEC-D04) : JPEG Q75 en 8 et 12 bits, redimensionnement 75 %, attribution, PSNR, faux positifs | `attack-bench` (`AttackBench`, artefact `banc-attaques`, rapport dans le résumé) | oui : vrai destinataire accusé dans toutes les copies de chaque scénario, faux positifs ≤ 1 %, PSNR ≥ 40 dB ; bits F < 95 % : avertissement seulement |
| Corpus réel (docs/CORPUS.md) : lecture sûre, marquage, copie relue, aucun `.dcm` dans le dépôt | `corpus` : `scripts/corpus/fetch-corpus.sh` (API publique TCIA, SHA-256 vérifiées à chaque passage, cache compris ; testé sans réseau par `scripts/ci/fetch-corpus-test.sh`), puis tests `-Dgroups=corpus` ; banc « Corpus réel » en fin de job, artefact `corpus-reel` | oui : téléchargement, tests, critères 1 à 6 du banc |
| Objectifs O1 à O6 du dossier, effectifs exacts ; parcours des 26 images réelles par les ressources d'api | `objectifs` : groupe `objectifs`, [banc des objectifs](#banc-des-objectifs), chiffres dans le résumé | oui |
| Traçabilité (O7) : chaque exigence du dossier a un test qui a tourné et réussi, un écart documenté ou un lot prévu | `tracabilite` : `scripts/ci/traceability.py`, [traçabilité](#traçabilité) | oui |
| Schéma PostgreSQL du journal d'audit (SEC09) : ajout seul, garde-fou `DELETE`, droits, vecteurs de hash communs avec `AuditChain.java` | `audit-schema` : service `postgres:18`, `middleware/api/db/test/run.sh` | oui (le job échoue) |
| Fournisseur d'identité iam (SEC01, SEC02) : schéma (droits de iam_app, iam_admin et revocation_reader, CHECK, purge, unicité du login), puis dépôts Jakarta Data réels (compteurs de ralentissement partagés, anti-rejeu TOTP, usage unique des codes et jetons de rafraîchissement par la liste de révocation, révocation des familles, purge, interchangeabilité de deux instances d'iam, liste de révocation de core, audit chaîné) | `iam-postgres` (« iam (PostgreSQL) ») : service `postgres:18` et `middleware/iam/db/test/run.sh` (schéma appliqué par l'outil de migration `db-migrate.jar`), puis l'outil sur une base vide (`scripts/ci/flyway-empty-db.sh` : `validate`, `migrate`, second `migrate` sans effet, `info`, `clean` refusé), la fenêtre de migration (`scripts/ci/db-window-test.sh` : propriétaire sans connexion ni appartenance au repos, fenêtre refermée après une migration en échec ou interrompue), puis `mvn -pl api,iam -am test -Dgroups=postgres` (iam ; api : `ApiPostgresTest`, `ApiAdminPostgresTest` ; Testcontainers, conteneur `postgres:18`, schéma appliqué par l'API Flyway avec le propriétaire des migrations ; droits des comptes : aucun DDL, RLS non désactivable, aucun `BYPASSRLS`) ; un test sauté fait échouer le job | oui |
| Connexion de bout en bout PWA ↔ vrai iam : contrat de `POST /oauth/authorize` (champs, formats, compte en attente), première connexion par TOTP (`totp_confirmed` passe à vrai), TOTP rejoué refusé, code de secours refusé sur un compte en attente puis à usage unique, même message pour mot de passe faux, TOTP faux, tenant faux et identifiant inconnu, déconnexion (famille révoquée : l'ancien cookie remis ne rétablit pas la session) | `e2e-iam` (« iam de bout en bout (WildFly, PostgreSQL, Playwright) ») : `scripts/ci/e2e-iam/run.sh all` (Docker compose : `postgres:18`, `quay.io/wildfly/wildfly:42.0.0.Final-jdk25` et `ubuntu:24.04` épinglés par empreinte ; WildFly configuré par `scripts/lib/common.sh` en dev ; migrations par `db-migrate.jar` ; comptes créés par `CreateAccount` ; KEK créée, exportée et restaurée par `ApiAdmin`, tas et répertoire de données d'api contrôlés ; secrets dans `$RUNNER_TEMP`, jamais en artefact), projet Playwright `frontend/playwright.iam.config.ts` ; le contrat lui-même (`frontend/contract/iam-authorize.json`) est joué contre iam dans `build` (`IamAuthorizeContractTest`) et contre le mock dans `frontend` (`iam-contract.test.ts`) | oui |
| Contrat de la PWA (`frontend/openapi/medimage.yaml`) identique au serveur réel : 1. document OpenAPI que WildFly déduit des classes déployées (opérations, paramètres, types de médias) ; 2. chaque réponse d'api et d'iam reçue pendant les scénarios (code, type, corps validé par le schéma, propriété non décrite refusée) ; chaque opération du contrat doit réussir au moins une fois. Tout écart fait échouer le job. Le sous-système OpenAPI n'est ajouté que sur le banc, jamais en dev ni en prod | `e2e-iam` : `frontend/e2e-iam/contrat.ts`, `observation.ts`, `zz-contrat-iam.spec.ts` ; règles de comparaison testées par `frontend/tests/unit/contrat-serveur.test.ts` (job `frontend`) | oui |
| Déploiement reproductible de WildFly 42 (hôtes virtuels, TLS 1.3, limites) | `cd.yml` › `deploy-dev` : `install-wildfly.sh dev` | oui |
| Test de fumée (santé, en-têtes, HTTPS, TLS 1.2 refusé, 401 problem+json ; iam sur son hôte `iam.<domaine>` : `/health`, `/.well-known/jwks.json` avec une clé Ed25519 `k4.pid` et sans partie privée, métadonnées RFC 8414 ; hôtes distincts : chemins d'iam en 404 sur `api.<domaine>` et inversement ; www : CSP avec `frame-ancestors 'none'` et Trusted Types, sans `unsafe-inline`, Referrer-Policy, COOP, CORP ; vraie PWA servie (pas la page de remplacement), `sw.js`, `/etablissements.json` identique à la liste du déploiement et valide ; CORS : préflight d'upload depuis `https://www.<domaine>` accepté sur api et iam, `repr-digest` autorisé, en-têtes exposés, autres origines refusées) | `deploy-dev` : build de la PWA (`npm ci --ignore-scripts`, `npm run build`), `install-wildfly.sh dev` (secrets et magasin de clés d'iam générés dans le job, jamais commités ; module `org.postgresql` vérifié ; en-têtes de www et `cors.cli` appliqués), puis `deploy.sh dev` (réapplique en-têtes et CORS, idempotents) | oui |
| Objectif SRE : p95 < 2 s (SEC-R02), aucune requête suspendue > 10 s | `deploy-dev` : `LoadBench` (500 + 200 requêtes à 20 en parallèle, rafale de 200), tas du serveur avant et après | oui |
| Scan dynamique | `deploy-dev` : ZAP baseline sur api et www (`.zap/rules.tsv`) | règles `FAIL` seulement |
| Journaux en cas d'échec | `deploy-dev` : artefact `journaux-wildfly` | — |
| Mise en production contrôlée | `deploy-prod` : environnement `prod` avec relecteurs obligatoires (branche `main`), mêmes WAR et même PWA que dev (sommes SHA-256 ; `frontend-dist`), liste des établissements de la variable `MIT_ETABLISSEMENTS` (validée ; absente : « prod non configurée »), SSH ouvert juste à temps dans le NSG Azure, clé d'hôte vérifiée, version dans `/opt/medimage/releases/<sha>/` | oui |
| Migrations de prod avant la bascule | `scripts/prod/activate.sh` : outil de migration livré avec la version (`db-migrate.jar`, sommes SHA-256 vérifiées avec les WAR, java du serveur) `validate` puis `migrate` avec le propriétaire des migrations, `info`, dans la fenêtre de migration (`sudo medimage-db-window open`, puis `close` dans tous les cas, minuteur de 15 min) ; avant elles, magasin de clés d'iam lu et contrôlé (présent, lisible, complet) ; échec → fenêtre refermée, arrêt avant la bascule, version active et base inchangées | oui |
| Test de fumée de prod (serveur et internet) | `deploy.sh prod` sur le serveur, puis `scripts/prod/smoke-public.sh` depuis le runner : santé, jeu de clés d'iam, HSTS exact, TLS 1.3, TLS 1.2 refusé, chaîne, SAN, expiration > 14 jours, CAA, DNSSEC ; base : PostgreSQL actif et local, `info` de l'outil de migration sans migration en attente ni en échec (serveur), appel d'iam qui lit la base → 303 vers la `redirect_uri` avec `error=access_denied` (ralentissement : `temporarily_unavailable` avec `Retry-After` accepté), jamais 500 ni une base injoignable (serveur et internet) | oui ; échec → retour arrière automatique (`scripts/prod/rollback.sh`, code seulement), job en échec |
| Livraison sans test ni outil de développement | `ci.yml` › `livraison` : le contenu livré est assemblé par le script du CD, puis contrôlé (WAR et jars ouverts) ; `scripts/ci/check-release-test.py` éprouve d'abord le contrôle | oui |
| Renouvellement des mots de passe de la base | `ci.yml` › `renew-store` : `scripts/ci/renew-store-test.sh`, `bootstrap-postgres.sh --renew-store` avec un vrai PostgreSQL et un vrai WildFly ; accord, anciens mots de passe refusés, cinq arrêts suivis d'une relance, réponse de WildFly perdue ; le bilan nomme chaque scénario en échec et sa première erreur | oui |
| Mise à jour de WildFly sans perte de configuration | `scripts/update-wildfly.sh` (manuel ou tâche planifiée sur le serveur) ; `ci.yml` › `update-wildfly` : `scripts/ci/update-wildfly-test.sh`, vrai WildFly, réglages propres au serveur retrouvés, réglage perdu : échec et retour à l'ancienne instance | oui |
| Rechargement de WildFly, déploiement et retour arrière | `ci.yml` › `update-wildfly` : `scripts/ci/deploy-rollback-test.sh`, vrai WildFly : réponse de `jboss-cli` perdue, le déploiement continue ; WildFly mort ou figé, `deploy.sh` échoue dans le délai et `rollback.sh` remet la version précédente ; magasin de clés d'iam absent, illisible ou incomplet : arrêt avant les migrations et la bascule | oui |

Commandes locales : [middleware](../middleware/README.md#construire-et-tester), [PWA](../frontend/README.md#commandes),
[scripts](../scripts/README.md#tester).

## Déclencheurs

- `ci.yml` : chaque pull request, chaque push sur `main`, et à la main. Une branche sans pull request n'a pas de CI automatique.
- `deploy-dev` : après une CI réussie sur `main`, et sur chaque pull request **interne** (jamais un fork). Une PR qui casse le déploiement
  est donc rouge avant la fusion.
- `deploy-prod` : après un `deploy-dev` réussi sur `main`, ou à la main. Jamais sur une pull request.
- `liens-externes.yml` : chaque lundi, et à la main.

## Contrôles requis

Le ruleset `protection-main` bloque la fusion tant que ces contrôles ne sont pas verts (relevé par l'API GitHub le 24/12/2026) :

| Contrôle | Job |
|---|---|
| `cache Maven (préchargement)` | `maven-cache` |
| `build (compilation, tests, ArchUnit)` | `build` |
| `PWA (lint, types, tests, build, e2e)` | `frontend` |
| `iam (PostgreSQL)` | `iam-postgres` |
| `iam de bout en bout (WildFly, PostgreSQL, Playwright)` | `e2e-iam` |
| `mise à jour de WildFly (réglages du serveur conservés)` | `update-wildfly` |
| `renouvellement des mots de passe de la base (PostgreSQL, WildFly)` | `renew-store` |
| `banc de robustesse (attribution, PSNR, faux positifs)` | `attack-bench` |
| `corpus réel (lecture, marquage, copie)` | `corpus` |
| `gitleaks (secrets dans tout l'historique)` | `gitleaks` |
| `CodeQL (Java, JavaScript/TypeScript)` | `codeql` |
| `revue des dépendances (PR)` | `dependency-review` |
| `SBOM CycloneDX` | `sbom` |
| `ShellCheck` | `shellcheck` |
| `scripts de base fournis intacts` | `fournis` |
| `Hibernate aligné sur WildFly` | `hibernate-wildfly` |
| `dev (runner, ports 80/443)` | `deploy-dev` (`cd.yml`) |

**À ajouter au ruleset**, une fois le job passé sur `main` :

| Contrôle | Job |
|---|---|
| `liens internes (lychee)` | `liens` |
| `migrations immuables` | `migrations-immuables` |
| `actionlint` | `actionlint` |
| `schéma du journal d'audit (PostgreSQL 18)` | `audit-schema` |
| `objectifs (O1 à O6, images réelles)` | `objectifs` |
| `traçabilité` | `tracabilite` |
| `livraison (contenu sans test ni outil de développement)` | `livraison` |

## Liens de la documentation

- **Liens internes et ancres** : job `liens` de `ci.yml`, sur chaque pull request. lychee tourne hors ligne : aucun site tiers ne peut le
  faire échouer. Un lien cassé bloque.
- **Liens externes** : `liens-externes.yml`, une fois par semaine. Un lien cassé donne un avertissement et un rapport, jamais un échec.

La version de lychee et sa somme SHA-256 sont écrites dans les deux fichiers. Les changer ensemble. Même contrôle sur un poste :

```bash
git ls-files -z '*.md' | xargs -0 lychee --offline --include-fragments=full --no-progress
```

## Corpus réel et cache

- **Cache du corpus** : la SHA-256 de chaque fichier restauré est vérifiée d'abord, à chaque passage ; TCIA n'est interrogé que
  pour ce qui manque. Corpus complet : aucune requête. Le cache est enregistré juste après le téléchargement, avant les tests,
  même si TCIA s'arrête en route ou si le job échoue ensuite (avant : `actions/cache` n'enregistrait qu'à la fin d'un job
  réussi). Un cache GitHub ne se modifie pas : chaque ajout de fichiers en crée un nouveau, `corpus-<SHA-256 de
  docs/CORPUS.md>-<run>-<essai>`, et `restore-keys` reprend le plus récent du même manifeste, sinon le plus récent de tous.
- **Limites du cache** : GitHub efface un cache inutilisé pendant 7 jours. Un cache enregistré par une PR ne sert qu'à cette
  PR ; celui de `main` sert à toutes les branches. Sans cache et sans TCIA, le job échoue.
- **Aucun DICOM dans l'artefact `corpus-reel`** : contrôlé avant l'envoi, par le nom et par le contenu.
- **Réessais réseau du script** : `curl --retry 5 --retry-all-errors --retry-delay 10 --connect-timeout 30
  --max-time 300` (toute erreur, y compris 429 et 5xx, est réessayée) ; même politique dans `fetch-corpus.ps1`
  (un essai puis 5 réessais espacés de 10 s, 300 s par essai).

## Téléchargements Maven Central

Maven Central limite le débit des clients (réponses `429 Too Many Requests`). Les mesures suivantes réduisent le
nombre de requêtes sans affaiblir l'intégrité des artefacts.

- **Un seul cache, un seul job qui l'enregistre** (`.github/actions/maven-cache`, action commune à la CI et au CD) :
  - Clé unique, calculée dans l'action : `maven-<OS>-<condensat>` des `pom.xml`, de `middleware/.mvn/`, de
    `scripts/ci/maven-preload.sh` et de l'action elle-même. Chemin : `~/.m2/repository`.
  - Job `maven-cache` (« cache Maven (préchargement) ») de `ci.yml` : si la clé n'a pas de cache, il précharge tout,
    puis enregistre (`actions/cache/save`). Il n'enregistre qu'après un préchargement réussi.
  - Les autres jobs Maven ne font que restaurer
    (`actions/cache/restore`) : aucun ne peut plus enregistrer un cache partiel. Ceux de la CI dépendent de
    `maven-cache` (directement ou par `build`). Si le cache manque malgré tout (`deploy-dev` d'une PR qui change un POM,
    lancé avant la fin de la CI), le job lance lui-même le préchargement, sans enregistrer.
  - `setup-java` n'a plus `cache: maven`, et affiche la progression (`show-download-progress: true`). Sinon il ajoute
    `-ntp` à `MAVEN_ARGS`, qui masque les lignes « Downloading from » : un téléchargement passerait inaperçu.
- **Préchargement** (`scripts/ci/maven-preload.sh`) :
  1. `dependency:go-offline` : dépendances de tous les modules et plugins du build, déclarés ou liés au cycle de vie.
  2. `clean verify -Dgroups=prechargement-aucun-test` : le cycle de vie complet sans exécuter de test. Il charge ce
     que les plugins ne résolvent qu'à l'exécution, comme le fournisseur JUnit Platform de surefire. Les profils
     `groupes-explicites` d'api et d'iam (activés par `-Dgroups`) n'ajoutent pas de plugin.
  3. `cyclonedx:makeAggregateBom` et `exec:help` : plugins appelés par leur préfixe, hors du cycle de vie.
- **Pilote PostgreSQL de WildFly** : pris dans `middleware/db/target/lib/`, produit par le build (ou, sur un poste, dans le cache Maven),
  jamais téléchargé par `install-wildfly.sh`, le CD ou le banc. Somme SHA-256 de `versions.properties` vérifiée sur la copie installée ;
  jar absent, d'une autre version ou de somme fausse : arrêt (`install_jdbc_module`). Changer `postgresql.version` dans le POM demande
  donc de changer aussi `POSTGRESQL_JDBC_VERSION` et sa somme.
- **Hors ligne** : ensuite, chaque commande Maven des jobs tourne avec `-o`. Un artefact absent du cache fait échouer
  le job ; aucun téléchargement depuis Maven Central n'a lieu pendant les tests. Seule exception : `sbom`, car
  `cyclonedx:makeAggregateBom` refuse le mode hors ligne (« Goal requires online mode ») ; le préchargement l'a déjà
  exécuté, donc rien n'est téléchargé.
- **Versions de plugins épinglées** : dans le `pluginManagement` de [`middleware/pom.xml`](../middleware/pom.xml). Dependabot les tient à
  jour. Sans épinglage, une mise à jour de Maven sur les runners changerait les plugins sans changer la clé du cache.
- **Réessais** (`middleware/.mvn/maven.config`) :
  - `-Daether.connector.http.retryHandler.count=8` (défaut 3) ;
  - `-Daether.connector.http.retryHandler.serviceUnavailable=429,500,502,503,504` (défaut `429,503`) ;
  - `-Daether.connector.http.retryHandler.interval=10000` (en ms, défaut 5000) ;
  - `-Daether.connector.http.retryHandler.intervalMax=300000` (en ms, valeur par défaut rendue explicite).

  Attente avant l'essai n, lue dans le code de `HttpTransporter` (`maven-resolver-transport-http` 1.9.27) : la valeur de
  l'en-tête `Retry-After` si le serveur l'envoie, sinon n × `interval`. Cela donne 10, 20, 30… puis 80 s, soit 6 min au
  plus par fichier. Si l'attente dépasse `intervalMax`, le résolveur abandonne.
- **Vérifier qu'aucun job Maven ne télécharge** (PowerShell). Le premier run d'une nouvelle clé télécharge dans
  `cache Maven (préchargement)` seulement ; les runs suivants doivent afficher 0 :

  ```powershell
  gh run list --workflow CI --branch <branche> --event pull_request --status completed --limit 2 --json databaseId --jq '.[].databaseId' | ForEach-Object { $n = (gh run view $_ --log | Select-String -Pattern '^(cache Maven|build|iam \(PostgreSQL\)|SBOM CycloneDX|banc de robustesse|corpus r.el)\t.*Downloading from').Count; "run ${_} : $n ligne(s) Downloading from" }
  ```

  Même contrôle pour `deploy-dev` : `--workflow CD` et le motif `'^dev \(runner.*Downloading from'`.
- **Sommes de contrôle strictes** (`--strict-checksums`, équivalent de `-C`) : par défaut, un condensat faux ne produit
  qu'un avertissement et l'artefact est installé quand même. Vérifié localement avec un dépôt `file://` dont le `.sha1`
  est faux : sous `middleware/`, le build échoue ; hors du projet (politique par défaut), il se poursuit et le jar est
  installé dans `~/.m2`.
- **Dependabot** : mises à jour de version regroupées en une PR par écosystème et par semaine, au plus 3 ouvertes ;
  les mises à jour de sécurité restent des PR immédiates et séparées (`applies-to: version-updates`). Exception :
  `org.hibernate.orm:*` est ignoré (`ignore` de `.github/dependabot.yml`). Hibernate ORM est le module `org.hibernate`
  de WildFly : `hibernate.version` de `middleware/pom.xml` suit la version de WildFly épinglée dans
  `scripts/wildfly/versions.properties`, pas les publications d'Hibernate. Une autre version ferait
  compiler contre une bibliothèque que WildFly ne charge pas. Pour changer d'Hibernate, changer de WildFly (`versions.properties`) et `hibernate.version` dans le
  même commit ; le job `hibernate-wildfly` (« Hibernate aligné sur WildFly ») échoue sur tout écart.

`maven.config` est dans `middleware/.mvn/`, le dossier du POM parent : Maven le lit quel que soit le dossier de lancement. Il n'accepte
pas de commentaire.

## Banc de robustesse

`AttackBench` marque des images synthétiques, les abîme, puis cherche le destinataire. Il utilise la vraie chaîne de marquage, avec une clé
de test fixe.

**Bloquant** : le vrai destinataire est accusé dans toutes les copies, les faux positifs restent à 1 % au plus, le PSNR à 40 dB au moins.
**Avertissement** : moins de 95 % des bits de la marque robuste relus. Le code tolère ces pertes ; c'est l'attribution qui décide.

Mesure du 24/12/2026 : 20 copies par image, 64 destinataires candidats, images de 512 × 512.

| Image | Attaque | Bits relus | Vrai destinataire accusé | Innocent accusé |
|---|---|---|---|---|
| 12 bits | aucune | 100 % | 20 / 20 | 0 % |
| 12 bits | JPEG Q75 | 74,65 % | 20 / 20 | 0 % |
| 12 bits | réduction à 75 % | 91,67 % | 20 / 20 | 0 % |
| 12 bits | JPEG Q75 sans fenêtrage (informatif) | 47,40 % | **0 / 20** | 0 % |
| 8 bits | aucune | 100 % | 20 / 20 | 0 % |
| 8 bits | JPEG Q75 | 73,20 % | 20 / 20 | 0 % |
| 8 bits | réduction à 75 % | 95,65 % | 20 / 20 | 0 % |
| 8 bits | JPEG Q75 sans fenêtrage (informatif) | 71,69 % | 20 / 20 | 0 % |

PSNR minimal : 67,19 dB en 12 bits, 60,71 dB en 8 bits.

**Limite.** « Sans fenêtrage » veut dire : toute la plage stockée est ramenée à 256 niveaux de gris, même si l'image n'en occupe qu'une
petite partie. La marque est alors effacée en 12 bits. Personne n'est accusé, et personne ne l'est à tort. Le scénario bloquant garde la
plage réelle de l'image, comme un visualiseur.

La même commande sur un poste :

```shell
mvn -B -f middleware/pom.xml -pl api -am test-compile exec:java@attack-bench "-Dbench.copies=20"
```

Rapport : `middleware/api/target/bench/report.md`. `exec:java@attack-bench` désigne une exécution nommée du `pom.xml` d'api.

### Corpus réel

Le job `corpus` refait ce banc sur les [images publiques](CORPUS.md), avec 5 copies par image. Critères bloquants :

1. chaque fichier est lu et garde le statut écrit dans le manifeste ;
2. pour chaque image marquable, le vrai destinataire est accusé dans toutes les copies ;
3. faux positifs à 1 % au plus, aucune accusation sur une image non marquée ;
4. PSNR à 40 dB au moins ;
5. aucun refus pour masque instable ;
6. au moins une série marquable en scanner et en IRM.

La mammographie du corpus n'est pas marquable : elle utilise vraiment ses 16 bits ([embedding](../middleware/api/docs/embedding.md)).

## Banc des objectifs

Groupe de tests `objectifs`, graines et clés de test fixes. Le résumé du job donne chaque taux avec son intervalle exact à 95 %.

| Objectif | Ce qui est joué | Test |
|---|---|---|
| O1 | 47 fichiers piégés, 26 images valides, 200 mutations | `ObjectiveFilesTest` |
| O2 | 100 émissions de la même image, sur PostgreSQL | `ObjectiveOriginalTest` |
| O3 | 200 copies : écarts de W, de S et de F mesurés à part, PSNR | `ObjectiveMarksTest.gapsByPartition` |
| O4 | 20 copies d'images réelles, avec la clé, sans elle, avec une autre | `ObjectiveMarksTest.patientLink` |
| O5 | 50 copies valides, 200 falsifications de 8 types | `ObjectiveMarksTest.signedProof` |
| O6 | 3 000 collusions simulées par stratégie, 100 collusions de vraies copies | `ObjectiveMarksTest.collusions` |

O3 est contredit : la marque F change plus d'une valeur ([écart](ecarts-specification.md#marques)). Le banc publie l'écart réel et bloque si la
ROI change, si W ou S dépasse 1, ou si F dépasse sa borne.

`CorpusJourneyTest` fait passer les 26 images du [corpus](CORPUS.md) par l'application : import, aperçu, RONI, émission, réception, vérification, puis un
pixel modifié. Le tableau du résumé compare chaque image au statut du manifeste. Les ressources REST, PostgreSQL et le chiffrement sont réels ; WildFly et
le réseau n'y sont pas. Ni pixel, ni aperçu, ni en-tête ne sort du job.

Une image absente ou différente de sa somme SHA-256 fait échouer le banc.

```bash
MEDIMAGE_CORPUS_DIR=~/medimage-corpus mvn -B -f middleware/pom.xml -pl api -am test "-Dgroups=objectifs" \
  "-Dsurefire.failIfNoSpecifiedTests=false" "-DforkCount=3"
```

## Traçabilité

[`tests/traceability.csv`](../tests/traceability.csv) a une ligne par exigence du dossier : critère, tests, état, écart, lot prévu. Les lignes `NF` sont les
contraintes non fonctionnelles du §9.

| État | Sens |
|---|---|
| prouvé | un test cité tourne en CI et réussit |
| à prouver | la fonction existe, la mesure demandée manque |
| partiel, absent | une partie ou tout manque |
| contredit | le code fait autre chose que le dossier |

Le job échoue si :

- une exigence du dossier n'a plus de ligne, ou n'a ni test, ni écart documenté, ni lot prévu ;
- une exigence qui n'est pas prouvée n'a ni écart dans [Écarts](ecarts-specification.md), ni lot ;
- un test cité n'existe pas, est désactivé, ou ne porte pas l'identifiant de l'exigence (`@Tag`, titre du test ou du groupe) ;
- un test cité n'a pas tourné, a été sauté ou a échoué dans ce passage ;
- le code cite une exigence inconnue.

Un état contredit ou partiel est affiché tel quel dans le résumé. Il ne fait pas échouer le job si son écart est documenté ou son lot prévu.

Chaque job de tests publie seulement le nom et le résultat de ses tests. `scripts/ci/traceability-test.py` éprouve d'abord le contrôle : test supprimé,
renommé, mis en commentaire, désactivé, sauté.

```bash
python3 scripts/ci/traceability.py check      # sources seulement
python3 scripts/ci/traceability-test.py
```

## ZAP baseline : règles ignorées

| Règle | Action | Raison |
|---|---|---|
| 10049 Storable/Non-Storable Content | IGNORE | informative ; l'API répond `Cache-Control: no-store` volontairement (SEC08) |
| 10109 Modern Web Application | IGNORE | informative, signale seulement une application JavaScript |

Règles bloquantes (`FAIL`) : 10035 (HSTS), 10021 (`X-Content-Type-Options`, posé sur les quatre hôtes par
durcissement de `add-api.cli`), 10036 (`Server`) et 10037 (`X-Powered-By`) (voir `scripts/wildfly/MODIFICATIONS.md`),
10010, 10011, 10054 (attributs des cookies), 10023 et 90022 (divulgation d'erreurs). Les autres restent des
avertissements (`cmd_options: -I`).

## Protection de `main`

Réglage actuel du ruleset `protection-main` (relevé le 24/12/2026) : pull request obligatoire, contrôles requis ci-dessus, ni suppression ni
push forcé. Dependabot (alertes et correctifs), l'analyse des secrets et la protection à l'envoi sont actifs.

Non exigé aujourd'hui : l'approbation d'une autre personne, la revue par les responsables de `CODEOWNERS`, une branche à jour avec `main`.
Recommandé : exiger au moins une approbation.

### `dependency-review` et visibilité du dépôt

`dependency-review-action` s'appuie sur le dependency graph de GitHub. Il est disponible sans licence sur un dépôt
**public**, mais exige GitHub Advanced Security (GHAS) sur un dépôt privé. Le dépôt est public : le job n'est donc
pas conditionné par la visibilité. Si le dépôt devient privé sans GHAS, ajouter au job `if: github.event_name == 'pull_request' &&
github.event.repository.private == false` (le job serait sinon toujours en échec), et le retirer des checks
obligatoires.

### actionlint

Le job `actionlint` télécharge le binaire officiel `actionlint_1.7.12_linux_amd64.tar.gz` depuis les releases de
`rhysd/actionlint` et vérifie sa somme SHA-256, écrite dans `ci.yml`. Dependabot ne suit pas ce binaire : pour changer de version, mettre à jour `ACTIONLINT_VERSION` et
`ACTIONLINT_SHA256` ensemble.

## Environnements et secrets

Settings › Environments :

- `dev` : aucun secret ; le runner génère son certificat autosigné et son mot de passe de magasin à chaque passage.
- `prod` : **Required reviewers** (au moins une personne de l'équipe), « Deployment branches : main » ; puis :

| Nom | Type | Contenu |
|---|---|---|
| `PROD_HOST` | secret | adresse IP publique du serveur (ou son nom), exactement celle de `PROD_KNOWN_HOSTS` |
| `PROD_USER` | variable | `deploy` (non root, sans sudo général, propriétaire de `/opt/medimage`). Pas un secret : un nom d'utilisateur ne protège rien, et un secret `deploy` serait remplacé par `***` partout dans les journaux (`***.sh prod`). Supprimer l'ancien secret : `gh secret delete PROD_USER --env prod` |
| `PROD_SSH_KEY` | secret | clé privée ed25519 dédiée au déploiement, sans phrase de passe, jamais réutilisée ailleurs |
| `PROD_KNOWN_HOSTS` | secret | ligne `<PROD_HOST> ssh-ed25519 <clé>` affichée par `bootstrap-server.sh`, empreinte vérifiée hors bande |
| `MIT_DOMAIN` | variable | `medimage-trust.dev` (pas un secret ; seul endroit qui fixe le domaine de prod) |
| `MIT_ETABLISSEMENTS` | variable | établissements proposés à la connexion ([format](mise-en-production.md#5-environnement-github-prod)) |
| `AZURE_CLIENT_ID` | variable | identifiant de l'application Entra ID de déploiement (pas un secret) |
| `AZURE_TENANT_ID` | variable | locataire Entra ID |
| `AZURE_SUBSCRIPTION_ID` | variable | abonnement Azure |
| `AZURE_RESOURCE_GROUP` | variable | groupe de ressources de la VM |
| `AZURE_NSG_NAME` | variable | nom du groupe de sécurité réseau (NSG) de la VM |

Tant qu'une de ces valeurs manque, `deploy-prod` s'arrête proprement avec l'annonce « prod non configurée », sans
échec. Une valeur présente mais mal formée (domaine, utilisateur, hôte, ligne d'hôte connu) fait échouer le job.

**Jeton Cloudflare.** Il ne sert qu'au défi DNS-01 de certbot, **sur le serveur**. `deploy-prod` ne le lit pas : aucun secret GitHub ne
doit le contenir. Un secret inutile reste un secret à protéger.

## Déploiement de prod (`deploy-prod`)

**Déclenchement.** Après chaque `deploy-dev` réussi d'un push sur `main`, le job `deploy-prod` est créé et **attend
l'approbation** d'un relecteur de l'environnement `prod` (rien ne part sans elle ; sans réponse, GitHub annule l'attente
après 30 jours). Aussi à la demande : Actions › CD › Run workflow, branche `main`, `environment=prod` (dev d'abord, puis
prod après approbation). Groupe de concurrence `deploy-prod` : un seul déploiement à la fois, et un job en attente plus
récent remplace le précédent en attente. `deploy-dev` a son propre groupe : une approbation en attente ne bloque pas dev.

**Livraison par version.** Les WAR ne sont pas reconstruits : `deploy-dev` publie ceux qu'il a testés (artefact
`wars`, avec `wars.sha256`) ; `deploy-prod` vérifie leurs sommes sur le runner puis sur le serveur. Chaque version va
dans `/opt/medimage/releases/<sha>/` (scripts, WAR, migrations `middleware/{api,iam}/db/migration/` et
configuration `middleware/db/`, du même commit, sommes `migrations.sha256` vérifiées sur le serveur).
`scripts/ci/assemble-release.sh` assemble ce contenu sur le runner, sans `scripts/ci`, `scripts/dev`, `scripts/corpus` ni
`scripts/wildfly/fournis` ; `scripts/ci/check-release.py` refuse l'un de ces dossiers ou une classe de test, avant l'envoi et dans la CI.
`scripts/prod/activate.sh` contrôle le magasin de clés d'iam, applique les migrations (voir « Migrations de base »), puis fait pointer `previous` vers la version active, bascule `current` (lien remplacé de façon atomique),
lance `deploy.sh prod`, puis ne garde que les 3 versions les plus récentes (jamais `current` ni `previous`).

**Retour arrière automatique.** Si le test de fumée échoue, sur le serveur (`deploy.sh prod`) ou depuis le runner
(`smoke-public.sh`), ou si WildFly ne revient pas de son rechargement, le job lance `scripts/prod/rollback.sh <sha>` :
WildFly est redémarré s'il ne répond plus, `current` revient à `previous`, la version
précédente est redéployée avec ses propres scripts et WAR, son test de fumée est relancé (serveur, puis runner), et la
version en échec reste dans `releases/` avec un fichier `FAILED`. Le job finit **en échec** dans tous les cas : le
déploiement raté reste visible. Sans version précédente (premier déploiement), ou si la version précédente échoue aussi,
`rollback.sh` s'arrête en erreur : intervention manuelle. Le retour arrière ne touche que le code : la base garde les
migrations appliquées (règle « étendre, utiliser, retirer », `docs/mise-en-production.md`). Une migration en échec,
elle, arrête `activate.sh` avant la bascule : `rollback.sh` constate alors que rien n'a été basculé.

### Migrations de base (Flyway)

Une base `medimage`, deux dossiers de migrations ([liste](../middleware/db/README.md#migrations)), une configuration commune `middleware/db/flyway.conf` (`cleanDisabled`,
`validateMigrationNaming`, `outOfOrder=false`, `baselineOnMigrate=false`, `group=true`, une table d'historique
`flyway_schema_history`).

**Un seul chemin de migration** : l'outil `db-migrate` (module Maven `middleware/db`, classe
`tn.medimagetrust.db.DbMigrate`), construit par Maven comme les WAR. Il embarque seulement `flyway-core`,
`flyway-database-postgresql` et le pilote PostgreSQL, aux versions épinglées de `middleware/pom.xml`, les mêmes que les tests : il figure donc dans le SBOM CycloneDX et dans la revue des dépendances. Trois
commandes : `validate` (`--pending-ok` avant une migration), `migrate` (`--target <n>` pour les tests SQL), `info` ;
`clean` (et toute autre commande) est refusée avant toute connexion, code 2, et la configuration doit contenir
`cleanDisabled=true`. Adresse, compte et mot de passe : un fichier `flyway.url`, `flyway.user`, `flyway.password`
lisible par son seul propriétaire (prod : `/etc/medimage/flyway-medimage.conf` ; CI : fichier temporaire 600), jamais en
argument ni dans l'environnement. Les tests Java prennent la même configuration par `DbMigrate.configuration` (même
lecture de `flyway.conf`). Ni archive Flyway téléchargée sur le serveur, ni image Docker de Flyway.

| Où | Comment l'outil est obtenu |
|---|---|
| CI (`audit-schema`, `iam-postgres`) | `mvn -B -o -pl db -DskipTests package` (cache Maven préchargé), puis `java -jar middleware/db/target/db-migrate.jar` par `scripts/lib/db.sh` |
| Prod | construit par `deploy-dev` avec les WAR, sommes SHA-256 dans `wars.sha256`, livré dans `releases/<sha>/middleware/db/target/` (`db-migrate.jar`, `lib/`), lancé par le java du serveur (JDK 25) |
| Poste | `mvn -B -f middleware/pom.xml -pl db package`, puis les scripts comme en CI |

| Où | Quoi |
|---|---|
| `migrations-immuables` (CI) | `check-migrations-immutable.sh` : chaque `V*.sql` de la référence existe à l'identique (même objet git) ; noms, versions uniques, nouvelle version au-dessus de la dernière publiée |
| `build` (CI) | `DbMigrateTest` : `clean` refusé (toute casse, toute position) avant toute lecture, commandes hors liste refusées, arguments, configuration refusée (clean permis, clé d'environnement, doublon), fichier de connexion (clés, droits POSIX, ligne jamais recopiée) |
| `audit-schema`, `iam-postgres` (CI) | `db/test/run.sh` : `migrate --target <n>` puis le test SQL de chaque version |
| `iam-postgres` (CI) | `flyway-empty-db.sh` : `validate`, `migrate` (toutes les migrations), second `migrate` (0, version inchangée), `validate`, `info`, `clean` refusé (code 2, tables intactes) |
| `iam-postgres` (CI, Java) | `DbMigrateToolTest` (l'outil sur une base à jour : `migrate` sans effet, historique et schéma identiques ; `clean` refusé ; `validate` et `info`), `FlywayMigrationsTest` (ordre, idempotence, `clean` refusé, migration modifiée refusée), `DatabaseRolesTest` (aucun DDL, RLS, `BYPASSRLS`) ; schéma de tous les tests PostgreSQL appliqué avec la configuration de l'outil, par le propriétaire des migrations |
| `iam-postgres` (CI) | `db-window-test.sh` : repos (connexion refusée, aucune appartenance, audit intouchable), fenêtre refermée après réussite, échec et `SIGTERM` |
| `deploy-prod` (serveur) | `activate.sh` : fenêtre ouverte, `validate` (migrations en attente admises), `migrate`, `info`, fenêtre refermée, avant la bascule ; `deploy.sh prod` : `info` sans attente ni échec, par `medimage_admin` (`migration_reader`) |

**Résumé du job** (`GITHUB_STEP_SUMMARY`) : version livrée, URL, résultat de la bascule, du test de fumée public
(tableau contrôle par contrôle), du retour arrière éventuel et de la fermeture SSH.

### Test de fumée de prod

Il est lancé deux fois : sur le serveur (`deploy.sh prod`), puis depuis internet ([`smoke-public.sh`](../scripts/prod/smoke-public.sh)).
Il contrôle la santé des deux applications, les hôtes distincts, les en-têtes, TLS 1.3 seul, la chaîne et la durée du certificat, CAA,
DNSSEC et un appel qui lit la base. La liste complète est dans [scripts](../scripts/README.md#test-de-fumée).

### Fin de l'OCSP chez Let's Encrypt

Let's Encrypt a mis fin à OCSP en 2025, selon le calendrier publié fin 2024 : demandes `--must-staple` refusées à partir
de janvier, URL OCSP retirée des certificats en mai, service OCSP arrêté en août. Ses certificats ne s'appuient plus que
sur les listes de révocation (CRL). Conséquences :

- `--must-staple` est refusé ou n'a plus de sens : il est retiré de la commande certbot ;
- le contrôle « `OCSP Response Status: successful` » ne pouvait plus jamais réussir : il est remplacé par les contrôles
  du test de fumée, plus stricts sur la chaîne, le nom, la durée, l'autorité (CAA) et l'authenticité du DNS (DNSSEC) ;
- l'option JVM `jdk.tls.server.enableStatusRequestExtension=true` (agrafage OCSP) n'est plus ajoutée par
  `install-wildfly.sh`.

### HSTS

`max-age=31536000;includeSubDomains` en prod (un an, sous-domaines compris), **sans** `preload` pour l'instant :
l'inscription à la liste de préchargement est difficile à annuler, et se fera une fois la prod stable. Le domaine de
premier niveau `.dev` est de toute façon préchargé en entier dans les navigateurs (HTTPS obligatoire). La valeur est
écrite sans espace après `;` (forme équivalente, RFC 6797) ; elle est posée par `scripts/wildfly/hsts.cli` à partir de
`hsts.value` et vérifiée à l'identique par les deux tests de fumée. Dev garde la valeur des scripts fournis.

## Accès SSH du runner : ouverture juste-à-temps (solution retenue)

Les runners GitHub changent d'adresse à chaque job. Deux solutions étaient possibles :

- (a) SSH ouvert à tout internet, clé seule, `fail2ban`, utilisateur `deploy` limité ;
- (b) **SSH fermé en permanence**, ouvert par le job pour la seule adresse du runner, puis refermé.

**Retenu : (b).** Le port 22 n'est jamais exposé à internet : ni balayage, ni essai de mot de passe, ni faille
préalable à l'authentification de sshd exploitable de l'extérieur. Le job se connecte à Azure par OIDC (aucun secret
Azure stocké : jeton fédéré valable quelques minutes, émis seulement pour l'environnement `prod` du dépôt), avec un rôle
qui ne permet que de lire le NSG et d'en écrire ou supprimer les règles. Il ajoute une règle d'entrée TCP 22 pour
`<adresse du runner>/32` (nom et priorité : `NSG_RULE` de `cd.yml`), déploie, puis la supprime dans une étape
`if: always()` qui vérifie qu'elle a disparu (échec du job sinon). Les mesures de (a) restent en place en défense en
profondeur : clé seule, `fail2ban`, `deploy` sans sudo général, `AllowUsers`, `MaxAuthTries 3`. Limite : pendant le
job, l'adresse du runner est partagée avec d'autres clients du fournisseur ; la clé reste exigée.

Commandes, une fois (PowerShell, `az` connecté au bon abonnement ; remplacer les valeurs entre chevrons) :

```powershell
$rg   = "<groupe de ressources de la VM>"
$nsg  = "<nom du NSG de la VM>"
$repo = gh repo view --json nameWithOwner -q .nameWithOwner   # <propriétaire>/MedImage-Trust
# Identifiants numériques du propriétaire et du dépôt : ils entrent dans le « subject » du jeton OIDC (étape 2).
$ownerId = gh api "repos/$repo" --jq .owner.id
$repoId  = gh api "repos/$repo" --jq .id
$sub    = az account show --query id -o tsv
$tenant = az account show --query tenantId -o tsv
$nsgId  = az network nsg show -g $rg -n $nsg --query id -o tsv

# 1. Application Entra ID et principal de service, sans secret ni certificat.
$appId = az ad app create --display-name "<application>" --query appId -o tsv
$spId  = az ad sp create --id $appId --query id -o tsv

# 2. Identité fédérée : seuls les jobs de l'environnement « prod » de ce dépôt obtiennent un jeton.
#    Subject : repo:<propriétaire>@<id>/<dépôt>@<id>:environment:prod (format avec identifiants, voir plus bas).
$owner, $name = $repo -split '/'
$fic = @{
  name      = "<identité>"
  issuer    = "https://token.actions.githubusercontent.com"
  subject   = "repo:${owner}@${ownerId}/${name}@${repoId}:environment:prod"
  audiences = @("api://AzureADTokenExchange")
} | ConvertTo-Json
[IO.File]::WriteAllText("$PWD\fic.json", $fic)
az ad app federated-credential create --id $appId --parameters fic.json
# Identité déjà créée avec un autre subject : la corriger plutôt que d'en créer une seconde.
#   az ad app federated-credential update --id $appId --federated-credential-id <identité> --parameters fic.json
Remove-Item fic.json

# 3. Rôle personnalisé : lecture du NSG, écriture et suppression de ses règles ; rien d'autre.
$role = @{
  Name             = "<rôle>"
  Description      = "Ajoute et retire la regle SSH temporaire du job deploy-prod"
  Actions          = @(
    "Microsoft.Network/networkSecurityGroups/read",
    "Microsoft.Network/networkSecurityGroups/securityRules/read",
    "Microsoft.Network/networkSecurityGroups/securityRules/write",
    "Microsoft.Network/networkSecurityGroups/securityRules/delete"
  )
  NotActions       = @()
  AssignableScopes = @("/subscriptions/$sub/resourceGroups/$rg")
} | ConvertTo-Json
[IO.File]::WriteAllText("$PWD\role.json", $role)
az role definition create --role-definition role.json
Remove-Item role.json

# 4. Attribution limitée au seul NSG (plus étroit que le groupe de ressources).
az role assignment create --assignee-object-id $spId --assignee-principal-type ServicePrincipal `
  --role "<rôle>" --scope $nsgId

# 5. Valeurs des variables de l'environnement GitHub « prod ».
"AZURE_CLIENT_ID=$appId"; "AZURE_TENANT_ID=$tenant"; "AZURE_SUBSCRIPTION_ID=$sub"
"AZURE_RESOURCE_GROUP=$rg"; "AZURE_NSG_NAME=$nsg"
```

**Subject de l'identité fédérée.** GitHub émet désormais un `subject` qui contient les identifiants numériques du
propriétaire et du dépôt : `repo:<propriétaire>@<id>/<dépôt>@<id>:environment:prod`, et non plus
`repo:<propriétaire>/<dépôt>:environment:prod`. Entra ID compare cette chaîne à l'identique : avec l'ancienne forme,
`azure/login` échoue (`AADSTS700213 : No matching federated identity record found`). La valeur exacte se lit dans le
journal de l'étape « Connexion à Azure » de `deploy-prod`, bloc `Federated token details:`, ligne
`subject claim - repo:…:environment:prod` ; elle doit être égale au champ `subject` de l'identité fédérée
(`az ad app federated-credential list --id $appId --query "[].subject" -o tsv`). Les identifiants ne changent pas
si le dépôt ou son propriétaire est renommé : le subject reste valable.

Règles du NSG attendues ensuite : TCP 80 et 443 depuis `Internet` ; **aucune** règle SSH depuis `Any` ou `Internet`
(supprimer la règle créée par défaut avec la VM) ; pour l'administration, une règle TCP 22 limitée à l'adresse
du poste d'administration, ajoutée et retirée de la même façon, ou `az vm run-command invoke`. La priorité de cette règle doit être
libre et plus prioritaire (nombre plus petit) que toute règle de refus. Si un job est interrompu brutalement, supprimer
la règle à la main :

```powershell
az network nsg rule delete -g $rg --nsg-name $nsg -n <règle du runner>
```
