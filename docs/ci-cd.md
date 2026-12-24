# Chaîne CI/CD SecDevOps

Deux workflows GitHub Actions, des scripts bash d'infrastructure (Infrastructure as Code) et deux bancs Java.

```mermaid
flowchart LR
    push["push (toute branche)<br/>PR vers main<br/>lancement manuel"] --> CI

    subgraph CI["ci.yml"]
        mcache["cache Maven<br/>préchargement, seul job<br/>qui enregistre le cache"]
        build["build<br/>clean verify : tests, ArchUnit,<br/>vecteurs NIST, puis tag memory"]
        fournis["fournis<br/>check-fournis.sh"]
        hwf["Hibernate aligné sur WildFly<br/>check-hibernate-wildfly.sh"]
        gitleaks["gitleaks<br/>tout l'historique"]
        codeql["CodeQL<br/>security-extended"]
        depr["dependency-review<br/>(PR seulement)"]
        sbom["SBOM CycloneDX"]
        shell["ShellCheck"]
        alint["actionlint<br/>binaire épinglé, somme vérifiée"]
        attack["banc de robustesse<br/>attribution, PSNR, faux positifs"]
        mcache --> build
        build --> attack
        build --> sbom
    end

    CI -- "succès, push sur main" --> dev
    PR["pull request interne<br/>(jamais un fork)"] --> dev

    subgraph CD["cd.yml"]
        dev["deploy-dev (runner)<br/>install-wildfly.sh dev<br/>contrôle Hibernate/WildFly<br/>deploy.sh dev + test de fumée<br/>banc de charge, ZAP baseline"]
        prod["deploy-prod<br/>environnement prod : approbation<br/>NSG ouvert juste à temps, SSH<br/>releases/&lt;sha&gt;, deploy.sh prod,<br/>test de fumée public, retour arrière"]
        dev -- "WAR et PWA testés (artefacts wars, frontend-dist)<br/>en attente d'approbation" --> prod
    end
```

## Correspondance exigences → jobs

| Exigence | Où | Bloquant |
|---|---|---|
| Compilation, tests unitaires, règles d'architecture (ArchUnit, 3 modules) | `ci.yml` › `build` (`mvn clean verify`) | oui |
| Vecteurs officiels AES-256-GCM à chaque commit (dossier v2.6 §8.7) | `AesGcmNistVectorsTest` (CAVP `gcmEncryptExtIV256.rsp`, Count 0 et 1), dans `build` | oui |
| Budget mémoire de l'embedding | `build`, étape `-Dgroups=memory -DargLine=-Xmx300m` | oui |
| Aucun secret dans le dépôt | `gitleaks` (historique complet, `.gitleaks.toml` : une seule exception, le PDF du dossier) | oui |
| PWA (frontend/) : dépendances verrouillées installées sans scripts, ESLint (aucune insertion d'HTML, aucun stockage du navigateur), types, tests unitaires, build de production sans donnée synthétique, build mock, Playwright (connexion contre l'iam simulé, P1–P5, CSP avec Trusted Types, service worker, établissements) | `frontend` (« PWA (lint, types, tests, build, e2e) »), Node 24 ; artefact `frontend-dist` | oui ; à ajouter aux checks requis |
| Analyse statique de sécurité | `codeql` (« CodeQL (Java, JavaScript/TypeScript) » : `java-kotlin` et `javascript-typescript`, `build-mode: none`, `security-extended`, résultats dans l'onglet Security) ; modèles du dépôt dans `.github/codeql/extensions/medimage-java-models` (barrière `log-injection` sur `SafeLog.escape` et `SafeLog.value`, CodeQL ≥ 2.25.2, détectés par l'analyse ; le job échoue si le pack manque ; `SafeLogCodeQlModelTest` garde le modèle aligné sur le code) | alertes dans Security |
| Dépendances vulnérables | `dependency-review` (PR, échec dès la gravité `high`, lockfile npm compris) ; Dependabot chaque semaine (Maven, npm de `frontend/`, actions) | oui (PR) |
| Nomenclature logicielle | `sbom` (CycloneDX 2.9.3, épinglé dans le `pluginManagement` de `middleware/pom.xml`, agrégée ; nomenclature npm de la PWA par `npm sbom --package-lock-only`, `frontend/bom.json` ; artefact `sbom-cyclonedx`) | oui |
| Intégrité des dépendances Maven | `middleware/.mvn/maven.config` : `--strict-checksums`, un artefact dont le condensat ne correspond pas fait échouer le build (tous les jobs Maven) | oui |
| Scripts shell propres | `shellcheck` (tous les `*.sh` de `scripts/` et de `middleware/`) | oui |
| Migrations de base immuables : une migration publiée sur `main` ne change plus, n'est ni supprimée ni renommée ; noms `V<n>__<description>.sql`, versions uniques, nouvelle version au-dessus de la dernière publiée | `migrations-immuables` (« migrations immuables ») : `scripts/ci/check-migrations-immutable.sh` contre `main` (pull request) ou le commit d'avant le push (`main`) | oui ; à ajouter aux checks requis |
| Workflows GitHub Actions valides | `actionlint` (binaire officiel `rhysd/actionlint` 1.7.12, somme SHA-256 épinglée dans `ci.yml` ; analyse aussi les blocs `run:` avec ShellCheck) | oui |
| Scripts de base fournis intacts | `fournis` (`scripts/check-fournis.sh`, sommes SHA-256 de `scripts/wildfly/fournis/`) | oui |
| Hibernate ORM du build (`hibernate-core` « provided », `hibernate-processor`) égal à celui que WildFly charge à l'exécution (module `org.hibernate`) ; Dependabot ignore `org.hibernate.orm` | `hibernate-wildfly` (« Hibernate aligné sur WildFly ») : `scripts/ci/check-hibernate-wildfly.sh` sur l'archive épinglée (cache, somme SHA-256 vérifiée) ; `deploy-dev` : le même script sur l'installation réelle, après `install-wildfly.sh dev` | oui ; à ajouter aux checks requis |
| Banc de robustesse (SEC-D04) : JPEG Q75 en 8 et 12 bits, redimensionnement 75 %, attribution, PSNR, faux positifs | `attack-bench` (`AttackBench`, artefact `banc-attaques`, rapport dans le résumé) | oui : vrai destinataire accusé dans toutes les copies de chaque scénario, faux positifs ≤ 1 %, PSNR ≥ 40 dB ; bits F < 95 % : avertissement seulement |
| Corpus réel (docs/CORPUS.md) : lecture sûre, marquage, copie relue, aucun `.dcm` dans le dépôt | `corpus` : `scripts/corpus/fetch-corpus.sh` (API publique TCIA, SHA-256 vérifiées à chaque passage, cache compris ; testé sans réseau par `scripts/ci/fetch-corpus-test.sh`), puis tests `-Dgroups=corpus` ; banc « Corpus réel » en fin de job, artefact `corpus-reel` | oui : téléchargement, tests, critères 1 à 6 du banc (critère 6 bloquant depuis le prompt 12) |
| Schéma PostgreSQL du journal d'audit (SEC09) : ajout seul, garde-fou `DELETE`, droits, vecteurs de hash communs avec `AuditChain.java` | `audit-schema` : service `postgres:18`, `middleware/api/db/test/run.sh` | oui (le job échoue) ; pas encore un check requis |
| Fournisseur d'identité iam (SEC01, SEC02) : schéma (droits de iam_app, iam_admin et revocation_reader, CHECK, purge, unicité du login), puis dépôts Jakarta Data réels (compteurs de ralentissement partagés, anti-rejeu TOTP, usage unique des codes et jetons de rafraîchissement par la liste de révocation, révocation des familles, purge, interchangeabilité de deux instances d'iam, liste de révocation de core, audit chaîné) | `iam-postgres` (« iam (PostgreSQL) ») : service `postgres:18` et `middleware/iam/db/test/run.sh` (schéma appliqué par l'outil de migration `db-migrate.jar`), puis l'outil sur une base vide (`scripts/ci/flyway-empty-db.sh` : `validate`, `migrate`, second `migrate` sans effet, `info`, `clean` refusé), la fenêtre de migration (`scripts/ci/db-window-test.sh` : propriétaire sans connexion ni appartenance au repos, fenêtre refermée après une migration en échec ou interrompue), puis `mvn -pl api,iam -am test -Dgroups=postgres` (iam ; api : `ApiPostgresTest`, `ApiAdminPostgresTest` ; Testcontainers, conteneur `postgres:18`, schéma appliqué par l'API Flyway avec le propriétaire des migrations ; droits des comptes : aucun DDL, RLS non désactivable, aucun `BYPASSRLS`) ; un test sauté fait échouer le job | oui ; à ajouter aux checks requis |
| Connexion de bout en bout PWA ↔ vrai iam : contrat de `POST /oauth/authorize` (champs, formats, compte en attente), première connexion par TOTP (`totp_confirmed` passe à vrai), TOTP rejoué refusé, code de secours refusé sur un compte en attente puis à usage unique, même message pour mot de passe faux, TOTP faux, tenant faux et identifiant inconnu, déconnexion (famille révoquée : l'ancien cookie remis ne rétablit pas la session) | `e2e-iam` (« iam de bout en bout (WildFly, PostgreSQL, Playwright) ») : `scripts/ci/e2e-iam/run.sh all` (Docker compose : `postgres:18`, `quay.io/wildfly/wildfly:42.0.0.Final-jdk25` et `ubuntu:24.04` épinglés par empreinte ; WildFly configuré par `scripts/lib/common.sh` en dev ; migrations par `db-migrate.jar` ; comptes créés par `CreateAccount` ; KEK créée, exportée et restaurée par `ApiAdmin`, tas et répertoire de données d'api contrôlés ; secrets dans `$RUNNER_TEMP`, jamais en artefact), projet Playwright `frontend/playwright.iam.config.ts` ; le contrat lui-même (`frontend/contract/iam-authorize.json`) est joué contre iam dans `build` (`IamAuthorizeContractTest`) et contre le mock dans `frontend` (`iam-contract.test.ts`) | oui ; à ajouter aux checks requis |
| Contrat de la PWA (`frontend/openapi/medimage.yaml`) identique au serveur réel : 1. document OpenAPI que WildFly déduit des classes déployées (opérations, paramètres, types de médias) ; 2. chaque réponse d'api et d'iam reçue pendant les scénarios (code, type, corps validé par le schéma, propriété non décrite refusée) ; chaque opération du contrat doit réussir au moins une fois. Tout écart fait échouer le job. Le sous-système OpenAPI n'est ajouté que sur le banc, jamais en dev ni en prod | `e2e-iam` : `frontend/e2e-iam/contrat.ts`, `observation.ts`, `zz-contrat-iam.spec.ts` ; règles de comparaison testées par `frontend/tests/unit/contrat-serveur.test.ts` (job `frontend`) | oui |
| Déploiement reproductible de WildFly 42 (hôtes virtuels, TLS 1.3, limites) | `cd.yml` › `deploy-dev` : `install-wildfly.sh dev` | oui |
| Test de fumée (santé, en-têtes, HTTPS, TLS 1.2 refusé, 401 problem+json ; iam sur son hôte `iam.<domaine>` : `/health`, `/.well-known/jwks.json` avec une clé Ed25519 `k4.pid` et sans partie privée, métadonnées RFC 8414 ; hôtes distincts : chemins d'iam en 404 sur `api.<domaine>` et inversement ; www : CSP avec `frame-ancestors 'none'` et Trusted Types, sans `unsafe-inline`, Referrer-Policy, COOP, CORP ; vraie PWA servie (pas la page de remplacement), `sw.js`, `/etablissements.json` identique à la liste du déploiement et valide ; CORS : préflight d'upload depuis `https://www.<domaine>` accepté sur api et iam, `repr-digest` autorisé, en-têtes exposés, autres origines refusées) | `deploy-dev` : build de la PWA (`npm ci --ignore-scripts`, `npm run build`), `install-wildfly.sh dev` (secrets et magasin de clés d'iam générés dans le job, jamais commités ; module `org.postgresql` vérifié ; en-têtes de www et `cors.cli` appliqués), puis `deploy.sh dev` (réapplique en-têtes et CORS, idempotents) | oui ; `/api/whoami` en 404 n'est qu'un avertissement jusqu'au prompt 12 |
| Objectif SRE : p95 < 2 s (SEC-R02), aucune requête suspendue > 10 s | `deploy-dev` : `LoadBench` (500 + 200 requêtes à 20 en parallèle, rafale de 200), tas du serveur avant et après | oui |
| Scan dynamique | `deploy-dev` : ZAP baseline sur api et www (`.zap/rules.tsv`) | règles `FAIL` seulement |
| Journaux en cas d'échec | `deploy-dev` : artefact `journaux-wildfly` | — |
| Mise en production contrôlée | `deploy-prod` : environnement `prod` avec relecteurs obligatoires (branche `main`), mêmes WAR et même PWA que dev (sommes SHA-256 ; `frontend-dist`), liste des établissements de la variable `MIT_ETABLISSEMENTS` (validée ; absente : « prod non configurée »), SSH ouvert juste à temps dans le NSG Azure, clé d'hôte vérifiée, version dans `/opt/medimage/releases/<sha>/` | oui |
| Migrations de prod avant la bascule | `scripts/prod/activate.sh` : outil de migration livré avec la version (`db-migrate.jar`, sommes SHA-256 vérifiées avec les WAR, java du serveur) `validate` puis `migrate` avec le propriétaire des migrations, `info`, dans la fenêtre de migration (`sudo medimage-db-window open`, puis `close` dans tous les cas, minuteur de 15 min), puis `iam-migrate-keys.sh` ; échec → fenêtre refermée, arrêt avant la bascule, version active et base inchangées | oui |
| Test de fumée de prod (serveur et internet) | `deploy.sh prod` sur le serveur, puis `scripts/prod/smoke-public.sh` depuis le runner : santé, jeu de clés d'iam, HSTS exact, TLS 1.3, TLS 1.2 refusé, chaîne, SAN, expiration > 14 jours, CAA, DNSSEC ; base : PostgreSQL actif et local, `info` de l'outil de migration sans migration en attente ni en échec (serveur), appel d'iam qui lit la base → 303 vers la `redirect_uri` avec `error=access_denied` (ralentissement : `temporarily_unavailable` avec `Retry-After` accepté), jamais 500 ni une base injoignable (serveur et internet) | oui ; échec → retour arrière automatique (`scripts/prod/rollback.sh`, code seulement), job en échec |
| Renouvellement des mots de passe de la base | `ci.yml` › `renew-store` : `scripts/ci/renew-store-test.sh`, `bootstrap-postgres.sh --renew-store` avec un vrai PostgreSQL et un vrai WildFly ; accord, anciens mots de passe refusés, cinq arrêts suivis d'une relance, réponse de WildFly perdue ; le bilan nomme chaque scénario en échec et sa première erreur | oui |
| Mise à jour de WildFly sans perte de configuration | `scripts/update-wildfly.sh` (manuel ou tâche planifiée sur le serveur) ; `ci.yml` › `update-wildfly` : `scripts/ci/update-wildfly-test.sh`, vrai WildFly, réglages propres au serveur retrouvés, réglage perdu : échec et retour à l'ancienne instance | oui |
| Rechargement de WildFly, déploiement et retour arrière | `ci.yml` › `update-wildfly` : `scripts/ci/deploy-rollback-test.sh`, vrai WildFly : réponse de `jboss-cli` perdue, le déploiement continue ; WildFly mort ou figé, `deploy.sh` échoue dans le délai et `rollback.sh` remet la version précédente | oui |

Commandes locales équivalentes :

```
mvn -B -f middleware/pom.xml clean verify
mvn -B -f middleware/pom.xml -pl api -am test-compile exec:java@attack-bench   # rapport : middleware/api/target/bench/
mvn -B -f middleware/pom.xml -pl api -am test-compile exec:java@load-bench     # contre un WildFly déployé
```

`exec:java@<id>` désigne une exécution nommée du pom d'api : la configuration du plugin y fixe déjà `mainClass`
(simulateur de collusions), que `-Dexec.mainClass` ne remplacerait pas. Les bancs tournent dans le réacteur, sans
installation : `-am` compile `core`, qu'api prend dans `core/target/classes`. Maven exécute alors `exec:java` dans
chaque module du réacteur ; le POM parent le saute par défaut (`skip=true`, avec une `mainClass` factice que Maven
exige avant de lire `skip`), et seul api le réactive.

## Déclencheurs et job `corpus` (prompt 11)

- **Un seul run par commit** : `ci.yml` se déclenche sur `push` vers `main` seulement (le commit de fusion), sur
  `pull_request` vers toute branche, et à la main (`workflow_dispatch`). Avant, chaque push d'une branche ouverte en PR
  lançait deux runs (`push` et `pull_request`). Une branche sans PR n'a plus de CI automatique : la lancer à la main.
- **Checks requis** : le ruleset `protection-main` exige les contextes `build (compilation, tests, ArchUnit)`,
  `gitleaks (secrets dans tout l'historique)`, `CodeQL (Java)` (renommé `CodeQL (Java, JavaScript/TypeScript)` :
  voir « Protection de `main` »), `SBOM CycloneDX`, `ShellCheck`, `scripts de base fournis
  intacts`, `revue des dépendances (PR)`, `banc de robustesse (attribution, PSNR, faux positifs)` et `corpus réel
  (lecture, marquage, copie)` (relevé par l'API GitHub le 01/12/2026 ; le relevé du 29/11/2026 n'avait pas encore
  `corpus réel`). Ce sont les `name:` des jobs, que le changement de déclencheurs ne modifie pas ; ils sont produits par
  l'événement `pull_request`, comme avant. `actionlint`, `schéma du journal d'audit (PostgreSQL 18)`, `iam (PostgreSQL)` et
  `Hibernate aligné sur WildFly` ne sont pas des checks requis. `cache Maven (préchargement)` non plus, mais `build` en dépend : s'il échoue, `build` ne
  s'exécute pas et le check requis reste rouge.
- **`deploy-dev`** (`cd.yml`, job « dev (runner, ports 80/443) ») : après `workflow_run` du workflow CI réussi sur
  un push vers `main`, et sur chaque `pull_request` **interne** (condition
  `github.event.pull_request.head.repo.full_name == github.repository` : jamais le code d'un fork). Une PR qui casse
  le déploiement est rouge avant la fusion. Sur une PR, le job tourne sur le commit de fusion, en parallèle de CI ; un
  nouveau commit annule le déploiement en cours ; l'artefact `wars` n'est pas publié et `deploy-prod` ne s'exécute
  jamais. Pour le rendre bloquant : ajouter « dev (runner, ports 80/443) » aux checks requis de `main`.
- **Échec du 24/12/2026** (run 51523371723) : le cache n'était pas en cause. Il a été trouvé avec la clé exacte (enregistré sur
  `main` le 29/11/2026, non expiré) et contenait les 26 fichiers. Mais le script interrogeait TCIA (`getSeries`, contrôle de la
  collection de chaque série) avant de regarder les fichiers présents : TCIA injoignable, échec, cache complet ou non.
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

- **Cause des échecs du 02/12/2026** (journaux des runs) : la clé du cache était le condensat des `pom.xml`, commun à
  tous les jobs, et `actions/setup-java` (`cache: maven`) enregistre le cache du **premier job terminé**. Dans le run CI
  de 07:51 sur `main`, `iam (PostgreSQL)` (`-pl iam -am test` : ni `clean`, ni `jar`, ni `war`) a fini en premier et a
  enregistré le cache ; `build` a reçu « Unable to reserve cache ». Tous les jobs suivants ont restauré ce cache
  incomplet et retéléchargé `maven-clean-plugin`, `maven-jar-plugin` et `maven-war-plugin` : `429` dans `deploy-dev`.
  Les réessais ont bien eu lieu (5, 10, 15, 20 puis 25 s, soit les 76 s mesurées sur le module `core`) ; Maven Central
  refusait encore.
- **Un seul cache, un seul job qui l'enregistre** (`.github/actions/maven-cache`, action commune à la CI et au CD) :
  - Clé unique, calculée dans l'action : `maven-<OS>-<condensat>` des `pom.xml`, de `middleware/.mvn/`, de
    `scripts/ci/maven-preload.sh` et de l'action elle-même. Chemin : `~/.m2/repository`.
  - Job `maven-cache` (« cache Maven (préchargement) ») de `ci.yml` : si la clé n'a pas de cache, il précharge tout,
    puis enregistre (`actions/cache/save`). Il n'enregistre qu'après un préchargement réussi.
  - Les jobs Maven (`build`, `iam-postgres`, `sbom`, `attack-bench`, `corpus`, `deploy-dev`) ne font que restaurer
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
- **Versions de plugins épinglées** (`pluginManagement` de `middleware/pom.xml`) : `clean` 3.5.0, `resources` 3.5.0,
  `compiler` 3.16.0, `jar` 3.5.1, `install` et `deploy` 3.2.0, `site` 3.22.0, `dependency` 3.11.0, `surefire` 3.6.1,
  `war` 3.5.1, `exec` 3.8.0, `cyclonedx` 2.9.3. Versions de départ : celles que lient Maven 3.9.13 (poste) et 3.9.15
  (runners), relevées dans `default-bindings.xml` de `maven-core` et dans le super-POM de `maven-model-builder` ; depuis
  le 18/12/2026 (PR Dependabot #34), Dependabot les tient à jour comme les dépendances. Sans épinglage, une mise à jour
  de Maven sur les runners changerait les plugins utilisés sans changer la clé du cache.
- **Réessais** (`middleware/.mvn/maven.config`) :
  - `-Daether.connector.http.retryHandler.count=8` (défaut 3) ;
  - `-Daether.connector.http.retryHandler.serviceUnavailable=429,500,502,503,504` (défaut `429,503`) ;
  - `-Daether.connector.http.retryHandler.interval=10000` (en ms, défaut 5000) ;
  - `-Daether.connector.http.retryHandler.intervalMax=300000` (en ms, valeur par défaut rendue explicite).

  Noms vérifiés dans `maven-resolver-api` 1.9.27 (classe `ConfigurationProperties`). Les runners ont Maven 3.9.15
  (`mvn -v`, première étape de l'action de cache). Maven 3.9.13 (poste) et 3.9.15 livrent tous deux Maven
  Resolver 1.9.27 (propriété `resolverVersion` du POM `org.apache.maven:maven:3.9.15`) : mêmes noms.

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
  `scripts/wildfly/versions.properties` (WildFly 42.0.0.Final : 7.4.13.Final), pas les publications d'Hibernate. La PR
  #34 proposait 7.4.18.Final : le build aurait compilé et généré les dépôts Jakarta Data contre une version que WildFly
  ne charge pas. Pour changer d'Hibernate, changer de WildFly (`versions.properties`) et `hibernate.version` dans le
  même commit ; le job `hibernate-wildfly` (« Hibernate aligné sur WildFly ») échoue sur tout écart.
- **JUnit 6** : `junit-bom` importé dans `middleware/pom.xml` (JUnit 6.1.3). `archunit-junit5` 1.5.1 tire
  `junit-platform-engine` 1.14.4 ; le BOM aligne toute la plateforme sur 6.1.3. Vérifié le 18/12/2026 : mêmes nombres
  de tests qu'avec JUnit 5.11.4, classe par classe (règles ArchUnit comprises) : db 22 (1 sauté), core 262, api 529,
  iam 155, groupe `postgres` 37.

**Emplacement de `maven.config`.** Le script `mvn` de Maven 3.9 part du dossier du POM donné par `-f` (sinon du
dossier courant) et remonte jusqu'au premier dossier qui contient `.mvn/`. Vérifié avec Maven 3.9.13 (script `bin/mvn`
du runner Linux et `mvn.cmd` de Windows) : un `maven.config` volontairement invalide est lu pour
`mvn -f middleware/pom.xml` depuis la racine, pour `mvn` depuis `middleware/` et pour `mvn -f ../middleware/pom.xml`
depuis `scripts/`, qu'il soit dans `.mvn/` à la racine ou dans `middleware/.mvn/`. Retenu : `middleware/.mvn/`, le
dossier du POM parent, visité en premier (un `.mvn/` à la racine serait masqué par celui-ci). Le fichier ne contient
pas de commentaire : une option par ligne.

## Banc de robustesse

Le banc réutilise les fantômes des tests d'embedding (`tn.medimagetrust.embedding.Phantoms`, rendu public pour cela)
et la vraie chaîne `EmbeddingSession` + `FingerprintService`, avec une clé K_F de test fixe. Il mesure, par fantôme
(8 et 12 bits) et par scénario : les bits F relus, l'attribution (vrai destinataire accusé), les faux positifs (un
innocent accusé sur une copie, ou une accusation sur l'image non marquée), le PSNR.

Résultat local (20 copies par fantôme, 64 destinataires) : voir le rapport `report.md` produit par le job ; résumé
dans `middleware/README.md` (écarts connus).

**Correction appliquée : pas QIM proportionnel à la profondeur.** Le pas vaut Δ(B) = 12 × 2^(B − 8)
(`EmbeddingProfile.qimDelta`), B étant la profondeur effective de l'original : 12 en 8 bits, 192 en 12 bits. Avec
l'ancien pas fixe Δ = 12, une image 12 bits perdait F sous JPEG Q75 (le passage en 8 bits ramenait le pas à moins d'un
niveau de gris) et sous le redimensionnement à 75 % (écart d'interpolation bien supérieur à Δ/4) : environ 50 % des
bits relus, aucune attribution. B est enregistrée à l'émission (`EmbeddingResult.bitsStored()`) et redonnée à
l'extraction (`FBlockReader.of(copie, partitions, B)`) : Δ n'est jamais lu dans la copie analysée. Les sorties 8 bits
sont identiques à l'ancien profil (empreintes SHA-256 vérifiées par les tests). Détail :
[`middleware/api/docs/embedding.md`](../middleware/api/docs/embedding.md), décisions 11 à 14.

Mesures locales, 20 copies par fantôme, 64 destinataires (fantômes 512 × 512) :

| Fantôme | Scénario | Avant : bits F relus | Avant : vrai destinataire | Après : bits F relus | Après : vrai destinataire |
|---|---|---|---|---|---|
| 12 bits | sans attaque | 100,00 % | 20 / 20 | 100,00 % | 20 / 20 |
| 12 bits | JPEG Q75 | 49,88 % | **0 / 20** | 69,74 % | **20 / 20** |
| 12 bits | redimensionnement 75 % | 50,10 % | **0 / 20** | 97,79 % | **20 / 20** |
| 8 bits | sans attaque | 100,00 % | 20 / 20 | 100,00 % | 20 / 20 |
| 8 bits | JPEG Q75 | 71,69 % | 20 / 20 | 71,69 % | 20 / 20 |
| 8 bits | redimensionnement 75 % | 95,65 % | 20 / 20 | 95,65 % | 20 / 20 |

PSNR minimal : 12 bits, 84,78 dB avant et 61,11 dB après (pas 16 fois plus grand) ; 8 bits, 60,71 dB avant et après.
Faux positifs : 0 % partout, y compris sur les images non marquées.

**Critères.** La récupération est mesurée de deux façons (taux de bits F relus, attribution du vrai destinataire) et
sur deux profondeurs (8 et 12 bits). Critères **bloquants** (le programme sort avec le code 1, le job échoue) : le vrai
destinataire est accusé dans toutes les copies de chaque scénario (sans attaque, JPEG Q75, redimensionnement à 75 %, en
8 et en 12 bits), faux positifs ≤ 1 %, PSNR ≥ 40 dB. Une récupération des bits F sous 95 % produit un avertissement
(`::warning::`), non bloquant : le code de Tardos tolère une part de bits erronés, et c'est l'attribution qui décide.
JPEG Q75 laisse environ 70 % des bits F en 8 comme en 12 bits : l'avertissement reste attendu pour ce scénario.

**Profondeur effective (prompt 12).** L'extraction reçoit B_eff du registre (`EmbeddingResult.effectiveBits()`), et
le JPEG est fait dans la fenêtre de la dynamique réelle de l'original, `[vmin, vmin + 2^B_eff − 1]` (fenêtrage par
défaut d'un visualiseur, pic du PSNR), au lieu de la fenêtre fixe `[0, 2^BitsStored − 1]`. Pour une image dont
B_eff = BitsStored et `vmin` = 0 (CT Philips et Siemens du corpus), la fenêtre est la même. Fantôme 12 bits (valeurs de
160 à 2 200, B_eff = 11, Δ = 96) : avec l'ancienne fenêtre fixe, le vrai destinataire n'était accusé dans aucune
copie sous JPEG Q75 (0 sur 2, `AttackBenchCriteriaTest`) (une marche de 8 bits vaut 16 valeurs pour Δ/4 = 24) ; avec la fenêtre de la dynamique réelle,
20 copies sur 20, 74,65 % des bits. Le redimensionnement à 75 % passe à 91,67 % des bits (avertissement non bloquant),
20 copies sur 20 accusées. Fantôme 8 bits : sorties identiques, JPEG 73,20 % au lieu de 71,69 % (fenêtre décalée de
`vmin` = 27).

**Deux scénarios JPEG (prompt 12, suite).** « JPEG Q75 » (fenêtre de la dynamique réelle) est le scénario **bloquant**.
« JPEG Q75, fenêtre fixe (informatif) », l'ancienne fenêtre `[0, 2^BitsStored − 1]`, est rapporté avec les mêmes
colonnes, pour les fantômes et le corpus, sans entrer dans le code de sortie ni dans les avertissements
(`AttackBench.blocking`, tests `AttackBenchCriteriaTest` et `CorpusBenchCriteriaTest`) ; le rapport l'explique dans
« Fenêtres du JPEG ». Mesures (20 copies par fantôme, 5 par fichier) :

| Image | Fenêtre fixe : bits F relus | Vrai destinataire accusé | Fenêtre réelle (bloquante) : bits F relus, accusé |
|---|---|---|---|
| fantôme 12 bits (B_eff = 11) | 47,40 % | 0 / 20 | 74,65 %, 20 / 20 |
| fantôme 8 bits (B_eff = 8) | 71,69 % | 20 / 20 | 73,20 %, 20 / 20 |
| CT Philips et Siemens (B_eff = BitsStored = 12, `vmin` = 0) | 70,70 à 73,87 % | 5 / 5 | identique (même fenêtre) |
| CT GE (BitsStored 16, B_eff 12) | 48,85 à 50,53 % | 0 / 5 | 72,95 à 76,07 %, 5 / 5 |
| IRM Siemens (BitsStored 12, B_eff 8) | 48,83 à 50,96 % | 0 / 5 | 71,09 à 74,49 %, 5 / 5 |

Aucun faux positif dans aucun des deux scénarios. Lecture : un export JPEG sans fenêtrage d'une image dont la
dynamique réelle n'occupe qu'une partie du conteneur efface la marque (une marche de 8 bits vaut `2^BitsStored / 256`
valeurs, au-delà de la marge Δ(B_eff)/4) ; l'attribution n'accuse alors personne, sans faux positif.

**Corpus réel (prompts 10 et 10b).** Section « Corpus réel » du rapport, exécutée si `MEDIMAGE_CORPUS_DIR` est défini
(job `corpus`) : 5 copies par fichier marquable, JPEG Q75 et redimensionnement à 75 %, B_eff du registre, plus le compte
des refus `MASK_UNSTABLE` (décision sur `T_SEARCH`). Critères **bloquants** depuis le prompt 10b (`CorpusBench.exitCode`,
test `CorpusBenchCriteriaTest`) ; chaque critère violé produit une ligne `::error::Corpus réel, critère N (…)` :

1. chaque fichier du manifeste est lu sans rejet et porte le statut attendu figé dans docs/CORPUS.md (« marquable »,
   ou le code de non-marquabilité) ; un changement de statut fait échouer le banc ;
2. pour chaque fichier marquable, le vrai destinataire est accusé dans toutes les copies, sous JPEG Q75 et sous
   redimensionnement à 75 % ;
3. faux positifs ≤ 1 % par scénario, et aucune accusation sur l'image non marquée ;
4. PSNR minimal ≥ 40 dB ;
5. zéro refus MASK_UNSTABLE ;
6. au moins une série marquable en CT et en MR (bloquant depuis le prompt 12, atteint avec B_eff).

Rapporté sans bloquer (`::warning::`) : MG, limite documentée, 16 bits réellement utilisés, pas de mode signé possible.

**Correction du banc : redimensionnement d'une copie signée.** L'attaque décalait une copie signée de 32 768 avant
le redimensionnement Java 2D (raster `TYPE_USHORT_GRAY`). L'interpolation bilinéaire de Java 2D est fausse quand des
valeurs voisines passent de part et d'autre de 32 768 : sur une copie signée à fond nul (scanner réel, fantôme à fond
à 0), environ 50 % des bits F relus et aucune attribution, alors que la même copie, décalée de 4 096 ou de 40 000,
garde 99,7 % des bits. L'échec venait du banc. Le décalage est maintenant choisi d'après la plage de la copie
(`AttackBench.resizeOffset`) : nul pour une image dans `[0, 32 767]` (fantômes 8 et 12 bits : rapport identique
octet pour octet), sinon la plus petite valeur est placée à 32 768. Test : `AttackBenchResizeTest`.

## ZAP baseline : règles ignorées

| Règle | Action | Raison |
|---|---|---|
| 10049 Storable/Non-Storable Content | IGNORE | informative ; l'API répond `Cache-Control: no-store` volontairement (SEC08) |
| 10109 Modern Web Application | IGNORE | informative, signale seulement une application JavaScript |

Règles bloquantes (`FAIL`) : 10035 (HSTS), 10021 (`X-Content-Type-Options`, posé sur les quatre hôtes par
durcissement de `add-api.cli`), 10036 (`Server`) et 10037 (`X-Powered-By`) (voir `scripts/wildfly/MODIFICATIONS.md`),
10010, 10011, 10054 (attributs des cookies), 10023 et 90022 (divulgation d'erreurs). Les autres restent des
avertissements (`cmd_options: -I`).

## Protection de `main` (à faire dans GitHub, une fois)

Settings › Branches › Add branch ruleset (ou « branch protection rule ») sur `main` :

1. Require a pull request before merging, avec au moins une approbation et « Require review from Code Owners »
   (`.github/CODEOWNERS`).
2. Require status checks to pass : `build (compilation, tests, ArchUnit)`, `scripts de base fournis intacts`,
   `gitleaks (secrets dans tout l'historique)`, `CodeQL (Java)`, `revue des dépendances (PR)`, `SBOM CycloneDX`,
   `ShellCheck`, `banc de robustesse (attribution, PSNR, faux positifs)`, `corpus réel (lecture, marquage, copie)` (les
   neuf contextes du ruleset `protection-main` au 01/12/2026) ; cocher « Require branches to be up to date ».
   `actionlint`, `schéma du journal d'audit (PostgreSQL 18)`, `iam (PostgreSQL)` et `Hibernate aligné sur WildFly` ne sont pas requis
   aujourd'hui : les ajouter au ruleset (réglage GitHub, hors dépôt) est recommandé, les trois derniers une fois leur job
   stable sur `main`.
   **À faire avec la fusion de la branche `fix/pwa-securite`** (revue de sécurité de la PWA) : dans `protection-main`,
   remplacer `CodeQL (Java)` par `CodeQL (Java, JavaScript/TypeScript)` (le job `codeql` analyse désormais les deux
   langages : l'ancien contexte ne serait plus jamais produit et bloquerait toute PR), et ajouter
   `PWA (lint, types, tests, build, e2e)` (job `frontend`). Les autres noms ne changent pas.
   **À faire avec la fusion de la branche `fix/pwa-iam-synchro`** : ajouter
   `iam de bout en bout (WildFly, PostgreSQL, Playwright)` (job `e2e-iam` : connexion de la PWA contre le vrai iam,
   voir `scripts/ci/e2e-iam/run.sh`).
   **À faire avec la fusion de la branche `feat/endpoints-metier`** : ajouter
   `mise à jour de WildFly (réglages du serveur conservés)` (job `update-wildfly`) et
   `renouvellement des mots de passe de la base (PostgreSQL, WildFly)` (job `renew-store`).
3. Block force pushes ; Restrict deletions ; Require linear history (facultatif).
4. Settings › Code security : activer Dependabot alerts et Dependabot security updates (cette dernière est
   **désactivée** au 27/11/2026 d'après l'API GitHub) ; Secret scanning et Push protection sont déjà actifs.

### `dependency-review` et visibilité du dépôt

`dependency-review-action` s'appuie sur le dependency graph de GitHub. Il est disponible sans licence sur un dépôt
**public**, mais exige GitHub Advanced Security (GHAS) sur un dépôt privé. Vérification faite le 27/11/2026 :
`gh repo view --json visibility` renvoie `PUBLIC` pour `Amal-wa/MedImage-Trust`. Le job n'est donc **pas** conditionné
par la visibilité. Si le dépôt devient privé sans GHAS, ajouter au job `if: github.event_name == 'pull_request' &&
github.event.repository.private == false` (le job serait sinon toujours en échec), et le retirer des checks
obligatoires.

### actionlint

Le job `actionlint` télécharge le binaire officiel `actionlint_1.7.12_linux_amd64.tar.gz` depuis les releases de
`rhysd/actionlint` et vérifie sa somme SHA-256, écrite en dur dans `ci.yml`
(`8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8`). Cette somme a été relevée le 27/11/2026, et deux
sources concordaient : le fichier `actionlint_1.7.12_checksums.txt` de la release et l'empreinte de l'asset donnée par
l'API GitHub. Dependabot ne suit pas ce binaire : pour changer de version, mettre à jour `ACTIONLINT_VERSION` et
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
| `AZURE_CLIENT_ID` | variable | identifiant de l'application Entra ID de déploiement (pas un secret) |
| `AZURE_TENANT_ID` | variable | locataire Entra ID |
| `AZURE_SUBSCRIPTION_ID` | variable | abonnement Azure |
| `AZURE_RESOURCE_GROUP` | variable | groupe de ressources de la VM |
| `AZURE_NSG_NAME` | variable | nom du groupe de sécurité réseau (NSG) de la VM |

Tant qu'une de ces valeurs manque, `deploy-prod` s'arrête proprement avec l'annonce « prod non configurée », sans
échec. Une valeur présente mais mal formée (domaine, utilisateur, hôte, ligne d'hôte connu) fait échouer le job.

**Jeton Cloudflare.** Il ne sert qu'au défi DNS-01 de certbot, **sur le serveur** (`/root/.secrets/cloudflare.ini`,
600, créé à la main). `deploy-prod` ne le lit pas. Une fois le jeton posé sur le serveur, supprimer le secret GitHub
`CERTBOT_DNS01_MEDIMAGE_TRUST_PROD` de l'environnement `production` (Settings › Environments › production › Environment
secrets) : il n'a plus d'usage, et un secret inutile reste un secret à protéger.

## Déploiement de prod (`deploy-prod`)

**Déclenchement.** Après chaque `deploy-dev` réussi d'un push sur `main`, le job `deploy-prod` est créé et **attend
l'approbation** d'un relecteur de l'environnement `prod` (rien ne part sans elle ; sans réponse, GitHub annule l'attente
après 30 jours). Aussi à la demande : Actions › CD › Run workflow, branche `main`, `environment=prod` (dev d'abord, puis
prod après approbation). Groupe de concurrence `deploy-prod` : un seul déploiement à la fois, et un job en attente plus
récent remplace le précédent en attente. `deploy-dev` a son propre groupe : une approbation en attente ne bloque pas dev.

**Livraison par version.** Les WAR ne sont pas reconstruits : `deploy-dev` publie ceux qu'il a testés (artefact
`wars`, avec `wars.sha256`) ; `deploy-prod` vérifie leurs sommes sur le runner puis sur le serveur. Chaque version va
dans `/opt/medimage/releases/<sha>/` (scripts, WAR, migrations `middleware/{api,iam}/db/migration/` et
configuration `middleware/db/`, du même commit, sommes `migrations.sha256` vérifiées sur le serveur) ;
`scripts/prod/activate.sh` applique d'abord les migrations (voir « Migrations de base ») et la migration du magasin de
clés d'iam, puis fait pointer `previous` vers la version active, bascule `current` (lien remplacé de façon atomique),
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

Une base `medimage`, deux dossiers de migrations (`middleware/api/db/migration/` : `V1`, `V2` ;
`middleware/iam/db/migration/` : `V3` à `V5`), une configuration commune `middleware/db/flyway.conf` (`cleanDisabled`,
`validateMigrationNaming`, `outOfOrder=false`, `baselineOnMigrate=false`, `group=true`, une table d'historique
`flyway_schema_history`).

**Un seul chemin de migration** : l'outil `db-migrate` (module Maven `middleware/db`, classe
`tn.medimagetrust.db.DbMigrate`), construit par Maven comme les WAR. Il embarque seulement `flyway-core`,
`flyway-database-postgresql` et le pilote PostgreSQL, aux versions épinglées de `middleware/pom.xml` (Flyway 13.13.0,
pilote 42.7.15), les mêmes que les tests : il figure donc dans le SBOM CycloneDX et dans la revue des dépendances. Trois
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
| `iam-postgres` (CI) | `flyway-empty-db.sh` : `validate`, `migrate` (5 migrations), second `migrate` (0, version inchangée), `validate`, `info`, `clean` refusé (code 2, tables intactes) |
| `iam-postgres` (CI, Java) | `DbMigrateToolTest` (l'outil sur une base à jour : `migrate` sans effet, historique et schéma identiques ; `clean` refusé ; `validate` et `info`), `FlywayMigrationsTest` (ordre, idempotence, `clean` refusé, migration modifiée refusée), `DatabaseRolesTest` (aucun DDL, RLS, `BYPASSRLS`) ; schéma de tous les tests PostgreSQL appliqué avec la configuration de l'outil, par le propriétaire des migrations |
| `iam-postgres` (CI) | `db-window-test.sh` : repos (connexion refusée, aucune appartenance, audit intouchable), fenêtre refermée après réussite, échec et `SIGTERM` |
| `deploy-prod` (serveur) | `activate.sh` : fenêtre ouverte, `validate` (migrations en attente admises), `migrate`, `info`, fenêtre refermée, avant la bascule ; `deploy.sh prod` : `info` sans attente ni échec, par `medimage_admin` (`migration_reader`) |

**Résumé du job** (`GITHUB_STEP_SUMMARY`) : version livrée, URL, résultat de la bascule, du test de fumée public
(tableau contrôle par contrôle), du retour arrière éventuel et de la fermeture SSH.

### Test de fumée de prod : avant et après

| Avant | Après |
|---|---|
| `deploy.sh prod` sur le serveur seulement | `deploy.sh prod` sur le serveur, **et** `smoke-public.sh` depuis le runner (internet public) |
| HSTS présent (api, www) | HSTS **exactement** `max-age=31536000;includeSubDomains` (valeur `hsts.value` de `prod.properties`) sur api, iam, domaine nu, www et admin |
| `dig CAA` contient `letsencrypt.org` | CAA : au moins une étiquette `issue`, et **toutes** les étiquettes `issue` et `issuewild` désignent `letsencrypt.org` (résolveur 1.1.1.1) |
| `openssl s_client -status` : `OCSP Response Status: successful` | chaîne vérifiée contre le magasin système (`-verify_return_error -verify_hostname`, api, iam et domaine nu) ; SAN `<domaine>` et `*.<domaine>` (api et iam) ; expiration à plus de 14 jours ; DNSSEC validé (drapeau `ad` de 1.1.1.1 pour le domaine, api, iam, www, admin) |
| — | base : PostgreSQL actif et à l'écoute de l'interface locale seulement, `info` de l'outil de migration sans migration en attente ni en échec (serveur) ; `POST /oauth/authorize` admissible avec un tenant inconnu → 303 vers la `redirect_uri` avec `error=access_denied` (serveur et runner) : la base a répondu ; `temporarily_unavailable` sans `Retry-After` = base injoignable ou mot de passe refusé |
| — | depuis le runner : santé (`api.<domaine>`, `iam.<domaine>`), jeu de clés d'iam (Ed25519, `k4.pid`, sans `d`), métadonnées RFC 8414 (émetteur `https://iam.<domaine>`), hôtes distincts (404 croisés), redirection HTTP vers HTTPS, TLS 1.3 négocié avec chaîne et nom vérifiés (api et iam, code de sortie de `s_client -tls1_3 -verify_return_error -verify_hostname`), TLS 1.2 refusé (openssl et curl) |

Les autres contrôles de `deploy.sh` (poignée de main TLS 1.3, santé, jeu de clés, en-têtes, redirection, TLS 1.2
refusé, `/api/whoami`) sont inchangés.

### Fin de l'OCSP chez Let's Encrypt

Let's Encrypt a mis fin à OCSP en 2025, selon le calendrier publié fin 2024 : demandes `--must-staple` refusées à partir
de janvier, URL OCSP retirée des certificats en mai, service OCSP arrêté en août. Ses certificats ne s'appuient plus que
sur les listes de révocation (CRL). Conséquences :

- `--must-staple` est refusé ou n'a plus de sens : il est retiré de la commande certbot ;
- le contrôle « `OCSP Response Status: successful` » ne pouvait plus jamais réussir : il est remplacé par les contrôles
  ci-dessus, plus stricts sur la chaîne, le nom, la durée, l'autorité (CAA) et l'authenticité du DNS (DNSSEC) ;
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
`<adresse du runner>/32` (nom `github-runner-ssh-deploy`, priorité 310), déploie, puis la supprime dans une étape
`if: always()` qui vérifie qu'elle a disparu (échec du job sinon). Les mesures de (a) restent en place en défense en
profondeur : clé seule, `fail2ban`, `deploy` sans sudo général, `AllowUsers`, `MaxAuthTries 3`. Limite : pendant le
job, l'adresse du runner est partagée avec d'autres clients du fournisseur ; la clé reste exigée.

Commandes, une fois (PowerShell, `az` connecté au bon abonnement ; remplacer les deux premières valeurs) :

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
$appId = az ad app create --display-name "medimage-trust-deploy-prod" --query appId -o tsv
$spId  = az ad sp create --id $appId --query id -o tsv

# 2. Identité fédérée : seuls les jobs de l'environnement « prod » de ce dépôt obtiennent un jeton.
#    Subject : repo:<propriétaire>@<id>/<dépôt>@<id>:environment:prod (format avec identifiants, voir plus bas).
$owner, $name = $repo -split '/'
$fic = @{
  name      = "github-environment-prod"
  issuer    = "https://token.actions.githubusercontent.com"
  subject   = "repo:${owner}@${ownerId}/${name}@${repoId}:environment:prod"
  audiences = @("api://AzureADTokenExchange")
} | ConvertTo-Json
[IO.File]::WriteAllText("$PWD\fic.json", $fic)
az ad app federated-credential create --id $appId --parameters fic.json
# Identité déjà créée avec un autre subject : la corriger plutôt que d'en créer une seconde.
#   az ad app federated-credential update --id $appId --federated-credential-id github-environment-prod --parameters fic.json
Remove-Item fic.json

# 3. Rôle personnalisé : lecture du NSG, écriture et suppression de ses règles ; rien d'autre.
$role = @{
  Name             = "MedImage-Trust NSG SSH juste-a-temps"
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
  --role "MedImage-Trust NSG SSH juste-a-temps" --scope $nsgId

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
(supprimer la règle `SSH` créée par défaut avec la VM) ; pour l'administration, une règle TCP 22 limitée à l'adresse
de l'administratrice, ajoutée et retirée de la même façon, ou `az vm run-command invoke`. La priorité 310 doit être
libre et plus prioritaire (nombre plus petit) que toute règle de refus. Si un job est interrompu brutalement, supprimer
la règle à la main :

```powershell
az network nsg rule delete -g $rg --nsg-name $nsg -n github-runner-ssh-deploy
```
