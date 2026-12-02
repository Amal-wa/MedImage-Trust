# Chaîne CI/CD SecDevOps

Deux workflows GitHub Actions, des scripts bash d'infrastructure (Infrastructure as Code) et deux bancs Java.

```mermaid
flowchart LR
    push["push (toute branche)<br/>PR vers main<br/>lancement manuel"] --> CI

    subgraph CI["ci.yml"]
        build["build<br/>clean verify : tests, ArchUnit,<br/>vecteurs NIST, puis tag memory"]
        fournis["fournis<br/>check-fournis.sh"]
        gitleaks["gitleaks<br/>tout l'historique"]
        codeql["CodeQL<br/>security-extended"]
        depr["dependency-review<br/>(PR seulement)"]
        sbom["SBOM CycloneDX"]
        shell["ShellCheck"]
        alint["actionlint<br/>binaire épinglé, somme vérifiée"]
        attack["banc de robustesse<br/>attribution, PSNR, faux positifs"]
        build --> attack
        build --> sbom
    end

    CI -- "succès, push sur main" --> dev

    subgraph CD["cd.yml"]
        dev["deploy-dev (runner)<br/>install-wildfly.sh dev<br/>deploy.sh dev + test de fumée<br/>banc de charge, ZAP baseline"]
        prod["deploy-prod<br/>environnement prod : approbation<br/>SSH puis deploy.sh prod"]
        dev -- "lancement manuel prod" --> prod
    end
```

## Correspondance exigences → jobs

| Exigence | Où | Bloquant |
|---|---|---|
| Compilation, tests unitaires, règles d'architecture (ArchUnit, 3 modules) | `ci.yml` › `build` (`mvn clean verify`) | oui |
| Vecteurs officiels AES-256-GCM à chaque commit (dossier v2.6 §8.7) | `AesGcmNistVectorsTest` (CAVP `gcmEncryptExtIV256.rsp`, Count 0 et 1), dans `build` | oui |
| Budget mémoire de l'embedding | `build`, étape `-Dgroups=memory -DargLine=-Xmx300m` | oui |
| Aucun secret dans le dépôt | `gitleaks` (historique complet, `.gitleaks.toml` : une seule exception, le PDF du dossier) | oui |
| Analyse statique de sécurité | `codeql` (Java, `security-extended`, résultats dans l'onglet Security) | alertes dans Security |
| Dépendances vulnérables | `dependency-review` (PR, échec dès la gravité `high`) ; Dependabot chaque semaine | oui (PR) |
| Nomenclature logicielle | `sbom` (CycloneDX 2.9.3, épinglé dans le `pluginManagement` de `middleware/pom.xml`, agrégée, artefact `sbom-cyclonedx`) | oui |
| Intégrité des dépendances Maven | `middleware/.mvn/maven.config` : `--strict-checksums`, un artefact dont le condensat ne correspond pas fait échouer le build (tous les jobs Maven) | oui |
| Scripts shell propres | `shellcheck` (tous les `scripts/**/*.sh`) | oui |
| Workflows GitHub Actions valides | `actionlint` (binaire officiel `rhysd/actionlint` 1.7.12, somme SHA-256 épinglée dans `ci.yml` ; analyse aussi les blocs `run:` avec ShellCheck) | oui |
| Scripts de base fournis intacts | `fournis` (`scripts/check-fournis.sh`, sommes SHA-256 de `scripts/wildfly/fournis/`) | oui |
| Banc de robustesse (SEC-D04) : JPEG Q75 en 8 et 12 bits, redimensionnement 75 %, attribution, PSNR, faux positifs | `attack-bench` (`AttackBench`, artefact `banc-attaques`, rapport dans le résumé) | oui : vrai destinataire accusé dans toutes les copies de chaque scénario, faux positifs ≤ 1 %, PSNR ≥ 40 dB ; bits F < 95 % : avertissement seulement |
| Corpus réel (docs/CORPUS.md) : lecture sûre, marquage, copie relue, aucun `.dcm` dans le dépôt | `corpus` : `scripts/corpus/fetch-corpus.sh` (API publique TCIA, SHA-256 vérifiées, cache `actions/cache` indexé par la SHA-256 de `docs/CORPUS.md`), puis tests `-Dgroups=corpus` ; banc « Corpus réel » en fin de job, artefact `corpus-reel` | oui : téléchargement, tests, critères 1 à 6 du banc (critère 6 bloquant depuis le prompt 12) |
| Schéma PostgreSQL du journal d'audit (SEC09) : ajout seul, garde-fou `DELETE`, droits, vecteurs de hash communs avec `AuditChain.java` | `audit-schema` : service `postgres:18`, `middleware/api/db/test/run.sh` | oui (le job échoue) ; pas encore un check requis |
| Fournisseur d'identité iam (SEC01, SEC02) : schéma (droits de iam_app, iam_admin et revocation_reader, CHECK, purge, unicité du login), puis JDBC réel (compteurs, anti-rejeu TOTP, codes d'autorisation, rotation et révocation des familles de rafraîchissement, liste de révocation de core, audit chaîné) | `iam-postgres` (« iam (PostgreSQL) ») : service `postgres:18` et `middleware/iam/db/test/run.sh`, puis `mvn -pl iam -am test -Dgroups=postgres` (Testcontainers, conteneur `postgres:18`) ; un test sauté fait échouer le job | oui ; à ajouter aux checks requis |
| Déploiement reproductible de WildFly 42 (hôtes virtuels, TLS 1.3, limites) | `cd.yml` › `deploy-dev` : `install-wildfly.sh dev` | oui |
| Test de fumée (santé, en-têtes, HTTPS, TLS 1.2 refusé, 401 problem+json ; iam sous `/iam` sur l'hôte d'api : `/iam/health`, `/iam/.well-known/jwks.json` avec une clé Ed25519 `k4.pid` et sans partie privée) | `deploy-dev` : `install-wildfly.sh dev` (secrets et magasin de clés d'iam générés dans le job, jamais commités ; module `org.postgresql` vérifié), puis `deploy.sh dev` | oui ; `/api/whoami` en 404 n'est qu'un avertissement jusqu'au prompt 12 |
| Objectif SRE : p95 < 2 s (SEC-R02), aucune requête suspendue > 10 s | `deploy-dev` : `LoadBench` (500 + 200 requêtes à 20 en parallèle, rafale de 200), tas du serveur avant et après | oui |
| Scan dynamique | `deploy-dev` : ZAP baseline sur api et www (`.zap/rules.tsv`) | règles `FAIL` seulement |
| Journaux en cas d'échec | `deploy-dev` : artefact `journaux-wildfly` | — |
| Mise en production contrôlée | `deploy-prod` : environnement `prod` avec relecteurs obligatoires, SSH à hôte vérifié | oui |
| Mise à jour de WildFly sans perte de configuration | `scripts/update-wildfly.sh` (manuel ou tâche planifiée sur le serveur) | — |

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
  `gitleaks (secrets dans tout l'historique)`, `CodeQL (Java)`, `SBOM CycloneDX`, `ShellCheck`, `scripts de base fournis
  intacts`, `revue des dépendances (PR)`, `banc de robustesse (attribution, PSNR, faux positifs)` et `corpus réel
  (lecture, marquage, copie)` (relevé par l'API GitHub le 01/12/2026 ; le relevé du 29/11/2026 n'avait pas encore
  `corpus réel`). Ce sont les `name:` des jobs, que le changement de déclencheurs ne modifie pas ; ils sont produits par
  l'événement `pull_request`, comme avant. `actionlint`, `schéma du journal d'audit (PostgreSQL 18)` et `iam (PostgreSQL)` ne
  sont pas des checks requis.
- **`deploy-dev`** (`cd.yml`, `workflow_run` du workflow CI sur `main`) reste déclenché : le push sur `main` lance
  toujours CI.
- **Cache du corpus** : clé `corpus-<SHA-256 de docs/CORPUS.md>`, et `restore-keys: corpus-` pour réutiliser un ancien
  cache quand le manifeste change ; le script ne télécharge que les fichiers absents ou de SHA-256 différente, et une
  somme différente après téléchargement arrête le job.
- **Réessais réseau du script** : `curl --retry 5 --retry-all-errors --retry-delay 10 --connect-timeout 30
  --max-time 300` (toute erreur, y compris 429 et 5xx, est réessayée) ; même politique dans `fetch-corpus.ps1`
  (un essai puis 5 réessais espacés de 10 s, 300 s par essai).

## Téléchargements Maven Central

Maven Central limite le débit des clients (réponses `429 Too Many Requests`). Les mesures suivantes réduisent le
nombre de requêtes sans affaiblir l'intégrité des artefacts.

- **Cache** : chaque job qui lance Maven (`build`, `sbom`, `attack-bench`, `corpus`, `deploy-dev`, `deploy-prod`) utilise
  `actions/setup-java` avec `cache: maven`. La clé est le condensat de tous les `pom.xml` (comportement par défaut de
  setup-java) ; le cache est restauré au début du job et enregistré à la fin s'il n'existait pas.
- **Un seul enregistrement par clé** : setup-java n'enregistre le cache que pour le premier job terminé avec cette clé.
  `sbom`, `attack-bench` et `corpus` dépendent donc de `build` (`needs: build`) : ils restaurent le cache complet de `build`
  au lieu d'en enregistrer un partiel. Déclarer le plugin CycloneDX dans le `pluginManagement` épingle sa version et
  permet le préfixe court `cyclonedx:makeAggregateBom`.
- **Plugins hors de `verify`** : `verify` ne charge ni `exec-maven-plugin` (bancs) ni `cyclonedx-maven-plugin`
  (`sbom`), qui n'entreraient donc jamais dans le cache enregistré par `build`. Une étape de `build` les charge sans
  rien produire : `exec:help` et `cyclonedx:makeAggregateBom -Dcyclonedx.skip=true` (CycloneDX n'a pas de goal
  `help`). Aucun job n'appelle plus `install` (absent de `verify`) : les bancs passent par le réacteur, et `cd.yml`
  construit les WAR par `package`. Vérifié localement en rejouant `build` sur un dépôt Maven vide : ensuite, le banc
  d'attaques, `package` et le banc de charge passent **hors ligne** (`-o`) ; `sbom`, qui exige le mode en ligne
  (« Goal requires online mode »), ne télécharge plus que 2 jars de dépendances que seule la nomenclature complète
  résout (`jakarta.el-api`, `junit-platform-engine`), contre 47 fichiers sans cache.
- **Réessais** (`middleware/.mvn/maven.config`) : `-Daether.connector.http.retryHandler.count=5` (défaut 3),
  `-Daether.connector.http.retryHandler.serviceUnavailable=429,500,502,503,504` et
  `-Daether.connector.http.retryHandler.interval=5000` (en ms, valeur par défaut rendue explicite). Par défaut, Maven
  Resolver ne réessaie que `429` et `503` (constantes vérifiées dans `maven-resolver-api` 1.9.27, livré avec
  Maven 3.9.13). Attente avant l'essai n (lue dans le code de `HttpTransporter` du même jar) : la valeur de l'en-tête
  `Retry-After` si le serveur l'envoie, sinon n × `interval`, soit 5, 10, 15, 20 puis 25 s ; au-delà de `intervalMax`
  (300 s par défaut), l'essai est abandonné.
- **Sommes de contrôle strictes** (`--strict-checksums`, équivalent de `-C`) : par défaut, un condensat faux ne produit
  qu'un avertissement et l'artefact est installé quand même. Vérifié localement avec un dépôt `file://` dont le `.sha1`
  est faux : sous `middleware/`, le build échoue ; hors du projet (politique par défaut), il se poursuit et le jar est
  installé dans `~/.m2`.
- **Dependabot** : mises à jour de version regroupées en une PR par écosystème et par semaine, au plus 3 ouvertes ;
  les mises à jour de sécurité restent des PR immédiates et séparées (`applies-to: version-updates`).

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
   `actionlint`, `schéma du journal d'audit (PostgreSQL 18)` et `iam (PostgreSQL)` ne sont pas requis aujourd'hui : les ajouter au ruleset
   (réglage GitHub, hors dépôt) est recommandé, les deux derniers une fois leur job stable sur `main`.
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
| `PROD_HOST` | secret | nom ou adresse du serveur |
| `PROD_USER` | secret | utilisateur de déploiement (non root, propriétaire de `/opt/medimage`) |
| `PROD_SSH_KEY` | secret | clé privée ed25519 dédiée au déploiement, sans phrase de passe, autorisée seulement pour cet utilisateur |
| `PROD_KNOWN_HOSTS` | secret | sortie de `ssh-keyscan -t ed25519 <serveur>`, vérifiée hors bande (empreinte) |
| `MIT_DOMAIN` | variable | domaine deSEC, par exemple `medimage.dedyn.io` (pas un secret) |

Tant qu'une de ces valeurs manque, `deploy-prod` s'arrête proprement avec l'annonce « prod non configurée », sans
échec. Le jeton deSEC (`DESEC_TOKEN`) ne sert qu'au défi DNS-01 de certbot **sur le serveur** : il n'est ni dans le
dépôt ni dans GitHub (voir `scripts/README.md`, « Ce qui reste manuel en prod »).
