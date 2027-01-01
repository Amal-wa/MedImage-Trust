# Prompt Claude Code 08 — CI/CD SecDevOps complète + scripts WildFly

## Pourquoi
La revue technique exige une **CI/CD réelle d'ici une semaine** (exigences 1, 2, 3, 4.2, 4.3 et 4.6). Aujourd'hui :
- `cd.yml` appelle `scripts/deploy.sh`, qui n'existe pas ;
- il n'y a ni SAST, ni SBOM, ni banc d'attaques, ni DAST ;
- les scripts `.cli` ne sont pas dans le dépôt.

## Prompt

Tu travailles sur le dépôt **MedImage-Trust** (Jakarta EE 11, WildFly, Java 25), branche `chore/ci-cd`, créée depuis `main`. Le code est dans `middleware/`, en **3 modules Maven** : `core` (jar commun), `api` (war `api-1.0.war`, qui contient tout le code développé en packages : crypto, embedding, fingerprint, watermark, audit, api.rest) et `iam` (war `iam-1.0.war`), avec des tests ArchUnit. Les trois scripts `.cli` fournis sont dans `scripts/wildfly/fournis/`. Ta tâche : construire une **chaîne CI/CD SecDevOps complète et fonctionnelle**.

### Règles impératives
1. **Ni `git commit` ni `git push`.**
2. **Ne lis aucun fichier hors du dépôt.** Si les trois `.cli` sont absents de `scripts/wildfly/fournis/`, **arrête-toi et signale-le**.
3. **Ne modifie pas le code Java de production.** Seule exception : ajouter des tests et le banc d'attaques (point 4), dans `src/test`.
4. Pas de secret dans le dépôt. Tout secret de déploiement passe par les **GitHub Secrets** et des **environnements** GitHub (`dev`, `prod`).
5. Fixe chaque action GitHub à une version précise (`@v4`, etc.). Mets `permissions:` au minimum nécessaire, par job.
6. Scripts shell en **bash** (`set -euo pipefail`), commentés en français, et passés sans erreur par **ShellCheck** (ajoute ce contrôle à la CI).
7. Pour chaque outil ou version que tu ne peux pas vérifier, **dis-le** dans le résumé au lieu de supposer.

### 1. Scripts WildFly (exigences 1 et 2)

**`scripts/wildfly/`** :
- **`fournis/` reste intact** : les trois `.cli` fournis ne sont jamais modifiés (les bases fournies restent isolées). Nos versions sont des copies dans `scripts/wildfly/`, et **`scripts/wildfly/MODIFICATIONS.md`** liste chaque différence avec `fournis/` (fichier, ligne, avant, après, raison) ; ajoute un test CI qui échoue si un fichier de `fournis/` change. Une seule correction est apportée aux copies, documentée aussi par un commentaire `# CORRECTION MedImage-Trust`. Les scripts posent `Access-Control-Allow-Origin: *` avec `Access-Control-Allow-Credentials: true`, une combinaison que les navigateurs refusent dès qu'un cookie est envoyé. Il faut renvoyer **l'origine exacte** de la requête quand elle correspond au motif du domaine (`%{i,Origin}`), avec `Vary: Origin` ;
- crée **`dev.properties`** et **`prod.properties`** avec toutes les propriétés qu'utilisent les `.cli` (lis-les pour les trouver, par exemple `api.name`, `api.version`, `api.aliases`, `api.context`, `api.domains`, `host.key`…), pour :
  - le site PWA (`www`) ;
  - l'admin (`admin`) ;
  - **deux API** : `api` (`api-1.0.war`) et `iam` (`iam-1.0.war`) ;

  domaine de dev = `medimage.localhost` ; domaine de prod = la variable `MIT_DOMAIN`, un nom **deSEC** en `*.dedyn.io` (deSEC gère CAA, exigé, et le défi DNS-01). `www.`, `api.`, `iam.` et `admin.` y sont des enregistrements vers l'adresse du serveur ;
- les `.properties` posent aussi, pour api, les propriétés système du prompt 12 : `medimage.iam.jwks-url` (`https://iam.<domaine>/.well-known/jwks.json`), `medimage.iam.issuer` (`https://iam.<domaine>`) et `medimage.token.audience` (`medimage-api`) ;
- crée **`tls.cli`** (prod : certificat **Let's Encrypt wildcard** `*.${MIT_DOMAIN}` avec `--must-staple`, obtenu par le défi **DNS-01** de deSEC ; décris la commande dans le README, avec le jeton deSEC fourni par le secret `DESEC_TOKEN`, jamais écrit dans le dépôt) :
  - **OCSP stapling** : propriété JVM `jdk.tls.server.enableStatusRequestExtension=true` dans `standalone.conf` ; dis-moi si Elytron offre un réglage dédié dans WildFly 42 ;
  - **CAA** : dans le README, les trois enregistrements à créer chez deSEC : `0 issue "letsencrypt.org"`, `0 issuewild "letsencrypt.org"`, `0 iodef "mailto:<adresse de l'équipe>"`, et la commande `dig CAA <domaine>` qui les vérifie ;
  - un `key-store` et un `server-ssl-context` Elytron, protocoles **TLSv1.3 seulement** ;
  - en dev, le certificat est fourni par le script d'installation ;
  - les consoles de gestion (9990 et 9993) restent sur l'interface de gestion, **jamais** sur l'interface publique ;
- crée **`limits.cli`** (cloisonnement, exigence 5.3 b) :
  - `max-post-size` et `read-timeout` sur l'écouteur HTTPS d'Undertow ;
  - un `managed-executor-service` nommé `medimage-imaging`, avec 4 fils, une file de 20 et un délai de 30 s, pour le futur endpoint d'émission.

  Les valeurs viennent du dossier de spécification présent dans `docs/` : cherche-les dans le PDF, et à défaut, donne-moi les valeurs choisies.

**`scripts/`** :
- **`install-wildfly.sh <env>`** :
  - télécharge la version de WildFly fixée dans `scripts/wildfly/versions.properties` ;
  - **vérifie sa somme de contrôle** ; si la vérification échoue, arrêt ;
  - en `dev`, génère un certificat autosigné pour `*.medimage.localhost` (keytool), le rôle que tient mkcert sur un poste de développeur ;
  - démarre WildFly, puis applique dans l'ordre `tls.cli`, `limits.cli`, `default-host.cli`, `add-host.cli` (admin), et `add-api.cli` pour `api` puis pour `iam`, avec `--properties=<env>.properties`.
- **`deploy.sh <env>`** :
  - déploie `api-1.0.war` et `iam-1.0.war` avec `jboss-cli` (`deploy --force`) ;
  - copie le contenu de `frontend/dist/` dans le dossier du site PWA (si `dist/` n'existe pas, une page `index.html` de remplacement, signalée comme telle) ;
  - recharge, puis lance un **test de fumée** :
    - `https://api.medimage.localhost/api/health` et `https://iam.medimage.localhost/iam/health` répondent `{"status":"UP"}` ;
    - présence des en-têtes `Strict-Transport-Security`, `X-Content-Type-Options: nosniff` et `Cache-Control: no-store` ;
    - HTTP redirige vers HTTPS ;
    - TLS 1.2 est **refusé** ;
    - `GET https://api.medimage.localhost/api/whoami` **sans jeton** répond **401** en `application/problem+json`, sans trace d'appel (socle du prompt 12) ;
    - en prod seulement : `dig CAA` renvoie `letsencrypt.org`, et `openssl s_client -status` montre une réponse OCSP agrafée.

    Le script échoue au premier écart.
- **`update-wildfly.sh <env>`** :
  - interroge l'API des releases GitHub de `wildfly/wildfly` ;
  - si une version plus récente existe : installation **à côté** de l'ancienne, réapplication de **toute** la configuration par les `.cli` (c'est l'intérêt de l'Infrastructure as Code), puis `deploy.sh` et le test de fumée ;
  - bascule par lien symbolique si tout passe, sinon **retour à l'ancienne version** ;
  - journalise ce qu'il fait.
- **`README.md`** dans `scripts/` : rôle de chaque script, ordre d'exécution, commandes, et ce qui reste manuel en prod : création du domaine deSEC et de ses enregistrements CAA, Let's Encrypt avec `--must-staple`.

### 2. CI : `.github/workflows/ci.yml`

**Déclencheurs** : `push` sur **toutes** les branches (`'**'`), `pull_request` vers `main`, `workflow_dispatch`. Ajoute `concurrency` pour annuler les exécutions dépassées.

| Job | Contenu | Bloquant |
|---|---|---|
| `build` | JDK 25 Temurin, cache Maven, `mvn -B -f middleware/pom.xml verify` : compilation, tests JUnit, **tests ArchUnit** ; rapports Surefire en artefact ; résumé (nombre de tests) dans `$GITHUB_STEP_SUMMARY` | oui |
| `gitleaks` | tout l'historique (`fetch-depth: 0`) | oui |
| `codeql` | SAST, `github/codeql-action`, langage `java-kotlin`, `build-mode: none` | oui |
| `dependency-review` | sur les PR seulement (`actions/dependency-review-action`), échec si une dépendance de sévérité ≥ `high` est ajoutée | oui |
| `sbom` | SBOM **CycloneDX** de tout le middleware (`cyclonedx-maven-plugin`, `makeAggregateBom`), en artefact | oui |
| `shellcheck` | tous les `scripts/**/*.sh` | oui |
| `attack-bench` | banc d'attaques (point 4) ; rapport en artefact et dans le résumé | **non**, voir point 4 |

Corrige aussi **`.gitleaks.toml`** : l'exception ne couvre plus tout `docs/`, mais **seulement** le PDF du dossier de spécification présent dans `docs/` (nom exact). Les prompts de `docs/prompts/` doivent être scannés.

Ajoute **`.github/dependabot.yml`** : Maven (`/middleware`) et GitHub Actions, chaque semaine.

### 3. CD : `.github/workflows/cd.yml`

- **Déploiement de dev automatique, dans le runner** : déclenché sur `push` vers `main` (après la CI : `workflow_run` sur le workflow CI réussi) et sur `workflow_dispatch`.
  1. Construction des deux WAR.
  2. `install-wildfly.sh dev`, puis `deploy.sh dev`, dans le runner Ubuntu. Les ports 80 et 443 sont nécessaires, parce que les prédicats des `.cli` testent `%p` = 80 ou 443. Utilise `sudo` ou `setcap` sur le binaire `java`, et explique ton choix.
  3. **DAST** : scan **OWASP ZAP baseline** (`zaproxy/action-baseline`) sur `https://api.medimage.localhost` et `https://www.medimage.localhost`. Le rapport est publié en artefact ; un fichier `.zap/rules.tsv` documente chaque règle ignorée et pourquoi.
  4. Journaux de WildFly en artefact si quelque chose échoue.
- **Déploiement de prod** : `workflow_dispatch` seulement, environnement GitHub `prod` (approbation manuelle). Il passe par SSH, avec les secrets `PROD_HOST`, `PROD_USER`, `PROD_SSH_KEY` et `MIT_DOMAIN`, puis lance `deploy.sh prod` sur le serveur. **Si les secrets sont absents**, le job s'arrête proprement avec un message clair : « prod non configurée ».

### 4. Banc d'attaques (exigence 4.6) et vecteurs NIST GCM

**Banc d'attaques** : une classe `AttackBench` dans `middleware/api/src/test/java/tn/medimagetrust/bench/`. Elle réutilise directement les générateurs de fantômes déjà présents dans les tests d'embedding et de fingerprint, puisque tout est dans le même module : **ne les recopie pas**. Lancement en CI : `mvn -B -f middleware/pom.xml -pl api -am test-compile exec:java -Dexec.mainClass=… -Dexec.classpathScope=test`, ou un mécanisme équivalent que tu expliques.

1. Marque N copies, avec N = 20 par défaut, réglable. Le résumé indique **combien** de copies ont été marquées et refusées, par fantôme.
2. **Mesures sans attaque** : PSNR moyen et minimal, taux de bits F relus.
3. **Attaques**, avec ImageIO, sans dépendance externe :
   - (a) **JPEG Q75**. La copie passe en 8 bits (par une fenêtre fixe), est compressée en JPEG qualité 0,75, décompressée, puis ramenée à l'échelle d'origine. Fais-le sur un fantôme en **8 bits** et sur un fantôme en **12 bits**, et rapporte les deux séparément ;
   - (b) **redimensionnement à 75 %**, puis retour à la taille d'origine (l'analyste connaît les dimensions de l'émission), en interpolation bilinéaire.
4. Pour chaque attaque :
   - taux de **bits F** relus ;
   - **attribution** : le vrai destinataire est-il accusé ?
   - **taux de fausses accusations** sur des copies d'innocents.
5. **Seuils exigés** : récupération ≥ 95 %, faux positifs ≤ 1 %, PSNR ≥ 40 dB.
6. Sortie :
   - `target/bench/report.md` et `report.json`, publiés en artefact ;
   - le tableau recopié dans `$GITHUB_STEP_SUMMARY`.
7. Le job **échoue** si le PSNR est < 40 dB ou si les faux positifs dépassent 1 %. Pour la récupération ≥ 95 %, le job **affiche un avertissement** (`::warning::`) sans échouer. La question reste ouverte (bits ou attribution, JPEG 8 ou 12 bits). Écris-le dans le rapport.

**Banc de charge (engagements SRE, revue du 27/11)** : une classe `LoadBench` dans `middleware/api/src/test/java/tn/medimagetrust/bench/`, lancée par `cd.yml` **après** `deploy.sh dev`, contre le WildFly du runner, avec `java.net.http.HttpClient` (aucun outil externe) :
1. **Latence** : 500 requêtes sur `/api/health` et 200 sur `/api/whoami` sans jeton (401), 20 en parallèle ; p50, p95, p99 et taux d'erreurs 5xx.
2. **Rafale** : 200 requêtes simultanées. Attendu : des **429 ou 503 maîtrisés**, aucune requête sans réponse au-delà du délai, WildFly toujours vivant (health UP juste après).
3. **Mémoire** : reprends le test mémoire existant (`-Dgroups=memory -DargLine=-Xmx300m`) comme étape de la CI.
4. Seuils : ceux du dossier de spécification présent dans `docs/` (section SRE ou disponibilité) ; à défaut, p95 < 500 ms sur health, et dis-moi ce que tu as retenu.
5. Rapport `target/bench/load.md` en artefact et dans `$GITHUB_STEP_SUMMARY` ; le job échoue si un 5xx apparaît ou si WildFly ne répond plus après la rafale.

**Vecteurs NIST GCM** (dossier de spécification, §8.7, « vecteurs officiels à chaque commit ») : ajoute dans `middleware/api/src/test/java/tn/medimagetrust/crypto/` un test avec **au moins deux** vecteurs AES-256-GCM officiels du NIST (CAVP, `gcmEncryptExtIV256`), avec AAD non vide, en chiffrement et en déchiffrement. Ne recopie un vecteur que si tu es **certain** de ses valeurs. Sinon, dis-le-moi : je les ajouterai à partir du fichier officiel.

### 5. Documentation
- **`docs/ci-cd.md`** :
  - un schéma du pipeline (Mermaid) ;
  - un tableau « exigence → job ou script qui la satisfait » (1, 2, 3, 4.2, 4.3, 4.6, 5.1 a pour TLS 1.3, HSTS, CAA et OCSP, 5.3 b, banc de charge SRE) ;
  - la marche à suivre pour la protection de `main` : PR obligatoire, checks requis (`build`, `gitleaks`, `codeql`, `sbom`, `shellcheck`, `dependency-review`), revue des CODEOWNERS ;
  - la liste des secrets de prod.
- **README racine** : section « CI/CD » mise à jour, avec un lien vers `docs/ci-cd.md`.
- **`middleware/README.md`** : retire de la liste des écarts ceux qui sont corrigés ici.

### Vérifications locales avant de rendre la main
- `mvn -B -f middleware/pom.xml clean verify` : tout passe.
- Le banc d'attaques tourne en local et produit `report.md`.
- `shellcheck scripts/**/*.sh` passe, si ShellCheck est installé ; sinon, dis-le.
- **Syntaxe des workflows** : vérifie-la avec `actionlint` si c'est disponible ; sinon, relis-les avec attention et dis-le.

### Résumé attendu
- les fichiers créés et modifiés ;
- les résultats du banc (le tableau) ;
- les versions des actions et des plugins ;
- tes choix pour les ports 80 et 443 ;
- les règles ZAP ignorées ;
- ce qui reste à faire manuellement (protection de `main`, secrets, environnements GitHub) ;
- ce que tu n'as pas pu vérifier en local.

**Aucun commit, aucun push.**

---

## Révision — corrections demandées après le premier rapport (27/11)

```
Corrections avant commit (ni commit ni push) :

1. whoami : le CD ne doit pas échouer avant le prompt 12. Dans deploy.sh et LoadBench, si GET /api/whoami
   répond 404, affiche ::warning:: « endpoint whoami absent (prompt 12) » et continue ; toute autre réponse
   que 401 en application/problem+json reste un échec. Commentaire TODO(prompt-12) : rendre ce contrôle strict.
2. Durcissement de NOS copies .cli (jamais fournis/) : X-Content-Type-Options: nosniff sur les hôtes api et iam ;
   supprime X-Powered-By, et l'en-tête Server s'il révèle un nom ou une version. Chaque ajout va dans
   MODIFICATIONS.md. La règle ZAP 10021 redevient bloquante.
3. dependency-review : vérifie la visibilité du dépôt (gh repo view --json visibility). Si le dépôt est privé
   sans GitHub Advanced Security, conditionne le job (if: github.event.repository.private == false) et
   explique-le dans docs/ci-cd.md.
4. Ajoute un job actionlint bloquant dans ci.yml : binaire officiel rhysd/actionlint téléchargé dans le runner,
   version épinglée, somme vérifiée.
5. Banc d'attaques : ne change pas le code. Écris dans le rapport la cause de l'échec en 12 bits
   (pas QIM fixe Δ = 12 quelle que soit la profondeur) et « correction prévue au prompt 09 :
   Δ proportionnel à la profondeur ». L'avertissement reste un avertissement.

Puis relance mvn -B -f middleware/pom.xml clean verify et bash -n sur tous les scripts, et donne-moi le diff
des fichiers modifiés par ces corrections.
```
