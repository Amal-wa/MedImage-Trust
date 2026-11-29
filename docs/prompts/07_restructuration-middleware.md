# Prompt Claude Code 07 — Restructuration : `backend/` → `middleware/`, 3 modules (core, iam, api)

## Pourquoi
Remarques de la revue technique du 25/11 :
- **Trop de modules Maven.** L'architecture attendue n'en a que **trois** : `core` (jar), `iam` (war) et `api` (war). Tout le code déjà développé est **réuni dans `api`**, sous forme de packages.
- Le dossier `backend/` est renommé **`middleware/`**.
- Le travail doit **toujours être présent sur `main`** pour le suivi.

## Prompt

Tu travailles sur le dépôt **MedImage-Trust** (Jakarta EE 11, WildFly, Java 25), branche `chore/middleware-structure`, créée depuis `main`. Le backend compte aujourd'hui **6 modules Maven** dans `backend/` (crypto, embedding, fingerprint, watermark, audit, web), soit environ 292 tests JUnit. La revue technique juge qu'il y a **trop de modules**. Il impose **trois modules Maven seulement** : `core`, `iam` et `api`, avec **tout le code développé réuni dans `api`**.

Ta tâche :
- **fusionner** les 6 modules en un seul module `api`, chaque ancien module devenant un **package** ;
- créer `core` et le squelette d'`iam` ;
- **ne changer aucun comportement** ;
- ajouter des **tests d'architecture** (ArchUnit) qui protègent les frontières entre les packages, puisque Maven ne les protège plus.

### Règles impératives
1. **Ni `git commit` ni `git push`.** Utilise `git mv` pour tous les déplacements, afin de garder l'historique de chaque fichier.
2. **Ne lis aucun fichier hors du dépôt courant.** Référence : `docs/MedImage-Trust_v2.4_complet.pdf` et les README des modules.
3. **Aucun changement de comportement.** Pas de modification de logique, de constantes, de formats ni de messages. Seuls changent : l'emplacement des fichiers, les `pom.xml`, et le package de 5 classes web (voir plus bas). Les packages `tn.medimagetrust.crypto`, `.embedding`, `.fingerprint`, `.watermark` et `.audit` **gardent leur nom**.
4. **Aucun test supprimé ni affaibli.** Le nombre total de tests doit être **au moins** celui d'avant, plus les tests ArchUnit.
5. Messages, Javadoc et README en français.

### Architecture cible : 3 modules Maven

```
middleware/
├── pom.xml          parent  tn.medimage:medimage-middleware:0.1.0-SNAPSHOT (packaging pom ; modules core, api, iam)
├── core/            jar     tn.medimage:medimage-core   ← ce qui est commun aux deux WAR
│   └── src/main/java/tn/medimagetrust/common/web/      NoStore, NoStoreFilter (ex-package tn.medimagetrust.web)
├── api/             war     tn.medimage:medimage-api    → api-1.0.war   ← TOUT le code développé
│   ├── src/main/java/tn/medimagetrust/
│   │   ├── crypto/          (ex-medimage-crypto)
│   │   ├── embedding/       (ex-medimage-embedding)
│   │   ├── fingerprint/     (ex-medimage-fingerprint)
│   │   ├── watermark/       (ex-medimage-watermark)
│   │   ├── audit/           (ex-medimage-audit)
│   │   └── api/rest/        RestApplication, HealthResource (ex-medimage-web)
│   ├── src/test/java/tn/medimagetrust/…   (tous les tests, même packages)
│   └── docs/        crypto.md, embedding.md, fingerprint.md, watermark.md, audit.md (ex-README des modules)
└── iam/             war     tn.medimage:medimage-iam    → iam-1.0.war
    └── src/main/java/tn/medimagetrust/iam/              IamApplication (@ApplicationPath("/iam")), HealthResource
```

### Tâches

**1. Déplacer et fusionner** (avec `git mv`) :
- pour chacun des 5 modules (crypto, embedding, fingerprint, watermark, audit) :
  - `backend/medimage-X/src/main/java/tn/medimagetrust/X/` → `middleware/api/src/main/java/tn/medimagetrust/X/` ;
  - `backend/medimage-X/src/test/java/tn/medimagetrust/X/` → `middleware/api/src/test/java/tn/medimagetrust/X/` ;
  - les ressources éventuelles, de la même façon ;
- `backend/medimage-X/README.md` → `middleware/api/docs/X.md`. Garde tout le contenu, sections « Décisions à valider » comprises, et corrige les liens et chemins relatifs ;
- `RestApplication`, `HealthResource` et `HealthResourceTest` (ancien `medimage-web`) → `api`, package `tn.medimagetrust.api.rest` ;
- `NoStore` et `NoStoreFilter` → `core`, package `tn.medimagetrust.common.web`.

  Pour ces 5 classes web, adapte seulement les lignes `package` et `import`. Le package `tn.medimagetrust.web` ne doit plus exister.
- Supprime ensuite les anciens `pom.xml` des 6 modules et l'ancien `backend/pom.xml` (remplacé par `middleware/pom.xml`).
- **Conflits de noms** : si deux anciens modules avaient une classe de test ou une ressource au même chemin, ne renomme rien en silence. Arrête-toi et liste-les-moi.

**2. Les `pom.xml`** :
- **`middleware/pom.xml`** (parent) :
  - modules `core`, `api` et `iam` ;
  - propriétés reprises de l'ancien parent (Java 25, UTF-8) ;
  - `dependencyManagement` : `medimage-core`, `junit-jupiter` (5.11.4), `jakarta.jakartaee-api` (11.0.0, `provided`), `archunit-junit5` (dernière version stable de la série 1.x que **Maven résout effectivement** ; donne-moi la version retenue) ;
  - `pluginManagement` : surefire, war et exec, comme aujourd'hui.
- **`core/pom.xml`** : jar, `jakarta.jakartaee-api` en `provided`.
- **`api/pom.xml`** :
  - war ;
  - dépend de `medimage-core` (en `compile`, pour qu'il soit embarqué dans `WEB-INF/lib`), de `jakarta.jakartaee-api` (`provided`), de JUnit et d'ArchUnit (`test`) ;
  - le script fourni `add-api.cli` déploie `${api.name}-${api.version}.war` : `api.name` = `api` et `api.version` = `1.0` donnent **`api-1.0.war`** ;
  - reprends la configuration **Surefire** de l'ancien embedding (tag `memory` exclu par défaut, profil qui la lève avec `-Dgroups`) et celle d'**exec** de l'ancien fingerprint (`SimulationMain`) ;
  - fusionne les dépendances des 6 anciens modules, sans doublon. Les dépendances internes (ex. fingerprint → crypto) deviennent inutiles : c'est le même module.
- **`iam/pom.xml`** :
  - war ;
  - dépend de `medimage-core` (`compile`) et de `jakarta.jakartaee-api` (`provided`) ;
  - `api.name` = `iam` et `api.version` = `1.0`, donc **`iam-1.0.war`**.

**3. Module `iam` (squelette seulement)** : `IamApplication`, `HealthResource` (réponse `{"status":"UP"}` seulement, `@PermitAll` sur la classe et la méthode, `@NoStore`) et un test équivalent à `HealthResourceTest`. Rien d'autre : l'authentification viendra dans un prompt dédié.

Note dans `middleware/README.md` la règle suivante. Si `iam` a besoin plus tard de code d'`api` (par exemple crypto ou audit), ce code est **déplacé dans `core`** à ce moment-là, parce qu'un WAR ne peut pas dépendre d'un autre WAR. On ne le copie jamais.

**4. Tests d'architecture (ArchUnit)**, exigence 4.3 de la revue : « test d'architecture sur les annotations de sécurité ». Avec un seul module `api`, ce sont ces tests qui gardent les frontières qu'imposaient les anciens modules Maven. Crée `api/src/test/java/tn/medimagetrust/ArchitectureTest.java`, ainsi qu'un test équivalent dans `iam` pour les règles 1, 6 et 7.

| # | Règle | Test |
|---|---|---|
| 1 | **Refus par défaut** : toute méthode publique d'une classe annotée `@Path`, ou annotée `@GET`, `@POST`, `@PUT`, `@DELETE` ou `@PATCH`, porte `@RolesAllowed`, `@PermitAll` ou `@DenyAll`, sur elle-même ou sur sa classe. Si une méthode n'est pas annotée, la CI devient rouge | api, iam |
| 2 | `embedding` ne dépend d'aucun autre package du projet, en particulier pas de `crypto` : il ne connaît aucune clé (v2.4) | api |
| 3 | `crypto` ne dépend d'aucun autre package du projet | api |
| 4 | `audit` ne dépend que de `crypto` | api |
| 5 | `fingerprint` et `watermark` ne dépendent que de `crypto` et d'`embedding`, et ne dépendent pas l'un de l'autre | api |
| 6 | Seul `api.rest` peut dépendre de tous les packages, et rien ne dépend de `api.rest` ni de `iam` | api, iam |
| 7 | Aucun `System.out`, `System.err` ni `printStackTrace()` dans le code de production | api, iam |
| 8 | `java.util.Random` est interdit dans le code de production de `crypto`, `fingerprint` et `watermark` : seul `SecureRandom` est accepté | api |
| 9 | Aucun cycle entre les packages `tn.medimagetrust.*` | api |

Pour la règle 1, ajoute dans les tests d'`api` une ressource de test **volontairement non annotée**, afin de vérifier que la règle la détecte (test du test). Elle ne doit pas faire partie du code de production.

Si une règle échoue **sur le code existant**, ne modifie pas ce code pour la faire passer. Arrête-toi et donne-moi la violation exacte.

**5. Chemins dans le reste du dépôt** (correction de chemins uniquement, rien d'autre) :
- `.github/workflows/ci.yml` et `cd.yml` : `backend/pom.xml` → `middleware/pom.xml`. Les chemins des rapports et des artefacts suivent. La refonte complète viendra au prompt 08 : n'y touche pas plus.
- `.github/CODEOWNERS`, par package :
  - `/middleware/api/src/*/java/tn/medimagetrust/embedding/` → `@Amal-wa` ;
  - `crypto/`, `watermark/`, `api/rest/` → `@benabdeljelilnour8-creator` ;
  - `fingerprint/`, `audit/` → `@Nourhene612` ;
  - `/middleware/core/` → `@benabdeljelilnour8-creator @Nourhene612` ;
  - `/middleware/iam/` → `@benabdeljelilnour8-creator` ;
  - garde les autres lignes.
- `README.md` à la racine :
  - tableau « Structure du dépôt » et commandes (`cd middleware`, `api-1.0.war`, `iam-1.0.war`) ;
  - section « Branches » : **`main` est la branche de référence**. Toute modification passe par une branche (`feat/`, `fix/`, `chore/`), puis par une pull request vers `main` avec la CI au vert. Supprime la ligne `develop`.
- **`middleware/README.md`** (remplace `backend/README.md`) :
  - l'arbre ci-dessus ;
  - le rôle des trois modules ;
  - la règle « ce qui est partagé par iam et api va dans core » ;
  - le graphe des dépendances entre packages (règles ArchUnit 2 à 6) ;
  - les commandes : test global, test d'un package avec `-Dtest='tn.medimagetrust.embedding.**'`, test par exigence avec `-Dgroups=SEC-M01` ;
  - les deux WAR et leurs propriétés ;
  - les liens vers `api/docs/*.md` ;
  - la liste des écarts connus, reprise et mise à jour.

### Vérifications finales
- `mvn -B -f middleware/pom.xml clean verify` : tout passe.
- `mvn -B -f middleware/pom.xml -pl api test "-Dgroups=memory" "-DargLine=-Xmx300m"` : le test mémoire passe toujours.
- `jar tf middleware/api/target/api-1.0.war` contient `WEB-INF/lib/medimage-core…` et les classes de tous les packages. `iam-1.0.war` contient `medimage-core`.
- `git status` : les déplacements apparaissent comme des **renommages** (`renamed:`).
- Plus aucune occurrence de `backend/` dans le dépôt (code, poms, workflows, README), sauf dans `docs/prompts/` qui est un historique : ne touche pas à `docs/`.

### Résumé attendu
- l'arbre final ;
- le nombre de tests avant (par ancien module) et après (`api`, `core`, `iam`), avec le détail des tests ArchUnit ajoutés ;
- la version d'ArchUnit retenue ;
- les fichiers dont le package a changé ;
- les éventuelles violations ArchUnit sur le code existant (sans correction) ;
- tout ce que tu n'as pas pu faire.

**Aucun commit, aucun push.**

---

## Révision — décision envoyée pendant l'exécution (règle 7 : SimulationMain)

```
Décision : option 1, étendue.

1. Vérifie qui utilise SimulationMain, SimulationReport et CollusionSimulator dans src/main.
   - Si AUCUNE classe de production ne les utilise : déplace les trois (git mv) dans
     middleware/api/src/test/java/tn/medimagetrust/fingerprint/, et passe exec-maven-plugin
     en classpathScope=test. La règle 7 reste stricte, et la règle 8 couvre alors tout le code de production
     sans exception : le simulateur et son RandomGeneratorFactory sortent du WAR.
   - Si une classe de production en dépend : déplace seulement SimulationMain, et donne-moi la dépendance exacte.
   Aucune ligne de logique ne change ; seuls l'emplacement et le pom bougent.
2. Ne modifie aucune règle ArchUnit.
3. Mets à jour api/docs/fingerprint.md (commandes de simulation) et la commande exec du README.
4. Pour NoStoreFilter : ajoute un test JAX-RS sans serveur qui vérifie que la classe porte @Provider
   et qu'elle est bien dans medimage-core. La découverte réelle dans WildFly sera vérifiée
   par le test de fumée du prompt 08 (en-tête Cache-Control: no-store).
5. Termine la tâche 5 (ci.yml et cd.yml, CODEOWNERS, README racine, middleware/README.md),
   corrige les liens relatifs de api/docs/*.md, puis fais toutes les vérifications finales.
   Rappel : ni commit ni push.
```

## Révision 2 — lien Javadoc

```
Dans ThresholdCalibrator, remplace {@link CollusionSimulator} par {@code CollusionSimulator} (classe de test).
Ne change que ce commentaire. Relance mvn -f middleware/pom.xml clean verify. Ni commit ni push.
```
