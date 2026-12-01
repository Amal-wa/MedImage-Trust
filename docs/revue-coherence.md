Corrigé sur `feat/core-security` : l'identifiant PASERK s'appelle `paserkId` dans le code (`Footer`, `JwkSet.find`/`paserkIds`, `PublicKeyResolver`, `JwksKeyResolver`, `AccessTokenVerifier`) ; champ JSON `kid` inchangé ; tableau « Deux identifiants de clé » dans `middleware/README.md`
| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` (JDK 25.0.5, Maven 3.9.13) | succès ; core : 0 test, api : 498 tests, iam : 7 tests ; 0 échec, 0 ignoré |
| Tests corpus (`-Dgroups=corpus`, `MEDIMAGE_CORPUS_DIR` = 26 fichiers de `docs/CORPUS.md`) | voir § 1.1 |
| Banc (`exec:java@attack-bench -Dbench.copies=20`, avec le corpus) | voir § 1.1 |
| `middleware/api/db/test/run.sh` (PostgreSQL 18.2, grappe jetable sur `localhost:55433`, détruite ensuite) | succès : 28 contrôles `OK`, « TOUS LES TESTS DU SCHEMA AUDIT_LOG SONT PASSES » |

### 1.1 Corpus et banc

- `mvn -B -f middleware/pom.xml -pl api -am verify -Dgroups=corpus` : succès, 524 tests, 0 échec, 0 ignoré, dont
  49 sur le corpus (`DicomCorpusTest` 26, `MaskStabilityCorpusTest` 20, `RoniCorpusDiagnosticTest` 1,
  `EmissionPipelineTest` 2).
- Banc (`exec:java@attack-bench -Dbench.copies=20`) : code de sortie 0.
  - Fantômes 8 et 12 bits : vrai destinataire accusé dans 20 copies sur 20 pour chaque scénario bloquant, faux
    positifs 0 %. Avertissements non bloquants : bits F relus sous 95 % (JPEG Q75 : 74,65 % en 12 bits, 73,20 % en
    8 bits ; redimensionnement 12 bits : 91,67 %). Fenêtre fixe (informatif) : 0 / 20 en 12 bits, 20 / 20 en 8 bits.
  - Corpus réel : critères 1 à 6 « OK » ; 40 lignes bloquantes (20 lignes JPEG Q75, 20 lignes redimensionnement) à
    5 / 5 ; 0 refus `MASK_UNSTABLE` sur 130 tentatives ; MG non marquable (limite documentée, avertissement).

## 2. Constats

Gravité : **Bloquant** (empêche une fusion sûre), **Élevé** (contrôle de sécurité contournable ou trace d'audit
fausse), **Moyen** (garantie annoncée non vérifiée, écart non documenté), **Faible** (documentation, style, prévention).
« Branche » signale un constat sur `origin/feat/core-security`, qui n'est pas dans `main`.

Aucun constat bloquant.

| N° | Gravité | Fichier(s) et ligne(s) | Constat | Preuve | Correction proposée | Risque de la correction | Statut |
|---|---|---|---|---|---|---|---|
| 1 | Élevé | `middleware/api/db/001_audit_log.sql` 146-161 (trigger `DELETE`) ; `middleware/api/docs/audit-schema.md` 14 | Le garde-fou `DELETE` ne teste qu'un paramètre de session : `SET LOCAL medimage.audit_purge = 'on'` suffit à tout rôle ayant le droit `DELETE` (propriétaire, superutilisateur) pour effacer la tête ou tout le journal hors de `audit_purge_through()`. La doc affirme un refus « même [pour] le propriétaire de la table et le superutilisateur » et « jamais la tête » : c'est faux. | Base jetable, 3 lignes (seq 2 à 4) : `BEGIN; SET LOCAL medimage.audit_purge='on'; DELETE FROM audit_log WHERE seq = (SELECT max(seq) FROM audit_log);` → `DELETE 1`, tête supprimée, 2 lignes restantes ; même chose avec `DELETE FROM audit_log;` → `DELETE 3`, journal vide (les deux en `ROLLBACK`). `run.sh` ne teste pas ce cas. | Garder le paramètre, mais imposer l'invariant dans le trigger lui-même, quel que soit le chemin : trigger `AFTER DELETE ... FOR EACH STATEMENT` avec table de transition (`REFERENCING OLD TABLE`) qui refuse (42501) si la tête a disparu ou si une ligne de `seq` inférieur au plus grand `seq` supprimé subsiste (préfixe seulement). Corriger la doc : le propriétaire et le superutilisateur peuvent encore `DROP TRIGGER` ou `DISABLE TRIGGER`, détecté seulement par l'ancrage (ligne 54). Ajouter à `run.sh` : contournement par `SET LOCAL` (tête, milieu, tout) refusé, purge par la fonction toujours acceptée. | Faible : la purge légitime supprime déjà un préfixe sans la tête. Coût d'une lecture de `min`/`max` par instruction `DELETE`, négligeable. Demande PostgreSQL ≥ 10 (18 utilisé). | Corrigé : `DELETE` exige drapeau **et** `current_user` = propriétaire de `audit_purge_through` (`audit_owner`, `NOLOGIN`, propriétaire de la table et des fonctions) ; 4 tests de contournement (échouaient avant), propriété, limite superutilisateur exécutée puis annulée ; doc honnête sur le superutilisateur |
| 2 | Élevé | Branche : `middleware/api/src/main/java/tn/medimagetrust/api/rest/AuditChainSink.java`, méthode `type()` ; `middleware/core/.../common/audit/AuditEventType.java` (12 valeurs) ; `middleware/api/.../audit/EventType.java` (19 valeurs) et la liste `CHECK` de `001_audit_log.sql` | Deux listes de types d'audit. La correspondance 12 → 19 perd ou fausse l'information : `TOKEN_REVOKED` → `AUTH_SUCCESS` (une révocation est journalisée comme une authentification réussie) ; `DOWNLOAD` → `COPY_ISSUED` (téléchargement et émission confondus) ; `MFA_FAILURE` → `AUTH_FAILURE` ; `AUTH_TOKEN_REJECTED`, `REAUTH_REQUIRED` → `ACCESS_DENIED` ; `SUSPICIOUS_FILE` réussi → `FILE_IMPORTED`. Le type d'origine ne survit que comme préfixe de `resource` (`type.name() + ":" + …`), champ libre que ni le `CHECK` ni un filtre par type ne lisent. | `git show origin/feat/core-security:middleware/api/src/main/java/tn/medimagetrust/api/rest/AuditChainSink.java` : `case LOGIN_SUCCESS, TOKEN_REVOKED -> EventType.AUTH_SUCCESS;`, `case EMISSION, DOWNLOAD -> EventType.COPY_ISSUED;`. `AuditAdaptersTest.everyTypeFits` vérifie seulement que chaque type a une image, pas qu'elle soit fidèle. | Après fusion (constat 3) : une seule liste de référence. Ajouter à `EventType` et au `CHECK` les types sans équivalent (`TOKEN_REVOKED`, `COPY_DOWNLOADED`, `MFA_FAILURE`, `AUTH_TOKEN_REJECTED`, `REAUTH_REQUIRED`, `SUSPICIOUS_FILE`), rendre la correspondance injective, et ajouter un test qui échoue si deux types de core donnent le même `EventType` (sauf liste d'exceptions justifiées). `AuditSchemaSyncTest` garde la liste SQL alignée. | Moyen : modifie le schéma (`CHECK`) et donc une base déjà créée (migration `ALTER TABLE ... DROP/ADD CONSTRAINT`). Impossible sur cette branche sans la fusion. | Reporté sur `feat/core-security` (après sa mise à jour avec `main`) |
| 3 | Moyen | `origin/feat/core-security` (bb733b3) | La sécurité commune (PASETO v4.public, PASERK, JWKS, filtres, ABAC, RFC 9457, `SafeLog`, `common.audit`, `AuditChainSink`, règle ArchUnit 13) n'est pas dans `main`. La branche part de fe7edd7, avant les fusions #23 (watermark) et #24 (schéma d'audit) : 112 fichiers diffèrent de `main`. Une partie du périmètre demandé (constat 2, règle 13, kid PASERK) n'est donc pas corrigeable sur `fix/revue-coherence`. | `git merge-base HEAD origin/feat/core-security` → fe7edd7 ; `git log fe7edd7..HEAD` contient #23 et #24 ; `git diff --stat HEAD origin/feat/core-security` → 112 fichiers, +6216 −1840. | Décision à prendre : rebaser `feat/core-security` sur `main` et la fusionner par sa propre PR avant de traiter 2, 15 et 16 ; ou les traiter directement sur `feat/core-security`. | Conflits probables dans `ArchitectureTest`, `README` et `docs/` ; pas de changement de comportement si le rebasage est fait à l'identique. | Reporté sur `feat/core-security` (mise à jour avec `main`) |
| 4 | Moyen | `.github/workflows/ci.yml` ; `middleware/api/db/test/run.sh` | Les tests SQL du schéma (`run.sh`) ne tournent que sur un poste : aucun job ne démarre PostgreSQL. Les triggers peuvent régresser sans que la CI le voie. | `grep -n "postgres\|psql\|run.sh" .github/workflows/*.yml` : aucune occurrence. | Job `audit-schema` dans `ci.yml` : service `postgres:18` épinglé par condensat, puis `bash middleware/api/db/test/run.sh` (variables `PG*`). Non requis par la protection de `main` dans un premier temps (à ajouter aux checks requis par la suite, réglage GitHub). | Faible : nouveau job, aucun job existant ni nom de check requis modifié. Durée ≈ 1 min. | Corrigé : job `audit-schema` (« schéma du journal d'audit (PostgreSQL 18) »), service `postgres:18`, `run.sh` ; non requis |
| 5 | Moyen | `middleware/api/docs/audit-schema.md` 20 ; `AuditChain.canonical` / `hash` ; trigger `audit_log_check_insert` | « Vérifié : le hash d'une même entrée est identique en Java et en PostgreSQL » : vrai aujourd'hui, mais aucun test automatique ne le garde. Le SQL reconstruit la forme canonique JCS par concaténation : un changement d'un côté (ordre des clés, échappement, `ts`) casserait la chaîne sans alerte. | `AuditSchemaSyncTest` (3 tests) ne compare que les listes et les droits. Vérification manuelle (jshell sur `target/classes`) des lignes seq 3 et 4 : Java `4f0d2e4b…44bd6` et `ba93505d…ef5a`, identiques au SQL. | Dans `run.sh` (donc dans le job du constat 4) : insérer des entrées de référence, dont une avec caractères à échapper, et comparer `entry_hash` à des vecteurs produits par `AuditChain` et figés dans un fichier `db/test/vectors.tsv` ; un test Java relit le même fichier et vérifie `AuditChain.hash`. Les deux côtés sont ainsi liés au même vecteur. | Faible : tests seulement. Un vecteur mal généré ferait échouer le test, pas passer à tort. | Corrigé : `db/test/audit_hash_vectors.tsv` (3 vecteurs chaînés) relu par `AuditHashVectorsTest` et inséré par le test SQL |
| 6 | Moyen | `middleware/api/src/main/java/tn/medimagetrust/watermark/PublicKeyStatusRegistry.java` 26-40 ; `middleware/api/docs/watermark.md` 54-55 ; `middleware/api/docs/crypto.md` | Politique de révocation : une clé révoquée refuse toutes les copies, même antérieures. Le dossier v2.6 (exigence de non-répudiation, tableau des exigences) demande le refus d'un kid « révoqué avec une date antérieure à l'émission ». C'est un durcissement défendable (la date de W est écrite par le signataire, une clé volée peut antidater), mais : (a) `watermark.md` énonce la règle sans la présenter comme écart au dossier v2.6 ni la justifier (la justification n'est que dans un commentaire du code) ; (b) `revokedAt` n'est lu nulle part ; (c) `KEY_REGISTRY_CHANGE` existe dans `EventType` et dans le `CHECK`, mais aucun code ne l'émet : le registre n'a qu'une interface de lecture ; (d) `crypto.md` ne dit rien de la révocation. Cohérence avec crypto : pas de contradiction (crypto ne connaît que la rotation par kid). | Code : `if (status == KeyStatus.REVOKED) return false;` avant tout test de date. Test `kidRevoqueEstRefuseMemeSiLaDateDeWEstAnterieure` (copie du 24/11, révocation du 01/12 → refus). Dossier : « révoqué avec une date antérieure à l'émission ». `grep -rn KEY_REGISTRY_CHANGE src/main/java` → seulement `EventType.java:27`. | Doc seulement : paragraphe « Écart au dossier v2.6 » dans `watermark.md` (règle, justification, conséquence : une révocation invalide aussi les copies légitimes antérieures, à réémettre si besoin) ; Javadoc de `revokedAt` (« informatif : journal et affichage, n'entre pas dans la décision ») ; une ligne dans `crypto.md` renvoyant à `watermark.md` ; noter que `KEY_REGISTRY_CHANGE` sera émis par l'écriture du registre (CU17, à l'intégration). | Nul sur le code. | Corrigé (doc seulement, comportement inchangé) : `watermark.md` (décision, écart v2.6, prompt 14), `middleware/README.md` (écarts v2.7), `crypto.md` |
| 7 | Faible | `watermark/WatermarkPayload.java` 48, 51, 120, 125, 153 ; `watermark/FlowType.java` 21-22 ; `watermark/PublicKeyStatusRegistry.java` 3-6, 25-26 ; `test/.../watermark/WatermarkServiceTest.java` 123, 126 ; 10 fichiers sans saut de ligne final | Mise en forme : accolades fermantes décalées de 12 espaces (`WatermarkPayload`, `FlowType`) ; espace en fin de ligne (`FlowType` 21) ; imports hors ordre (`java.security.PublicKey` après `tn.medimagetrust.crypto.Kid`) et pas de ligne vide avant `isValidAt` ; `assertEquals` et `@Test` mal indentés dans `WatermarkServiceTest`. Sans saut de ligne final : `FlowType`, `VerificationReason`, `VerificationResult`, `VerifiedEmission`, `WatermarkFormatException`, `WatermarkPayload`, `WatermarkService` (main) ; `PipelineSupport`, `WatermarkMessagesTest`, `WatermarkServiceTest` (test). | Script `awk` sur `git ls-files '*.java'` : accolade fermante plus indentée que la ligne précédente → seulement `WatermarkPayload` (5) et `FlowType` (1) ; `tail -c1` ≠ `\n` → les 10 fichiers cités. Les fins de ligne CRLF de la copie de travail viennent de `core.autocrlf=true` (index en LF), pas un constat. | Réindenter ces lignes, ordonner les imports, ajouter le saut de ligne final. Aucune autre modification. | Nul (espaces seulement ; `git diff -w` vide hors sauts de ligne finaux). | Corrigé (espaces, sauts de ligne finaux, ordre des imports) |
| 8 | Faible | `middleware/api/docs/audit-schema.md` 44, 48 | « 27 contrôles » : `run.sh` en affiche 28. La ligne « Concurrence : 8 écrivains × 25 ajouts → 200 lignes » figure dans la section PostgreSQL, alors qu'elle décrit `AuditLogTest` sur `InMemoryAuditStore` : aucune écriture concurrente n'est testée contre PostgreSQL. | Sortie de `run.sh` : 28 lignes `NOTICE: OK`. `AuditLogTest` construit `new InMemoryAuditStore()`. | Corriger le nombre ; déplacer la ligne de concurrence sous « Tests Java » en précisant « magasin en mémoire » ; noter l'absence de test concurrent SQL (le verrou consultatif n'est vérifié que par lecture). | Nul. | Corrigé (35 contrôles après la phase 2 ; concurrence rattachée au test Java) |
| 9 | Faible | `docs/ci-cd.md` 48 | Le tableau dit « critère 6 : avertissement seulement (prompt 10c) » ; le code (`CorpusBench`, `failed = true` pour le critère 6) et la même page, ligne 213, le disent bloquant depuis le prompt 12. | `CorpusBench.java` : `::error::Corpus réel, critère 6 (CT et MR)` puis `failed = true` ; rapport « Critères 1 à 6 bloquants ». | Ligne 48 : « critères 1 à 6 du banc ». | Nul. | Corrigé |
| 10 | Faible | `docs/ci-cd.md` 76-81 et 242-244 | Deux listes de checks requis différentes : la première (relevé de l'API du 29/11/2026) n'a pas `actionlint`, la seconde (procédure) l'exige. | Lecture des deux passages. L'état réel du ruleset `protection-main` n'a pas été relu : **à confirmer** (`gh api repos/:owner/:repo/rulesets`). | Aligner la procédure sur le relevé, ou ajouter `actionlint` au ruleset (réglage GitHub, hors dépôt). | Nul sur le dépôt. | Corrigé : ruleset relu par l'API le 01/12/2026 (9 contextes, dont `corpus réel`, sans `actionlint`) ; les deux listes de `ci-cd.md` alignées |
| 11 | Faible | `middleware/api/docs/crypto.md` 89 ; `middleware/api/docs/embedding.md` 428 | Nombres de tests périmés : crypto « 67 tests » pour 74 ; embedding « 85 tests » pour 110. (`watermark.md` : 52, exact.) | Rapports Surefire de la ligne de base, somme des `tests=` par package : crypto 74, embedding 110, watermark 29 + pipeline 23 = 52. | Mettre à jour les deux nombres. | Nul. | Corrigé (`crypto.md` : 74 ; `embedding.md` : mesure historique annotée, 110 aujourd'hui) |
| 12 | Faible | `middleware/api/src/main/java/tn/medimagetrust/fingerprint/HmacSha256Prf.java` | Classe réservée aux tests (Javadoc : « Utilisée pour les tests et en attendant le module crypto ») livrée dans le WAR. Le module crypto existe (`CryptoPrf`) : la Javadoc est périmée, et le constructeur public permet d'utiliser une clé brute hors `KeyProvider`. | `grep -rn HmacSha256Prf src/main/java` : aucun usage hors de sa déclaration et des Javadoc de `Prf` et `FingerprintService`. | Déplacer la classe dans `src/test/java` (même package) et corriger les deux Javadoc qui la citent. | Faible : compilation des tests seulement ; aucune règle ArchUnit touchée (tests exclus de l'analyse). | Corrigé : classe déplacée dans `src/test/java`, Javadoc de `Prf`, `FingerprintService` et `fingerprint.md` mises à jour |
| 13 | Faible | `middleware/api/src/test/java/tn/medimagetrust/ArchitectureTest.java` (règle 8) | `java.util.Random` n'est interdit que dans `crypto`, `fingerprint`, `watermark`, `stego`. `embedding`, `audit`, `dicom`, `api.rest`, `common` et iam ne sont pas couverts. Aucun usage aujourd'hui. | `grep -rn "java.util.Random\|new Random(\|Math.random\|ThreadLocalRandom" */src/main/java` : aucune occurrence. | Étendre la règle à `tn.medimagetrust..` (production), et la même règle dans `IamArchitectureTest`. Renforcement, pas assouplissement. | Faible : passe aujourd'hui ; un futur usage légitime d'un aléa non cryptographique devra le justifier. | Corrigé : règle 8 sur `tn.medimagetrust..` (api, core) et ajoutée à `IamArchitectureTest` |
| 14 | Faible | `middleware/api/src/test/java/tn/medimagetrust/embedding/VerifierPerformanceTest.java` 72-73 | `corpusFiles` passe vide (`return`) sans `MEDIMAGE_CORPUS_DIR`, alors que les autres tests corpus utilisent `Assumptions.assumeTrue` et apparaissent comme ignorés. | Lecture du code. Test du groupe `perf`, exclu par défaut. | `Assumptions.assumeTrue(...)` comme ailleurs. | Nul. | Corrigé (`Assumptions.assumeTrue`) |
| 15 | Faible | Branche : `core/.../common/audit/AuditEvent.java` ; `api/.../audit/AuditEvent.java` | Listes blanches différentes pour les mêmes champs : acteur core `[A-Za-z0-9._:-]{1,64}` contre api `[A-Za-z0-9._:@-]{1,64}` ; corrélation core `[A-Za-z0-9-]{1,64}` contre api `[A-Za-z0-9._:@-]{1,64}` ; ressource core `{1,40}` préfixée du type (≤ 19 + 1 + 40 = 60 ≤ 64). Core est plus strict, donc aucune valeur acceptée par core n'est refusée par api : pas de rejet, mais deux sources. | `git show origin/feat/core-security:…` des deux classes. | Après fusion : une constante unique dans core, réutilisée par api, ou un test qui vérifie l'inclusion. | Faible. | Reporté sur `feat/core-security` |
| 16 | Faible | Branche : `middleware/README.md` 233 ; `core/.../common/token/Footer.java`, `JwkSet.java` | Deux notions de « kid » : `crypto.Kid` (entier 16 bits : W, S, ancrages) et le kid des jetons d'accès (chaîne `k4.pid.…`, PASERK). Le README affirme « Le kid est un entier sur 16 bits » sans préciser que cela exclut les jetons d'accès. | `git show` des fichiers cités. | Une phrase dans le README : les deux kid, leur portée, et qu'ils ne se convertissent pas l'un dans l'autre. | Nul. | Reporté sur `feat/core-security` |
| 17 | Moyen | `middleware/iam/src/test/java/tn/medimagetrust/iam/IamArchitectureTest.java`, règle `R6_IAM_NE_DEPEND_PAS_DE_API` | Trouvé pendant la fusion de `main` dans `feat/core-security`. La règle énumérait les packages d'api interdits à iam (crypto, embedding, fingerprint, watermark, audit, api) et oubliait `stego` et `dicom` ; un package d'api ajouté plus tard n'aurait pas été couvert non plus. | `IamArchitectureRuleSelfTest`, écrit avant la correction : avec l'ancienne liste, les trois cas (stego, dicom, package futur `reporting`) passent sans violation (3 échecs sur 4 tests). | Interdire par complément : tout `tn.medimagetrust..` hors de `common` et `iam`. | Faible : iam ne dépend aujourd'hui que de core (test positif sur les classes de production). | Corrigé sur `feat/core-security` : règle par complément ; `IamArchitectureRuleSelfTest` (classes factices de stego, dicom et d'un package futur importées par `ClassFileImporter`) : 4 tests verts |

Corrections recommandées tout de suite (sur cette branche, sans fusion préalable) : **1, 4, 5, 6, 7, 8, 9, 11**.
Ensuite, à faible risque : 12, 13, 14. Après décision sur le constat 3 : 2, 15, 16. Le constat 10 demande une lecture
du ruleset GitHub.

## 3. Points demandés (1.2), réponse courte

| Point | Verdict |
|---|---|
| 1. Deux listes de types, perte d'information dans `AuditChainSink` | **Confirmé**, sur la branche non fusionnée (constats 2 et 3). `EventType` est identique sur les deux branches. |
| 2. Contournement du `DELETE` par `SET LOCAL` | **Confirmé** par exécution (constat 1). |
| 3. Tests SQL hors CI | **Confirmé** (constat 4). |
| 4. Égalité des hash Java/PostgreSQL sans test | **Confirmé** : l'égalité est vraie (vérifiée à la main), sans test automatique (constat 5). |
| 5. Politique de révocation | **Confirmé** : durcissement par rapport au dossier, non présenté comme écart ; `revokedAt` inutilisé ; `KEY_REGISTRY_CHANGE` jamais émis (constat 6). Pas de contradiction avec crypto. |
| 6. `TOKEN_S_VERSION` | **Réfuté** : une seule valeur, `StegoService.TOKEN_S_VERSION = CryptoService.TOKEN_FORMAT_VERSION = 0x02` ; `CryptoService` refuse toute autre version à la fermeture et à l'ouverture ; les tests utilisent la constante (les valeurs `0x01` et `0x03` de `StegoServiceTest` sont des cas de refus) ; `stego.md` donne `0x02`. |
| 7. Mise en forme | **Confirmé** et étendu (constat 7). |

## 4. Ce qui est correct

- **Sources uniques.** SHA-256 : `crypto.Sha256` ; `embedding.Digests` a sa propre instance, imposée par la règle 2
  (embedding ne dépend d'aucun package), et c'est la seule source de `roiDigest`, `maskDigest`, `sDigest` (utilisée par
  `EmbeddingSession`, `WatermarkService`, `FingerprintService`). `fCommit` : `CryptoService.computeFCommit` seul,
  `CryptoPrf` y délègue. Dérivation : `KeyDerivation` (étiquettes `MIT-*-v1` du dossier). JCS : `crypto.Jcs`, utilisé
  par `AuditChain`.
- **Contrats.** W : 208 octets, `issuedAt` en secondes UNIX (code, `watermark.md`, dossier §8.3) ; S : 64 octets ; kid
  sur 16 bits vérifié par `Kid.check` partout côté api ; B_eff lu dans le registre et passé explicitement.
- **Échec fermé.** Les `catch` de production relèvent tous d'un refus, d'une relance générique ou d'un compteur
  documenté (`AuditLog.sinkFailures` pour une alerte non livrée, après écriture de l'entrée). Aucun `catch` vide qui
  laisse passer.
- **Aléa.** Aucun `java.util.Random` en production ; `SecureRandom` pour S sans jeton et les nonces.
- **Journaux.** Aucune écriture de journal ni sortie standard dans `main` (règle 7). Sur la branche, la règle 13
  (`SafeLog` seul) existe.
- **Schéma d'audit.** `UPDATE` et `TRUNCATE` refusés, `app_role` sans `UPDATE`/`DELETE`/`TRUNCATE` (vérifié par
  `AuditSchemaSyncTest` et `run.sh`), chaînage recalculé à l'insertion, listes `CHECK` alignées sur `EventType` et
  `Result`.
- **CI.** Les noms de jobs requis par `protection-main` sont inchangés ; `gitleaks` a une seule exception (le PDF du
  dossier) ; les scripts fournis sont gardés par leurs sommes.
- **Tests vides.** Les tests corpus utilisent `Assumptions` (ignorés, pas réussis) sauf le constat 14 ; aucun test
  ignoré dans la ligne de base.
- **Vocabulaire.** Aucun terme scolaire dans le code ni la documentation hors `docs/prompts/`.

## 5. Phase 2 : corrections appliquées

Corrections validées : 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14. Reportés sur `feat/core-security`, après sa mise à jour
avec `main` : 2, 3, 15, 16. Ni commit ni push.

### 5.1 Test qui échouait avant la correction

Constat 1 : les nouveaux cas de `db/test/001_audit_log_test.sql`, lancés sur l'ancien schéma (avant modification de
`001_audit_log.sql`), arrêtent `run.sh` avec le code 3 :
`ERROR: ECHEC DU TEST (accepté à tort) : drapeau posé + DELETE de la tête par le superutilisateur`. Après la
correction, les quatre cas sont refusés (42501) et le journal reste intact.

### 5.2 Vérifications finales

| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès ; core : 0 test, api : 499 (+1 : `AuditHashVectorsTest`), iam : 8 (+1 : règle 8) ; 0 échec, 0 ignoré |
| Test mémoire (`-Dgroups=memory -DargLine=-Xmx300m`) | succès (`MemoryBudgetTest`) |
| Tests corpus (`-Dgroups=corpus`, 26 fichiers) | succès : 49 tests, 0 échec, 0 ignoré |
| Banc (`exec:java@attack-bench -Dbench.copies=20`) | code 0, aucune ligne `::error::` ; fantômes 20 / 20 sur chaque scénario bloquant ; corpus réel : critères 1 à 6 « OK », 0 refus `MASK_UNSTABLE` sur 130 |
| `db/test/run.sh` (PostgreSQL 18.2 local) | succès : 35 contrôles, dont les vecteurs communs et les 4 contournements refusés |
| Job `audit-schema` | **non exécuté** : ni actionlint ni la CI GitHub n'ont tourné (pas de push) ; le client `psql` du runner (pas forcément en version 18) n'est pas vérifié |

### 5.3 Signalé en route, non corrigé

- `middleware/README.md`, « Écarts connus avec la v2.4 », ligne « Vérification de W : clé dérivée de la KEK locale, pas
  le registre des clés publiques » : périmée depuis la fusion #23 (`WatermarkService` vérifie avec la clé publique de
  `PublicKeyStatusRegistry`).
- Le test SQL crée le rôle `audit_test_deleter` (`NOLOGIN`) et le supprime à la fin ; si le test échoue entre les deux,
  le rôle reste dans la grappe (sans effet sur une base jetable, mais à savoir hors CI).

## 6. Suite sur `feat/core-security` : constats 2, 15, 16 et 17

Après la fusion de `main` dans `feat/core-security` (4f3fb28, constat 3). Ni commit ni push.

| N° | Ce qui a changé | Test qui le prouve |
|---|---|---|
| 2 | `EventType` : `LOGOUT`, `COPY_DOWNLOADED` (et dans le `CHECK` SQL). `AuditChainSink` : `TOKEN_REVOKED` → `LOGOUT`, `DOWNLOAD` → `COPY_DOWNLOADED`, `EMISSION` → `COPY_ISSUED` seul. | `AuditAdaptersTest.everyTypeMapsToItsExpectedChainType` (image de chaque type commun, en succès et en échec, type exact gardé dans `resource`) ; `noUnjustifiedGrouping` (seuls `AUTH_FAILURE` et `ACCESS_DENIED` regroupent, tout nouveau regroupement échoue) ; `AuditSchemaSyncTest` (liste SQL = `EventType`) ; vecteurs communs 4 et 5 (`LOGOUT`, `COPY_DOWNLOADED`) acceptés par PostgreSQL avec le même `entry_hash` qu'en Java |
| 15 | Listes blanches alignées sur la plus stricte (core) : acteur et ressource `[A-Za-z0-9._:-]`, corrélation `[A-Za-z0-9-]`, dans core, dans `AuditEvent` (api) et dans les `CHECK`. Aucun producteur de production n'utilisait `@` ni `._:` en corrélation (la chaîne n'est alimentée que par core et par les alertes). Vecteur 2 régénéré (`dr.martin.7f3a`, `req-7-a-b`). | `AuditIdentifiersSyncTest` (égalité des expressions core / api / SQL, préfixe `TYPE:` dans les 64 caractères, mêmes décisions sur des valeurs limites) ; `AuditEventTest.arobaseRefuseeDansActeurEtRessourceEtPonctuationDansCorrelation` ; test SQL « acteur avec @ » refusé |
| 16 | Dans core, l'identifiant PASERK `k4.pid` s'appelle `paserkId` : `Footer(paserkId)`, `JwkSet.find(paserkId)` et `paserkIds()`, `PublicKeyResolver.resolve(paserkId)`, `JwksKeyResolver`, `AccessTokenVerifier`. Champ JSON `kid` du pied et du JWK inchangé ; le `kid` 16 bits de crypto inchangé. Tableau « Deux identifiants de clé » dans `middleware/README.md`. | `AccessTokenVerifierTest` (pied `{"kid":"k4.pid.…"}` octet pour octet), `PaserkVectorsTest`, `JwkSetTest`, `JwksKeyResolverTest` : tous verts, donc aucun format changé |
| 17 | `R6_IAM_NE_DEPEND_PAS_DE_API` : interdiction par complément de tout `tn.medimagetrust..` hors de `common` et `iam`. | `IamArchitectureRuleSelfTest` : écrit avant la correction, 3 échecs sur 4 avec l'ancienne liste (stego, dicom, package futur non détectés) ; 4 verts après |

Note de déploiement : le schéma SQL n'est installé sur aucune base (persistance au prompt 14) ; une base déjà créée
demanderait `ALTER TABLE audit_log DROP CONSTRAINT … ADD CONSTRAINT …` pour les nouveaux types et les listes resserrées.

### 6.1 Vérifications

| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : core 132, api 518, iam 15 tests (665), 0 échec, 0 ignoré |
| Test mémoire (`-Dgroups=memory -DargLine=-Xmx300m`) | succès (`MemoryBudgetTest`) |
| Tests corpus (`-Dgroups=corpus`, 26 fichiers) | succès : 49 tests, 0 échec |
| `db/test/run.sh` (PostgreSQL 18.2 local) | succès : 36 contrôles, 5 vecteurs communs |
