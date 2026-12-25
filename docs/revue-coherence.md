# Revue de cohérence (branche `fix/revue-coherence`)

Revue en lecture seule de `main` (1219326, après les fusions #23 et #24) et, en lecture seule par `git show`, de la
branche non fusionnée `origin/feat/core-security` (bb733b3). Aucun fichier n'a été modifié en phase 1, sauf ce rapport. Phase 2 : corrections 1 et 4 à 14 validées, appliquées
(voir § 5) ; 2, 3, 15 et 16 reportés sur `feat/core-security`.

## 1. Ligne de base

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
| 1 | Élevé | `middleware/api/db/migration/V1__audit_log.sql` 146-161 (trigger `DELETE`) ; `middleware/api/docs/audit-schema.md` 14 | Le garde-fou `DELETE` ne teste qu'un paramètre de session : `SET LOCAL medimage.audit_purge = 'on'` suffit à tout rôle ayant le droit `DELETE` (propriétaire, superutilisateur) pour effacer la tête ou tout le journal hors de `audit_purge_through()`. La doc affirme un refus « même [pour] le propriétaire de la table et le superutilisateur » et « jamais la tête » : c'est faux. | Base jetable, 3 lignes (seq 2 à 4) : `BEGIN; SET LOCAL medimage.audit_purge='on'; DELETE FROM audit_log WHERE seq = (SELECT max(seq) FROM audit_log);` → `DELETE 1`, tête supprimée, 2 lignes restantes ; même chose avec `DELETE FROM audit_log;` → `DELETE 3`, journal vide (les deux en `ROLLBACK`). `run.sh` ne teste pas ce cas. | Garder le paramètre, mais imposer l'invariant dans le trigger lui-même, quel que soit le chemin : trigger `AFTER DELETE ... FOR EACH STATEMENT` avec table de transition (`REFERENCING OLD TABLE`) qui refuse (42501) si la tête a disparu ou si une ligne de `seq` inférieur au plus grand `seq` supprimé subsiste (préfixe seulement). Corriger la doc : le propriétaire et le superutilisateur peuvent encore `DROP TRIGGER` ou `DISABLE TRIGGER`, détecté seulement par l'ancrage (ligne 54). Ajouter à `run.sh` : contournement par `SET LOCAL` (tête, milieu, tout) refusé, purge par la fonction toujours acceptée. | Faible : la purge légitime supprime déjà un préfixe sans la tête. Coût d'une lecture de `min`/`max` par instruction `DELETE`, négligeable. Demande PostgreSQL ≥ 10 (18 utilisé). | Corrigé : `DELETE` exige drapeau **et** `current_user` = propriétaire de `audit_purge_through` (`audit_owner`, `NOLOGIN`, propriétaire de la table et des fonctions) ; 4 tests de contournement (échouaient avant), propriété, limite superutilisateur exécutée puis annulée ; doc honnête sur le superutilisateur |
| 2 | Élevé | Branche : `middleware/api/src/main/java/tn/medimagetrust/api/rest/AuditChainSink.java`, méthode `type()` ; `middleware/core/.../common/audit/AuditEventType.java` (12 valeurs) ; `middleware/api/.../audit/EventType.java` (19 valeurs) et la liste `CHECK` de `V1__audit_log.sql` | Deux listes de types d'audit. La correspondance 12 → 19 perd ou fausse l'information : `TOKEN_REVOKED` → `AUTH_SUCCESS` (une révocation est journalisée comme une authentification réussie) ; `DOWNLOAD` → `COPY_ISSUED` (téléchargement et émission confondus) ; `MFA_FAILURE` → `AUTH_FAILURE` ; `AUTH_TOKEN_REJECTED`, `REAUTH_REQUIRED` → `ACCESS_DENIED` ; `SUSPICIOUS_FILE` réussi → `FILE_IMPORTED`. Le type d'origine ne survit que comme préfixe de `resource` (`type.name() + ":" + …`), champ libre que ni le `CHECK` ni un filtre par type ne lisent. | `git show origin/feat/core-security:middleware/api/src/main/java/tn/medimagetrust/api/rest/AuditChainSink.java` : `case LOGIN_SUCCESS, TOKEN_REVOKED -> EventType.AUTH_SUCCESS;`, `case EMISSION, DOWNLOAD -> EventType.COPY_ISSUED;`. `AuditAdaptersTest.everyTypeFits` vérifie seulement que chaque type a une image, pas qu'elle soit fidèle. | Après fusion (constat 3) : une seule liste de référence. Ajouter à `EventType` et au `CHECK` les types sans équivalent (`TOKEN_REVOKED`, `COPY_DOWNLOADED`, `MFA_FAILURE`, `AUTH_TOKEN_REJECTED`, `REAUTH_REQUIRED`, `SUSPICIOUS_FILE`), rendre la correspondance injective, et ajouter un test qui échoue si deux types de core donnent le même `EventType` (sauf liste d'exceptions justifiées). `AuditSchemaSyncTest` garde la liste SQL alignée. | Moyen : modifie le schéma (`CHECK`) et donc une base déjà créée (migration `ALTER TABLE ... DROP/ADD CONSTRAINT`). Impossible sur cette branche sans la fusion. | Reporté sur `feat/core-security` (après sa mise à jour avec `main`) |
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
| 18 | Faible | `middleware/core/src/main/java/tn/medimagetrust/common/log/SafeLog.java` l. 87 (alerte CodeQL `java/log-injection`, PR #26) | **Faux positif pour l'injection de ligne** : toute valeur, le message et la cause passent par `escapeChar` avant `LOGGER.log` ; CR, LF, U+0085, U+2028, U+2029, tous les contrôles C0, DEL et C1 (donc l'ESC des séquences ANSI et le CSI U+009B) étaient déjà échappés, et chaque valeur tronquée à 256 caractères ; l'identifiant de corrélation est validé (`[A-Za-z0-9-]{8,64}`). CodeQL ne reconnaît pas ce nettoyeur maison. Deux cas manquaient, hors saut de ligne : les contrôles bidirectionnels (U+061C, U+200E, U+200F, U+202A à U+202E, U+2066 à U+2069 : réordonnent l'affichage d'une ligne, CVE-2021-42574) et une borne sur la ligne entière (une chaîne de causes pouvait produire une ligne sans limite). | Ancienne version de `SafeLog` remise le temps d'un essai : les 14 cas de saut de ligne et de contrôle de `SafeLogTest.eachDangerousCharacterIsEscaped` passent, les 12 cas bidirectionnels et `wholeLineIsBounded`, `lineCutKeepsSurrogatePairs` échouent. | `mustEscape` : contrôles ISO, U+2028, U+2029 et contrôles bidirectionnels ; `MAX_LINE_LENGTH` = 16 Kio sur la ligne entière, sans couper une paire de substitution. | Faible : une ligne de plus de 16 Kio (pile très profonde) est coupée, « … » final. | Corrigé. Justification pour fermer l'alerte comme faux positif : SafeLog échappe CR, LF, U+0085, U+2028, U+2029, tout caractère de contrôle (dont ESC, séquences ANSI) et les contrôles bidirectionnels de chaque valeur, du message et de la cause, et borne valeurs et ligne ; prouvé par `SafeLogTest.eachDangerousCharacterIsEscaped` (26 caractères), `ansiSequencesAreInert`, `wholeLineIsBounded`, `crlfInjection` |
| 19 | Moyen | `middleware/core/src/main/java/tn/medimagetrust/common/security/AuthenticationFilter.java` l. 101 (alerte CodeQL `java/user-controlled-bypass`, PR #26) | Condition signalée : `if (headers == null \|\| headers.isEmpty()) return;`, où `headers` est l'en-tête `Authorization` envoyé par le client ; méthode sautée : `authenticate(request, headers)`. **Pas de contournement exploitable** : le filtre ne décide sur aucun chemin ni URI (pas de chemin public, `@PermitAll` est décidé sur la méthode résolue), un en-tête présent sous n'importe quelle casse est vérifié, et une requête sans jeton n'a ni principal ni rôle, donc `@RolesAllowed` répond 401. Deux faiblesses latentes : (a) la branche anonyme laissait intact le `SecurityContext` du conteneur, qui deviendrait une identité acceptée sans jeton si un mécanisme d'authentification du conteneur était un jour configuré ; (b) le cookie d'empreinte était lu dans la `Map` de `getCookies()`, qui ne garde qu'une valeur quand le client en envoie deux. | `AuthenticationBypassTest` (49 cas) sur l'ancien filtre : `containerIdentityIsNeverTrusted` (contexte du conteneur avec principal et rôles, sans jeton : accès accordé) et `badFingerprintCookiesGive401[CONTENEUR_GARDE_LE_BON]` (deux cookies, le conteneur garde le bon : accepté) échouent ; tous passent sur le nouveau. `web.xml` d'api et d'iam : aucun `login-config`, donc (a) n'est pas exploitable aujourd'hui. | Décision explicite (`Decision` scellée : `Anonymous`, `Authenticated`, `Rejected`), refus par défaut, seule `Authenticated` installe un principal ; contexte anonyme imposé (`TokenSecurityContext.anonymous`) ; cookie d'empreinte lu dans les en-têtes `Cookie` bruts et exigé une seule fois ; refus (`abortWith`) avant l'audit, pour qu'une panne d'audit ne laisse rien passer. | Faible : un client qui envoie deux fois son cookie d'empreinte est refusé (aucun navigateur ne le fait pour un cookie `__Secure-` à chemin `/`). | Corrigé : `AuthenticationBypassTest` (16 chemins truqués × sans jeton, jeton invalide, jeton sans cookie ; 12 cookies absents, vides, modifiés, en double, mal formés ; 10 en-têtes `Authorization` dupliqués, vides, mal formés ou en autre casse ; 9 en-têtes choisis par le client ; identité du conteneur ; contrôle positif) : 401 partout, URI jamais lue |
| 20 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/LoginService.java` l. 122-123 (alerte CodeQL n° 8, `java/user-controlled-bypass`, PR #27) | Condition l. 122 : `login != null && LOGIN.matcher(login).matches()` ; valeur client : `username` du formulaire de `POST /oauth/authorize` (`OAuthResource` l. 63) ; méthode sautée : `store.findAccountByLogin(login)`. **Faux positif** : sans recherche, le compte est vide et la connexion suit le chemin « compte inconnu » (Argon2id sur une entrée factice, refus générique). | Lecture du code ; avant correction, les 7 variantes du test étaient déjà refusées (identifiant mal formé = compte inconnu). | Recherche **toujours** faite : un identifiant absent ou mal formé cherche `""`, que le `CHECK` SQL de `account.login` interdit. Décision unique `LoginService.decide`, initialisée au refus : seul le chemin requête recevable, compte non en attente, mot de passe juste et second facteur juste passe à l'accord ; un seul `hasher.verify` (PHC du compte, ou nul → entrée factice). | Faible : une requête SQL de plus pour un identifiant mal formé (même temps que pour un compte inconnu). | Corrigé : `BypassAttemptsTest`.`alert8LoginVariants` (identifiant absent, vide, en majuscules, espaces, caractère nul, compte inconnu : un Argon2id chacun, aucun code ; deux doublons refusés sans Argon2id ; la même saisie, valide, aboutit ensuite : TOTP non consommé) |
| 21 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 142, colonnes 38-112 (alerte n° 9) | Méthode sautée : `login.login(…)` ; conditions l. 134 (`settings.redirectUris().contains(r.redirectUri())`), 138 (`"code".equals(response_type)`, `S256.equals(code_challenge_method)`), 139 (`Pkce.isChallenge`, `STATE.matcher(state)`) ; valeur client : formulaire de `POST /oauth/authorize` (`OAuthResource` l. 63). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. Faiblesse réelle mais mineure : une requête OAuth invalide ne vérifiait pas la connexion, donc ne comptait aucun échec. | Lecture du code. | Décision unique à refus par défaut (`CodeDecision`, comme `AuthenticationFilter`) : tous les contrôles sont calculés, la connexion est **toujours** vérifiée (Argon2id une fois) avec un indicateur « requête recevable » ; requête non recevable : refus `invalid_request`, aucun second facteur consommé, aucun compteur du compte modifié, échec pour l'IP, audit `invalid_request`. Le code n'est émis que par `issueCode`, après `CodeDecision.Grant`, avec la `redirect_uri` **de la configuration** (jamais la valeur reçue). | Faible : une requête invalide coûte maintenant un Argon2id (le ralentissement par IP s'applique avant). | Corrigé : `BypassAttemptsTest`.`alert9ClientAndRedirectVariants` (11 variantes de `client_id` et `redirect_uri`, dont absente, vide, autre casse, `/` final, requête ajoutée, hôte étranger : `invalid_request`, sans `Location`, un Argon2id, échec journalisé ; 2 doublons ; TOTP non consommé). Test de mutation : connexion forcée recevable et refus final retiré → 2 échecs |
| 22 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 142, colonnes 50-59 (alerte n° 10) | Méthode sautée : `r.login()` (accesseur, nom contenant « login ») ; conditions l. 134 (`settings.redirectUris().contains(r.redirectUri())`), 138 (`"code".equals(response_type)`, `S256.equals(code_challenge_method)`), 139 (`Pkce.isChallenge`, `STATE.matcher(state)`) ; valeur client : formulaire de `POST /oauth/authorize` (`OAuthResource` l. 63). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. | Lecture du code. | Même correction que le n° 21 : `r.login()` est lu sans condition. | Voir n° 21. | Corrigé : `BypassAttemptsTest`.`alert10PkceAndStateVariants` (15 variantes de `response_type`, méthode, challenge et `state`, dont `plain`, `s256`, `CODE`, `token`, challenge tronqué ou allongé ; 4 doublons ; TOTP non consommé) |
| 23 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 150-152 (alerte n° 11) | Méthode sautée : `store.insertAuthCode(…)` (émission du code) ; conditions l. 134 (`settings.redirectUris().contains(r.redirectUri())`), 138 (`"code".equals(response_type)`, `S256.equals(code_challenge_method)`), 139 (`Pkce.isChallenge`, `STATE.matcher(state)`) ; valeur client : formulaire de `POST /oauth/authorize` (`OAuthResource` l. 63). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. | Lecture du code. | Décision unique à refus par défaut (`CodeDecision`, comme `AuthenticationFilter`) : tous les contrôles sont calculés, la connexion est **toujours** vérifiée (Argon2id une fois) avec un indicateur « requête recevable » ; requête non recevable : refus `invalid_request`, aucun second facteur consommé, aucun compteur du compte modifié, échec pour l'IP, audit `invalid_request`. Le code n'est émis que par `issueCode`, après `CodeDecision.Grant`, avec la `redirect_uri` **de la configuration** (jamais la valeur reçue). | Voir n° 21. | Corrigé : `BypassAttemptsTest`.`alert11PasswordVariants` (mot de passe absent, vide, faux, autre casse, 130 caractères, en double, avec le bon TOTP : aucun code stocké, aucune connexion réussie journalisée) |
| 24 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 151 (alerte n° 12) | Méthode sautée : `s.authTime()` (lu pour le code émis) ; conditions l. 134 (`settings.redirectUris().contains(r.redirectUri())`), 138 (`"code".equals(response_type)`, `S256.equals(code_challenge_method)`), 139 (`Pkce.isChallenge`, `STATE.matcher(state)`) ; valeur client : formulaire de `POST /oauth/authorize` (`OAuthResource` l. 63). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. | Lecture du code. | Même correction que le n° 23 : `authTime()` n'est lu que dans `issueCode`. | Voir n° 21. | Corrigé : `BypassAttemptsTest`.`alert12SecondFactorVariants` (TOTP absent, vide, faux, avec espace, en double ; code de secours vide ou faux ; compte inconnu ; compte en attente avec bon mot de passe et bon TOTP : aucun code) |
| 25 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 172 (alerte n° 13) | Méthode sautée : `store.consumeAuthCode(…)` ; conditions l. 166 (`code == null`, `OPAQUE.matcher(code)`, `Pkce.isVerifier(code_verifier)`) et 167 (`redirectUri == null`) ; valeur client : formulaire de `POST /oauth/token` (`OAuthResource` l. 97). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. Faiblesse mineure : un code bien formé présenté avec un `client_id` faux n'était pas consommé. | Lecture du code. | Décision unique à refus par défaut (`TokenDecision`) : un code bien formé est **toujours** consommé (un essai faux le rend inutilisable), client, expiration, `redirect_uri` et PKCE sont tous évalués ; les jetons ne sont émis que par `issueTokens`, après `FromCode`. | Faible : un client légitime qui envoie un mauvais paramètre doit relancer la connexion (code perdu). | Corrigé : `BypassAttemptsTest`.`alert13CodeVariants` (code absent, vide, autre casse, allongé, en double ; `grant_type` absent, vide, en majuscules, `password`, en double : aucun jeton, aucun cookie, aucun jeton de rafraîchissement stocké ; le vrai code reste utilisable) |
| 26 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 191 (alerte n° 14) | Méthode sautée : `c.authTime()` (jetons émis après échange) ; conditions l. 166 (`code == null`, `OPAQUE.matcher(code)`, `Pkce.isVerifier(code_verifier)`) et 167 (`redirectUri == null`) ; valeur client : formulaire de `POST /oauth/token` (`OAuthResource` l. 97). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. | Lecture du code. | Même correction que le n° 25 : `authTime()` n'est lu que dans `issueTokens`. | Voir n° 25. | Corrigé : `BypassAttemptsTest`.`alert14VerifierVariants` (`code_verifier` absent, vide, faux, autre casse, tronqué : aucun jeton, puis le bon verifier échoue aussi : code consommé ; verifier en double) |
| 27 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 192 (alerte n° 15) | Méthode sautée : `c.authTime().plus(refreshMax)` (fin de famille) ; conditions l. 166 (`code == null`, `OPAQUE.matcher(code)`, `Pkce.isVerifier(code_verifier)`) et 167 (`redirectUri == null`) ; valeur client : formulaire de `POST /oauth/token` (`OAuthResource` l. 97). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. | Lecture du code. | Même correction que le n° 25. | Voir n° 25. | Corrigé : `BypassAttemptsTest`.`alert15RedirectClientAndExpiry` (`redirect_uri` absente, vide, `/` final ; `client_id` absent, vide, autre casse, en double ; code expiré : aucun jeton) |
| 28 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java` l. 223 (alerte n° 16) | Méthode sautée : `t.authTime()` (rafraîchissement) ; condition l. 202 (`refreshToken == null`, `OPAQUE.matcher(refreshToken)`) ; valeur client : cookie `__Host-mit-refresh` (en-têtes, `OAuthResource` l. 97). **Faux positif** : la méthode sautée n'accorde rien ; la sauter mène à un refus, jamais à un code ni à un jeton. | Lecture du code. | Décision unique (`TokenDecision.FromRefresh`) : un jeton bien formé est **toujours** utilisé ; présenté hors délai ou avec un autre client (`client_id` absent compris), sa famille est révoquée (comme un jeton expiré). | Faible : un `client_id` faux révoque la famille ; la PWA envoie toujours le bon. | Corrigé : `BypassAttemptsTest`.`alert16RefreshVariants` (cookie absent, vide, modifié, autre casse, en double, jeton dans le corps : aucun jeton ; `client_id` absent ou autre : aucun jeton et famille révoquée, le bon client est refusé ensuite) |
| 29 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/rest/OAuthResource.java` l. 81 (alerte n° 5, `java/unvalidated-url-redirection`, moyenne) | La redirection 303 était construite à partir de la `redirect_uri` reçue. **Faux positif** : elle n'était utilisée qu'après égalité exacte avec une valeur enregistrée (`settings.redirectUris().contains`). | `EndToEndTest.redirectExact` (redirect_uri différente d'un caractère : 400, sans `Location`). | La redirection part de la valeur **de la configuration** (`OAuthService.registeredRedirect`), jamais de la valeur reçue ; `state` est encodé (`URLEncoder`) après le `?`. | Nul. | Corrigé : `EndToEndTest.redirectExact`, `BypassAttemptsTest`.`alert9ClientAndRedirectVariants` (hôte étranger, `/` final, requête ajoutée : aucune `Location`) |
| 30 | Faible | `middleware/iam/src/test/java/tn/medimagetrust/iam/it/PostgresSupport.java` l. 67-68 (alerte n° 6, `java/concatenated-sql-query`, code de test) | `CREATE ROLE … PASSWORD '…' IN ROLE …` construit par concaténation. **Faux positif** : nom et mot de passe sont tirés par `SecureRandom` (hexadécimal, base64url), aucune valeur externe ; code de test seulement. | Lecture du code. | Plus de concaténation : nom et mot de passe en paramètres d'une requête préparée (`set_config`), puis `format('CREATE ROLE %I LOGIN PASSWORD %L', …)` et `format('GRANT %I TO %I', …)` exécutés par le serveur ; le paramètre du mot de passe est vidé ensuite. | Nul (tests seulement). | Corrigé : `JdbcPostgresTest` (8 tests sur PostgreSQL 18, rôles créés par la nouvelle méthode, 0 sauté) |
| 31 | Faible | `middleware/iam/src/main/java/tn/medimagetrust/iam/password/PasswordPolicy.java` l. 137 (alerte n° 7, `java/potentially-weak-cryptographic-algorithm`) | « SHA3-224 may not be secure ». **Faux positif** : SHA3-224 (FIPS 202) n'est pas un algorithme faible ; il ne sert qu'à comparer une saisie à une liste **publique** de mots de passe courants (le dépôt ne contient aucun mot de passe en clair). Aucun secret n'en dépend ; le stockage des mots de passe est en Argon2id. CodeQL ne connaît pas SHA3-224 dans sa liste d'algorithmes sûrs. | `PasswordPolicyTest` (8 vecteurs NIST CAVP SHA3-224). | Aucune modification du code : changer d'algorithme imposerait de régénérer la liste depuis sa source, hors dépôt, sans gain de sécurité. Alerte à fermer sur GitHub comme faux positif (action manuelle). | Nul. | Faux positif, non modifié ; fermeture de l'alerte à faire sur GitHub |
| 32 | Élevé | `scripts/iam/create-account.sh` l. 21 (job ShellCheck, PR #27, check requis) | L'apostrophe de « d'iam » dans `${IAM_KEYSTORE:?…}` ouvre une chaîne jamais fermée : `bash -n` échoue, le script de création du premier compte ne s'exécute pas (SC1078, SC1073, SC1072). | `bash -n scripts/iam/create-account.sh` → erreur « unexpected EOF » (guillemet simple non fermé) ; job ShellCheck rouge. | Message reformulé sans apostrophe (« magasin PKCS#12 du module iam ») ; aucune autre expansion `${…:?…}` avec apostrophe dans les scripts. | Nul. | Corrigé : `bash -n` réussit ; ShellCheck 0.11.0 (image `koalaman/shellcheck:stable`, options du job : `-x -P SCRIPTDIR`) sur les 11 `.sh` du dépôt : 0 alerte |
| 33 | Moyen | `middleware/iam/src/main/java/tn/medimagetrust/iam/store/jdbc/JdbcIamStore.java`, `iam/audit/JdbcAuditSink.java`, `core/src/main/java/tn/medimagetrust/common/security/JdbcTokenRevocationList.java`, `iam/cli/CreateAccount.java` (exigence 3 de la revue technique, « Jakarta Data ») | Tout l'accès aux données était du JDBC écrit à la main : requêtes préparées, mais connexions ouvertes par le code (`DataSource.getConnection`, `DriverManager` dans l'outil CLI), correspondance des colonnes faite à la main. L'exigence demande des dépôts Jakarta Data 1.0 sur des entités Jakarta Persistence, avec le fournisseur de WildFly 42. | `git grep java.sql` sur `src/main` : 5 classes. | Dépôts `@Repository` générés par `hibernate-processor` 7.4.13.Final (version d'Hibernate ORM de WildFly 42.0.0.Final) : `IamRepository`, `AuditRepository`, `RevokedTokenRepository` (core) ; entités `AccountEntity`, `AuthCodeEntity`, `RefreshTokenEntity`, `RecoveryCodeEntity`, `AuditLogEntry`, `RevokedToken`. JDQL paramétrée ; anti-rejeu par `update … where` conditionnel. Verrou consultatif de l'audit (SQL natif, clé liée) et `insert … on conflict do nothing` (HQL) par la session du dépôt. Outil CLI sur le même dépôt (`IamPersistence`, transactions locales, Hibernate copié dans `iam/target/cli-lib`). | Moyen : transactions JTA, injection des unités et découverte des dépôts **non vérifiées sur un WildFly réel** (testées hors serveur seulement). | Corrigé : `PostgresRepositoriesTest` (8 tests, mêmes vérifications que l'ancien `JdbcPostgresTest`, rôles réels, 8 transactions simultanées), `RepositoryTokenRevocationListTest` (3) |
| 34 | Moyen | `middleware/iam/src/main/resources/META-INF/persistence.xml`, `middleware/api/src/main/resources/META-INF/persistence.xml` (nouveaux) | Le schéma doit rester géré par les fichiers SQL versionnés, les entités doivent lui correspondre, et une base absente au démarrage ne doit pas faire échouer le déploiement. | Exigence ; essai : avec `jakarta.persistence.schema-generation.database.action=none`, `hibernate.hbm2ddl.auto=validate` seul ne valide **rien** (le réglage Jakarta l'emporte) : la première version du test passait à tort, son test du test l'a montré. | Une unité par source JNDI inchangée, `transaction-type="JTA"`, `exclude-unlisted-classes`, `hbm2ddl.auto=none` et `schema-generation.database.action=none`, dialecte PostgreSQL 18 déclaré, `hibernate.boot.allow_jdbc_metadata_access=false`. Validation dans le test par les deux réglages. | Faible. Une source **non déclarée** dans WildFly fait maintenant échouer le déploiement (dépendance de l'unité) ; elle était cherchée à la demande avant. Les deux sources sont créées par `iam-datasources.cli`. | Corrigé : `SchemaValidationTest` (3 : unité `iam` avec `iam_app`, unité `revocation` avec `revocation_reader`, entité fautive rejetée), `PersistenceXmlTest` (4), `NoDatabaseAtStartupTest` (2) |
| 35 | Faible | `persistence.xml` d'iam ; `RepositoryTokenRevocationList` ; `IamComponents` | Les rôles SQL doivent rester distincts : api lit `revoked_token`, iam écrit. Avec une seule unité dans iam, ses filtres liraient la liste avec le rôle d'écriture. | Lecture du code (avant : bean de core sur `MedImageDS` dans les deux WAR). | Deux unités dans iam : `iam` (`MedImageIamDS`, écriture) et `revocation` (`MedImageDS`, lecture seule, la même que dans api). Chaque dépôt nomme son unité (`@Repository(dataStore = …)`), sinon WildFly ne saurait pas laquelle injecter. | Faible. | Corrigé : `PersistenceXmlTest` (unités identiques dans api et iam), `PostgresRepositoriesTest.revocationList` et `logoutSeenByApiReadOnly` (api ne peut pas écrire) |
| 36 | Moyen | Code généré par `hibernate-processor` (`IamRepository_`, etc.) | L'implémentation générée est un bean `@Dependent` qui ouvre **une** `StatelessSession` à sa création et la garde. Injectée dans un bean `@ApplicationScoped` (comme `IamComponents`), cette session serait partagée par tous les fils de requête, or elle n'est pas sûre entre fils. | Lecture du code généré (`target/generated-sources/annotations`). | Pas d'injection des dépôts : `common.data.DataSessions` construit le dépôt généré sur une session neuve par opération (`new IamRepository_(session)`), dans sa propre transaction, puis la ferme. | Faible : une session par opération, comme l'ancien code ouvrait une connexion par opération. | Évité par conception : `PostgresRepositoriesTest` (8 fils simultanés sur le même magasin, un seul pas TOTP et un seul code acceptés) |
| 37 | Faible | `middleware/iam/src/test/java/tn/medimagetrust/iam/it/PostgresSupport.java` | Piège de test : une URL `MEDIMAGE_TEST_PG_URL` qui porte `user=postgres` passe avant le compte demandé par Hibernate. Les tests de droits tournaient alors en superutilisateur, et les écritures interdites réussissaient. | Premier essai : 4 tests de droits en échec (écriture acceptée). | `jdbcUrl()` rend l'URL de la base de test sans paramètre. | Nul (tests seulement). | Corrigé : les 4 tests de droits échouent en superutilisateur et passent avec les rôles réels |
| 38 | Faible | `middleware/api/src/test/java/tn/medimagetrust/ArchitectureTest.java`, `middleware/iam/src/test/java/tn/medimagetrust/iam/IamArchitectureTest.java` | Rien n'empêchait un retour au JDBC écrit à la main. | Exigence (règle ArchUnit 14). | Règle 14 dans api et iam : aucune classe de production ne dépend de `DriverManager`, `Connection`, `Statement` (et sous-types) ni `DataSource`. Plus stricte que demandé : aucune exception, pas même dans les dépôts, qui n'en ont pas besoin. | Faible. | Corrigé : `ArchitectureRuleSelfTest` (3 : `DriverManager` et `prepareStatement` détectés, `DataSource` et `Statement` détectés, liste de révocation acceptée), `IamArchitectureRuleSelfTest` (2 : JDBC direct détecté, code de production d'iam et outil CLI acceptés) |
| 39 | Élevé | `iam` : tables `auth_code` et `refresh_token`, `throttle/MemoryThrottle`, `TokenIssuer.lastKey` (exigence 1 de la revue technique, « iam sans état ») | iam gardait un état propre à une instance : compteurs de ralentissement par adresse et par identifiant inconnu en mémoire (deux instances derrière un répartiteur : deux fois plus d'essais, compteurs perdus au redémarrage) ; codes et jetons de rafraîchissement en base, journal de rotation fondé sur la dernière clé vue par l'instance (faux à plusieurs instances). | Lecture du code ; aucun test à deux instances n'existait. | Code d'autorisation et jeton de rafraîchissement en PASETO `v4.local` (`core.token.PasetoV4Local`, XChaCha20 et BLAKE2b de Bouncy Castle ; `iam.oauth.PasetoGrantTokens`) : code de 60 s (`tid`, `sub`, `client_id`, `redirect_uri`, `code_challenge`, `jti`, `fam`), assertion implicite `PAE("medimage-iam/code", client_id, redirect_uri)` ; rafraîchissement (`tid`, `sub`, `client_id`, `fam`, `jti`, `iat`, `exp` = min(iat + 15 min, connexion + 8 h)), assertion implicite liée au client enregistré. Clé symétrique de 256 bits `mit-local-<activation>` dans le magasin Elytron, tournée avec la clé de signature. Tables `auth_code` et `refresh_token` supprimées (`V4__iam_stateless.sql`) avec tout leur code. `tid` = `default` (multi-tenant en phase 3) ; tout autre `tid` est refusé. | Moyen : un magasin de clés antérieur (sans `mit-local-*`) rend iam indisponible (503, échec fermé) jusqu'à une rotation ; sessions ouvertes avant la migration perdues (reconnexion). | Corrigé : `InterchangeabilityTest` (6 : deux assemblages distincts sur les mêmes données ; code émis par A échangé sur B ; rafraîchissement émis par B utilisé sur A ; rejeux croisés ; compteurs partagés ; durées 15 min et 8 h, instances alternées), `PostgresInterchangeabilityTest` (4, PostgreSQL 18 : deux unités de persistance, deux lecteurs du même PKCS#12), `PasetoGrantTokensTest` (7) |
| 40 | Moyen | `core.security.UsedTokenList`, `RepositoryTokenRevocationList`, `AccessTokenVerifier`, `OAuthService` | Sans table de codes ni de jetons, l'usage unique et la détection du rejeu doivent passer par la seule donnée partagée : `revoked_token`. | Exigence. | À chaque échange, le `jti` présenté est inscrit (`insert … on conflict do nothing`, jusqu'à son expiration) ; un `jti` déjà inscrit est un rejeu : la famille `fam` est inscrite jusqu'à la fin possible de la famille (connexion + 8 h + durée de vie d'un jeton d'accès + tolérance d'horloge). Les jetons d'accès portent `fam` ; `AccessTokenVerifier` (api comme iam) refuse un jeton dont la famille est inscrite, liste illisible = refus. Un jeton authentique est toujours inscrit, même refusé ensuite (client, délai). | Faible : un code présenté avec un autre client ou une autre `redirect_uri` ne se déchiffre pas, donc n'est pas « brûlé » (il expire en 60 s ; PKCE reste exigé). | Corrigé : `PostgresRepositoriesTest.usedTokens` (8 inscriptions simultanées, une seule gagne ; api lit, ne peut pas inscrire), `AccessTokenFamilyTest` (3), `RepositoryTokenRevocationListTest`, `EndToEndTest.codeReplay` et `refreshReplayRevokesFamily` (inchangés) |
| 41 | Moyen | `iam` : `web.xml`, `web/NoHttpSessionFilter` | Aucune session HTTP ne doit exister (ni `getSession`, ni cookie `JSESSIONID`). | Exigence ; aucun appel trouvé, mais rien ne l'empêchait. | Filtre `NoHttpSessionFilter` sur `/*` (REQUEST, FORWARD, INCLUDE, ERROR, ASYNC) : `getSession()` et `getSession(true)` lèvent, `getSession(false)` rend null, tout cookie `JSESSIONID` est refusé. `session-config` réduit (1 min, `HttpOnly`, `Secure`, suivi par cookie seulement) : le XML ne permet pas de désactiver les sessions, le filtre est la garantie. Règle ArchUnit 15 : aucune classe de production ne dépend de `HttpSession`, `getSession` ni `changeSessionId`. | Faible. | Corrigé : `NoHttpSessionTest` (2 : chaque point d'accès appelé avec une requête qui lève sur `getSession`, aucun cookie de session, liste des points d'accès complète par réflexion ; filtre), `WebXmlTest.noHttpSession`, `IamArchitectureRuleSelfTest` (`httpSessionIsDetected`, `productionHasNoHttpSession`) |
| 42 | Élevé | `iam.throttle`, `store.data.RepositoryThrottleStore`, `RepositoryIamStore.recordFailure` | Le ralentissement des connexions par adresse et par identifiant inconnu était en mémoire (`MemoryThrottle`) ; l'échec d'un compte connu était lu puis écrit sans verrou. | Lecture du code. | Table `login_throttle` (clé HMAC-SHA256 de « portée:valeur », constat 49, fenêtre, niveau d'attente), ligne créée par `insert … on conflict do nothing`, puis verrou de ligne (`PESSIMISTIC_WRITE`), calcul par `ThrottlePolicy` et écriture dans la même transaction ; même schéma pour le compte (`recordFailure` sous verrou de la ligne `account`). Deux instances voient les mêmes compteurs. | Faible : pseudonymisation par clé HMAC (constat 49), pas une anonymisation ; lignes purgées 1 h après la dernière activité. | Corrigé : `PostgresRepositoriesTest.throttleCounters` (8 échecs simultanés sur deux magasins, compte et adresse : comptés 8), `ThrottleTest.sharedThrottleStore`, `InterchangeabilityTest.sharedThrottle`, `PostgresInterchangeabilityTest.sharedThrottle` |
| 43 | Faible | `iam.oauth.TokenIssuer` (`lastKey`), `scripts/wildfly/iam-rotate-key.sh`, `iam.cli.RecordKeyRotation` | `KEY_ROTATION` était émis quand une instance voyait une clé différente de la dernière qu'elle avait vue : à plusieurs instances, l'événement est répété ou manqué. | Lecture du code. | Journal en mémoire supprimé. Le script de rotation travaille sur une copie du magasin : il y ajoute les deux clés, `RecordKeyRotation` vérifie la copie puis inscrit `KEY_ROTATION` (acteur `system`, ressource `mit-sign-<activation>`) dans l'audit d'iam, et seulement alors la copie remplace le magasin. Tout échec (base injoignable, magasin invalide) laisse le magasin inchangé. | Faible : `--init` (premier magasin) n'est pas audité ; le script doit joindre la base d'iam. | Corrigé : `RecordKeyRotationTest` (4) ; script exécuté sur PostgreSQL 18 (rotation réussie : ligne d'audit écrite ; base injoignable : code 1, magasin inchangé, aucune copie restante ; magasin sans clé symétrique : clé ajoutée active tout de suite) |
| 44 | Faible | `iam.password.PasswordHasher.computations()` | Compteur d'appels à Argon2id, en mémoire. | Lecture du code : lu seulement par les tests (« un Argon2id par tentative »). | Gardé, documenté comme lu par les tests seulement, sans effet sur aucune décision. | Nul. | Sans objet : `BypassAttemptsTest`, `EndToEndTest` et `PasswordHasherTest` (inchangés) le lisent |
| 45 | Faible | `iam_purge_expired` (`V4__iam_stateless.sql`), `iam.ExpiredEntriesPurge`, `IamRepository.purgeExpired` | Les entrées expirées de `revoked_token` et les compteurs inactifs doivent être purgés automatiquement. Le premier essai de la purge Java échouait : type de résultat natif `Number` refusé par Hibernate. | `PostgresRepositoriesTest.purge` en échec avant correction (`IamStoreException`). | Fonction `iam_purge_expired` (`SECURITY DEFINER`, `iam_app` n'a aucun droit `DELETE`) étendue à `login_throttle` ; minuterie EJB toutes les 5 min (non persistante : chaque instance purge, l'opération est idempotente) ; résultat lu en `Long`. | Faible : minuterie non vérifiée dans un WildFly réel. | Corrigé : `PostgresRepositoriesTest.purge`, `002_iam_stateless_test.sql` |
| 46 | Faible | `core.token.PasetoV4Local`, `Paserk.k4Lid`, `LocalKeyFooter` | Nouvelles constructions cryptographiques : elles doivent suivre la spécification à l'octet près, sans primitive maison. | Exigence. | Composition exacte de la spécification (BLAKE2b-448 et BLAKE2b-256 avec clé, XChaCha20, PAE) sur les primitives de Bouncy Castle ; étiquette comparée en temps constant avant tout déchiffrement ; en-tête contrôlé avant tout décodage ; pied `{"kid":"k4.lid.…"}` lu avant authentification seulement pour choisir la clé dans un jeu fermé. | Nul. | Corrigé : `PasetoV4LocalVectorsTest` (vecteurs officiels `v4.local` : 9 valides, 5 à refuser ; altérations), `PaserkLidVectorsTest` (`k4.lid.json`, ISC, SHA-256 `f538636e…741d`) |
| 47 | Faible | `iam/src/test/.../testsupport/TestSupport.InMemoryRevocationList` | Les `jti` de code désormais inscrits dans la liste faisaient échouer `EndToEndTest.originRequired`, qui vérifie que la liste des révocations reste vide. | Premier essai : 1 échec. | Le test n'est pas modifié. Le double de test en mémoire sépare les révocations (`revoke`) des jetons consommés (`markUsed`) ; `isRevoked` lit les deux, comme la table unique en base. | Nul (tests seulement). | `EndToEndTest` vert sans modification |
| 48 | Élevé | Magasin de clés d'iam créé avant cette branche ; `scripts/deploy.sh`, `scripts/install-wildfly.sh`, `scripts/prod/activate.sh` | Un magasin « ancien format » (clé de signature et clé du TOTP seulement) n'a ni clé symétrique ni clé HMAC : après déploiement, iam répondrait 503, le test de fumée échouerait et la version serait retirée. La demande précédente (« lancer une rotation après la mise à jour ») reposait sur une action manuelle. | `MigrateKeyStoreTest` : magasin ancien format → `POST /oauth/authorize` 503. | Étape **idempotente** `migrate_iam_keys` (`scripts/lib/common.sh`) appelée par `install-wildfly.sh` et par `deploy.sh` (donc `activate.sh`), avant le test de fumée : `wildfly/iam-migrate-keys.sh`, outil `iam.cli.MigrateKeyStore`. Magasin complet : rien (aucune écriture, aucune connexion à la base). Sinon : seules les clés manquantes sont ajoutées (`mit-local-<maintenant>` active tout de suite, `mit-throttle-hmac`), clés de signature et du TOTP recopiées et contrôlées (mêmes alias, mêmes clés publiques), un `KEY_ROTATION` (motif `key_migration`) par clé ajoutée, puis renommage atomique de la copie. Audit impossible : magasin inchangé, déploiement arrêté. `--init` crée désormais aussi la clé HMAC ; magasins de dev (`scripts/dev/iam-keys.*`) complets. `cli-lib` livré avec chaque version (`cd.yml`, sommes SHA-256 vérifiées sur le serveur ; `activate.sh` refuse une version sans). | Moyen : une migration nécessaire exige la base d'iam joignable au déploiement (sinon arrêt avant le test de fumée, ancienne version gardée) ; release plus lourde (~24 Mo de `cli-lib`). | Corrigé : `MigrateKeyStoreTest` (4 : ancien format → 503, migration, 303 puis 200, seconde exécution sans changement octet pour octet ni nouvel événement ; audit impossible → magasin inchangé ; seule la clé manquante ajoutée ; options) ; script exécuté sur PostgreSQL 18 (deux événements écrits, seconde exécution « rien à faire », fichier identique ; base injoignable par `migrate_iam_keys` : arrêt, magasin inchangé, aucune copie) |
| 49 | Moyen | `store.data.RepositoryThrottleStore`, table `login_throttle` | La clé des lignes était `SHA-256("<portée>:<adresse>")` : l'espace IPv4 (2<sup>32</sup>) se parcourt en minutes, une fuite de la base révélait donc les adresses. | Lecture du code. | `HMAC-SHA256(clé secrète, "<portée>:<valeur>")`, clé de 256 bits `mit-throttle-hmac` dans le magasin Elytron (`SigningKeyProvider.throttleKey`), créée par `--init` ou par la migration (constat 48). Clé absente ou de mauvaise taille : connexion refusée (échec fermé). | Faible : qui détient la base **et** le magasin peut encore tester une adresse donnée ; clé non tournée (la tourner remettrait les compteurs à zéro). | Corrigé : `ThrottleKeyHashTest` (3 : même adresse → même valeur, référence JCA ; différente du SHA-256 de « portée:adresse » et de l'adresse, autre clé → autre valeur ; clé absente ou de 16 octets refusée), `PostgresRepositoriesTest.throttleCounters` (ligne trouvée par le HMAC, aucune par SHA-256 simple, autre clé ne la retrouve pas, clé absente : refus) |
| 50 | Élevé | `middleware/iam/src/main/java/tn/medimagetrust/iam/oauth/OAuthService.java`, `exchange` (trouvé en vérifiant les alertes 20 à 22, PR #35) | **Vraie faille** : un code déjà échangé, rejoué après la purge de son `jti` (expiration + 1 min, `iam_purge_expired`), redevenait « neuf » pour `markUsed` ; il était refusé (expiré) mais **sa famille n'était pas révoquée** : attendre environ 2 min suffisait à éviter la détection du rejeu (RFC 9700 §2.1.2), et le jeton d'accès (5 min) et le jeton de rafraîchissement ouverts par le code restaient valides. Même trou pour un premier essai authentique refusé (mauvais `code_verifier`) : code consommé, famille non inscrite. Le rafraîchissement révoquait déjà la famille d'un jeton hors délai, mais pas quand le compte était absent. | `StatelessBypassAttemptsTest.codeReplayAfterPurge` sur l'ancien code : jeton d'accès de la famille accepté après le rejeu (200 au lieu de 401) ; `rejectedCodeRevokesFamily` : aucune famille inscrite. Mutation (inscription retirée) : ces deux tests échouent, fichier restauré. | Tout code authentique qui n'aboutit pas à une émission fait inscrire sa famille (motif `code_rejected`) ; famille déjà inscrite = refus (contrôle ajouté à la validité, liste illisible = inscrite). Rafraîchissement : même règle, compte absent compris (motif `refresh_rejected`). La famille est gardée jusqu'à `auth_time` + 8 h + 5 min + 30 s, bien au-delà de la purge du `jti`. | Faible : un code volé présenté avec un mauvais `code_verifier` dans ses 60 s brûle aussi la famille qu'il aurait ouverte (le client légitime se reconnecte ; le code était déjà consommé avant). | Corrigé : `StatelessBypassAttemptsTest` (`codeReplayAfterPurge`, `rejectedCodeRevokesFamily`, `codeUsedOnce`, `refreshUsedOnce`, `refreshReplayAfterPurge`) |
| 51 | Faible | `OAuthService.java` l. 322 (alertes CodeQL n° 20 et 21, `java/user-controlled-bypass`, PR #35) | Condition l. 316 : `bearerToken != null` ; valeur client : en-tête `Authorization` (`HttpSupport.bearer`), par `POST /logout` (`LogoutResource` l. 38) et `POST /oauth/revoke` (`OAuthResource` l. 141) ; méthode sautée : `c.authTime()` (deux appels l. 322, signalés pour leur nom). **Faux positif** : `authTime()` n'accorde rien, il fixe seulement la durée de conservation de l'inscription de la famille ; sauté, c'est qu'aucun jeton d'accès authentique n'est présenté : rien à révoquer, aucun accès accordé, réponse identique (RFC 7009 §2.2). Aucun chemin ne permet de réutiliser un jeton. | Lecture du code et 12 variantes d'en-tête (absent, vide, sans jeton, autre schéma, deux espaces, en double, deux jetons, caractère interdit, tronqué, signature modifiée, majuscules, jeton d'une autre instance d'iam) plus le jeton expiré : rien inscrit, jeton d'accès intact. | Décision unique sans condition sur la requête : les deux jetons sont toujours vérifiés (`null`, vide, mal formé : vide), la liste des inscriptions est calculée à partir des seuls jetons authentiques (`Optional`, sans `if`), `Objects.requireNonNullElse(authTime, iat)`, puis écrite ; écriture impossible : 503. | Nul. | Corrigé : `StatelessBypassAttemptsTest.alert20LogoutBearer`, `alert21RevokeEndpointFamilyEnd` (famille gardée au-delà de la purge) |
| 52 | Faible | `OAuthService.java` l. 330 (alerte CodeQL n° 22, `java/user-controlled-bypass`, PR #35) | Condition l. 327 : `refreshToken != null` ; valeur client : cookie `__Host-mit-refresh` (`HttpSupport.singleCookie`, `OAuthResource` l. 155) ; méthode sautée : `t.get().authTime()`. **Faux positif**, même raison : sans jeton de rafraîchissement authentique, rien à révoquer. | 10 variantes de cookie (absent, vide, en double dans un ou deux en-têtes, nom en minuscules, modifié, tronqué, majuscules, scellé pour un autre client, autre clé) : rien inscrit, jeton intact puis rotation possible ; cookie valide ou expiré : famille inscrite. | Même décision unique que le constat 51. | Nul. | Corrigé : `StatelessBypassAttemptsTest.alert22LogoutRefreshCookie` |
| 53 | Faible | `middleware/iam/src/test/java/tn/medimagetrust/iam/rest/NoHttpSessionTest.java` l. 224, 225, 228 (alertes CodeQL n° 17 à 19, `java/insecure-cookie`, PR #35) | Cookies fabriqués par le test sans `Secure` : `JSESSIONID` et `jsessionid` (le filtre doit les refuser) et le cookie d'empreinte (il doit passer). Code de test, réponse simulée : aucun cookie réel n'est émis. | Lecture du test. | `setSecure(true)` et `setHttpOnly(true)` sur les trois cookies ; assertions inchangées (le filtre décide sur le seul nom ; la réponse simulée n'enregistre que le nom). | Nul. | Corrigé : `NoHttpSessionTest.filter` vert, ce qu'il vérifie inchangé |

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
`V1__audit_log.sql`), arrêtent `run.sh` avec le code 3 :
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

## 7. PR #27 (`feat/iam`) : alertes CodeQL et ShellCheck, constats 20 à 32

Douze alertes ouvertes sur `refs/pull/27/merge` (API code-scanning, 02/12/2026) : neuf `java/user-controlled-bypass`
(n° 8 à 16), une `java/potentially-weak-cryptographic-algorithm` (n° 7), une `java/concatenated-sql-query` (n° 6), une
`java/unvalidated-url-redirection` (n° 5, moyenne). Aucune des neuf alertes de contournement n'est exploitable : chaque
appel signalé (nom contenant « login » ou « auth ») accorde ou cherche, et le sauter mène à un refus. Elles sont
restructurées quand même en décision unique à refus par défaut (constats 20 à 28). Ni commit ni push : l'effet sur
l'analyse CodeQL n'est **pas vérifié** (aucun CodeQL local) ; il se lira sur la PR après le prochain push. L'alerte n° 7
reste ouverte tant qu'elle n'est pas fermée sur GitHub comme faux positif.

| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : core 216, api 520, iam 85 tests (dont 9 de `BypassAttemptsTest`), 0 échec, 0 ignoré |
| Test de mutation | requête invalide forcée recevable et refus final retiré dans `OAuthService` : 2 tests de `BypassAttemptsTest` échouent (code émis), fichier restauré |
| `db/test/run.sh` api et iam (PostgreSQL 18.2 local) | succès : 36 et 32 contrôles |
| Tests JDBC (`-Dgroups=postgres`, `MEDIMAGE_TEST_PG_URL`) | succès : `JdbcPostgresTest` 8 tests, 0 sauté ; aucun rôle de test restant |
| ShellCheck 0.11.0 (`koalaman/shellcheck:stable`, `-x -P SCRIPTDIR`, 11 `.sh`) | 0 alerte ; `bash -n scripts/iam/create-account.sh` réussit |
| `gitleaks git --pre-commit --staged` | aucune fuite (rien d'indexé : 0 octet lu) ; même résultat sur le diff de la copie de travail (`--pre-commit`) et sur `BypassAttemptsTest.java` (`gitleaks dir`) |

## 8. Revue technique, phase 1 (`feat/jakarta-data`) : Jakarta Data, constats 33 à 38

Exigence 3 de la revue technique : tout le JDBC écrit à la main remplacé par des dépôts Jakarta Data 1.0 sur des entités
Jakarta Persistence, fournisseur de WildFly 42. Les exigences 1 (sans état) et 4 (multi-tenant) suivront sur d'autres
branches ; l'exigence 2 (hôtes distincts) n'est pas touchée. Ni commit ni push.

Versions, relevées dans les POM de WildFly 42.0.0.Final sur Maven Central : Hibernate ORM **7.4.13.Final**
(`version.org.hibernate.orm` du BOM `org.wildfly.bom:wildfly-ee`), Jakarta Data **1.0.2**, Jakarta Persistence 3.2.0.
`hibernate-processor` du build : **7.4.13.Final** (propriété `hibernate.version` du POM parent). Compilation contre
`jakarta.data-api` 1.0.1, apportée par `jakartaee-api` 11.0.0 (correctif de la même spécification, sans effet sur le
code généré).

Schéma SQL : **inchangé** (seuls deux commentaires de `iam/db/migration/V3__iam.sql` nomment les nouvelles classes).

**Non vérifié sans WildFly réel** : transaction JTA ouverte par `StatelessSession.beginTransaction()` dans le serveur,
injection des unités (`@PersistenceUnit`), découverte CDI des dépôts générés, déploiement sans base et avec une source
non déclarée (constat 34). Tout est testé hors serveur, en transactions locales, sur PostgreSQL 18.

### 8.1 Vérifications

| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : core 218, api 524, iam 98 tests (840), 0 échec, 0 ignoré ; `BypassAttemptsTest`, `EndToEndTest`, `AuthenticationBypassTest` verts sans modification |
| Tests des dépôts (`-Dgroups=postgres`, PostgreSQL 18.2 local, `MEDIMAGE_TEST_PG_URL`) | succès : `PostgresRepositoriesTest` 8 et `SchemaValidationTest` 3, 0 sauté ; en CI, le job « iam (PostgreSQL) » échoue si un test de `tn.medimagetrust.iam.it` est sauté (Testcontainers `postgres:18`) |
| `db/test/run.sh` api et iam (PostgreSQL 18.2 local) | succès : 36 et 32 contrôles |
| Test mémoire (`-Dgroups=memory -DargLine=-Xmx300m`) | succès (`MemoryBudgetTest`) |
| Tests corpus (`-Dgroups=corpus`) | **non lancés en local** (fichiers TCIA hors dépôt, non téléchargés) ; lancés par le job CI ; aucune classe du corpus touchée |
| Règle ArchUnit 14 (api et iam) | verte ; ses tests (`ArchitectureRuleSelfTest` 3, `IamArchitectureRuleSelfTest` 2) détectent `DriverManager`, `prepareStatement`, `Statement`, `DataSource` |
| Recherche dans `src/main` | aucun `java.sql`, `javax.sql`, `System.out`, `printStackTrace`, `java.util.Random` |
| ShellCheck 0.11.0 (`-x -P SCRIPTDIR`, 17 `.sh`) | 0 alerte |
| actionlint 1.7.12 | 0 alerte |
| `gitleaks git --pre-commit --staged` (après `git add -A`, `docs/etat-avancement.md` exclu) | aucune fuite (~97 Ko lus) |

## 9. Revue technique, phase 2 (`feat/iam-stateless`) : iam sans état, constats 39 à 49

Exigence 1 de la revue technique : iam ne garde aucun état de session ; deux instances sur la même base et les mêmes
clés sont interchangeables. Le multi-tenant (exigence 4) suivra en phase 3 : le champ `tid` est déjà dans les jetons,
avec la seule valeur `default`. Ni commit ni push.

### 9.1 Schéma SQL d'iam, avant et après

| Table ou fonction | Avant (`V3__iam.sql`) | Après (`V3__iam.sql` puis `V4__iam_stateless.sql`) |
|---|---|---|
| `account` | compte, TOTP (dernier pas accepté), compteurs d'échec du compte | inchangée (le TOTP et les compteurs du compte sont des données du compte, pas un état de session) |
| `recovery_code`, `audit_log` | — | inchangées |
| `auth_code` | codes d'autorisation (condensat, client, `redirect_uri`, défi PKCE, usage, jeton d'accès issu) | **supprimée** : le code est un jeton PASETO `v4.local` chiffré |
| `refresh_token` | jetons de rafraîchissement (condensat, famille, délais, usage, révocation) | **supprimée** : le jeton est un PASETO `v4.local` chiffré |
| `revoked_token` | `jti` des jetons d'accès révoqués | même table, étendue : `jti` des codes et jetons de rafraîchissement consommés, familles révoquées (`fam`) |
| `login_throttle` | — (compteurs en mémoire) | **nouvelle** : `key_hash` (HMAC-SHA256 de « portée:valeur » avec la clé secrète `mit-throttle-hmac`, 32 octets), `scope` (`IP`, `LOGIN`), `failed_count`, `window_start`, `lockout_level`, `locked_until` ; `iam_app` : `SELECT`, `INSERT`, `UPDATE` des compteurs |
| `iam_purge_expired(p_now)` | `revoked_token`, `auth_code`, `refresh_token` expirés | `revoked_token` expirés, `login_throttle` inactifs depuis 1 h ; même signature, `SECURITY DEFINER` |

### 9.2 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| Aucune session HTTP, aucun `JSESSIONID` | `NoHttpSessionFilter` sur `/*`, `session-config` réduit, règle ArchUnit 15 | `NoHttpSessionTest` (chaque point d'accès), `WebXmlTest.noHttpSession`, `IamArchitectureRuleSelfTest` |
| Code d'autorisation sans état, PASETO `v4.local`, 60 s, revendications demandées, lié au client et à la `redirect_uri` | `PasetoV4Local`, `PasetoGrantTokens.sealCode`/`openCode`, assertion implicite | `PasetoV4LocalVectorsTest`, `PasetoGrantTokensTest`, `EndToEndTest.expiredAndWrongVerifier` et `redirectExact` (inchangés) |
| Clé symétrique de 256 bits dans le magasin Elytron, rotation comme la signature | `mit-local-<activation>`, `KeyStoreSigningKeyProvider` (`LocalKeyProvider`), `LocalKeySchedule`, `iam-rotate-key.sh` | `KeysTest.localKeys`, `PasetoGrantTokensTest.keys`, `PostgresInterchangeabilityTest` (PKCS#12 fait par keytool) |
| Jeton de rafraîchissement sans état, 15 min d'inactivité, 8 h au total, lié au client | `PasetoGrantTokens.sealRefresh`/`openRefresh`, `OAuthService.newTokens` | `InterchangeabilityTest.refreshLifetime`, `PasetoGrantTokensTest`, `BypassAttemptsTest.alert16RefreshVariants` (inchangé) |
| Usage unique, rejeu détecté sans stocker les jetons ; famille révoquée | `UsedTokenList.markUsed`, `OAuthService.revokeFamily`, `fam` dans le jeton d'accès, `AccessTokenVerifier` | `PostgresRepositoriesTest.usedTokens`, `AccessTokenFamilyTest`, `EndToEndTest.codeReplay` et `refreshReplayRevokesFamily` (inchangés), rejeux croisés de `InterchangeabilityTest` |
| Purge automatique | `iam_purge_expired`, `ExpiredEntriesPurge` (toutes les 5 min) | `PostgresRepositoriesTest.purge`, `002_iam_stateless_test.sql` |
| Tables `auth_code` et `refresh_token` supprimées avec leur code | `V4__iam_stateless.sql` ; entités, méthodes de dépôt et de magasin retirées | `SchemaValidationTest` (entités = schéma 001 + 002), `002_iam_stateless_test.sql` (tables absentes) |
| Ralentissement en base, fenêtre, mise à jour atomique, partagé | `login_throttle`, `RepositoryThrottleStore`, `RepositoryIamStore.recordFailure` (verrou de ligne) | `PostgresRepositoriesTest.throttleCounters`, `ThrottleTest`, `sharedThrottle` (deux classes d'interchangeabilité) |
| TOTP : dernier pas accepté en base | inchangé (`account`) | `PostgresRepositoriesTest.totpSteps`, `EndToEndTest` (TOTP rejoué) |
| Interchangeabilité de deux instances | `IamComponents.assemble` ; `IamFixture.sibling()` | `InterchangeabilityTest` (6), `PostgresInterchangeabilityTest` (4) |
| `tid` présent, valeur unique | `Tenant.DEFAULT` (phase 3 : vrai tenant, voir section 11) | `PasetoGrantTokensTest.defaultTenantOnly` (devenu `tenantOnly`) |
| Pas de journal de rotation en mémoire ; `KEY_ROTATION` émis par le script | `TokenIssuer` sans `lastKey` ; `RecordKeyRotation` | `RecordKeyRotationTest` ; script exécuté sur PostgreSQL 18 (hors CI) |
| Migration idempotente d'un magasin ancien format, avant le test de fumée, auditée | `MigrateKeyStore`, `iam-migrate-keys.sh`, `migrate_iam_keys` (`install-wildfly.sh`, `deploy.sh`) | `MigrateKeyStoreTest` ; script exécuté sur PostgreSQL 18 (hors CI) |
| Adresses IP pseudonymisées par HMAC-SHA256 (clé secrète du magasin) | `RepositoryThrottleStore.keyHash`, `mit-throttle-hmac` | `ThrottleKeyHashTest`, `PostgresRepositoriesTest.throttleCounters` |
| Caches de configuration documentés | `middleware/iam/docs/iam.md`, « Ce qui est en mémoire, et pourquoi c'est sans risque à plusieurs instances » | relecture |

### 9.3 Écarts et limites

- Un code présenté avec un autre client ou une autre `redirect_uri` ne se déchiffre pas : il n'est pas inscrit comme
  consommé (constat 40). Il reste inutilisable sans le bon client, la bonne `redirect_uri` et le `code_verifier`, et
  expire en 60 s.
- Un magasin de clés créé avant cette branche est complété automatiquement par la migration (constat 48), à
  l'installation et à chaque déploiement, avant le test de fumée. Elle exige la base d'iam joignable **la première
  fois** (audit) : sinon le déploiement s'arrête avant le test de fumée et l'ancienne version reste active.
- `iam-rotate-key.sh --init` (premier magasin) n'est pas audité ; `chmod 600` du magasin n'a d'effet que sous Linux.
- Adresses IP de `login_throttle` : pseudonymisation par clé HMAC (constat 49) ; la clé n'est pas tournée.
- Double de test en mémoire séparé en deux listes (constat 47) : signalé, sans effet sur le code de production.

**Non vérifié sans WildFly réel** : minuterie EJB de la purge, filtre et `session-config` sous Undertow (absence
effective de `JSESSIONID` dans les réponses du serveur), verrous de ligne dans une transaction JTA, lecture du magasin
Elytron par le serveur après rotation. Tout est testé hors serveur, en transactions locales, sur PostgreSQL 18.

### 9.4 Vérifications

| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : core 252, api 524, iam 129 tests (905), 0 échec, 0 ignoré ; `BypassAttemptsTest`, `EndToEndTest`, `AuthenticationBypassTest` verts sans modification ; aucune règle ArchUnit assouplie (règle 15 ajoutée) |
| Tests des dépôts (`-Dgroups=postgres`, PostgreSQL 18.2 local, `MEDIMAGE_TEST_PG_URL`) | succès : `PostgresInterchangeabilityTest` 4, `PostgresRepositoriesTest` 9, `SchemaValidationTest` 3, 0 sauté ; en CI, Testcontainers `postgres:18` |
| `db/test/run.sh` api et iam (PostgreSQL 18.2 local) | succès : api 36 contrôles ; iam 32 (`001`) et 16 (`002`) |
| Test mémoire (`-Dgroups=memory -DargLine=-Xmx300m`) | succès (`MemoryBudgetTest`) |
| Tests corpus (`-Dgroups=corpus`) | **non lancés en local** (fichiers TCIA hors dépôt) ; lancés par le job CI ; aucune classe du corpus touchée |
| `iam-rotate-key.sh` | exécuté sur PostgreSQL 18 : `--init`, rotation auditée, base injoignable (magasin inchangé), magasin sans clé symétrique ; `bash -n` réussit |
| `iam-migrate-keys.sh`, `migrate_iam_keys` | exécutés sur PostgreSQL 18 : magasin ancien format → deux `KEY_ROTATION` (`mit-local-…`, `mit-throttle-hmac`), seconde exécution « rien à faire » (SHA-256 et date du fichier inchangés) ; compte sans droit d'audit puis base injoignable : arrêt, magasin inchangé, aucune copie ; magasin neuf (`--init`) : rien à faire sans base |
| Recherche dans `src/main` | aucun `System.out`, `printStackTrace`, `java.util.Random` ; aucun `getSession` (règle 15) |
| ShellCheck 0.11.0 (`-x -P SCRIPTDIR`, 18 `.sh`) | 0 alerte |
| actionlint 1.7.12 | 0 alerte |
| `gitleaks git --pre-commit --staged` (après `git add -A`, `docs/etat-avancement.md` exclu) | aucune fuite (~284 Ko lus) |

## 10. PR #35 (`feat/iam-stateless`) : alertes CodeQL 17 à 22, constats 50 à 53

Six alertes ouvertes sur `refs/pull/35/merge` (API code-scanning, 05/12/2026) : trois `java/user-controlled-bypass`
hautes (n° 20, 21, 22, `OAuthService.revoke`) et trois `java/insecure-cookie` moyennes (n° 17, 18, 19,
`NoHttpSessionTest`). Les trois alertes de contournement sont des faux positifs (la méthode sautée est l'accesseur
`authTime()`, qui ne règle que la durée de conservation d'une révocation) ; `revoke` est restructuré quand même en
décision unique, comme pour les alertes 8 à 16. En vérifiant tous les chemins de rejeu, une **vraie faille** a été
trouvée et corrigée (constat 50). Ni commit ni push : l'effet sur l'analyse CodeQL n'est **pas vérifié** (aucun CodeQL
local) ; il se lira sur la PR après le prochain push.

| Alerte | Condition | Valeur client | Méthode sautée | Verdict | Correction | Test |
|---|---|---|---|---|---|---|
| 20 (haute) | l. 316 `bearerToken != null` | en-tête `Authorization`, `/logout` | `c.authTime()` l. 322 (col. 86) | faux positif | décision unique (constat 51) | `alert20LogoutBearer` |
| 21 (haute) | l. 316 `bearerToken != null` | en-tête `Authorization`, `/oauth/revoke` | `c.authTime()` l. 322 (col. 63) | faux positif | décision unique (constat 51) | `alert21RevokeEndpointFamilyEnd` |
| 22 (haute) | l. 327 `refreshToken != null` | cookie `__Host-mit-refresh` | `t.get().authTime()` l. 330 | faux positif | décision unique (constat 52) | `alert22LogoutRefreshCookie` |
| 17, 18, 19 (moyennes) | — | — | cookies du test sans `Secure` | test seulement | `Secure` et `HttpOnly` (constat 53) | `NoHttpSessionTest.filter` |

**Rejeu : chemins vérifiés.** Un code ou un jeton de rafraîchissement ne peut servir deux fois que s'il est déchiffré
deux fois sans que son `jti` soit trouvé dans `revoked_token`.

| Chemin | Code d'autorisation | Jeton de rafraîchissement |
|---|---|---|
| Paramètre ou cookie absent, vide | non déchiffré : ni `jti`, ni jeton | idem |
| En double | `invalid_request` avant tout déchiffrement | cookie en double = absent |
| Mal formé, modifié, tronqué, autre clé (déchiffrement impossible) | non déchiffré, non consommé : aucun jeton | idem |
| Mauvais client ou `redirect_uri` | assertion implicite fausse : non déchiffré, non consommé, aucun jeton ; le bon client ensuite : un seul échange | déchiffré (lié au client enregistré), consommé, famille révoquée |
| Mauvais `code_verifier`, expiré | consommé, famille révoquée (**corrigé**, constat 50) | hors délai : consommé, famille révoquée |
| Rejeu, `jti` encore inscrit | famille révoquée (`code_replay`) | famille révoquée (`refresh_reuse`) |
| Rejeu après la purge du `jti` | **avant : refusé, famille non révoquée** ; après : famille révoquée (`code_rejected`) | expiré : famille révoquée (`refresh_expired`) |
| Famille déjà inscrite | refus (contrôle ajouté) | refus |
| Liste partagée illisible | `markUsed` lève : aucun jeton (503), rien consommé ; `isRevoked` = vrai | idem |
| Deux échanges simultanés | un seul `insert … on conflict do nothing` réussit ; l'autre est un rejeu | idem |

### 10.1 Vérifications

| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : core 252, api 524, iam 137 tests (913), 0 échec, 0 ignoré ; `StatelessBypassAttemptsTest` 8 tests ; `BypassAttemptsTest`, `EndToEndTest`, `InterchangeabilityTest`, `AuthenticationBypassTest` verts sans modification ; aucune règle ArchUnit touchée |
| Test de mutation | inscription de la famille d'un code refusé retirée dans `OAuthService.exchange` : `codeReplayAfterPurge` (jeton d'accès accepté après le rejeu) et `rejectedCodeRevokesFamily` échouent ; fichier restauré |
| Tests des dépôts (`-Dgroups=postgres`, PostgreSQL 18 local, `MEDIMAGE_TEST_PG_URL`) | succès : `PostgresInterchangeabilityTest` 4, `PostgresRepositoriesTest` 9, `SchemaValidationTest` 3, 0 sauté |
| `gitleaks git --pre-commit --staged` (après `git add -A`, `docs/etat-avancement.md` exclu) | aucune fuite |
| Effet sur CodeQL | **non vérifié** en local ; à lire sur la PR après le push |

## 11. Revue technique, phase 3 (`feat/multi-tenant`) : multi-tenant, constats 54 à 59

Exigence 4 de la revue technique : un tenant = un établissement, base partagée, colonne de tenant. Deux niveaux
d'isolation : Hibernate `@TenantId` (application) et sécurité au niveau des lignes de PostgreSQL (base). Le tenant vient
du `tid` du jeton vérifié (api), du tenant choisi à la connexion (iam), jamais d'un en-tête, d'un paramètre ou d'un
chemin fourni par le client pour une ressource. Modèle et règle pour les tables futures : `middleware/README.md`,
« Multi-tenant » ; iam : `middleware/iam/docs/iam.md`, « Multi-tenant ». Ni commit ni push.

### 11.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| `tenant_id` non nul sur chaque table ; règle écrite pour les tables futures d'api | `api/db/migration/V2__audit_log_multi_tenant.sql` (`audit_log`, registre `tenant`), `iam/db/migration/V5__iam_multi_tenant.sql` (`account`, `recovery_code`, `revoked_token`, `login_throttle`) ; `middleware/README.md`, « Règle pour toute table » | `002_audit_log_multi_tenant_test.sql` (29 contrôles), `003_iam_multi_tenant_test.sql` (23), `SchemaValidationTest` |
| Niveau 1 : Hibernate `@TenantId` | entités d'iam et `RevokedToken` (core), `DataSessions.inTransaction(tenant, …)` | `PostgresRepositoriesTest.tenantIsolation`, `recovery`, `revocationList`, `usedTokens` |
| Niveau 2 : sécurité au niveau des lignes | `ENABLE` + `FORCE`, politiques `tenant_id = medimage_current_tenant()` en lecture et en écriture ; réglage `medimage.tenant_id` par transaction ; aucun rôle `BYPASSRLS` | tests SQL ; `PostgresRepositoriesTest.tenantIsolation` (rôle d'iam, sans Hibernate : aucune ligne sans tenant de session, compte de A invisible avec le tenant B) |
| Tenant d'api : `tid` du jeton vérifié seulement | `AuthenticationFilter` → `MedImagePrincipal.tid()` ; `AccessTokenVerifier.ofTenants` (révocation lue dans le tenant du jeton) | `AccessTokenTenantTest`, `TenantIdsTest`, `AuthenticationBypassTest` (inchangé) |
| Paramètre de chemin d'établissement différent du `tid` : 404 uniforme | `AttributeAuthorizationFilter` (`etab` comparé au `tid`) | `AuthorizationFiltersTest.tenantMismatch`, `TenantIsolationTest.crossTenantResource404` (jeton réel d'iam) |
| Tenant d'iam : choisi à la connexion | paramètre `tenant` de `/oauth/authorize` (`OAuthResource`), `LoginService.activeTenant` ; ensuite `tid` des codes et jetons authentifiés | `TenantIsolationTest.crossTenantLoginRefused` |
| Identifiant unique par tenant ; même identifiant dans deux tenants | `UNIQUE (tenant_id, login)` | `TenantIsolationTest.sameLoginTwoTenants`, `PostgresRepositoriesTest.tenantIsolation`, `003_iam_multi_tenant_test.sql` |
| Tenant absent, inconnu ou suspendu, compte d'un autre tenant : même réponse générique | recherche dans le tenant plateforme (aucun compte possible), Argon2id sur l'entrée factice, refus `access_denied` ; aucun réglage `medimage.iam.default-tenant` | `TenantIsolationTest.genericResponse` (statut, corps et en-têtes identiques à un mauvais mot de passe ; un Argon2id par essai ; aucun code), `crossTenantLoginRefused` |
| Le jeton d'accès porte `tid` ; le `tid` par défaut de la phase 2 devient un vrai tenant | `TokenIssuer` (tenant du compte) ; migration : tenant `legacy_default` ; `default` refusé partout | `TenantIsolationTest.sameLoginTwoTenants`, `PasetoGrantTokensTest.tenantOnly`, `AccessTokenTenantTest` |
| Une chaîne de hachage d'audit par tenant | `audit_genesis(tenant)` = `AuditChainFormat.genesis(tenant)`, clé `(tenant_id, seq)`, `RepositoryAuditSink` (verrou par tenant), `AuditChainSink` d'api (un journal par tenant) | `AuditChainFormatTest`, `audit_hash_vectors_tenants.tsv`, `PostgresRepositoriesTest.auditChain` (deux chaînes, genèses distinctes), `002_audit_log_multi_tenant_test.sql` |
| Une paire de clés de signature pour la plateforme, `tid` dans le jeton ; pourquoi | inchangé (`KeyStoreSigningKeyProvider`) | `middleware/iam/docs/iam.md`, « Une seule paire de clés de signature pour la plateforme : pourquoi » (relecture) |
| Révoquer un jeton dans A n'affecte pas B | clé `(tenant_id, jti)` de `revoked_token`, `TokenRevocationList` et `UsedTokenList` par tenant | `TenantIsolationTest.revocationScopedToTenant`, `PostgresRepositoriesTest.revocationList` et `usedTokens`, `003_iam_multi_tenant_test.sql` |
| Protection contre le rejeu d'une famille, limitée à son tenant | `OAuthService` : `markUsed`, `isRevoked`, `revokeFamily` dans le tenant du jeton | `EndToEndTest.refreshReplayRevokesFamily` et `codeReplay`, `StatelessBypassAttemptsTest` (cas inchangés), `TenantIsolationTest.revocationScopedToTenant` |
| Tenant suspendu | plus de connexion, d'échange ni de rafraîchissement (`OAuthService.tenantActive`) | `TenantIsolationTest.genericResponse`, `suspendedTenantStopsRefresh` |
| Outil de création : tenant en paramètre, ou création du premier tenant | `CreateAccount` : `--tenant <uuid>` (existant et actif) ou `--create-tenant <nom>` ; lecture des options, choix du tenant et création extraits de `main` (`options`, `tenantFor`, `create`) ; premiers codes de secours par insertion seule (`createRecoveryCodes`, constat 59) ; `scripts/iam/create-account.sh` | `CreateAccountTest` : `--tenant` inconnu ou suspendu refusé (rien écrit), `--create-tenant` crée un tenant actif et le compte dedans, plateforme refusée (options, choix du tenant, `Account`), options exclusives ; `onPostgres` (groupe `postgres`, rôle `iam_admin`) : même chose sur le vrai registre, où la plateforme existe et est active |
| Tests gelés verts sans modification | `BypassAttemptsTest`, `EndToEndTest`, `StatelessBypassAttemptsTest` : paramètre `tenant` ajouté **seulement** dans le code qui construit les formulaires (`validAuthorize`, `authorize(...)` et le formulaire du code de secours, `freshCode`, `otherIamAccessToken`) ; `EndToEndTest.sign()` passe `c.tid()` | aucune assertion ni aucun cas modifié (`git diff` relu) ; `AuthenticationBypassTest` et règles ArchUnit inchangés |
| Test de fumée de `deploy.sh` | inchangé ; il ne touche ni la connexion ni la base | **non lancé en local** (aucun WildFly) ; `IamDeploymentTest`, `NoDatabaseAtStartupTest` verts |

### 11.2 Constats

| N° | Gravité | Fichier(s) | Constat | Preuve | Correction proposée | Risque de la correction | Statut |
|---|---|---|---|---|---|---|---|
| 54 | Moyen | `core/.../token/AccessTokenVerifier.java`, constructeur public à `Predicate<String>` | Le constructeur gardé pour les tests lit la liste de révocation **sans tenant** (`tenantBlind`). Un futur appel de production par ce constructeur ignorerait le tenant de la révocation. | Recherche dans `src/main` : seuls `AuthenticationFilter` et `OAuthService.verifyIamToken` construisent un vérificateur, tous deux par `ofTenants`. Le constructeur reste nécessaire à `EndToEndTest` (gelé). | Règle ArchUnit 16 (api et iam) : aucune classe de production, core compris, n'appelle ce constructeur ; il ne reste utilisable que depuis `src/test`. | Faible. | Corrigé : `ArchitectureTest.R16_VERIFICATEUR_PAR_TENANT`, `IamArchitectureTest.R16_VERIFICATEUR_PAR_TENANT` ; `ArchitectureRuleSelfTest` et `IamArchitectureRuleSelfTest` (classe factice `TenantBlindVerifier` / `IamTenantBlindVerifier` détectée ; code de production accepté) |
| 55 | Faible | api : `AuditStore.genesis()`, `AuditVerifier` | La chaîne écrite avant la migration (tenant par défaut, `tenant.legacy_chain`) part de la genèse à zéro ; un futur `AuditStore` en base devra rendre cette genèse pour ce seul tenant, sinon `AuditVerifier` refusera la chaîne historique. | `V2__audit_log_multi_tenant.sql` : `legacy_chain` vrai seulement si `audit_log` avait des lignes ; magasin d'api encore en mémoire. | `audit_chain_genesis()` (V7) : zéro si `legacy_chain`, sinon `audit_genesis(tenant)`, lue par `PostgresAuditStore`. | Faible. | Corrigé (section 16, constat 111) |
| 56 | Faible | tenant suspendu | Durée de vie des jetons déjà émis : 5 minutes au plus. | — | — | — | Accepté, documenté (`iam.md`) |
| 57 | Faible | iam, ralentissement | Point de durcissement noté. Détail tenu hors du dépôt, qui est public. | — | — | — | Accepté |
| 58 | Faible | `cli/CreateAccount.java` ; PWA | L'outil de création n'avait pas de test automatique (mots de passe lus au clavier) ; la PWA n'a pas encore de page de connexion et devra envoyer `tenant`. | Aucune classe de test ne l'appelait ; aucun formulaire de connexion dans `frontend/`. | Lecture des options, choix du tenant et création extraits de `main`, testés sans console ; page de connexion avec le choix de l'établissement. | Faible : `main` garde la saisie au clavier et l'affichage. | Outil : corrigé (`CreateAccountTest`, 6 tests dont 1 PostgreSQL) ; PWA : signalé |
| 59 | Élevé | `cli/CreateAccount.java`, `RepositoryIamStore.replaceRecoveryCodes`, droits de `iam_admin` (`V3__iam.sql`) | **Antérieur à la phase 3.** L'outil de création appelait `replaceRecoveryCodes`, qui commence par `update recovery_code set used_at …` ; `iam_admin` n'a que `SELECT, INSERT` sur `recovery_code` : sur une vraie base, la création échouait après l'insertion du compte (`permission denied for table recovery_code`), compte créé sans codes de secours, transaction des codes annulée. Aucun test ne lançait l'outil sur PostgreSQL. | `CreateAccountTest.onPostgres` en échec avant correction (`IamStoreException`, journal PostgreSQL : `permission denied for table recovery_code`). | Moindre privilège : `IamStore.createRecoveryCodes` (insertion seule, aucun ancien code à invalider pour un compte neuf), appelé par l'outil et par `IamFixture` ; aucun droit ajouté à `iam_admin`. | Faible. | Corrigé : `CreateAccountTest.onPostgres` |

**Effets de la migration.** Les jetons portant `tid = default` (phase 2) sont refusés après la mise à jour : reconnexion
(5 min au plus pour un jeton d'accès, 8 h au plus pour une session). Ordre : `api/db/migration/V2__audit_log_multi_tenant.sql`
puis `iam/db/migration/V5__iam_multi_tenant.sql`, une fois chacun, en superutilisateur (procédure remplacée par
Flyway, section 12).

**Non vérifié sans WildFly réel** : `@TenantId` avec `StatelessSession` sous JTA, réglage `medimage.tenant_id` posé
dans une transaction JTA. Tout est testé hors serveur, en transactions locales, sur PostgreSQL 18.

### 11.3 Vérifications

| Contrôle | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : core 262, api 529, iam 151 tests (942), 0 échec, 0 ignoré ; `BypassAttemptsTest`, `EndToEndTest`, `StatelessBypassAttemptsTest` et `AuthenticationBypassTest` verts (les trois premiers : paramètre `tenant` dans les seuls outils de formulaire, `sign()` passe `c.tid()`) ; aucune règle ArchUnit assouplie ; règle 16 ajoutée (api et iam) |
| Tests des dépôts (`-Dgroups=postgres`, PostgreSQL 18 local, `MEDIMAGE_TEST_PG_URL`) | succès : `CreateAccountTest.onPostgres` 1, `PostgresInterchangeabilityTest` 4, `PostgresRepositoriesTest` 10 (dont `tenantIsolation`), `SchemaValidationTest` 3 (18), 0 sauté |
| `db/test/run.sh` api et iam (PostgreSQL 18 local) | succès : api 36 (`001`) et 29 (`002`) contrôles ; iam 32 (`001`), 16 (`002`) et 23 (`003`) |
| Test mémoire (`-Dgroups=memory -DargLine=-Xmx300m`) | succès (`MemoryBudgetTest`) |
| Tests corpus (`-Dgroups=corpus`) | **non lancés en local** (fichiers TCIA hors dépôt) ; aucune classe du corpus touchée |
| Test de fumée de `deploy.sh` | **non lancé en local** (aucun WildFly) ; script inchangé |
| ShellCheck 0.11.0 (`-x -P SCRIPTDIR`, 18 `.sh`) | 0 alerte |
| actionlint 1.7.12 | 0 alerte |
| `gitleaks git --pre-commit --staged` (après `git add -A`, `docs/etat-avancement.md` exclu) | aucune fuite (~124 Ko lus) |

## 12. PostgreSQL en prod et migrations Flyway (`feat/postgresql-prod`), constats 60 à 68

PostgreSQL 18 sur le serveur existant, écoute locale seulement ; migrations appliquées par Flyway lors du déploiement,
avant la bascule ; premier tenant et premier administrateur par un script. Procédure : `docs/mise-en-production.md`,
« Base de données » ; rôles et raison de l'absence de DDL côté application : `middleware/iam/docs/iam.md`,
« Base de données » ; CI : `docs/ci-cd.md`, « Migrations de base (Flyway) ». Ni commit ni push.

### 12.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| PostgreSQL 18 du dépôt PGDG, empreinte de la clé contrôlée | `scripts/prod/bootstrap-postgres.sh`, `install_postgresql` (empreinte comparée avant l'ajout du dépôt) | **non lancé** (aucun serveur) ; ShellCheck |
| Écoute locale seulement, vérifiée | `listen_addresses = 'localhost'` ; contrôle par `ss` dans le script et dans le test de fumée du serveur (`deploy.sh`, `check_database`) | **non lancé** (aucun serveur) |
| `pg_hba.conf` réécrit, `scram-sha-256` seulement | `configure_postgresql` : `postgres` en `peer` local, puis une ligne `scram-sha-256` par compte et par adresse locale ; contrôle par `pg_hba_file_rules` | **non lancé** (aucun serveur) |
| Rôles propriétaires et rôles d'application, droits retirés à `PUBLIC` | `middleware/db/roles.conf` (une seule liste), `setup_roles_and_database` ; `PostgresSupport` prépare la base de test de la même façon | `DatabaseRolesTest` (aucun DDL, aucune désactivation de la sécurité au niveau des lignes, aucun `BYPASSRLS`) |
| Mots de passe générés sur le serveur, jamais affichés ni en argument, jamais régénérés à la relance | `openssl rand -hex 32` (32 octets) ; `ALTER ROLE` lu sur l'entrée standard, avec `log_statement = 'none'` ; fichier existant gardé ; `--renew-password` pour un changement voulu | **non lancé** (aucun serveur) ; relecture ; gitleaks |
| Mots de passe d'application dans le magasin d'identifiants Elytron | magasin `medimage-db`, alias = compte ; `scripts/wildfly/iam-datasources-prod.cli` (`credential-reference`) | **non lancé** (aucun WildFly) |
| Une seule place par valeur ; validation des connexions ; pools cohérents avec `max_connections` | `prod.properties` (adresse, comptes, tailles des pools) ; `validate-on-match`, vérificateur et trieur d'exceptions PostgreSQL ; pools 10 + 20, plus 20 connexions réservées hors pools, ≤ `max_connections` = 50, vérifié par le script | **non lancé** (aucun WildFly) |
| Sauvegarde quotidienne, 7 jours, commande de restauration | minuteur `medimage-pg-backup` (`pg_dump -Fc`, `/var/backups/medimage`) ; `pg_restore` dans `docs/mise-en-production.md` | restauration d'une sauvegarde `-Fc` contrôlée en local (12.3) |
| Un dossier de migrations par module, `V1__` à `V5__` par `git mv` | `middleware/api/db/migration`, `middleware/iam/db/migration` ; `BEGIN`/`COMMIT` retirés (transaction de Flyway) | schéma identique avant et après (12.3) |
| Configuration commune ; un seul outil de migration, construit par Maven (SBOM, revue des dépendances), sans `clean` | `middleware/db/flyway.conf` ; module `middleware/db` (`DbMigrate`, `db-migrate.jar` : `flyway-core`, `flyway-database-postgresql`, pilote PostgreSQL, versions du POM) ; `scripts/lib/db.sh` ; livré dans `releases/<sha>/` (`cd.yml`) ; ni archive Redgate ni image Docker de Flyway | `DbMigrateTest` (clean et autres commandes refusés, configuration, fichier de connexion) ; `DbMigrateToolTest` (migrate sans effet sur une base à jour, clean refusé) ; `FlywayMigrationsTest.commonConfiguration` |
| Migrations immuables, contrôlées par la CI | `scripts/ci/check-migrations-immutable.sh`, job `migrations-immuables` | lancé en local contre `main` (12.3) |
| Tests : schéma appliqué avec la configuration de l'outil ; CI : validate, migrate, second migrate sans effet, clean refusé | `PostgresSupport` (`DbMigrate.configuration`) ; `scripts/ci/flyway-empty-db.sh` et `db/test/run.sh` par l'outil, jobs `audit-schema` et `iam-postgres` | `FlywayMigrationsTest`, `DbMigrateToolTest` ; `flyway-empty-db.sh` et `run.sh` en local (12.3) |
| Déploiement : migrations avant la bascule ; échec = arrêt | `scripts/prod/activate.sh` : livraison (sommes des WAR, de l'outil et des migrations) → outil de la version : `validate` + `migrate` + `info` → `iam-migrate-keys` → bascule → test de fumée | **non lancé** (aucun serveur) ; relecture de l'ordre |
| Test de fumée : base active et locale, `flyway info` propre ; depuis internet, un appel qui touche la base | `deploy.sh`, `check_database` ; `smoke-public.sh`, `sc_database` (`POST /oauth/authorize`, tenant inconnu : 400 `access_denied` attendu, ni 500 ni 503) | **non lancé** (aucun serveur) |
| Premier tenant et premier administrateur | `scripts/prod/create-first-admin.sh` → `CreateAccount --create-tenant` | `CreateAccountTest` (tenant existant refusé, terminal exigé, fichier de mot de passe) |

### 12.2 Constats

| N° | Gravité | Fichier(s) | Constat | Preuve | Correction proposée | Risque de la correction | Statut |
|---|---|---|---|---|---|---|---|
| 60 | Moyen | `scripts/lib/common.sh` (`prepare_iam`, `configure_wildfly`), `scripts/wildfly/iam-datasources.cli` | En prod, les mots de passe des comptes de base étaient des fichiers de `$MIT_BASE/iam` lisibles par WildFly, recopiés en clair dans `standalone.xml` par le `.cli`, et les comptes devaient être créés à la main. | `git show main:scripts/lib/common.sh` : `db-api.pass`, `db-iam.pass` générés puis passés au `.cli`. | Comptes et mots de passe créés par `bootstrap-postgres.sh` ; magasin d'identifiants Elytron (`credential-reference`) ; anciens fichiers supprimés ; dev inchangé. | Faible : WildFly redémarré une fois (drop-in systemd). | Corrigé |
| 61 | Moyen | `middleware/*/db/0NN_*.sql` (anciens noms) | Migrations appliquées à la main, en superutilisateur, sans historique : rien n'empêchait d'en rejouer une, d'en oublier une, ou de modifier un fichier déjà appliqué. | Ancienne procédure : « à appliquer dans cet ordre, une fois chacun, en superutilisateur ». | Flyway (`flyway_schema_history`), compte propriétaire sans superutilisateur, une transaction pour toutes les migrations en attente, contrôle d'immuabilité en CI. | Faible : schéma identique (12.3). | Corrigé |
| 62 | Faible | `middleware/db/roles.conf`, `scripts/prod/db-window.sh`, `scripts/prod/bootstrap-postgres.sh`, `scripts/lib/db.sh` | `medimage_owner` (Flyway) était membre de `audit_owner`, `platform_owner` et `iam_owner` (`INHERIT`, `SET`) en permanence : sans même `SET ROLE`, il pouvait désactiver les déclencheurs de `audit_log`, retirer la RLS forcée, remplacer la fonction de garde ou supprimer la table. Il possédait aussi le schéma `public` (`pg_database_owner`), donc le droit de supprimer tout objet du schéma. | Mesuré sur PostgreSQL 18.7 (§12.3). | **Corrigé : fenêtre de migration.** Au repos, `medimage_owner` est `NOLOGIN` et n'est membre d'aucun rôle ; le schéma `public` appartient à `platform_owner` (NOLOGIN), `medimage_owner` n'y a que `USAGE, CREATE`. Seul le script root `/usr/local/sbin/medimage-db-window` (hors de `releases/`, installé par `bootstrap-postgres.sh`) ouvre la fenêtre (`LOGIN`, appartenances) et la referme (`NOLOGIN`, appartenances retirées, sessions coupées) ; `deploy` ne peut le lancer par sudo qu'avec `open` ou `close`. Fermeture garantie : fin de `db_migrate_in_window` (réussite ou échec), piège `EXIT`/`HUP`/`INT`/`TERM` dans `activate.sh`, minuteur systemd transitoire de 15 min posé avant l'ouverture, service `medimage-db-window-boot` au démarrage. Chaque ouverture et fermeture au journal système (`journalctl -t medimage-db-window` : heure, version, demandeur, résultat), DDL journalisé (`log_statement = 'ddl'`, contrôlé par `bootstrap-postgres.sh`). La commande `info` hors fenêtre (`deploy.sh`, `create-first-admin.sh`) passe par `medimage_admin` (rôle `migration_reader` : lecture de `flyway_schema_history`). **Risque restant** : pendant la fenêtre (quelques secondes, 15 min au plus), le propriétaire garde ses droits sur la chaîne d'audit (il en possède les objets par `audit_owner`) ; un usage abusif à ce moment n'est pas empêché, seulement journalisé (DDL, ouverture). L'ancrage de la chaîne d'audit (prompt 14) détectera une modification de la chaîne. | Faible : une étape de plus au déploiement (sudo limité). | Corrigé (fenêtre), risque restant accepté jusqu'au prompt 14 |
| 63 | Moyen | sauvegardes | Copie hors du serveur à mettre en place, avec un contrôle de restauration régulier. | — | — | — | À faire (`docs/mise-en-production.md`, « Ce qui n'est pas automatisé ») |
| 64 | Faible | magasins de WildFly | Stockage des mots de passe à renforcer, pour tous les magasins ensemble. Détail tenu hors du dépôt, qui est public. | — | — | — | À faire |
| 65 | Faible | `scripts/lib/prod-checks.sh` (`pc_check_database`) | Le contrôle internet de la base écrit, à chaque passage, un événement d'audit `LOGIN_FAILURE` et un compteur de ralentissement (tenant inconnu). Aucun tenant ni compte n'est créé. | Lecture de `OAuthService` : un tenant inconnu passe par le chemin d'échec normal. | Aucune : c'est la preuve que la base répond. Un 429 (ralentissement) est accepté comme réponse de la base. | — | Accepté |
| 66 | Faible | `middleware/*/db/test/run.sh` | Les tests SQL appliquent Flyway avec le compte de la grappe de test (superutilisateur en CI) ; le chemin du compte propriétaire n'y est pas exercé. | `run.sh` : `FLYWAY_USER=$PGUSER`. | Couvert par les tests Java (`PostgresSupport` : propriétaire non superutilisateur, `DatabaseRolesTest`, `FlywayMigrationsTest`). | — | Accepté |
| 67 | Moyen | `scripts/prod/activate.sh`, `docs/mise-en-production.md` | Un retour arrière ramène le code, pas la base : une migration déjà appliquée reste. `flyway info` montre alors des migrations « Future ». | Règle de Flyway Community : pas de `undo`. | Règle écrite « étendre, utiliser, retirer » : chaque migration est compatible avec la version précédente du code ; `db_check_info` accepte « Future », refuse « Pending » et « Failed ». | Faible. | Accepté, documenté |
| 68 | Faible | `scripts/wildfly/prod.properties` | Écart avec la demande « un fichier `flyway-<base>.conf` par base » : une seule base `medimage` pour api et iam. Les tables d'iam portent des clés étrangères vers `tenant` (api), et api lit `revoked_token` (iam) ; deux bases casseraient ces liens et la sécurité au niveau des lignes commune. | `V5__iam_multi_tenant.sql` (clés étrangères vers `tenant`), `RevokedToken` lu par api. | Une base, un fichier `/etc/medimage/flyway-medimage.conf`, deux dossiers de migrations à numéros uniques. | — | Accepté, documenté |
| 69 | Moyen | `scripts/prod/bootstrap-postgres.sh`, `scripts/lib/common.sh` | Trouvé à la mise en production : après le redémarrage de `medimage-wildfly`, une écriture dans le magasin Elytron par jboss-cli a eu lieu avant que la console 127.0.0.1:9990 soit prête : connexion refusée, sortie vide lue comme du JSON par python (erreurs), alias `medimage_iam` non écrit (mot de passe déjà changé dans PostgreSQL). Une relance a réussi. | Journal de la mise en production ; `store_has_alias` passait une sortie vide à `json.loads`, et une console muette valait « alias absent ». | Attente partagée `wildfly_wait_ready` (`lib/common.sh`) : `:read-attribute(name=server-state)` doit renvoyer `running`, lu en texte, sortie vide = pas encore prête, délai maximal (180 s) puis arrêt avec le dernier état vu. Utilisée après chaque démarrage, redémarrage ou rechargement (`wait_running` : install-wildfly.sh, update-wildfly.sh, deploy.sh ; `wait_wildfly` : bootstrap-postgres.sh), et avant la première écriture du magasin. `cli_result` : code 2 sans réponse, jamais de JSON lu sur une sortie vide ; magasin et alias illisibles = arrêt, rien n'est changé. | — | Corrigé (non rejoué sur le serveur) |
| 70 | Moyen | `docs/mise-en-production.md` §3 | La §3 créait une règle NSG SSH permanente, en contradiction avec l'accès juste-à-temps de « Base de données ». Supprimée en prod. | Documentation. | §3 réécrite : aucune règle SSH permanente ; suppression de toute règle SSH permanente ; ouverture d'une règle temporaire (adresse du poste), fermeture et vérification (aucune règle sur le port 22). | — | Corrigé (documentation) |

### 12.3 Vérifications

| Contrôle | Résultat |
|---|---|
| Version de Flyway : `maven-metadata.xml` de Maven Central (`flyway-core`, `flyway-database-postgresql`) | 13.13.0 = dernière version publiée (`<release>`) ; une seule déclaration, `flyway.version` de `middleware/pom.xml` (outil et tests) |
| Outil de migration `db-migrate` (module `middleware/db`) au lieu de l'archive Redgate (~550 Mo) | `db-migrate.jar` + `lib/` : 2,36 Mo, 6 fichiers (`flyway-core`, `flyway-database-postgresql`, `flyway-database-cockroachdb` et `checker-qual` tirés par Flyway, pilote `postgresql` 42.7.15) ; module du réacteur, donc dans `cyclonedx:makeAggregateBom` et dans la revue des dépendances ; `FLYWAY_VERSION`, `FLYWAY_URL`, `FLYWAY_SHA256` et `FLYWAY_IMAGE` retirés de `versions.properties`, `db_install_flyway` retiré de `db.sh` |
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22, core 262, api 529, iam 155 tests (968), 0 échec ; 1 sauté sur le poste Windows (`DbMigrateTest.connectionFileMode`, droits POSIX : exécuté en CI sous Linux) ; `BypassAttemptsTest` 9, `EndToEndTest` 18, `StatelessBypassAttemptsTest` 8, `AuthenticationBypassTest` 49, inchangés et verts ; `IamArchitectureTest` : l'outil (`tn.medimagetrust.db`, hors WAR, sur le chemin des tests d'iam) est écarté de l'import, aucune règle changée |
| Tests PostgreSQL (`-pl iam -am test -Dgroups=postgres`, Testcontainers `postgres:18`) | succès : 37 tests, 0 sauté : `DatabaseRolesTest` 12, `DbMigrateToolTest` 3 (migrate sans effet sur une base à jour, historique et schéma identiques ; clean refusé, tables intactes ; validate et info), `FlywayMigrationsTest` 4, `PostgresRepositoriesTest` 10, `PostgresInterchangeabilityTest` 4, `SchemaValidationTest` 3, `CreateAccountTest` 1 |
| `db/test/run.sh` api et iam (PostgreSQL 18.7, conteneur jetable, outil `db-migrate.jar`, `migrate --target <n>`) | succès : api 36 (`001`) et 29 (`002`) contrôles ; iam 32 (`001`), 16 (`002`) et 23 (`003`), comme avant Flyway |
| `scripts/ci/flyway-empty-db.sh` (outil `db-migrate.jar`, PostgreSQL 18.7) | succès : validate, migrate (5, version 5), second migrate (0, version 5 inchangée), validate, info (5 appliquées, V5), clean refusé (code 2, 7 tables intactes) |
| Schéma `pg_dump --schema-only` (18.7) : anciens fichiers de `main` (psql, ordre documenté) contre Flyway V1 à V5 | identique (624 lignes) hors `flyway_schema_history` ; avec elle, seul ajout la table d'historique, aucune ligne retirée |
| Second `flyway migrate` sur la base migrée | `migrationsExecuted` = 0 ; historique : 5 lignes, toutes réussies ; schéma inchangé |
| Sauvegarde et restauration (commandes de `pg-backup.sh` et de « Étape 5 ») | `pg_dump -Fc` contrôlé par `pg_restore --list` ; rôles sans mot de passe ; restauration dans une base jetable : version 5, mêmes comptes de lignes, sécurité au niveau des lignes forcée gardée ; schéma identique à la source, sauf l'écriture des parenthèses d'une contrainte `CHECK` (même expression, réécrite par PostgreSQL au rechargement) |
| Contrôle d'immuabilité (`check-migrations-immutable.sh`) | contre `main` : succès ; dépôt jetable : migration modifiée, supprimée, version ancienne, version en double et nom invalide refusés ; nouvelle V6 acceptée |
| Image Docker `flyway/flyway` | retirée : plus aucun usage (CI, tests SQL et prod passent par l'outil). La comparaison des schémas (ligne ci-dessus) est un contrôle ponctuel, refaisable avec l'outil (`migrate` puis `pg_dump --schema-only`) |
| Java de l'outil | compilé en Java 25 (`maven.compiler.release`), comme les WAR ; lancé par le JDK 25 du serveur (`JAVA_HOME` ou `java` du PATH) ; `flyway-core` exige Java 17 (manifeste) |
| ShellCheck 0.11.0 (`-x -P SCRIPTDIR`, 25 `.sh`, dont `db-window.sh` et `db-window-test.sh`) | 0 alerte (après correction de trois SC2015 et d'un SC2034 documenté : `MIT_DB_INFO`, lu par l'appelant) |
| actionlint 1.7.12 | 0 alerte |
| Constat 62, avant correction : droits effectifs du propriétaire des migrations (PostgreSQL 18.7, base préparée comme en prod, migrée par l'outil) | appartenance à `audit_owner` avec `INHERIT` et `SET` ; sans même `SET ROLE`, acceptés dans une transaction annulée : `DISABLE TRIGGER USER` et `NO FORCE ROW LEVEL SECURITY` sur `audit_log`, remplacement de `audit_log_guard_delete()`, `DROP TABLE audit_log` ; lecture et écriture de `account` (`iam_owner`) |
| Constat 62, après correction : `scripts/ci/db-window-test.sh` (PostgreSQL 18.7, `log_statement = ddl` ; vrai `db-window.sh` en mode test, vrai `db_migrate_in_window`) | succès. Au repos (au départ, après une migration réussie, après une migration en échec, après une interruption) : connexion refusée (« not permitted to log in »), 0 appartenance ; dans une session à son nom (`SET SESSION AUTHORIZATION`), refusés : `SET ROLE audit_owner`, `DISABLE TRIGGER audit_log_insert_guard`, `DISABLE TRIGGER ALL`, `NO FORCE ROW LEVEL SECURITY`, remplacement de `audit_log_check_insert()`, `DROP TRIGGER audit_log_delete_guard`, `DROP TABLE audit_log` (avec et sans `CASCADE`) ; déclencheurs actifs et RLS forcée vérifiés. Migration réussie : 5 migrations, fenêtre refermée, piège `EXIT` de l'appelant rétabli. Migration volontairement fausse (V6 : `CREATE TABLE` puis `1/0`) : code 1, fenêtre refermée, historique inchangé, table absente. Interruption (`SIGTERM` pendant la migration) : code 143, fenêtre refermée par le piège. `info` par le compte d'administration (`migration_reader`) : réussi ; `DELETE` sur l'historique refusé. Journal PostgreSQL : `GRANT ... TO medimage_owner`, `ALTER ROLE ... LOGIN`, `NOLOGIN` et `REVOKE` présents. Premier essai : `DROP TABLE audit_log` **accepté** par la propriété du schéma `public` (`pg_database_owner`) : corrigé (schéma à `platform_owner`). Non couverts sans serveur : minuteur systemd, sudo, service de démarrage (relecture et ShellCheck seulement) |
| Règle sudo de `deploy` pour la base (`/etc/sudoers.d/medimage-db-window`, 440, validée par `visudo -cf` puis `visudo -c`) | `deploy ALL=(root) NOPASSWD: /usr/local/sbin/medimage-db-window open, /usr/local/sbin/medimage-db-window close`, plus `Defaults!/usr/local/sbin/medimage-db-window env_reset` ; le script refuse tout autre argument (code 2) et ne lit rien de l'environnement en root |
| `git grep -n -E "db/0[0-9]{2}_"` | vide |
| `gitleaks git --pre-commit --staged` (après `git add -A`, `docs/etat-avancement.md` exclu ; index rétabli ensuite) | aucune fuite (~110 Ko lus) |
| Scripts du serveur (`bootstrap-postgres.sh`, `activate.sh`, `create-first-admin.sh`, `medimage-db-window` en root avec minuteur systemd et sudo, tests de fumée) | **non lancés** (aucun serveur ; ShellCheck et relecture seulement) |

## 13. Revue de sécurité de la PWA (PR #39, `fix/pwa-securite`), constats 71 à 88

Revue du frontend ajouté par la PR #39 (fusion `c64087f`), puis corrections sur la branche `fix/pwa-securite`. Chaque
constat garde son repère de la revue (F-H : élevé, F-M : moyen, F-L : faible). Ni commit ni push.

### 13.1 Constats, corrections, tests

| N° | Repère | Gravité | Fichier(s) | Constat | Correction | Test | Statut |
|---|---|---|---|---|---|---|---|
| 71 | F-H1 | Élevé | `frontend/src/auth/password.ts`, `session.ts`, `Login.tsx` ; `middleware/iam/.../OAuthService.java`, `OAuthResource.java`, `HttpSupport.java` | La PWA envoyait `hex(SHA3-224(NFKC(mot de passe)))` alors qu'iam attend le mot de passe tel que saisi (Argon2id sur NFKC) : connexion et ré-authentification impossibles contre le vrai iam. Un refus de `/oauth/authorize` revenait en JSON brut, affiché sur l'hôte iam après la navigation de formulaire. | PWA : plus de pré-hachage, mot de passe en POST sous TLS ; `@noble/hashes` limité aux mocks (devDependencies) ; message trompeur retiré. iam : client et `redirect_uri` enregistrés → tout refus en 303 vers la `redirect_uri` de la configuration avec `error`, `state` (s'il est bien formé) et `iss` ; identifiants, TOTP, tenant inconnu ou suspendu : même `error=access_denied`, un seul Argon2id ; ralentissement : `temporarily_unavailable` avec `Retry-After` ; client ou `redirect_uri` invalides : JSON, aucune redirection. Écran de retour : `state` vérifié avant l'erreur, transit PKCE effacé, message générique. Mock aligné sur iam. | `AuthorizeErrorRedirectTest` (5, nouveau) ; `BypassAttemptsTest`, `EndToEndTest`, `TenantIsolationTest`, `InterchangeabilityTest`, `PostgresInterchangeabilityTest` adaptés (redirection exigée, `state` fixe pour comparer `Location` et en-têtes) ; `auth.test.ts` ; `e2e/connexion.spec.ts` (réussie et échouée) ; `pc_check_database` (prod) attend la redirection | Corrigé |
| 72 | F-H2 | Élevé | `frontend/security/headers.ts`, `www-headers.*.cli` ; `scripts/lib/common.sh`, `install-wildfly.sh`, `deploy.sh` | Les fichiers jboss-cli des en-têtes de la PWA n'étaient appliqués par aucun script ; un filtre existant était laissé tel quel. | `configure_wildfly` (installation) et `apply_web_config` (chaque déploiement) appliquent `www-headers.<env>.cli` ; prod : `@MIT_DOMAIN@` remplacé par `MIT_DOMAIN` (domaine de dev lu dans `dev.properties` à la génération) ; filtre existant : `write-attribute` sur `header-value`. CSP avec `require-trusted-types-for 'script'` ; `Cross-Origin-Resource-Policy: same-origin`. Service worker enregistré par une politique Trusted Types (`/sw.js` seulement), runtime Workbox inclus dans `sw.js` (sans `importScripts`, que Trusted Types bloquait) ; mode mock : politique `default` limitée à `/mockServiceWorker.js`. | `security-headers.test.ts` (fichiers à jour, domaine, `write-attribute`) ; `e2e/csp.spec.ts` (en-têtes servis ; parcours complet sans violation ni erreur de console) ; `e2e/service-worker.spec.ts` (précache sous Trusted Types) ; test de fumée `check_www_headers` ; WildFly 42 en conteneur local (13.2) | Corrigé |
| 73 | F-H3 | Élevé | `.github/workflows/ci.yml`, `.github/dependabot.yml`, `frontend/README.md`, `frontend/package.json` | Frontend absent de la CI : ni lint, ni tests, ni build ; CodeQL Java seulement ; SBOM Maven seulement ; pas de Dependabot npm. Le README annonçait `tests/check_traceability.py`, `tests/traceability.csv` et un job `traceabilite` inexistants. | Job `frontend` (Node 24 : `npm ci --ignore-scripts`, lint, types, tests, deux builds, Playwright, aucune donnée synthétique dans `dist`, artefact `frontend-dist`) ; CodeQL `java-kotlin, javascript-typescript` ; `npm sbom` joint à `sbom-cyclonedx` ; Dependabot npm hebdomadaire et regroupé ; README et script `traceability` corrigés ; checks à ajouter au ruleset dans `docs/ci-cd.md`. | ShellCheck des 61 blocs `run:` ; YAML lu ; `npm sbom --package-lock-only` local (CycloneDX 1.5) | Corrigé (ruleset : à faire dans GitHub) |
| 74 | F-M1 | Moyen | `.github/workflows/cd.yml`, `scripts/deploy.sh` | Le CD ne construisait pas la PWA : `deploy.sh` publiait la page de remplacement. | `deploy-dev` construit la PWA du même commit et publie `frontend-dist` (sommes SHA-256) ; `deploy-prod` la vérifie et la livre avec le gabarit d'en-têtes ; `deploy.sh` refuse de déployer sans `dist/index.html` et `dist/sw.js`. | Test de fumée `check_pwa` (point de montage, script du build, `sw.js`, pas la page de remplacement) | Corrigé (non lancé sans serveur) |
| 75 | F-M2 | Moyen | `scripts/wildfly/cors.cli` (nouveau), `scripts/lib/common.sh`, `scripts/deploy.sh` | `repr-digest` non autorisé au préflight (upload refusé) ; `retry-after`, `x-correlation-id`, `www-authenticate` non exposés ; toute origine sous le domaine acceptée sur api et iam (points non échappés). | `cors.cli` (comme `hsts.cli`, sans toucher aux copies des scripts fournis) : valeurs des deux filtres et prédicat `equals(%{i,Origin},'https://www.<domaine>')` des sept `filter-ref` d'api et d'iam ; idempotent, appliqué à l'installation et à chaque déploiement. Écart avec la demande : rien n'est changé dans `default-host.cli` lui-même, qui ne s'applique qu'à une installation neuve. | WildFly 42 en conteneur (13.2) ; test de fumée `check_cors` (préflight depuis www accepté ; admin, sous-domaine voisin, site étranger refusés) | Corrigé |
| 76 | F-M3 | Moyen | `frontend/src/screens/Login.tsx` | Page de connexion servie par iam à concevoir. Protection actuelle : CSP stricte avec Trusted Types (72). | — | — | Reporté (E13 du README de la PWA) |
| 77 | F-L1 | Faible | `frontend/src/screens/Login.tsx` | Transit PKCE resté dans `sessionStorage` après une connexion abandonnée. | `clearTransit()` au montage de l'écran de connexion ; la redirection d'erreur (71) le consomme aussi. | `auth.test.ts` (transit effacé après une erreur, avec ou sans `state`) ; `e2e/connexion.spec.ts` | Corrigé |
| 78 | F-L2 | Faible | `frontend/src/auth/session.ts`, `wiring.ts` | `logout()` ne révoquait rien sans jeton d'accès ; un 401 ne purgeait que l'état local (cookie de rafraîchissement encore valable, session rétablie au rechargement). | `/oauth/revoke` toujours appelé (iam révoque déjà par le seul cookie) ; 401 → `logout('expired')` ; une seule révocation pour des 401 simultanés. | `auth.test.ts` (révocation sans jeton ; 401 : une révocation, aucun rafraîchissement, `restoreSession` refusé) | Corrigé |
| 79 | F-L3 | Faible | `frontend/.gitignore` | `.env.local` et `.env.*.local` non ignorés. | `.env.local`, `.env.*.local`, `*.local` ajoutés. | — | Corrigé |
| 80 | F-L4 | Faible | `frontend/package.json`, `package-lock.json` | 4 alertes modérées (glob 11, minimatch 10, via `workbox-build`). | `overrides` : `glob` 14.0.9 (`minimatch` 11.0.18), même API `globSync`. | `npm audit --package-lock-only` : 0 ; build et e2e verts | Corrigé |
| 81 | F-L5 | Faible | `frontend/package.json` | `workbox-build` en dépendance directe sans usage. | Retiré (apporté par `vite-plugin-pwa`). | build vert | Corrigé |
| 82 | F-L6 | Faible | `frontend/package.json`, `.npmrc` | `engines` incohérent (`>=22.12`) et non imposé. | `"node": ">=24.15"`, `engine-strict=true`. | `npm ci` sur Node 24.22.3 | Corrigé |
| 83 | F-L7 | Faible | `frontend/security/headers.ts` | Durcissements CSP possibles. | Voir 72 (Trusted Types, CORP). | voir 72 | Corrigé |
| 84 | F-L8 | Faible | `frontend/src/config/etablissements.ts`, `Login.tsx`, `scripts/deploy.sh`, `cd.yml` | Tenants synthétiques figés dans le build de production. | Liste synthétique seulement dans les builds mock et test (branche éliminée au build) ; production : `/etablissements.json` fourni au déploiement (`MIT_ETABLISSEMENTS_FILE` ; prod : variable `MIT_ETABLISSEMENTS`, validée, absente = « prod non configurée »), validé côté PWA et côté script. | `config.test.ts` ; `e2e/service-worker.spec.ts` (liste lue, absente : message et bouton inactif) ; CI : aucune donnée synthétique dans `dist` ; test de fumée `check_pwa` (liste servie identique et valide) | Corrigé (liste de prod à fournir) |
| 85 | F-L9 | Faible | `frontend/src/config.ts`, `vite.config.ts` | Origines api et iam déduites du protocole de la page. | `https:` forcé hors du mode mock ; origine `http:` configurée refusée. | `config.test.ts` | Corrigé |
| 86 | — | Faible | `scripts/update-wildfly.sh` | Hors revue : ShellCheck 0.12 signale SC2337 (`grep -m1` dans un tube sous `pipefail`). | Lecture de `tag_name` par `sed` sur une chaîne (`<<<`). | ShellCheck 0.12.0 : 0 alerte | Corrigé |
| 87 | — | Faible | `scripts/wildfly/dev.properties`, `prod.properties`, `iam-properties.cli`, `scripts/lib/common.sh`, `scripts/deploy.sh` | Suite de la revue : `medimage.iam.allowed-origins` acceptait encore `https://admin.<domaine>` (page de remplacement), alors que le CORS n'accepte plus que www. `iam-properties.cli` ne changeait pas une propriété déjà présente. | Origine de la PWA seulement ; `iam-properties.cli` remplace la valeur existante (`write-attribute`) et `deploy.sh` le réapplique ; une origine admin sera ajoutée avec l'interface d'administration (`iam.md`). | `AllowedOriginsTest` (3, nouveau) ; `EndToEndTest.originRequired` (admin : 403) ; test de fumée `check_iam_origins` | Corrigé |
| 88 | — | Moyen | `middleware/iam/.../OAuthService.java`, `rest/HttpSupport.java`, `rest/OAuthResource.java` | CodeQL `java/unvalidated-url-redirection` dans `HttpSupport.errorRedirect` : le `Location` était une chaîne concaténée (redirect_uri, puis `state` de la requête encodé à la main), pour le succès comme pour le refus. | Correction suggérée par GitHub (liste de schémas et d'hôtes) écartée. `OAuthService` ne rend plus d'URL : la `redirect_uri` **enregistrée** (après comparaison exacte) et les paramètres. Une seule fonction, `HttpSupport.authorizeRedirect`, construit toutes les redirections par `UriBuilder` : gabarit fixe par nom (`code`, `error`, `state`, `iss` ; tout autre nom refusé), valeurs encodées par `buildFromMap`. Recherche dans iam et api : aucune autre valeur de requête dans un `Location`. | `RedirectSafetyTest` (4, nouveau) ; `AuthorizeErrorRedirectTest` (`Location` exact) ; `BypassAttemptsTest`, `EndToEndTest` | Corrigé (alerte à revoir après la prochaine analyse CodeQL) |

### 13.2 Vérifications

| Vérification | Résultat |
|---|---|
| WildFly 42.0.0.Final (image locale, conteneur jetable) : `default-host.cli` et `add-api.cli` intacts, puis `www-headers.dev.cli` et `cors.cli` | CSP, Referrer-Policy, COOP, CORP et nosniff servis sur www ; filtre CSP volontairement faussé puis remis à la valeur courante par un second passage ; api et iam : `https://www.medimage.localhost` reçoit `Access-Control-Allow-Origin`, `repr-digest` autorisé, en-têtes exposés ; `admin.`, `wwwxmedimage.localhost` et un site étranger : aucun en-tête CORS ; `cors.cli` rejoué : 16 opérations réussies |
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sur le poste Windows : droits POSIX), core 262, api 529, iam 167 (155 avant, + 5 de `AuthorizeErrorRedirectTest`, + 3 de `AllowedOriginsTest`, + 4 de `RedirectSafetyTest`), soit 980 tests, 0 échec |
| Tests PostgreSQL d'iam (`-pl iam -am test -Dgroups=postgres`, Testcontainers `postgres:18`, images déjà présentes) | succès : 37 tests, 0 sauté (`PostgresInterchangeabilityTest` 4, dont le ralentissement partagé par redirection) |
| `frontend/` sur Node 24.22.3 : `npm ci --ignore-scripts`, `lint`, `typecheck`, `test`, `build`, `build:mock` | succès : ESLint sans avertissement ; Vitest 18 fichiers, 106 tests ; aucune donnée synthétique dans `dist` |
| Playwright (mocks et build de production ; Edge installé sur le poste, `PW_CHANNEL=msedge`, le Chromium de Playwright n'ayant pas été téléchargé) | succès : 17 tests (connexion réussie et échouée, CSP et Trusted Types, P1–P5, stockage, service worker, établissements) |
| `npm audit --package-lock-only` | 0 vulnérabilité |
| `git grep -n -i "sha3" frontend/` | vide |
| ShellCheck 0.12.0 (`-x -P SCRIPTDIR`, tous les `*.sh` de `scripts/` et `middleware/`) et blocs `run:` de `ci.yml` et `cd.yml` (61) | 0 alerte |
| actionlint 1.7.12 (image Docker `rhysd/actionlint` déjà présente sur le poste, sans téléchargement ; ShellCheck 0.11 intégré) sur `ci.yml` et `cd.yml` | 0 erreur |
| `gitleaks git --pre-commit --staged` (après `git add -A`) | aucune fuite (~115 Ko lus) |
| Scripts de serveur (`install-wildfly.sh`, `deploy.sh` et ses nouveaux contrôles, `activate.sh`, `pc_check_database` contre un vrai iam), jobs CI et CD modifiés, ZAP sur la vraie PWA | **non lancés** (aucun serveur ni runner) ; `pc_check_database` et `validate_etablissements` essayés sur des réponses et des listes simulées |

## 14. Alertes CodeQL restantes sur `main` (`fix/codeql-alertes`), constats 89 à 94

Cinq alertes ouvertes après la fusion de la PR #42 (analyse CodeQL 2.27.7 du commit `da36f79`). Chemins lus dans le
SARIF de l'analyse. Aucune correction suggérée par GitHub n'est reprise. Ni commit ni push.

| N° | Alerte | Fichier | Constat (chemin CodeQL) | Correction | Test | Statut |
|---|---|---|---|---|---|---|
| 89 | #27 `java/unvalidated-url-redirection` | `iam/.../rest/HttpSupport.java:80` | La valeur suivie n'est pas l'adresse mais le `state` du formulaire : `form` → `AuthorizeRequest.state` → paramètres → `buildFromMap`. Il était validé par un booléen calculé plus tôt, que CodeQL ne relie pas à l'usage ; le chemin du succès n'avait aucun contrôle sur ce chemin. | Client cherché par `client_id` dans le registre (`OAuthSettings.client`), adresse enregistrée rendue (instance de la configuration). `state` : une seule source, `OAuthService.validState` (correspondance d'une expression régulière stricte qui protège directement la valeur rendue). Fonction unique de redirection : chaque valeur est contrôlée contre la forme de son nom juste avant `buildFromMap`, valeur hors forme refusée. | `RedirectSafetyTest` (6) : registre, instance de la configuration, valeurs hostiles refusées, encodage ; tests existants | Corrigé (à confirmer par la prochaine analyse) |
| 90 | #29 `js/regex/missing-regexp-anchor` | `frontend/e2e/service-worker.spec.ts:28` | `\/api\/|\.(png|…)$` : priorité trompeuse, et chemin seul (une réponse d'api.<domaine> en cache passait). | URL complète : prédicats `isShell` (même origine, `/` ou `.js/.css/.html/.webmanifest`, regex ancrée) et `isForbidden` (autre origine, `/api/`, image ou DICOM) ; auto-contrôle des prédicats sur des URL d'API et d'images. | `e2e/service-worker.spec.ts` | Corrigé |
| 91 | #28 `js/bad-tag-filter` | `frontend/tests/unit/security-headers.test.ts:65` | Regex de balise `<script>` sensible à la casse. | Analyse par `DOMParser` : un seul script, module, `src` de même origine, vide ; aucun `style`, attribut `style`, gestionnaire `on*`, URL `javascript:`, `iframe`, `object`, `embed`, `base`. | Test de l'analyse sur 13 documents hostiles (majuscules, espaces, attributs sans guillemets…) | Corrigé |
| 94 | `js/incomplete-url-scheme-check` | `frontend/tests/unit/security-headers.test.ts:85` | L'analyse HTML ne refusait que `javascript:` (liste d'interdiction). | Liste d'autorisation : chaque attribut porteur d'URL (`href`, `src`, `action`, `formaction`, `srcset`, `imagesrcset`, `poster`, `data`, `xlink:href`…, plusieurs URL pour `srcset`) est analysé par `new URL(valeur, origine de la page)` ; seule une URL `https:` de même origine est acceptée (le schéma est exigé : l'origine d'une URL `blob:` est celle qu'elle contient). Aucune URL https externe autorisée (aucun cas légitime). Redirection `meta refresh` refusée. | 14 URL hostiles (`data:`, `vbscript:`, `JaVaScRiPt:`, espace de tête, tabulation, retour à la ligne, entités HTML, `//site-etranger`, https et http étrangers, `blob:`, contrôle C0) dans `href`, `action`, `formaction`, `src` d'image et de script ; `srcset` et `imagesrcset` avec une URL étrangère, `poster`, `xlink:href` : tous détectés ; URL de même origine acceptées | Corrigé |
| 92 | #3 `java/log-injection` | `core/.../log/SafeLog.java:93` | Identifiant de corrélation (en-tête, validé `^[A-Za-z0-9-]{8,64}$`) ajouté sans passer par l'échappement ; CodeQL ne reconnaît pas l'échappement maison. | `format` passe tout par `escape` (corrélation, morceaux littéraux, valeurs). Modèle « models-as-data » : `barrierModel` `log-injection` sur `SafeLog.escape(String)` et `SafeLog.value(Object)` (`.github/codeql/extensions/medimage-java-models`), vérifié par le job `codeql`. | `SafeLogTest` (CR, LF et onze contrôles bidirectionnels dans la ligne écrite) ; `SafeLogCodeQlModelTest` (modèle aligné sur le code, barrières neutralisantes) | Corrigé (à confirmer par la prochaine analyse) |
| 93 | #2 `java/insecure-randomness` | `api/src/test/.../HmacSha256Prf.java:18` | Clé de test tirée par `new Random(TEST_SEED_BENCH)` dans `AttackBench` (sources de test). | Aucune : graine fixe voulue (banc reproductible : mêmes copies et mêmes seuils à chaque exécution). Code de production : `CryptoPrf` (HKDF) ; règle ArchUnit 8 : `java.util.Random` interdit. | `TestOnlyRandomnessTest` (classes chargées depuis `test-classes`, absentes de `target/classes` et du code de production) | À fermer : utilisé dans les tests |


## 15. Connexion PWA ↔ iam de bout en bout (`fix/pwa-iam-synchro`), constats 95 à 108

Question de départ : pourquoi la connexion échoue en prod alors que les tests de la PWA, joués contre le mock, sont
verts. Le contrat complet (ce que la PWA envoie, ce qu'iam attend) est dans `middleware/iam/docs/iam.md`, section
« Contrat avec la PWA », et dans `frontend/README.md`. iam est la référence ; aucun défaut de sécurité d'iam n'a été
trouvé dans ce contrat. Le serveur de prod n'a pas été consulté : les causes ci-dessous sont celles que le code et la
documentation rendent possibles ; les lignes « Refus … raison=… » (constat 102) diront laquelle s'applique. Ni commit
ni push.

| N° | Gravité | Fichier(s) | Écart | Correction | Test | Statut |
|---|---|---|---|---|---|---|
| 95 | Élevé | `frontend/src/config.ts`, `src/main.tsx` | PWA ouverte sur le domaine nu (l'URL de l'environnement CD est `https://<domaine>/`, servie par l'hôte www par défaut) : `redirect_uri` `https://<domaine>/connexion/retour` différente de l'adresse enregistrée, iam répond `400 invalid_request` sans retour à la PWA ; `Origin` et CORS refusés de même. | `canonicalLocation` : avant le démarrage, toute page hors `www.` (sauf mock, nom sans point, adresse IP) est redirigée vers `https://www.<domaine>` (même chemin) ; documentation : toujours `www`. | `config.test.ts` (origine canonique) ; contrat : `redirect_uri différente` → `rejected` des deux côtés | Corrigé |
| 96 | Élevé | `frontend/src/auth/credentials.ts`, `session.ts`, `Login.tsx` | iam exige l'identifiant exact `^[a-z0-9][a-z0-9._-]{2,63}$`, sans normalisation ; la PWA l'envoyait tel que saisi (« Admin », espace final, saisie automatique du téléphone) : refus générique. | `normalizeLogin` (espaces retirés, minuscules) avant l'envoi ; message de format si la saisie reste hors règle. | `auth.test.ts` ; contrat : `identifiant en majuscules` refusé par iam **et** par le mock (preuve qu'iam ne normalise pas) | Corrigé |
| 97 | Moyen | `frontend/src/auth/credentials.ts`, `Login.tsx`, `session.ts` | iam ramène le code de secours à sa forme canonique (majuscules, sans espace ni tiret) ; la PWA refusait avant l'envoi un code saisi avec espace, et le mock attendait une autre forme (`SECOURS-0001`, hors alphabet d'iam). | `canonicalRecoveryCode` (alphabet d'iam, 10 caractères) ; mock : `ABCDE-FGHJK`, comparaison canonique. | `auth.test.ts` ; contrat : code `en minuscules avec espace` → `code` des deux côtés ; e2e : connexion par code saisi en minuscules avec espace | Corrigé |
| 98 | Élevé | `frontend/src/screens/Login.tsx`, `src/mocks/iamCore.ts`, `docs/mise-en-production.md` | Première connexion d'un compte créé par `CreateAccount` : iam refuse un code de secours tant que le TOTP n'est pas confirmé ; rien ne le disait, et le mock l'acceptait (tests verts, prod refusée). | Texte fixe sous « Second facteur » (une première connexion exige un TOTP) ; mock : compte `nouveau` en attente, TOTP prioritaire dès que le champ est présent, code de secours seulement après confirmation ; procédure de prod corrigée. | contrat : `compte en attente, code de secours` → `access_denied`, `TOTP vide : le TOTP présent prime` ; e2e : refus puis première connexion TOTP, `totp_confirmed` lu en base | Corrigé |
| 99 | Moyen | `frontend/src/mocks/iamCore.ts`, `src/config/etablissements.synthetiques.json`, `.github/workflows/ci.yml` | Le mock acceptait toute `redirect_uri` en `…/connexion/retour` ; les UUID synthétiques n'avaient que des chiffres, donc « tenant en majuscules » ne pouvait pas échouer. | Liste exacte de `redirect_uri` (paramètre du constructeur) ; UUID synthétiques avec lettres (`a1111111-…-11111111111a`), contrôle du build de production mis à jour. | `iam-contract.test.ts` (`tenant en majuscules`, `redirect_uri différente`) | Corrigé |
| 100 | Moyen | `frontend/contract/iam-authorize.json` (nouveau) | Aucun test ne liait le mock à iam : chacun pouvait dériver. | Contrat partagé de 28 cas (champs, noms faux `login`/`otp`/`recovery`, formats, compte confirmé ou en attente, résultat attendu). | `IamAuthorizeContractTest` (vrai iam, 28 cas) ; `iam-contract.test.ts` (mock, 28 cas + couverture) | Corrigé |
| 101 | Moyen | `scripts/ci/e2e-iam/` (nouveau), `frontend/e2e-iam/`, `playwright.iam.config.ts`, `ci.yml`, `docs/ci-cd.md` ; `scripts/lib/common.sh` (`prepare_tls` déplacé d'`install-wildfly.sh`) | Aucune connexion contre le vrai iam en CI. | Job `e2e-iam` : PostgreSQL 18, WildFly 42 configuré par les fonctions réelles de `common.sh`, migrations par `db-migrate.jar`, comptes créés par `CreateAccount` (terminal fourni par `script`), PWA de production servie par WildFly ; images épinglées par empreinte ; secrets générés au lancement, hors dépôt, ni affichés ni publiés. | 6 scénarios Playwright (première connexion, rejeu TOTP, codes de secours, refus génériques, déconnexion avec l'ancien cookie remis) | Corrigé ; job à ajouter au ruleset |
| 102 | Moyen | `iam/.../oauth/RefusalLog.java`, `RefusalReason.java` (nouveaux), `LoginService.java`, `OAuthService.java`, `rest/OAuthResource.java`, `throttle/ThrottleStore.java` ; `core/.../AuditEventType.java`, `AuditChainFormat.java` | Un refus ne laissait aucune raison côté serveur : impossible de dire pourquoi une connexion échoue. | Ligne de journal par refus (raison, tenant, identifiant échappé, IP pseudonymisée par HMAC, corrélation) et événement `LOGIN_REFUSED` ou `TOKEN_REFUSED` (type commun `AUTH_FAILURE`) dans la chaîne du tenant ; réponse inchangée. | `RefusalReasonTest` (11 raisons de connexion, réponse identique, un Argon2id, raison absente de la réponse ; refus de jeton) ; `BypassAttemptsTest`, `EndToEndTest` ajustés ; e2e : raisons relevées dans le journal de WildFly, aucun secret | Corrigé |
| 103 | Moyen | `iam/.../oauth/RefusalReason.java`, `RefusalLog.java`, `rest/HttpSupport.java` | Trouvé par le banc : chaque ouverture de la PWA sans session tente un rafraîchissement ; journalisé et audité comme refus, n'importe quel client anonyme pouvait remplir la chaîne d'audit de la plateforme. | `NO_REFRESH` (aucun cookie) : ligne INFO, pas d'audit ; cookie en double : `BAD_REFRESH`, audité. | `RefusalReasonTest.refreshWithoutCookie` | Corrigé |
| 104 | Élevé | `iam/.../cli/CreateAccount.java` | `--etab` ou `--login` hors format passaient la validation puis échouaient sur une contrainte SQL : « Base de données d'iam indisponible », compte non créé, cause invisible. | Règles de la base vérifiées avant toute connexion ; message précis par refus (identifiant, établissement, rôle inconnu, tenant mal formé, inconnu ou suspendu, identifiant déjà pris) ; `--help` décrit les formats ; une erreur d'écriture dit « Écriture refusée par la base ». | `CreateAccountTest` (`preciseInputProblems`, `duplicateLoginRefused`, tenant inconnu ou suspendu) | Corrigé |
| 105 | Moyen | `iam/.../cli/AccountAdmin.java` (nouveau), `store/*`, `V6__iam_account_admin.sql` ; `scripts/prod/add-account.sh`, `disable-account.sh`, `reset-mfa.sh` (nouveaux), `create-first-admin.sh`, `scripts/lib/iam-tool.sh` (nouveau) | Aucun moyen d'ajouter un compte en prod hors premier administrateur, de désactiver un compte, ni de renouveler un second facteur. | Trois scripts (deploy, terminal, base à jour, version active) ; colonne `disabled` vérifiée à la connexion, à l'échange, au rafraîchissement (famille révoquée) et à `/reauth` ; audit `ACCOUNT_ADMIN` écrit avant le changement. | `AccountAdminTest` (4) ; `PostgresRepositoriesTest.accountAdministrationRights` ; ShellCheck | Corrigé |
| 106 | Faible | `frontend/src/auth/password.ts` (supprimé), `Login.tsx`, `ReauthDialog.tsx` | La PWA refusait elle-même un mot de passe hors 12 à 128 caractères : règle en double, source d'écart. | Seul « champ requis » reste ; iam juge. | `auth.test.ts` (mot de passe court envoyé tel quel) ; contrat : `mot de passe trop court` → `access_denied` des deux côtés | Corrigé |
| 107 | Faible | `docs/mise-en-production.md` | La procédure disait « saisir l'identifiant du tenant » et « PWA admin » ; migrations 1 à 5. | Tenant ajouté à `MIT_ETABLISSEMENTS` puis redéploiement ; `https://www.<domaine>/connexion` ; migrations 1 à 6 ; section « Comptes » (ajout, désactivation, second facteur, remplacement d'un administrateur, lecture des raisons de refus). | relecture | Corrigé |
| 108 | Faible | `frontend/src/auth/session.ts` | La PWA ne vérifiait pas `iss` (RFC 9207). | Une seule valeur, égale à l'origine d'iam, sinon la réponse est refusée. | — | Corrigé depuis |

### 15.1 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sur le poste Windows : droits POSIX), core 265, api 531, iam 206 (169 avant : + 28 `IamAuthorizeContractTest`, + 3 `RefusalReasonTest`, + 4 `AccountAdminTest`, + 2 `CreateAccountTest`), soit 1 024 tests, 0 échec |
| Tests PostgreSQL d'iam (`-pl iam -am test -Dgroups=postgres`, Testcontainers `postgres:18`) | succès : 37 tests du paquet `it` (dont `accountAdministrationRights`) et `CreateAccountTest.onPostgres`, 0 sauté ; migration V6 appliquée |
| `frontend/` sur Node 24 : `npm ci --ignore-scripts`, `lint`, `typecheck`, `test`, `build`, `build:mock` | succès : ESLint sans avertissement ; Vitest 19 fichiers, 141 tests (dont 29 `iam-contract.test.ts`) ; aucune donnée synthétique dans `dist`. `roni.test.tsx` a échoué une fois pendant que Maven chargeait le poste (délai d'attente), puis passé seul et dans la suite complète |
| Playwright, mocks et build de production (`PW_CHANNEL=msedge`) | succès : 17 tests |
| Banc de bout en bout `scripts/ci/e2e-iam/run.sh all` (Docker Desktop, images épinglées déjà présentes) | succès : 6 scénarios contre le vrai iam ; raisons relevées dans le journal de WildFly (`RECOVERY_ON_PENDING`, `TOTP_REPLAY`, `BAD_RECOVERY`, `BAD_PASSWORD`, `BAD_TOTP`, `UNKNOWN_LOGIN`, `REFRESH_REUSE`) ; aucun mot de passe, secret TOTP ni code de secours dans le journal de WildFly ni dans la sortie du banc ; conteneurs, volumes et fichier des comptes supprimés |
| ShellCheck 0.12.0 (`-x -P SCRIPTDIR`, 34 `*.sh` de `scripts/` et `middleware/`) | 0 alerte |
| actionlint (image Docker `rhysd/actionlint` déjà présente) sur `ci.yml` et `cd.yml` | 0 erreur |
| `gitleaks git --pre-commit --staged` (après `git add -A`) | aucune fuite (un faux positif corrigé : mot de passe faux du test de contrat désormais dérivé pendant le test) |
| Job `e2e-iam` sur un runner GitHub | **non lancé** (ni commit ni push) |

## 16. Endpoints métier (`feat/endpoints-metier`), phase 1 : socle, constats 109 à 126

Socle seulement : schéma, droits, clés, stockage, outils. Aucun endpoint métier n'est encore servi (phases 2 à 5). Le
serveur de prod n'a pas été touché. Ni commit ni push.

### 16.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| Données métier persistantes, cloisonnées par établissement, rôle applicatif sans DDL ni `BYPASSRLS` | `V7__api_core.sql`, `V8__api_emission_exchange.sql` ; rôles `api_owner`, `api_app`, `api_admin` ; `middleware/api/docs/schema.md` | `003_api_business_test.sql` ; `ApiPostgresTest` ; `DatabaseRolesTest` (aucune table sans `ENABLE` + `FORCE`, sauf `tenant`) |
| Dépôts Jakarta Data, plus de registre en mémoire en production | `api/data/*Repository`, `PostgresAuditStore`, `PostgresKeyRegistry` | `ApiPostgresTest`, `ApiPersistenceXmlTest` |
| Matrice des droits en source unique, parcourue en entier ; autre tenant : 404 | `AccessMatrix`, `AccessMatrixFeature`, `AccessMatrixFilter` ; `middleware/api/docs/droits.md` | `AccessMatrixTest` : chaque rôle × chaque endpoint du contrat |
| Dépôt chez un autre établissement, sans lecture possible | `tenant_exchange`, `deposit_reception` (`SECURITY DEFINER`) | `003_api_business_test.sql`, `ApiPostgresTest` (dépôts croisés simultanés) |
| Rôle dédié à l'API des comptes, jamais `iam_admin` dans WildFly | rôle `iam_account_manager` créé par `roles.conf` ; droits et code en phase 4a | — (phase 4a) |
| KEK par établissement, kid unique sur la plateforme, export chiffré et restauration | `KekStore`, `TenantKeyProvider`, `KekArchive`, `ApiAdmin` (`key-new`, `key-export`, `key-restore`) | `KekStoreTest`, `KekArchiveTest`, `ApiAdminPostgresTest.exportAndRestore`, banc `e2e-iam` |
| Fichiers chiffrés hors de `releases/`, noms aléatoires, compte `deploy` seul | `EncryptedFileStore` ; `middleware/api/docs/stockage.md` | `EncryptedFileStoreTest` (droits POSIX : sous Linux) |
| Tas explicite, file bornée, 503 avec `Retry-After` | `tune_api_conf` (`common.sh`), `ProcessingQueue` | `ProcessingQueueTest`, banc (`wildfly.sh check-api`) |
| Ordre des étapes du serveur, script idempotent | `prepare-api.sh`, arrêt d'`activate.sh` avant la migration ; `docs/mise-en-production.md` | banc pour les fonctions communes ; `prepare-api.sh` lui-même jamais exécuté sur un serveur |

### 16.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 109 | Moyen | api, contrat de la PWA | Un rôle interdit recevait 403 : la réponse révélait que l'endpoint ou la ressource existe. | 404 partout sur les endpoints métier, même corps que « ressource absente », événement `ACCESS_DENIED`. | `AccessMatrixTest` | Corrigé côté serveur ; contrat et mock : phases 2 à 5 |
| 110 | Moyen | core : `WebApplicationExceptionMapper` | Un 403 levé par le serveur ou un cadre ne laissait aucune trace. | Événement `ACCESS_DENIED` ; audit impossible : 503. | `ExceptionMappersTest` | Corrigé |
| 111 | Faible | `PostgresAuditStore`, V7 | Constat 55 : genèse à zéro d'une chaîne antérieure à V2. | `audit_chain_genesis()`. | `003_api_business_test.sql`, `ApiPostgresTest` | Corrigé |
| 112 | Élevé | api | Le journal d'audit et les alertes d'api étaient en mémoire : perdus à chaque redémarrage. | Chaîne dans `audit_log` ; alertes inscrites dans la chaîne. | `ApiPostgresTest` | Corrigé |
| 113 | Moyen | KEK | Le dossier (§8.2, §8.6) demande un credential store à mot de passe masqué. Ici : key-store PKCS#12, mot de passe dans un fichier 600, l'environnement de WildFly et `standalone.xml`. | Credential store Elytron à mot de passe masqué (section 17, constat 128). | `KekStoreTest`, banc | Corrigé en phase 2 |
| 114 | Faible | ordre des étapes | La demande voulait la KEK avant la migration. Le kid vient d'une séquence créée par V7. | Magasin, mot de passe et rôles SQL avant ; KEK juste après. Sans KEK, import et émission refusés. | — | Écart accepté |
| 115 | Moyen | KEK | La perte du serveur sans export des KEK rend tous les fichiers illisibles. Rien n'oblige à faire l'export. | Procédure écrite ; à faire après chaque `key-new`. | `exportAndRestore` | Procédure manuelle |
| 116 | Moyen | sauvegardes | Copie hors du serveur à mettre en place (constat 63). | — | — | À faire |
| 117 | Moyen | conservation | Aucune suppression ni durée de conservation des images en v1. La loi organique tunisienne n° 2004-63 du 27 juillet 2004 (protection des données à caractère personnel) encadre la conservation. | Rien en v1, par décision. À définir avec le responsable du traitement : durée, suppression, preuve de la suppression. | — | Écart noté |
| 118 | Moyen | alertes | Compteurs des alertes dans l'application. | Compteurs en base (V16), aucun dans l'application. | `ActivityAlertsPostgresTest`, `SignInAlertsPostgresTest` | Corrigé (section 26) |
| 119 | Faible | audit | Pas de type d'événement pour l'annuaire, les protocoles et les relations d'échange. | Audités en `ROLE_CHANGE`, avec une ressource distincte. Un type dédié demande une migration. | `ApiAdminPostgresTest` | Écart assumé |
| 120 | Moyen | iam : `CreateAccount` | Un compte peut cumuler administrateur et responsable sécurité : une seule personne peut agir et surveiller. | Phase 4a. | — | Ouvert |
| 121 | Moyen | api : `DicomWriter` | Refuse d'écrire une copie non marquée : l'émission dégradée est impossible en l'état. | Phase 3a. | — | Ouvert |
| 122 | Faible | contrat de la PWA | 12 motifs de vérification au contrat, 8 dans `VerificationReason`. | Contrat corrigé en phase 3b. | — | Ouvert |
| 123 | Faible | stockage | Un arrêt brutal entre le fichier et la ligne en base laisse un fichier chiffré sans ligne. Les fichiers temporaires ne sont pas encore nettoyés au démarrage. | Nettoyage branché en phase 2 ; contrôle quotidien en phase 4b. | `EncryptedFileStoreTest.cleanTemporaries` | Nettoyage branché au démarrage (phase 2) ; contrôle quotidien ouvert |
| 124 | Faible | annuaire | `recipient-add` ne vérifie pas que le compte destinataire a un rôle de réception. | Phase 3a. | — | Ouvert |
| 125 | Moyen | réception | Une copie déposée ailleurs reste chiffrée sous la KEK de l'émetteur, que `TenantKeyProvider` refuse au destinataire. | Décidé : en phase 3a, re-chiffrement au dépôt avec la KEK du destinataire, en une seule opération atomique, sans copie en clair sur le disque. | — | Ouvert (phase 3a) |
| 126 | Faible | mémoire | Tas de 2,5 Go, 4 traitements et 3 envois : valeurs calculées, pas mesurées. | Mesure avec des tailles réelles en phases 2 et 3. | — | Ouvert |

### 16.3 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sous Windows : droits POSIX), core 266 (265 avant), api 560 (531 avant ; 1 sauté, même raison), iam 206 |
| Tests POSIX du stockage et du magasin des KEK, sous Linux (conteneur) | succès : 10 tests, 0 sauté |
| Groupe `postgres` (`-pl api,iam`, Testcontainers `postgres:18`) | succès : api 20 (nouveaux), iam 38, 0 sauté |
| SQL : `api/db/test/run.sh`, `iam/db/test/run.sh` | succès : 116 et 71 contrôles |
| `flyway-empty-db.sh`, `db-window-test.sh`, `check-migrations-immutable.sh main` | succès : 8 migrations sur base vide ; V1 à V6 inchangées |
| `frontend/` : `lint`, `typecheck`, Vitest | succès : 141 tests (frontend inchangé) |
| Playwright, mocks et build de production | succès : 17 tests |
| Banc réel `scripts/ci/e2e-iam/run.sh all` | succès : 6 scénarios ; KEK créée, exportée, restaurée dans un magasin vide ; tas et répertoire de données contrôlés |
| ShellCheck (38 scripts), actionlint, gitleaks (fichiers modifiés) | 0 alerte |
| CI GitHub, `prepare-api.sh`, `api-admin.sh` et copie des fichiers sur le vrai serveur | **non lancés** |

Trouvé par ces vérifications et corrigé, dans les tests seulement : avec une grappe fournie par `MEDIMAGE_TEST_PG_URL`,
`PostgresSupport` appliquait les migrations en superutilisateur (sans effet en CI, qui utilise Testcontainers) ; le test
« écriture d'audit refusée » utilisait le compte d'api, qui a maintenant ce droit : il utilise un compte sans rôle.

## 17. Endpoints métier (`feat/endpoints-metier`), phase 2 : import et RONI, constats 127 à 141

Import, liste, lecture, aperçu, masque et décision servis par la vraie api. Détail : `middleware/api/docs/images.md`.
Aucune migration nouvelle. Le serveur de prod n'a pas été touché. Ni commit ni push.

### 17.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| CU02, SEC-F01 à F04 : import contrôlé, empreinte recalculée | `ImageResource`, `ImageService`, `DicomReader` | `ImageResourceTest`, `ImagePostgresTest`, banc |
| SEC03 : autre établissement introuvable | tenant du jeton (Hibernate et RLS), 404 uniforme | `ImagePostgresTest.otherTenant`, banc (deux établissements) |
| CU16, SEC-M02 : décision humaine, attestation, motif de la liste fermée | `RoniDecision`, garde de la base (V7) | `ImageResourceTest`, `ImagePostgresTest` (dont deux décisions en même temps) |
| SEC-M04 : image non marquable jamais forcée | motifs de l'analyse | `ImagePostgresTest.notMarkable` |
| SEC04 : aperçu sans métadonnée ni cache | `PreviewRenderer`, `@NoStore` | `PreviewRendererTest`, banc |
| SEC08 : mémoire et places bornées, 503 | `ProcessingQueue` (3 envois, 2 rendus) | `ProcessingQueueTest`, `ImageResourceTest`, banc (charge) |
| Audit d'abord, sans donnée du fichier | `IMPORT`, `RONI_VALIDATED`, `RONI_REFUSED` | `AuditAdaptersTest`, `ImagePostgresTest`, banc |
| KEK dans un credential store à mot de passe masqué (§8.2, §8.6) | `KekStore`, `MaskedStorePassword`, `KekStoreInit`, `api-keys.cli` | `KekStoreTest`, `MaskedStorePasswordTest`, banc |

### 17.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 127 | Moyen | test Playwright P3 | Échec en CI : le champ « Image » était rempli dans l'écran précédent pendant le changement d'écran. Ni le contrat, ni le mock, ni les motifs n'avaient changé. | `nav()` attend l'écran demandé. Aucune assertion affaiblie. | P1 à P5, séquence de la CI | Corrigé ; à confirmer par la CI |
| 128 | Moyen | KEK | Constat 113. | Credential store Elytron, mot de passe masqué. **Le masquage n'est pas une protection** : voir `stockage.md`. | `KekStoreTest`, banc | Corrigé, limite écrite |
| 129 | Élevé | dev et banc | La JVM de WildFly ne reconnaissait pas le certificat autosigné d'iam : api refusait **tous** les jetons (échec fermé). Jamais vu, car aucun scénario n'appelait api avec un jeton. | `tune_dev_trust`, en dev seulement ; nom d'iam résolu dans le banc. | banc | Corrigé |
| 130 | Élevé | WildFly, HTTP/2 | Un envoi de 72 Mo prenait plus d'une minute, et plusieurs envois se bloquaient : fenêtre de réception de 64 Kio partagée par la connexion. Portée à 1 Mio, l'envoi se bloque complètement. | HTTP/1.1 seulement (`limits.http2=false`), confirmé par les mesures de la section 18.3. | banc | Corrigé |
| 131 | Moyen | import | Un envoi refusé en 503 sans lire le corps : la connexion était souvent coupée et le client perdait la réponse. | Corps lu et jeté, sans le garder. | `ImageResourceTest.uploadsAreBounded`, banc | Corrigé |
| 132 | Moyen | import | Un envoi très lent pouvait garder une place sans limite de durée totale. | 120 s au total, puis 408. Un corps totalement muet dépend du délai de lecture de WildFly (120 s). | `ImageResourceTest.slowUpload` | Corrigé |
| 133 | Moyen | contrat | `Image.libelle` venait du fichier et pouvait porter un nom. | Retiré ; libellé fait de la modalité, des dimensions, de la date et d'un identifiant court. `CopieRecue.libelle` retiré en phase 3a. | `xss.test.tsx`, `csp.spec.ts` | Corrigé |
| 134 | Moyen | contrat | Le motif de refus était un texte libre. | Liste fermée ; attestation obligatoire pour valider. | `roni.test.tsx`, `ImageResourceTest` | Corrigé |
| 135 | Moyen | aperçu | Une image à annotation incrustée déclarée pouvait être affichée. | 409, et la PWA ne demande pas l'aperçu. | `ImagePostgresTest.notMarkable`, `roni.test.tsx` | Corrigé |
| 136 | Moyen | aperçu | Un texte incrusté **non déclaré** n'est pas détecté : la personne qui valide le voit à l'écran. | Attestation humaine. Pas de détection automatique en v1. | — | Écart assumé |
| 137 | Faible | dossier | La RONI devait être analysée après l'import. | Analyse pendant l'import : un seul décodage, aucune image oubliée après un arrêt. | `ImagePostgresTest` | Écart validé |
| 138 | Faible | référence de dossier | Qui la voit ? | Clinicien seulement, à l'import et à la lecture d'une image ; jamais dans la liste. | `ImagePostgresTest` | Validé |
| 139 | Faible | RONI | La même personne peut importer et valider ; un refus est définitif, l'image se réimporte. | Politique de l'établissement « deuxième personne », désactivée par défaut ; refus définitif validé. | `ImagePostgresTest.secondPerson`, SQL `004`, banc | Corrigé (section 18) |
| 140 | Faible | liste | 200 images les plus récentes, sans page suivante. | Pagination par curseur. | `ImagePostgresTest.pages`, `PageTest`, `pages.test.tsx` | Corrigé (section 18) |
| 141 | Faible | établissement sans KEK | L'import répond 500, corps générique ; rien n'est enregistré. | 503 « service non configuré », audit, alerte. | `ImagePostgresTest.siteWithoutKey`, banc | Corrigé (section 18) |

### 17.3 Contrat de la PWA

`frontend/openapi/medimage.yaml`, la PWA, le mock et leurs tests ont changé ensemble : `libelle` retiré,
`referenceDossier` ajouté, `MG` et Implicit VR ajoutés, motifs de refus fermés, attestation, 408 à l'import, 409 et 503
à l'aperçu, 404 et 503 au masque.

### 17.4 Mesure de la charge

Banc local, WildFly 42 en conteneur, images de 6 000 × 6 000 pixels (72 Mo, la taille maximale), une connexion par appel :
cinq envois et quatre rendus en même temps, trois fois de suite.

| Tas maximal | Import seul | Envois simultanés | Pic de l'ancienne génération | Mémoire épuisée |
|---|---|---|---|---|
| 2 560 Mio (réglage livré) | 1,9 s | 3 acceptés en 3,2 s au plus, 2 refusés en 503 | 1 878 Mio | non |
| 2 000 Mio | 2,0 s | idem | 1 824 Mio | non |
| 1 500 Mio | 1,9 s | idem | 1 370 Mio | non |

Le réglage livré garde donc environ 1 Go pour les traitements de la phase 3, à mesurer alors. Une VM de prod plus lente
donnera d'autres durées.

### 17.5 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sous Windows : droits POSIX), core 266, api 593 (560 avant ; 1 sauté, même raison), iam 206 |
| Tests du stockage et du magasin des KEK sous Linux (conteneur, compte sans privilège) | succès : 20 tests, 0 sauté |
| Groupe `postgres` (`-pl api,iam`, Testcontainers `postgres:18`) | succès : api 28 (20 avant), iam 38, 0 sauté |
| SQL : `api/db/test/run.sh`, `iam/db/test/run.sh`, `flyway-empty-db.sh`, `db-window-test.sh` | succès : 116 et 71 contrôles ; 8 migrations, aucune modifiée |
| `frontend/` : `lint`, `typecheck`, Vitest | succès : 142 tests (141 avant) |
| Playwright, séquence de la CI (`CI=true`, un seul worker, `PW_CHANNEL=msedge` sous Windows) | succès : 17 tests |
| Banc réel `scripts/ci/e2e-iam/run.sh all` | succès : 9 scénarios (6 avant) ; charge à taille maximale ; KEK exportée et restaurée |
| `check-hibernate-wildfly.sh` | Hibernate et Elytron alignés sur WildFly 42.0.0.Final |
| ShellCheck (38 scripts), actionlint, gitleaks (fichiers modifiés) | 0 alerte |
| CI GitHub, Chromium sous Linux, `prepare-api.sh` et réglages sur le vrai serveur | **non lancés** |

## 18. Endpoints métier (`feat/endpoints-metier`), phase 3a : émission et réception, constats 142 à 159

Quatre décisions sur la phase 2, puis émission clinique et réception entre deux établissements. Détail :
`middleware/api/docs/emission.md`. Migration nouvelle : V9. Le serveur de prod n'a pas été touché. Ni commit ni push.

### 18.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| Validation par une deuxième personne, au choix de l'établissement | `tenant_policy.second_person_required`, règle de la base et 409 typé, commande `second-person` | `ImagePostgresTest.secondPerson` (activée et désactivée), SQL `004`, `roni.test.tsx`, banc |
| Établissement sans KEK : refus explicite | `ServiceNotConfiguredException`, 503 typé, `SERVICE_NOT_CONFIGURED`, alerte | `ImagePostgresTest.siteWithoutKey`, `EmissionPostgresTest.notConfigured`, `ImageResourceTest.notConfigured`, banc |
| Pagination par curseur (images et copies reçues) | `Page`, `{images, suivant}`, `{copies, suivant}` | `PageTest`, `ImagePostgresTest.pages`, `pages.test.tsx`, `contract.test.ts` |
| CU03, SEC-M03 : copie marquée, relue avant dépôt | `EmissionService`, `CopyMaker` | `CopyMakerTest`, `EmissionPostgresTest`, banc |
| Dépôt chiffré sous la KEK du destinataire, atomique | `DepositKeyProvider`, `deposit_targets()`, `deposit_reception()` (V9) | `EmissionPostgresTest`, SQL `004`, banc |
| SEC-D08 : mode dégradé jamais silencieux | alerte écrite par la base avec le dépôt ; un marquage en échec annule | `EmissionPostgresTest`, SQL `004`, `emission.test.tsx`, banc |
| SEC-D05 : 64 destinataires par image | déclencheur `emission_check_recipients`, 409 typé | `EmissionPostgresTest.recipientLimit`, SQL `004` |
| SEC03, CU15 : destinataire seulement, lecture journalisée | `ReceptionService`, `COPY_VIEWED`, `COPY_DOWNLOADED` | `EmissionPostgresTest`, `AccessMatrixTest`, banc |
| SEC05 : fichier altéré | empreinte à chaque lecture, `ORIGINAL_HASH_MISMATCH`, alerte A6 | `ImagePostgresTest`, `EmissionPostgresTest` |

### 18.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 142 | Élevé | V8, dépôt | La réception reprenait le fichier et le kid de l'émetteur : le destinataire n'aurait pas pu la déchiffrer sans la KEK d'un autre établissement. | V9 : fichier distinct, chiffré avec la KEK active du destinataire ; la base refuse tout autre kid. | SQL `004`, banc | Corrigé |
| 143 | Moyen | mode dégradé | Une alerte écrite après l'émission pouvait manquer si le serveur s'arrêtait entre les deux. | Événement et alerte dans la transaction du dépôt. | SQL `004` | Corrigé |
| 144 | Moyen | WildFly, HTTP/2 | La fenêtre agrandie ne règle rien. | Mesures en 18.3 ; HTTP/1.1 gardé. | banc | Tranché |
| 145 | Moyen | mode dégradé | Une image à annotation incrustée déclarée peut sortir non marquée, si l'établissement l'a permis : un nom peut être lisible dans les pixels. | Émission refusée par défaut ; politique à part et motif fermé pour l'autoriser. Aperçu refusé au destinataire ; interdit en recherche. | `EmissionPostgresTest` | Corrigé (section 19) |
| 146 | Faible | audit | Aucun type pour une consultation de copie ni pour un service non configuré. | `COPY_VIEWED` et `SERVICE_NOT_CONFIGURED`, ajoutés par V9. Les entrées existantes ne changent pas. | `AuditSchemaSyncTest` | Corrigé |
| 147 | Faible | contrat | Le téléchargement ne prévoyait ni saturation ni conflit. | 409 et 503 ajoutés à l'aperçu et à la copie ; motifs d'annulation en liste fermée ; `degradee` toujours présent. | `contract.test.ts` | Corrigé |
| 148 | Faible | suivi | Une émission en cours lors d'un arrêt du serveur n'est pas reprise. | Dite annulée après 5 min ; rien n'a été déposé. À redemander. | `EmissionPostgresTest` | Écart assumé |
| 149 | Faible | stockage | Un arrêt brutal entre l'écriture des fichiers et la transaction laisse deux fichiers chiffrés sans ligne. | Contrôle quotidien, phase 4b. | — | Ouvert |
| 150 | Faible | relation fermée | Une copie déjà reçue reste lisible après la fermeture de la relation d'échange. | Rappel d'une copie impossible une fois téléchargée ; documenté. Fermeture journalisée. | `EmissionPostgresTest` | Accepté (section 19) |
| 151 | Faible | politique dégradée | L'établissement destinataire ne peut pas refuser les copies non marquées ; seul l'émetteur décide. | Politique « refuser les copies non marquées », vérifiée par la fonction de dépôt. | `EmissionPostgresTest` | Corrigé (section 19) |
| 152 | Moyen | validité des clés | W date une émission à la seconde entière, la clé débutait à la microseconde : une émission faite dans la seconde de création de la clé était annulée. | Début de validité à la seconde entière. | `ApiAdminPostgresTest.keyRotation` | Corrigé |
| 153 | Faible | banc | Le test du message générique lisait l'écran parfois avant l'arrivée de la liste des établissements. | Il attend l'écran complet ; l'assertion compare les textes. | banc | Corrigé |
| 154 | Moyen | archive des KEK | Alerte CodeQL (calcul sur une donnée non fiable). Les paramètres Argon2id lus dans le fichier pouvaient demander jusqu'à 1 Gio et 10 passes avant toute authentification ; 65 536 KEK auraient écrit un compteur à 0 ; le fichier pouvait grandir entre la mesure de sa taille et sa lecture. | Longueur, version, puis chaque nombre borné avant tout calcul ; paramètres égaux à ceux que la version écrit ; 65 535 KEK au plus ; `addExact` et `multiplyExact` ; lecture bornée ; un seul message de refus. | `KekArchiveTest` (archives forgées), `ApiAdminPostgresTest.exportAndRestore` | Corrigé |
| 155 | Moyen | charge W | La date de W, lue avant la signature, n'était pas bornée : une valeur hors de l'intervalle de Java levait une exception non prévue dans `verifyWatermark`. | Date entre 1970 et 9999, sinon « preuve absente ». | `WatermarkMessagesTest.dateHorsPlage`, `WatermarkServiceTest.dateDeWHorsDeLIntervalleRefuseeSansException` | Corrigé |
| 156 | Faible | fichiers chiffrés, ancrages | Un fichier remplacé sur le disque était lu en entier, quelle que soit sa taille. | Taille bornée avant l'allocation (80 Mio en clair) ; ancrage : 123 octets lus au plus. | `EncryptedFileStoreTest.boundedSize`, `AnchorTest` | Corrigé |
| 157 | Info | autres lecteurs binaires | Jeton S (64 octets), W (208), ancrage (122), curseur de page (24), secret TOTP : taille fixe, vérifiée avant la lecture. DICOM : tailles et dimensions bornées avant l'allocation. Jetons PASETO et jeu de clés : longueur plafonnée. | Calculs restants de `CopyMaker`, `DicomWriter`, `PreviewRenderer` et `AesGcm` rendus exacts, par prudence : leurs entrées étaient déjà bornées. | tests existants | Vérifié |
| 158 | Moyen | banc | Alerte CodeQL (validation du certificat désactivée) : `rejectUnauthorized: false` dans les appels directs, et `ignoreHTTPSErrors: true` dans le navigateur. | Validation active. Node : `NODE_EXTRA_CA_CERTS`, nom compris. Navigateur : confiance à la seule clé publique du certificat de dev ; nom et dates contrôlés par Node avant le premier scénario. Rien d'installé sur le poste. | `certificat-iam.spec.ts` : autre certificat ou autre nom, refus | Corrigé |
| 159 | Info | tout le dépôt | Recherche des validations TLS désactivées (frontend, scripts, Java, workflows) : aucune autre. | `LoadBench` : magasin de confiance ; `deploy.sh` : `--cacert` ; vérifications de production : `-verify_return_error`. | — | Vérifié |

### 18.3 HTTP/2 : mesures

Même envoi de 72 Mo (image synthétique), banc local, WildFly 42 en conteneur.

| Réglage de l'écouteur HTTPS | Un envoi, client direct | Trois envois ensemble, client direct | Depuis le navigateur |
|---|---|---|---|
| HTTP/2 par défaut (fenêtre 65 535 octets, trame 16 Kio) | 4,4 à 5,4 s | 2 sur 3 coupés, le troisième en 12,3 à 14,6 s | plus de 20 s, délai dépassé |
| `http2-initial-window-size` 4 Mio | bloqué (plus de 20 s) | bloqué | bloqué |
| `http2-initial-window-size` 16 Mio | bloqué | bloqué | bloqué |
| 16 Mio et `http2-max-frame-size` 1 Mio | bloqué | bloqué | bloqué |
| **HTTP/1.1** | **2,0 s** | **7,1 à 7,2 s** | **aucun échec** |

Cause : en HTTP/2, la connexion a sa propre fenêtre, de 65 535 octets au départ quel que soit le réglage. Undertow
n'agrandit que la fenêtre de chaque flux. Avec 4 ou 16 Mio, le client voit celle de la connexion tomber à 0 et ne plus se
rouvrir : l'envoi s'arrête. Aucun attribut de l'écouteur ne change la fenêtre de la connexion. HTTP/2 reste
donc désactivé. À remesurer à chaque montée de version de WildFly.

### 18.4 Mesure de la charge

Pire cas joué par le banc : quatre émissions demandées ensemble (deux calculées à la fois), trois envois et deux aperçus,
images de 6 000 × 6 000 pixels (72 Mo).

| Tas maximal | Quatre émissions finies en | Pic de l'ancienne génération | Mémoire épuisée |
|---|---|---|---|
| 2 560 Mio (réglage livré) | 9,2 s | 2 520 Mio | non |
| 2 000 Mio | 9,1 s | 1 988 Mio | non |

Le pic suit la taille du tas : il compte aussi des objets morts, pas encore ramassés. La même charge passe avec 2 000 Mio,
donc le réglage livré garde au moins 560 Mio. **Non mesuré** : la même charge avec deux téléchargements en plus, et une VM de
prod plus lente.

### 18.5 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sous Windows : droits POSIX), core 266, api 615 (593 avant ; 1 sauté, même raison), iam 206 |
| Groupe `postgres` (`-pl api,iam`, Testcontainers `postgres:18`) | succès : api 48 (28 avant), iam 38, 0 sauté |
| SQL : `api/db/test/run.sh`, `iam/db/test/run.sh`, `flyway-empty-db.sh`, `db-window-test.sh` | succès : 134 (116 avant) et 71 contrôles ; 9 migrations, V1 à V8 inchangées |
| `frontend/` : `lint`, `typecheck`, Vitest, deux builds | succès : 150 tests (142 avant) |
| Playwright, séquence de la CI (`CI=true`, un seul worker, `PW_CHANNEL=msedge` sous Windows) | succès : 17 tests |
| Banc réel `scripts/ci/e2e-iam/run.sh all` | succès : 18 scénarios (9 avant), dont émission et réception entre deux établissements, et refus d'un autre certificat ; pic du tas 2 515 Mio sur 2 560 |
| `check-hibernate-wildfly.sh` | Hibernate et Elytron alignés sur WildFly 42.0.0.Final |
| ShellCheck (39 scripts), actionlint, gitleaks (contenu de l'index simulé) | 0 alerte |
| CI GitHub, Chromium sous Linux, `prepare-api.sh` et réglages sur le vrai serveur | **non lancés** |


## 19. Endpoints métier (`feat/endpoints-metier`), phase 3b : recherche, vérification, extraction, analyse, constats 160 à 174

Quatre décisions sur la phase 3a, puis export de recherche, vérification, extraction du lien et analyse d'une fuite. Détail :
`middleware/api/docs/emission.md` et `controle-copies.md`. Migration nouvelle : V10. Le serveur de prod n'a pas été touché. Ni
commit ni push.

### 19.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| Texte incrusté : refus par défaut ; politique et motif fermé pour l'autoriser | `burned_in_emission_allowed`, `emission.unmarked_reason`, règle de la base, commande `burned-in` | `EmissionPostgresTest` (refusé, autorisé, retiré), SQL `005`, `emission.test.tsx`, Playwright P3 |
| Le destinataire peut refuser les copies non marquées | `reject_unmarked_copies`, `deposit_reception()`, `COPY_REFUSED` dans les deux chaînes, commande `unmarked-copies` | `EmissionPostgresTest.refusedByRecipient`, SQL `005`, `emission.test.tsx` |
| Fermeture d'une relation journalisée ; copie reçue lisible | déclencheur `tenant_exchange_closed`, `EXCHANGE_CLOSED` | `EmissionPostgresTest`, SQL `005` |
| Pic du tas sous 75 % | copie chiffrée au fil de l'écriture, places de calcul partagées, recherche du masque sans copie ; seuil contrôlé par le banc | `CopyMakerTest`, `EncryptedFileStoreTest`, `ProcessingQueueTest`, `RoniDetectorTest`, banc |
| CU04, RM02, RM05, RM08, SEC-D06 : export de recherche | `EmissionService`, `ResearchHeader` (`MIT-RECH-v1`, remplacé en section 20 par `MIT-RECH-v2`), habilitation, protocole | `ResearchExportPostgresTest`, `ResearchHeaderTest`, `export.test.tsx`, banc |
| CU06 : vérification, clé révoquée | `CopyCheckService.verify`, `emission_registry_lookup()` | `CopyCheckPostgresTest`, `CopyCheckServiceTest`, SQL `005`, banc |
| CU05, CUS05 : extraction du lien, refus identiques, alerte A3 | `CopyCheckService.extract` | `CopyCheckPostgresTest.link`, `noLink`, `researchLink`, banc |
| CU08, RM09, SEC-D04 : personne n'est cité sous le seuil | `CopyCheckService.analyze`, déclencheur `analysis_accusation_check_insert` | `CopyCheckPostgresTest.leak`, `nobodyAccused`, SQL `005`, `analysis.test.tsx`, banc |

### 19.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 160 | Élevé | mode dégradé | L'annotation déclarée par le fichier n'est pas le seul cas : une image refusée par une personne pour `texte_incruste` pouvait aussi sortir sans marque. | Les deux cas suivent la même règle. | `EmissionPostgresTest` | Corrigé |
| 161 | Moyen | mémoire | Une émission gardait trois images et deux tampons chiffrés. | Deux images au plus, chiffrement au fil de l'écriture. | `CopyMakerTest`, banc | Corrigé |
| 162 | Moyen | contrat | `/analyses` ne disait pas à quelle image comparer la copie. | `imageId` obligatoire. L'écran demande l'identifiant technique : le responsable sécurité n'a pas accès aux images. | `analysis.test.tsx`, banc | Corrigé |
| 163 | Moyen | analyse | Une partition F prise à une autre copie aurait fait citer un destinataire innocent. | Si W, encore valide, désigne quelqu'un d'autre : `incertain`, aucun nom. | `CopyCheckPostgresTest.nobodyAccused` | Corrigé |
| 164 | Moyen | analyse | Après un changement de clé, une comparaison par kid multipliait les chances d'accuser à tort. | Un seul seuil, calculé sur le total des comparaisons. | `CopyCheckPostgresTest.leak` | Corrigé |
| 165 | Moyen | vérification | Une preuve valide recopiée sous l'identifiant d'une autre copie passait la seule cryptographie. | Émission, clé et empreinte de W comparées au registre. | `CopyCheckPostgresTest.otherIdentifier` | Corrigé |
| 166 | Faible | contrat | Verdict et rapport « en cours », puis suivi. | Calcul fait pendant l'envoi : le 202 porte le résultat. Le suivi reste. 400, 408, 415 et 503 « non configuré » ajoutés. | `AccessMatrixTest`, `contract.test.ts` | Corrigé |
| 167 | Faible | en-tête de recherche | Attributs codés gardés sans contrôle de leur valeur ; aucune conformité PS3.15 revendiquée. | Liste d'autorisation stricte, valeurs contrôlées (section 20, constat 178). | `ResearchHeaderTest` | Corrigé |
| 168 | Faible | analyse | Bornes de confiance (1,25 et 2 fois le seuil) choisies ici : le dossier n'en donne pas. | Affichage seulement, mention « indicatif » dans la PWA, le contrat et la doc. | `CopyCheckServiceTest`, `analysis.test.tsx` | Validé |
| 169 | Faible | aperçu | Une image refusée par une personne pour `texte_incruste` garde son aperçu dans son établissement. | Il faut voir l'image pour juger ; l'annotation déclarée, elle, bloque l'aperçu. | — | À valider |
| 170 | Info | outils Java | Sans borne, un outil d'administration pouvait prendre le quart de la VM. | `-Xmx512m`. | banc (migrations) | Corrigé |
| 171 | Info | journal | Le responsable sécurité trouvera l'identifiant d'une image au journal, servi en phase 4b. | D'ici là, il est affiché sur la page de l'image (clinicien, spécialiste). | `analysis.test.tsx` | Phase 4b |
| 172 | Élevé | `persistence.xml` d'api | Les trois tables de V10 manquaient dans la configuration déployée : vérification et analyse répondaient 500 sur le vrai serveur. Les tests Java ouvrent la base sans ce fichier. | Tables ajoutées. | `ApiPersistenceXmlTest`, banc | Corrigé |
| 173 | Moyen | contrôle des copies | Trois vérifications pouvaient calculer en plus de deux émissions. | Deux places de calcul pour tous ; 30 s d'attente au plus, puis 503 avec `Retry-After`. | `ProcessingQueueTest`, banc | Corrigé |
| 174 | Moyen | recherche du masque | Tous les masques possibles gardés ensemble : jusqu'à 650 Mio pour une copie de 36 millions de pixels au pire cas. | Un masque à la fois, tampons réutilisés. | `RoniDetectorTest` (mêmes masques, allocation bornée) | Corrigé |

### 19.3 Suites données aux constats 145, 150 et 151

145 : émission refusée par défaut (décision 1). 150 : accepté, documenté, fermeture journalisée (décision 3). 151 : politique
ajoutée chez le destinataire (décision 2).

### 19.4 Mesures mémoire, avant et après

Banc réel, tas de 2 560 Mio, images de 6 000 × 6 000 pixels (72 Mo). Limite fixée : 75 %, soit 1 920 Mio. « Phase 3a » : quatre
émissions, trois envois et deux aperçus ensemble. « Complet » : le même scénario, plus trois analyses puis trois vérifications
ensemble.

| État du code | Scénario | Pic de l'ancienne génération | Quatre émissions finies en | Mémoire résidente de WildFly |
|---|---|---|---|---|
| Avant | phase 3a | 2 515 Mio (98 %) | 6,9 s | non mesurée |
| Émission allégée | phase 3a | 1 740 Mio (68 %) | 7,0 s | 2 478 Mio |
| Émission allégée | complet | 1 847 Mio (72 %) | 7,1 s | 2 397 Mio |
| Places de calcul partagées | complet | **1 931 Mio (75,4 %) : banc en échec** | 8,9 s | 2 769 Mio |
| Vérification allégée (code livré), passage 1 | complet | **1 492 Mio (58 %)** | 6,2 s | 2 668 Mio |
| Vérification allégée (code livré), passage 2 | complet | **1 753 Mio (68 %)** | 6,5 s | 2 916 Mio |

- **Émission** : deux images en mémoire au lieu de trois, chiffrement au fil de l'écriture.
- **Concurrence** : deux calculs lourds à la fois, émissions et contrôles de copies ensemble. Seule, cette mesure ne suffit pas.
- **Vérification** : la recherche du masque fait jusqu'à 288 essais. Elle recréait ses tableaux à chaque essai : 1 680 Mio alloués
  pour une image de 36 millions de pixels, 48 Mio maintenant. Masques comparés à ceux de l'ancien code : identiques.

Le pic compte aussi des objets morts, pas encore ramassés : il change d'un passage à l'autre (261 Mio d'écart ici, même code).
Deux passages seulement ont été faits sur le code livré. Avec un journal du ramasse-miettes, il restait environ 630 Mio
utiles après chaque nettoyage, avant l'allègement de la vérification.

Essayé et écarté : ramassage déclenché plus tôt (`InitiatingHeapOccupancyPercent=30`), 1 810 Mio, gain dans la marge de
variation. Partage de la VM avec PostgreSQL et le système : `docs/mise-en-production.md`, « Mémoire d'une VM de 8 Go ».
**Non mesuré** : une vraie VM de 8 Go, une grande base, deux téléchargements en plus de la charge.

### 19.5 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` (modules en parallèle, `-T 3`) | succès : db 22 (1 sauté sous Windows : droits POSIX), core 266, api 649 (615 avant ; 1 sauté, même raison), iam 206 |
| Groupe `postgres` (`-pl api,iam`, Testcontainers `postgres:18`) | succès : api 71 (48 avant), iam 38, 0 sauté |
| SQL : `api/db/test/run.sh`, `iam/db/test/run.sh`, `flyway-empty-db.sh`, `db-window-test.sh` | succès : 173 (134 avant) et 71 contrôles ; 10 migrations, V1 à V9 inchangées |
| `frontend/` : `lint`, Vitest, deux builds (avec `tsc`) | succès : 155 tests (150 avant) |
| Playwright, séquence de la CI (`CI=true`, un seul worker, `PW_CHANNEL=msedge` sous Windows) | succès : 18 tests (17 avant) |
| Banc réel `scripts/ci/e2e-iam/run.sh all` | succès, deux fois sur le code livré : 23 scénarios (18 avant) |
| `check-hibernate-wildfly.sh` | Hibernate et Elytron alignés sur WildFly 42.0.0.Final |
| ShellCheck (38 scripts), actionlint, gitleaks (contenu de l'index simulé) | 0 alerte |
| CI GitHub, Chromium sous Linux, réglages sur le vrai serveur | **non lancés** |

### 19.6 Tests de la PWA instables en CI, constats 175 à 177

Échec en CI sur `4601c67`, étape « Tests unitaires » : `roni.test.tsx`, « annotation incrustée déclarée ». Reproduit sur le poste :
5 échecs sur 12. Ni l'heure ni le fuseau ne sont en cause. Le test précédent finissait pendant le chargement de son aperçu ; le
401 arrivait après la connexion du test suivant et fermait sa session.

| # | Gravité | Où | Constat | Correction | Test | État |
|---|---|---|---|---|---|---|
| 175 | Moyen | `api/client.ts` | Un 401 reçu pour un ancien jeton fermait la session en cours, même renouvelée. | Seul le refus du jeton courant ferme la session. L'appel échoue dans les deux cas. | `auth.test.ts` | Corrigé |
| 176 | Faible | `PreviewImage.tsx` | Écran quitté pendant le chargement : l'URL `blob:` de l'aperçu restait jusqu'à la déconnexion, et le masque était encore demandé. | URL révoquée dès l'arrivée de l'image, masque non demandé. | `roni.test.tsx` | Corrigé |
| 177 | Info | `tests/setup.ts` | Des requêtes passaient d'un test au suivant ; attente d'un élément limitée à 1 s. | Fin des requêtes attendue avant le test suivant ; attente de 5 s. Vérifications inchangées. | suite entière, ordre aléatoire | Corrigé |

## 20. Endpoints métier (`feat/endpoints-metier`), export de recherche revu et phase 4a : comptes, constats 178 à 191

Livré : export de recherche en liste stricte, réponse 202 précisée, confiance « indicatif », comptes sur l'hôte iam avec code d'activation
à usage unique, migration V11, écrans Administration et Activation. Ni commit ni push.

### 20.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| SEC-D06 : rien d'autre que la lecture de l'image ne sort | `ResearchHeader` (`MIT-RECH-v2`), relecture du fichier produit | `ResearchHeaderTest` (fichiers piégés), `ResearchExportPostgresTest`, banc |
| CU09 : comptes créés sans mot de passe donné | `AccountService`, `ActivationCode`, table `account_activation` | `AccountResourceTest`, `ActivationCodeTest`, SQL `004`, `admin.test.tsx`, Playwright P6, banc |
| Activation par le titulaire, usage unique, 24 h | `ActivationService`, `/activation/debut`, `/activation/fin` | `ActivationResourceTest`, `PostgresRepositoriesTest.activationIsSingleUseUnderConcurrency`, `activation.test.tsx`, banc |
| SEC02 : ré-authentification, second facteur réinitialisé | `@RequireRecentAuth`, `sessions_from`, mot de passe actuel exigé | `AccountResourceTest`, `ActivationResourceTest`, banc |
| SEC03, SEC10 : rôle interdit, séparation des rôles | `AdminOnlyFilter` (404 et audit), règle `account_admin_exclusive` | `AccountResourceTest`, SQL `004`, `AccountContractTest`, banc |
| WildFly sans `iam_admin` | rôle `iam_account_manager` (V11) | `DatabaseRolesTest`, `PostgresRepositoriesTest`, SQL `004` |

### 20.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 178 | Élevé | export de recherche | Des attributs gardés n'avaient pas de contrôle de valeur : un nom pouvait sortir dans un champ inattendu. | Liste d'autorisation, valeurs contrôlées, export annulé au moindre écart. | `ResearchHeaderTest` | Corrigé |
| 179 | Info | `dicom.md` | Options PS3.15. | Aucune option appliquée, aucune conformité revendiquée : écrit tel quel. | — | Documenté |
| 180 | Moyen | contrat des comptes | L'ancien contrat plaçait les comptes sur api et ne disait pas comment la personne obtenait son mot de passe. | Hôte iam, code d'activation, sept opérations comparées au code. | `AccountContractTest`, `AccessMatrixTest`, `contract.test.ts` | Corrigé |
| 181 | Moyen | rôles | La PWA n'interdisait que certains cumuls avec l'administrateur. | Administrateur exclusif de tout autre rôle, plus strict que SEC10 : PWA, service, outil et base. V11 échoue si un compte existant cumule. | SQL `004`, `CreateAccountTest`, `admin.test.tsx` | À valider |
| 182 | Moyen | code d'activation | Remise du code par l'administrateur : procédure à respecter. | Audit, alerte « même origine » (constat 195), mot de passe actuel exigé pour un second facteur réinitialisé. | `ActivationResourceTest` | Risque résiduel réduit |
| 183 | Faible | sessions | Après désactivation ou réinitialisation, un jeton d'accès déjà émis reste valable 5 minutes au plus. | Rafraîchissement refusé tout de suite (`sessions_from`) ; puis refus immédiat du jeton (constat 194). | `ActivationResourceTest`, banc | Corrigé (V12) |
| 184 | Faible | mot de passe oublié | Aucune procédure. | Nouveau code pour le même compte (constat 196). | `ActivationResourceTest`, banc | Corrigé (V12) |
| 185 | Info | second facteur | Un pas TOTP ne sert qu'une fois, même après un changement de secret : un refus 422 est possible pendant 30 s. | Anti-rejeu voulu ; message « attendez le code suivant ». | `ActivationResourceTest` | Accepté |
| 186 | Info | écran d'activation | Pas de QR code. | Ajouté ensuite (constat 197) ; clé à copier gardée. | `activation.test.tsx` | Corrigé |
| 187 | Info | écran Administration | L'écran disait que le responsable sécurité était notifié. Rien ne l'envoyait. | Texte retiré ; alerte prévue en phase 4b. | — | Phase 4b |
| 188 | Info | tests de droits | Un test affirmait que la connexion d'iam ne peut pas désactiver un compte. Elle le peut maintenant, par le rôle dédié. | Assertion remplacée : refus vérifiés pour `iam_app` seul, et pour identifiant, unité, suppression et mot de passe. | `PostgresRepositoriesTest` | À relire |
| 189 | Élevé | comptes, vrai serveur | `GET /admin/comptes` répondait 503 : WildFly impose des requêtes strictement conformes à Jakarta Persistence et refusait une fonction. Les tests Java n'avaient pas ce réglage. | Réglage déclaré dans les `persistence.xml` d'api et d'iam, dans les tests et dans les outils ; requête corrigée. | `PostgresRepositoriesTest`, `PersistenceXmlTest`, banc | Corrigé |
| 190 | Moyen | journal d'iam | Un 503 des comptes ne laissait aucune trace. | Types d'exception, endroit et code SQL au journal, jamais les messages. Les autres points d'accès d'iam restent muets. | `FailureOriginTest` | Corrigé en partie |
| 191 | Info | rafraîchissement | Après une désactivation, la PWA représente son ancien cookie : le journal note `REFRESH_REUSE`, comme pour un vol. | Comportement antérieur, sans effet sur l'accès. Traité ensuite (constat 194). | `ActivationResourceTest`, banc | Corrigé |

### 20.3 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sous Windows : droits POSIX), core 266, api 656 (1 sauté, même raison), iam 236 |
| Groupe `postgres` (`-pl api,iam`, Testcontainers `postgres:18`) | succès : api 71, iam 40, 0 sauté |
| SQL : `api/db/test/run.sh`, `iam/db/test/run.sh`, `flyway-empty-db.sh`, `db-window-test.sh` | succès : 173 et 118 contrôles (71 avant) ; 11 migrations, V1 à V10 inchangées |
| `frontend/` : `lint`, Vitest, deux builds (avec `tsc`) | succès : 177 tests (157 avant) |
| Playwright, séquence de la CI (`CI=true`, un seul worker, `PW_CHANNEL=msedge` sous Windows) | succès : 19 tests (18 avant) |
| Banc réel `scripts/ci/e2e-iam/run.sh all` | succès : 25 scénarios (23 avant) ; pic du tas 56 % |
| `check-hibernate-wildfly.sh` | Hibernate et Elytron alignés sur WildFly 42.0.0.Final |
| ShellCheck, actionlint, gitleaks (contenu de l'index simulé) | 0 alerte |
| CI GitHub, Chromium sous Linux, serveur de production | **non lancés** |

`PasswordHasherTest.dummyCostsTheSame` compare deux durées. Il a échoué une fois (rapport 1,55 pour 1,5) quand les modules tournaient en
parallèle (`-T 3`). Il passe dans la commande normale. Seuil inchangé.

## 21. Endpoints métier (`feat/endpoints-metier`), corrections avant la phase 4b, constats 192 à 200

Livré : comparaison des chemins du contrat sans expression construite, test de relecture DICOM corrigé, refus immédiat après une
désactivation, mot de passe oublié, alerte « même origine », QR code, unité facultative, migration V12. Ni commit ni push.

### 21.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| Toute copie écrite se relit | `DicomWriter`, `DicomReader` | `DicomWriterTest.everyWrittenCopyIsReadableForEverySyntaxAndUidLength` |
| SEC01, SEC02 : compte désactivé, requête suivante refusée | contrôle 9 d'`AccessTokenVerifier`, `TokenRevocationList.isSessionClosed`, V12 | `AccessTokenTenantTest`, `ActivationResourceTest`, `PostgresInterchangeabilityTest`, SQL `005`, banc |
| CU09 : mot de passe oublié, même compte | `POST /admin/comptes/{compteId}/mot-de-passe`, `iam_forget_password` | `AccountResourceTest`, `ActivationResourceTest`, `PostgresRepositoriesTest`, SQL `005`, Playwright P6, banc |
| SEC10 : code connu de l'administrateur | alerte `SAME_ORIGIN_ACTIVATION`, `account_activation.origin_ip` | `ActivationResourceTest`, `AuditAdaptersTest`, banc |
| Enrôlement par QR code, sans réseau ni stockage | `Activation.tsx`, `qrcode.react` 4.2.0 | `activation.test.tsx`, Playwright P6 sous la CSP |

### 21.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 192 | Faible | `contract.test.ts` | Une expression régulière était construite à partir d'un chemin, sans échapper la barre oblique inverse (CodeQL `js/incomplete-sanitization`). | Comparaison segment par segment, sans expression construite. | `contract.test.ts` : chemins piégés, chaque métacaractère | Corrigé |
| 193 | Moyen | `CopyCheckPostgresTest` | Le test changeait un UID par remplacement de texte. Un UID `2.25.…` a une longueur variable : si elle changeait (2 à 3 % des tirages), les longueurs du fichier devenaient fausses, et le lecteur le refusait à raison. | Vraie réécriture DICOM dans le test. Code de production sain ; aller-retour ajouté pour chaque syntaxe et chaque longueur d'UID. | `DicomWriterTest`, `CopyCheckPostgresTest` | Corrigé |
| 194 | Moyen | sessions | Un jeton d'accès restait valable 5 minutes au plus après une désactivation : seuls son numéro et sa famille étaient contrôlés. Et un cookie refusé était inscrit comme utilisé : représenté, il passait pour un vol. | État du compte relu à chaque requête (`disabled`, `sessions_from`). Cookie inscrit seulement s'il est échangé. | voir 21.1 | Corrigé |
| 195 | Moyen | activation | Rien ne signalait un compte activé par l'administrateur lui-même. | Alerte si même adresse pseudonymisée ou même session ; écrite avant l'activation, sinon 503. | `ActivationResourceTest`, banc | Corrigé |
| 196 | Moyen | mot de passe oublié | Remise du code : identité à vérifier, en main propre. | Alerte ci-dessus, audit `.pwd`, texte à l'écran. | `ActivationResourceTest`, `admin.test.tsx` | Procédure |
| 197 | Info | `frontend/package.json` | Nouvelle bibliothèque : `qrcode.react` 4.2.0, ISC (contient QR Code Generator, MIT), sans dépendance. | Version exacte, verrouillée ; SVG dans la page. | `activation.test.tsx` | Accepté |
| 198 | Faible | alerte « même adresse » | Fausse alerte si tout un établissement sort par une seule adresse ; rien si l'administrateur change de réseau et de navigateur. | L'activation n'est pas bloquée ; le responsable sécurité vérifie auprès de la personne. | — | À valider |
| 199 | Faible | rôles | Un rôle retiré reste dans un jeton déjà émis, 5 minutes au plus. | Version des rôles, comparée à chaque requête (section 23, constat 209). | section 23 | Corrigé |
| 200 | Info | déploiement | Les nouveaux WAR lisent des colonnes ouvertes par V12. Sans elle, tout jeton est refusé. | Le déploiement migre avant la bascule ; ordre écrit dans `mise-en-production.md`. | banc | Documenté |

### 21.3 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sous Windows : droits POSIX), core 268, api 658 (1 sauté, même raison), iam 248 |
| Groupe `postgres` (`-pl api,iam`, Testcontainers `postgres:18`) | succès : api 71, iam 43, 0 sauté |
| SQL : `api/db/test/run.sh`, `iam/db/test/run.sh`, `flyway-empty-db.sh`, `db-window-test.sh` | succès : 173 et 153 contrôles ; 12 migrations, V1 à V11 inchangées |
| `frontend/` : `lint`, Vitest, deux builds (avec `tsc`) | succès : 187 tests |
| Playwright, séquence de la CI (`CI=true`, un seul worker, `PW_CHANNEL=msedge` sous Windows) | succès : 19 tests |
| Banc réel `scripts/ci/e2e-iam/run.sh all` | succès : 25 scénarios ; pic du tas 63 % |
| `check-hibernate-wildfly.sh` | Hibernate et Elytron alignés sur WildFly 42.0.0.Final |
| ShellCheck, actionlint, gitleaks (contenu de l'index simulé) | 0 alerte |
| CI GitHub (dont CodeQL), Chromium sous Linux, serveur de production | **non lancés** |


## 22. PR #47, alertes CodeQL et échec Playwright, constats 201 à 205

Avant la version des rôles et la phase 4b. Ni commit ni push. Aucune correction suggérée par GitHub n'est reprise.

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 201 | Info | `AccountResource.listerComptes` | CodeQL `java/user-controlled-bypass`. La « méthode sensible » était `validLogin`, un contrôle du format du curseur, reconnu à son nom ; la condition était `cursor != null`. **Aucun contournement** : rôle, tenant et ré-authentification sont vérifiés avant, sans valeur du client. | Contrôle de format toujours exécuté (`validCursor`). | `AccountResourceTest.clientValuesNeverSkipAuthorization` | Corrigé |
| 202 | Faible | `AccountResource.run` | Trouvé en suivant ce chemin : l'administrateur était relu en base après la lecture du corps et des paramètres. Un ancien administrateur, avec un jeton encore valable, recevait 400 ou 404 selon sa requête. Aucune donnée ni action ne lui était ouverte. | Relecture en premier, sans condition, puis de nouveau par l'opération, juste avant d'agir. Même refus quelle que soit la requête. | même test : il échoue sans la correction | Corrigé |
| 203 | Faible | `AccountService.list`, `Base32`, `PasetoV4Public` | CodeQL `java/tainted-arithmetic` et `java/uncontrolled-arithmetic` (2). La taille de page était bornée par la ressource, pas par le service qui calcule. Les deux autres calculs portent sur la longueur de tableaux courts. | Service : refus hors de 1 à 100, avant le calcul. `Math.addExact` et `Math.multiplyExact` aux trois endroits. | `AccountResourceTest.pages`, `TotpTest`, tests PASETO | Corrigé |
| 204 | Info | `PostgresRepositoriesTest` | CodeQL `java/concatenated-sql-query` : requêtes de test assemblées par concaténation. | Valeurs liées ; nom du rôle cité par le serveur (`format('%I')`, `PostgresSupport.setRole`). | `PostgresRepositoriesTest` | Corrigé |
| 205 | Info | `e2e/p6-comptes.spec.ts` | Échec en CI. Juste après le clic, React affiche encore l'écran de connexion, qui a lui aussi un champ « Identifiant ». Le test, plus rapide en CI, le remplissait là, puis la valeur disparaissait avec l'écran. L'application n'est pas en cause. | Le test attend le titre de l'écran demandé, comme `nav()`. Aucune vérification retirée. | Course reproduite en ralentissant React : l'ancien test échoue comme en CI, le nouveau passe | Corrigé |

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sous Windows), core 268, api 658 (1 sauté, même raison), iam 249 |
| Groupe `postgres` | succès : api 71, iam 43 |
| SQL, `flyway-empty-db.sh`, `db-window-test.sh`, migrations immuables | succès : 173 et 153 contrôles ; V1 à V12 inchangées |
| `frontend/` : `lint`, deux builds, Vitest, Playwright (`CI=true`, un seul worker, `PW_CHANNEL=msedge`) | succès : 187 et 19 tests ; P6 rejoué 8 fois sans second essai : 8 sur 8 |
| Banc réel | succès : 25 scénarios ; pic du tas 61 % |
| ShellCheck, actionlint, gitleaks, `check-hibernate-wildfly.sh` | 0 alerte |
| CI GitHub (dont CodeQL), Chromium sous Linux | **non lancés** sur ces corrections |

## 23. Curseur de pagination, version des rôles, remise du code et phase 4b, constats 206 à 221

Livré : analyse unique de la pagination, noms revus, version des rôles (V13), procédure de remise du code d'activation, puis phase 4b :
registre des clés, paramètres, journal, alertes, ancrage quotidien, contrôle quotidien des originaux (V14). Ni commit ni push.

### 23.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| Curseur toujours analysé, avant toute lecture | iam : `PageRequest` ; api : `Requests.entry` | `PageRequestTest`, `AccountResourceTest.cursor`, `OversightResourceTest`, banc |
| Rôles changés : jeton refusé à la requête suivante | V13 (`account.roles_version`, déclencheur), `AccessTokenVerifier` | `AccessTokenTenantTest`, `ActivationResourceTest.changedRolesAreRefusedAtOnce`, `PostgresRepositoriesTest.rolesVersion`, SQL iam `006`, banc |
| Remise du code d'activation | `middleware/iam/docs/iam.md`, « Remettre un code d'activation » | procédure, sans test |
| CU17, F13 : clés publiques, rotation, révocation | `KeyResource`, `KeyRegistryService`, `kek_reserve`, `kek_activate`, `signing_key_revoke` | `OversightResourceTest`, `OversightPostgresTest.rotation` et `.revocation`, SQL api `006`, `keys.test.tsx`, banc |
| CU09 : paramètres de l'établissement | `ParameterResource`, `PolicyService`, `tenant_policy_set` | `OversightPostgresTest.policy`, SQL api `006`, `admin.test.tsx`, banc |
| CU10 : journal et alertes | `JournalResource`, `AlertResource`, `JournalSearch` | `OversightPostgresTest.reading` et `.alerts`, `readonly.test.tsx`, banc |
| SEC09 : chaîne vérifiée, ancrée chaque jour hors de la base | `JournalService`, `AnchorVolumes`, `DailyChecks`, `journal-verify` | `OversightPostgresTest` (ancrage, chaîne modifiée ou tronquée, ancrage effacé, volume en panne), `ApiAdminPostgresTest.journalVerify`, banc |
| SEC05 : originaux relus chaque jour | `DailyChecks.originals` | `OversightPostgresTest.originals` |
| Constat 55 : chaîne historique du tenant par défaut | `audit_chain_genesis()` (V7) | `OversightPostgresTest.legacyChain` : vérifiée et ancrée comme les autres |

### 23.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 206 | Info | `AccountService.list` | CodeQL `java/user-controlled-bypass`, encore. L'analyse montre que la « méthode sensible » était `Shown.login()`, reconnue à son nom, et que les deux conditions étaient les bornes de la **taille de page**, pas le curseur. Aucun contournement : rôle, tenant et ré-authentification sont vérifiés avant. | Curseur et taille analysés en un seul endroit (`PageRequest`), toujours, avant toute requête. Absent : première page. Mal formé : 400. | `PageRequestTest`, `AccountResourceTest.cursor` | Corrigé, à confirmer par CodeQL en CI |
| 207 | Info | noms | Des méthodes de contrôle de forme portaient un nom de contrôle de sécurité (`validLogin`, `validRoles`, `authorizeRedirect`, `currentPassword`…). | Renommées selon leur rôle. Comportement inchangé. | tests existants | Corrigé |
| 208 | Info | déploiement | Les jetons émis avant V13 n'ont pas de version : ils sont refusés une fois. | Échec fermé voulu ; les utilisateurs rechargent la page ou se reconnectent (`mise-en-production.md`). | `AccessTokenTenantTest` | Documenté |
| 209 | Faible | rôles | Clôture du constat 199. La base écrit la version : aucune voie ne change les rôles sans elle, et elle ne revient jamais en arrière. | Session non fermée : le rafraîchissement donne les nouveaux rôles. | voir 23.1 | Corrigé |
| 210 | Moyen | contrat `POST /cles` | Le contrat faisait coller une clé publique et envoyer une date de révocation. Une date fournie par le client pouvait antidater une révocation, donc choisir quelles copies restent valables. | **Contrat et PWA corrigés** : aucun corps, clé tirée sur le serveur, date de la base, motif d'une liste fermée. | `OversightResourceTest`, `keys.test.tsx`, banc | Corrigé |
| 211 | Info | contrat journal, alertes | Pagination par numéro de page : les pages glissent quand le journal grandit. | Curseur, numéro d'entrée. | `OversightPostgresTest.reading` | Corrigé |
| 212 | Moyen | révocation | Révoquer la clé active bloque l'import et l'émission jusqu'à une nouvelle clé. | Voulu (échec fermé). Ordre des gestes écrit. | `OversightPostgresTest.revocation` | Documenté |
| 213 | Moyen | export des KEK | Une clé créée à l'écran n'est dans aucun export tant qu'il n'est pas refait à la main. Serveur perdu entre-temps : les fichiers de cette clé sont illisibles. | Rappel à l'écran et dans la procédure. Rien ne le vérifie. | `keys.test.tsx` | Réduit : alerte quotidienne, section 24 |
| 214 | Moyen | ancrages | Second volume hors du serveur à régler. | Propriété `medimage.anchors.copy.path` ; empreinte de tête aussi dans le journal du serveur. | banc : deux volumes identiques | À faire en production |
| 215 | Faible | ancrages | Une chaîne sans KEK (plateforme, laboratoire non déclaré) n'a pas de clé pour signer. | Vérifiée chaque jour, non ancrée. | `OversightPostgresTest` | Corrigé, section 24 |
| 216 | Faible | ancrages | Effacer un ancrage des deux volumes ne se voyait pas. | L'ancrage est inscrit au journal ; son absence lève une alerte (`ANCHOR_MISSING`). | `OversightPostgresTest.truncatedChainOrErasedAnchors` | Corrigé |
| 217 | Faible | `scripts/lib/tool.sh` | L'outil aurait cherché la copie des ancrages au mauvais endroit si elle était sur un autre disque : fausse anomalie. | L'emplacement est lu dans la configuration de WildFly. | ShellCheck ; **non essayé sur un serveur** | Corrigé |
| 218 | Info | `AccessMatrixTest` | Les classes factices `MatrixStubs` ne servaient qu'en attendant les endpoints. | Remplacées par les vraies ressources ; mêmes vérifications, aucun test retiré. | `AccessMatrixTest` | Fait |
| 219 | Info | stockage | Un arrêt brutal peut laisser un fichier chiffré sans ligne en base. `stockage.md` prévoyait de le relever ici. | Non fait : sans danger, il occupe seulement du disque. | — | Corrigé, section 24 |
| 220 | Faible | `GET /alertes` | Qualifier une alerte (CU10) n'est toujours pas prévu : lecture seule. | Écart E7 du frontend, inchangé. | — | À valider |
| 221 | Info | demandes | Aucune demande détaillée pour la version des rôles ni pour la remise du code n'était disponible. | Choix faits selon le constat 199 et le constat 196 ; à relire. | — | À valider |

### 23.3 Vérifications

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès : db 22 (1 sauté sous Windows : droits POSIX), core 270, api 713 (1 sauté, même raison), iam 282 |
| Groupe `postgres` (`-pl api,iam`, Testcontainers `postgres:18`) | succès : api 85, iam 44, 0 sauté |
| SQL, `flyway-empty-db.sh`, `db-window-test.sh`, migrations immuables | succès : api 205 et iam 176 contrôles ; 14 migrations, V1 à V12 inchangées |
| `frontend/` : `lint`, deux builds, Vitest, Playwright (`CI=true`, un seul worker, `PW_CHANNEL=msedge`) | succès : 194 et 19 tests |
| Banc réel `scripts/ci/e2e-iam/run.sh all` | succès : 30 scénarios (25 avant) ; pic du tas 61 % ; ancrages identiques sur les deux volumes ; `journal-verify` sans anomalie |
| ShellCheck, actionlint, gitleaks, `check-hibernate-wildfly.sh` | 0 alerte |
| CI GitHub (dont CodeQL), Chromium sous Linux, serveur de production | **non lancés** |

Au premier passage, deux scénarios nouveaux du banc ont échoué par leur propre faute : code de secours avant la première connexion (refus
voulu), puis une attente contraire au retour à la connexion après un refus. Scénarios corrigés ; application inchangée.

## 24. Ancrage de la plateforme, fichiers orphelins, date d'export et phase 5, constats 222 à 245

Trois compléments à la phase 4b (V15), puis la phase 5 : comparaison du contrat de la PWA et du serveur réel, contrôle de `iss`, pilote
PostgreSQL sans téléchargement, pic du tas sur 5 passages. Ni commit ni push.

### 24.1 Exigence, implémentation, test

| Exigence | Implémentation | Test |
|---|---|---|
| SEC09 : toute chaîne d'audit ancrée, celle de la plateforme comprise | V15 (`platform_kek`), `PlatformKeyProvider`, `ChainKeys`, `CryptoService.chainKeyPair`, `platform-key-new` | `OversightPostgresTest.platformAnchors`, `.rewrittenPlatformChain`, `.anchorOfAnotherChain`, `.missingPlatformKey` ; `KeyHierarchyTest` ; SQL api `007` ; banc |
| Fichiers chiffrés orphelins signalés, jamais supprimés | `DailyChecks.orphans`, `EncryptedFileStore.olderThan`, `orphan_files` (V15) | `OversightPostgresTest.orphans`, `EncryptedFileStoreTest.olderThan`, SQL api `007` |
| Clé active sans export : alerte | `kek_exported` (V15), `ApiAdminService`, `DailyChecks.exports` | `OversightPostgresTest.exportAlert`, `ApiAdminPostgresTest.exportDates` et `.exportNotDated`, SQL api `007` |
| RFC 9207 : `iss` vérifié au retour d'iam | `completeLogin` (`frontend/src/auth/session.ts`) | `auth.test.ts` (absent, vide, faux, répété), banc |
| Contrat de la PWA identique au serveur réel | `frontend/e2e-iam/contrat.ts`, `observation.ts`, `zz-contrat-iam.spec.ts` ; OpenAPI de WildFly sur le banc seulement | `contrat-serveur.test.ts`, banc (job `e2e-iam`) |
| Pilote PostgreSQL sans téléchargement par le CD | `jdbc_driver`, `install_jdbc_module` (`scripts/lib/common.sh`) | banc ; essai local : jar du build, cache Maven, somme fausse, absent |

### 24.2 Constats

| # | Gravité | Où | Constat | Correction ou décision | Test | État |
|---|---|---|---|---|---|---|
| 222 | Moyen | ancrages | Clôture du 215. Une chaîne sans clé d'établissement pouvait être réécrite en entier sans trace. | KEK propre à la plateforme ; une paire d'ancrage par chaîne. | voir 24.1 | Corrigé |
| 223 | Faible | ancrages | Protection de la clé de la plateforme : même réserve qu'au 214. | — | — | À faire en production |
| 224 | Faible | alertes | Aucun compte n'appartient à la plateforme : ses alertes ne sont dans aucun écran. | `journal-verify` montre celles des 7 derniers jours. À lancer chaque semaine. | `ApiAdminPostgresTest.journalVerify` | À valider |
| 225 | Faible | stockage | Clôture du 219. Un orphelin peut être le seul exemplaire d'un original, si la base a été restaurée d'une sauvegarde plus ancienne. | Signalé, jamais supprimé ; avertissement dans la procédure. | `OversightPostgresTest.orphans` | Corrigé |
| 226 | Info | export des KEK | La date dit que le fichier d'export a été écrit, pas qu'il a été mis à l'abri. | Écrit dans la procédure. | — | Documenté |
| 227 | Moyen | PWA, retour de connexion | `iss` était envoyé par iam et ignoré par la PWA. | Une seule valeur exigée, égale à l'origine d'iam ; sinon refus, sans échange du code. | `auth.test.ts` | Corrigé |
| 228 | Info | contrat | Les ressources rendent du JSON déjà écrit : WildFly ne peut déduire ni les codes ni les schémas des réponses. | Seconde comparaison, sur les réponses réelles des scénarios. Un code prévu au contrat et jamais rencontré n'est pas prouvé. | banc | Limite connue |
| 229 | Info | contrat | WildFly ne sait pas qu'un paramètre lu par le code est obligatoire. | Présence comparée, pas le caractère obligatoire ; celui-ci est testé dans les ressources. | tests des ressources | Limite connue |
| 230 | Faible | première installation | `install-wildfly.sh` lancé depuis un simple clone n'a plus le pilote. | Refus avant toute action, message explicite ; procédure mise à jour (artefact `wars`). | essai local | Documenté |
| 231 | Faible | `update-wildfly.sh` | Il repart d'une installation neuve : `medimage.anchors.copy.path` était perdu à chaque mise à jour de WildFly. | Réglages relevés avant l'arrêt, remis, puis comparés avant la bascule et après le dernier démarrage (`WildflySettings.java`). Perte : échec, réglage nommé, retour à l'ancienne instance. | `scripts/ci/update-wildfly-test.sh` | Corrigé |
| 232 | Élevé | `update-wildfly.sh prod` | Le magasin `medimage-db` n'est déclaré que dans `standalone.xml` : il manquait à la nouvelle instance, les sources de données n'étaient pas créées et le test de fumée de la base échouait. Une mise à jour de prod ne pouvait que revenir en arrière. | Magasin repris avant les `.cli`. | `update-wildfly-test.sh`, `reussite` | Corrigé |
| 233 | Moyen | `update-wildfly.sh` | Une taille de tas propre au serveur (`MIT_HEAP_*` à l'installation), les ports d'essai et les lignes ajoutées à `bin/standalone.conf` revenaient aux valeurs du dépôt. | Repris de l'ancienne instance, puis comparés. | `update-wildfly-test.sh` : tas lu dans la JVM, ligne ajoutée | Corrigé |
| 234 | Moyen | `iam-datasources-prod.cli` | Le contrôle du magasin lisait la ressource entière : `jboss-cli` affichait son mot de passe en clair, sur le terminal de `bootstrap-postgres.sh`. | Un seul attribut lu (`location`). Si une sortie de ce script a été gardée ou copiée, renouveler les mots de passe des deux comptes et le magasin. | `update-wildfly-test.sh` : aucun secret dans le journal | Corrigé ; mot de passe à renouveler sur le serveur (237) |
| 235 | Faible | `update-wildfly.sh dev` | La confiance au certificat de dev n'était pas remise dans la nouvelle instance. | `tune_dev_trust`, comme à l'installation. | — | Corrigé, non testé |
| 236 | Info | `update-wildfly.sh` | HTTP/2, CORS, en-têtes, HSTS, TLS et limites viennent du dépôt. Une valeur changée à la main est remplacée. | Présence contrôlée ; différence écrite dans le journal ; HTTP/2 réactivé : échec. Journalisation et comptes d'administration de WildFly : non contrôlés. | `update-wildfly-test.sh` : chaque sorte de réglage retirée est signalée | Limite connue |
| 237 | Moyen | magasin `medimage-db` | Rien ne permettait de changer le mot de passe du magasin. | `bootstrap-postgres.sh --renew-store` : accord demandé, trois mots de passe renouvelés, même commande à relancer après un arrêt. Étape 1 bis de la mise en production. | `scripts/ci/renew-store-test.sh` | Corrigé ; à lancer sur le serveur |
| 238 | Élevé | `bootstrap-postgres.sh`, `cli_result` | `jboss-cli` sort en code 1 pour une opération refusée : le script lisait « console sans réponse ». Sur un serveur neuf, le magasin absent n'était donc jamais créé. | La réponse JSON décide, pas le code de sortie. | `renew-store-test.sh` : création du magasin sur une instance neuve | Corrigé |
| 239 | Moyen | `bootstrap-postgres.sh` | Arrêté entre une modification de WildFly et son rechargement, le script ne pouvait plus être relancé : il attendait 180 s l'état « prêt », puis échouait. | Rechargement en attente fait au passage suivant. | `renew-store-test.sh`, `efface` | Corrigé |
| 240 | Moyen | job `corpus` | TCIA interrogé avant la lecture du cache : TCIA injoignable, job en échec malgré un cache complet. Un téléchargement interrompu n'était pas gardé. | Fichiers présents vérifiés d'abord, TCIA pour les manquants seulement ; cache enregistré avant les tests. | `scripts/ci/fetch-corpus-test.sh` | Corrigé |
| 241 | Moyen | `bootstrap-postgres.sh`, rechargement de WildFly | WildFly ferme sa console en rechargeant. Sur une machine chargée, `jboss-cli` perd parfois la réponse (`CancellationException`) et sort en erreur alors que le rechargement a lieu : le script s'arrêtait, service pourtant rechargé (16 fois sur 108 avec 4 instances pour 2 processeurs ; job `renew-store` du 24/12/2026). | L'état du serveur décide, pas la réponse : `running` attendu, demande refaite si `reload-required` dure 30 s. | `renew-store-test.sh`, `perdue`, `recharge` et `sources` | Corrigé |
| 242 | Élevé | `lib/common.sh`, `reload_wildfly` (`deploy.sh`, `install-wildfly.sh`, `update-wildfly.sh`), fin de `default-host.cli` | Même défaut que 241 : réponse perdue lue comme un échec. Un déploiement sain pouvait s'arrêter après l'installation des WAR et déclencher un retour arrière. | Une seule implémentation (`wildfly_settle`, `wildfly_reload`), aussi pour `bootstrap-postgres.sh`, `prepare-api.sh` et `rollback.sh`. La demande est confiée au serveur (`reload-required`) : `running` ne revient qu'après un vrai rechargement. Délai maximal : `MIT_WILDFLY_TIMEOUT`, 300 s. | `scripts/ci/deploy-rollback-test.sh`, `perdue` | Corrigé |
| 243 | Élevé | `prod/rollback.sh` | Rechargement qui ne revient jamais (processus mort ou figé) : `deploy.sh` échouait bien et `rollback.sh` était lancé, mais il redéployait sur un serveur muet et échouait aussi. | WildFly contrôlé d'abord ; muet 60 s : service redémarré, puis attendu. Service en panne : échec clair, `current` inchangé, même commande à relancer. | `deploy-rollback-test.sh`, `mort` et `fige` | Corrigé |
| 244 | Moyen | `lib/common.sh`, `stop_wildfly` (`update-wildfly.sh`, passage à systemd) | Attente fixe de 5 s ; console muette prise pour une instance arrêtée. L'autre instance pouvait démarrer sur des ports encore pris. | Fin du processus attendue ; console sourde : SIGTERM après 30 s ; délai dépassé : échec. | `deploy-rollback-test.sh`, `arret` | Corrigé |
| 245 | Faible | `prod/rollback.sh` | Il lance le `deploy.sh` de la version précédente, avec son ancien rechargement. Au premier déploiement seulement, une réponse perdue peut encore faire échouer le retour arrière. | Aucune : la version précédente ne se modifie pas. Relancer alors son `deploy.sh prod`. | — | Limite connue |

### 24.3 Pic du tas, 5 passages

Banc complet, 5 fois de suite, base neuve à chaque fois, sans autre charge sur le poste. Tas maximal : 2 560 Mio. Objectif : sous 75 %,
contrôlé à chaque passage par `check-load`.

| Passage | Pic de l'ancienne génération | Part du tas | Mémoire résidente maximale de WildFly |
|---|---|---|---|
| 1 | 1 283 Mio | 50 % | 2 224 Mio |
| 2 | 1 481 Mio | 57 % | 2 332 Mio |
| 3 | 1 340 Mio | 52 % | 2 212 Mio |
| 4 | 1 488 Mio | 58 % | 2 414 Mio |
| 5 | 1 696 Mio | 66 % | 2 740 Mio |
| **Maximum** | **1 696 Mio** | **66 %** | **2 740 Mio** |

### 24.4 Vérifications

| Suite | Résultat |
|---|---|
| `mvn clean verify` | db 22 (1 ignoré), core 270, api 717 (1 ignoré), iam 282 |
| Groupe `postgres` | api 92, iam 44 |
| SQL | api 219, iam 176 |
| PWA | build, build des mocks, ESLint ; Vitest 210 ; Playwright 19 |
| Banc de bout en bout | 32 sur 32, 5 passages |
| Mots de passe de la base | `scripts/ci/renew-store-test.sh` : 7 scénarios sur 7, vrais PostgreSQL et WildFly, en conteneur ; apt, systemd et sauvegarde non joués |
| Corpus, téléchargement | `scripts/ci/fetch-corpus-test.sh` : 7 cas sur 7, TCIA simulé |
| Déploiement et retour arrière | `scripts/ci/deploy-rollback-test.sh` : 4 scénarios sur 4, vrai WildFly, vrais `activate.sh`, `deploy.sh` et `rollback.sh` ; migrations, test de fumée et systemd simulés |
| Mise à jour de WildFly | `scripts/ci/update-wildfly-test.sh` : 2 scénarios sur 2, vrai WildFly, en conteneur ; systemd, GitHub et `deploy.sh` simulés |
| Outils | ShellCheck, actionlint, gitleaks, migrations immuables, base vide (15 migrations), fenêtre de migration, version d'Hibernate |

Réalisé sur un poste local. La CI n'a pas encore joué cet état.

## 25. Documentation (`docs/vitrine`), constats 246 à 249

README racine réécrit, en français et en anglais. État d'avancement et écarts avec la spécification dans deux documents à part. Un README par
module. Contrôle des liens en CI. Aucun code changé. Ni commit ni push.

Changé dans ce fichier : le titre et l'introduction, perdus depuis `ae4a71b`, sont remis d'après `a3bdcd7`. Quelques mots et noms de règles
réseau ont été neutralisés dans les constats 48, 70, 114 et 221, sans changer leur sens.

Défauts de code vus en comparant les documents au code. Signalés dans cette branche, traités dans la suivante :

| # | Gravité | Où | Constat | État |
|---|---|---|---|---|
| 246 | Faible | api, `RetentionService` | La purge du journal est écrite et testée, mais rien ne la lance. | Voulu : elle reste inactive jusqu'à la décision sur la durée de conservation. Aucun document ne dit plus qu'elle tourne (section 26) |
| 247 | Faible | `scripts/deploy.sh`, `check_whoami` | Un 404 sur `/api/whoami` n'est qu'un avertissement, alors que ce point d'accès existe. | Corrigé (section 26) |
| 248 | Faible | `middleware/db/flyway.conf`, `ci.yml` | Commentaires périmés : image Docker de Flyway et archive vérifiée ; critère 6 du banc dit non bloquant. | Corrigé (section 26) |
| 249 | Faible | api, `DicomWriter` | La copie ne cite pas son image source (SEC-M06). | Corrigé (section 26) |

### 25.1 Vérifications

Depuis un clone propre, dans un dossier temporaire :

| Vérification | Résultat |
|---|---|
| `mvn -B -f middleware/pom.xml clean verify` | succès sous Windows et sous Linux (conteneur) : db 22, core 270, api 717, iam 282 ; 2 sautés sous Windows (droits POSIX), aucun sous Linux |
| PWA : `npm ci --ignore-scripts`, `lint`, build simulé, `dev:mock` | succès sous Windows et sous Linux ; Vitest, sous Windows : 210 tests |
| Banc de bout en bout, `scripts/ci/e2e-iam/run.sh all`, sous Windows (`PW_CHANNEL=msedge`) | succès : 32 scénarios sur 32 |
| Banc de robustesse (20 copies par image) | succès : vrai destinataire accusé 20 fois sur 20 dans chaque scénario bloquant |
| lychee 0.24.2, hors ligne, ancres comprises | aucun lien cassé |
| actionlint 1.7.12 | 0 alerte |
| Schémas Mermaid, thèmes clair et sombre | rendus sans erreur |

## 26. Supervision et limites (`feat/supervision-limites`), constats 250 à 259

Alertes sur les comptes, limites par compte, quota d'import, filtre de désérialisation, image source dans la copie. Migrations V16 et V17. Ni
commit ni push.

### 26.1 Exigence, implémentation, test

| Exigence | En place | Test |
|---|---|---|
| SEC02, SEC07, SEC10 : le responsable sécurité est prévenu des essais répétés, d'une réussite qui les suit et des changements de compte | V16, `login_refused`, `login_succeeded` ; `AlertPolicy`, `AccountAlerts` ; écran Alertes | `SignInAlertsPostgresTest`, `SignInWatchTest`, `UsageLimitsPostgresTest.signInAlertsAreShown`, `surveillance-limites-iam.spec.ts` |
| Même réponse et même durée pour toute cause de refus | un seul appel, mêmes compteurs que le compte existe ou non | `SignInWatchTest.oneSignalWhateverTheCause`, `RefusalReasonTest`, `surveillance-limites-iam.spec.ts` (durées comparées) |
| Une alerte par cas et par heure ; journal et alertes bornés | `security_alert`, `audit_refusal_budget`, `REFUSALS_SUMMARY` | `SignInAlertsPostgresTest` (`flood`, `simultaneous`, `anonymousTokensAreBounded`), `UsageLimitsPostgresTest.refusedTokensAreBounded` |
| SEC08 : limite par compte et par famille | V17, `usage_take` ; `UsagePolicy`, `UsageLimitFilter`, `AccountLimitFilter` | `UsageLimitsPostgresTest`, `AccountLimitFilterTest`, `errors.test.tsx`, banc |
| SEC-A05 : quota quotidien d'import | V17, `import_take`, `tenant_quota_set` | `UsageLimitsPostgresTest` (`importQuotas`, `simultaneousImports`, `survivesRestart`), `ImageResourceTest.quotaBeforeBody`, `admin.test.tsx`, banc |
| Une émission clinique refusée n'est jamais silencieuse | `EMISSION_LIMITED` dès le premier refus ; message et saisie gardée dans la PWA | `UsageLimitsPostgresTest.limitedEmissionIsNeverSilent`, `emission.test.tsx`, banc |
| SEC-A03 : désérialisation Java fermée | `serial-filter.txt`, `tune_serial_filter`, test de fumée | `checks-test.sh`, `update-wildfly-test.sh`, banc (`SerialFilterProbe` dans la JVM de WildFly) |
| SEC-M06 : la copie clinique désigne sa source ; l'export de recherche, jamais | `DicomWriter.derived` | `DicomWriterTest`, `EmissionPipelineTest.copieAuFormatPrecedentToujoursVerifiee`, `ResearchHeaderTest.noReferenceToTheSource` |

### 26.2 Constats

| # | Gravité | Où | Constat | Correction | Test | État |
|---|---|---|---|---|---|---|
| 250 | Moyen | iam, journal | Les événements d'iam étaient au journal, sans passer par les règles d'alerte. | Alertes levées par la base, dans la transaction de l'événement ; seuils dans `AlertPolicy`. | `SignInAlertsPostgresTest` | Corrigé |
| 251 | Moyen | api, iam, journal | Le nombre d'entrées écrites pour des refus répétés n'avait pas de borne. | 30 par auteur et 300 par chaîne et par quart d'heure, puis un résumé au compte exact. | `SignInAlertsPostgresTest`, `UsageLimitsPostgresTest` | Corrigé |
| 252 | Moyen | api, envois et opérations sensibles | Les places étaient bornées pour tous, pas par compte. | Limites par famille et quotas d'import, en base, sous verrou de ligne. | `UsageLimitsPostgresTest`, banc | Corrigé |
| 253 | Faible | WildFly | Le filtre de désérialisation était la liste de refus fournie par WildFly. | Liste fermée, d'après une mesure ; tout le reste refusé. | `checks-test.sh`, banc | Corrigé |
| 254 | Faible | outil `CreateAccount` | Un compte créé sur le serveur ne laissait pas d'entrée au journal. | Mêmes événements que la création par un administrateur, avant l'écriture du compte. | `CreateAccountTest.auditedBeforeCreation` | Corrigé |
| 255 | Faible | `LoadBench` | Même tolérance du 404 sur `/api/whoami` que `deploy.sh`. | Seul un 401 est accepté. | banc de charge | Corrigé |
| 256 | Faible | PWA, suivi d'une émission | Une lecture refusée un moment arrêtait le suivi, alors que le traitement continuait. | Le suivi attend le délai demandé, puis reprend. | `errors.test.tsx` | Corrigé |

| 257 | Moyen | api, alertes A2, A3, A4 | Compteurs gardés dans l'application. | Décompte dans le journal, en base, sous le verrou de la chaîne. | `ActivityAlertsPostgresTest`, `EmissionPostgresTest.degradedAlertSurvivesRestart` | Corrigé |
| 258 | Moyen | iam, essais de mot de passe et de code TOTP | L'essai était compté après la vérification ; `/mfa/confirm` n'avait pas de frein propre. | Essai compté avant la vérification, sous verrou de ligne ; frein par compte sur `/mfa/confirm`. | `AttemptLimitTest`, `AttemptLimitPostgresTest`, `PostgresRepositoriesTest.throttleCounters` | Corrigé |
| 259 | Faible | documentation | Des points encore ouverts étaient décrits en détail dans un dépôt public. | Détail retiré ; reste ce qu'il faut faire. | relecture | Corrigé |

### 26.3 Mesure des classes désérialisées

Enregistreur de la JVM, événement `jdk.Deserialization`, WildFly 42.0.0.Final :

| Configuration | Classes vues |
|---|---|
| dev : démarrage, rechargements, banc complet | aucune |
| prod (`update-wildfly-test.sh`) : démarrage, rechargements, mise à jour | `SealedObjectForKeyProtector`, `SealedObject`, `SecretKeySpec` |

Le dossier demandait de tout refuser. En prod, WildFly n'aurait alors plus ouvert le magasin des mots de passe de la base :
[écart noté](ecarts-specification.md#serveur-et-livraison).

### 26.4 Limites restantes

- Une alerte n'est visible que dans l'application : aucun envoi.
- Après un retour arrière du code, la version précédente ne connaît ni les nouvelles règles ni `REFUSALS_SUMMARY` : son écran Alertes et sa vérification du
  journal échouent si de telles entrées existent. Les entrées restent intactes ; la version suivante les lit.
- La preuve de travail (ALTCHA) du dossier reste à faire.

### 26.5 Vérifications

Le 25 décembre 2026, sur un poste :

| Contrôle | Résultat |
|---|---|
| `mvn clean verify` | db 22 tests, core 270, api 730, iam 300 ; 0 échec. Deux tests de droits de fichiers POSIX sont ignorés sous Windows ; joués à part sous Linux : passés |
| groupe `postgres` | iam 61, api 112 ; 0 échec |
| contrôles SQL d'api et d'iam, base vide, fenêtre de migration, migrations immuables | passés |
| PWA : types, ESLint, vitest, scénarios sur mocks | passés ; 217 tests, 19 scénarios (Edge) |
| banc de bout en bout, vrai WildFly | 36 scénarios sur 36 (Edge) ; pic du tas 63 % |
| refus de connexion, médianes | compte connu 74,0 ms, inconnu 72,3 ms |
| banc de charge HTTP, sur le poste | p95 26 ms sur `/api/health`, 14 ms sur `/api/whoami`, 236 ms en rafale ; 0 erreur |
| `checks-test.sh`, `deploy-rollback-test.sh`, `update-wildfly-test.sh`, `renew-store-test.sh` | passés |
| ShellCheck, actionlint, lychee (liens internes), gitleaks (fichiers et historique) | aucun défaut |

Non vérifié : serveur réel ; tests du corpus DICOM (`-Dgroups=corpus`) et banc de robustesse, joués par la CI.
