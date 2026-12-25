# Prompts utilisés pour générer le code (Claude Code)

Ce dossier rassemble, dans l'ordre, les prompts donnés à **Claude Code** pour produire ou corriger le code du dépôt. Ils sont versionnés avec le code qu'ils ont produit, pour la traçabilité de l'usage de l'IA (voir [ATTRIBUTION.md](../../ATTRIBUTION.md)).

## Méthode
1. Le prompt est rédigé et vérifié par rapport au **dossier de spécification (v2.6)** et aux exigences de sécurité (confidentialité, intégrité, disponibilité ; authentification, autorisations, données privées).
2. Claude Code travaille sur **une branche dédiée créée depuis `main`**, sans commit ni push.
3. Un membre de l'équipe relit le diff, lance les tests et `gitleaks`, puis **commite et pousse lui-même** ; la pull request vers **`main`** est fusionnée quand la CI est verte (`main` est la branche de référence, protégée).
4. Les écarts et les décisions de conception signalés par Claude Code sont notés dans le README du module concerné.

## Historique

| N° | Fichier | Branche produite | Objet | Statut |
|---|---|---|---|---|
| 01 | `01_medimage-embedding.md` | `feat/embedding` | Brique RONI : profil v2, partitions W/S/F, DCT 8×8/QIM, LSB, contrôle final, échec fermé | Fait (83 tests) |
| 02 | `02_embedding-memoire.md` | `perf/embedding-memoire` (lancé après le 05) | Budget mémoire : 36 Mpx ≈ 216 Mo (`char[]`, masques compactés) | Fait (pic mesuré 174 Mio ; 286 tests) |
| 03 | `03_harmonisation-structure.md` | `chore/harmonisation` | Pom parent, audit et web rattachés, health sans version, rôles, README | Fait (252 tests, 5 modules) |
| 04 | `04_crypto-v2.4.md` | `fix/crypto-v2.4` | KEK seule + dérivation HKDF, kid sur 16 bits, jeton S et fichiers au repos conformes v2.4, RFC 8032 | Fait (276 tests ; RFC 8032 OK ; 10^5 nonces sans doublon) |
| 05 | `05_fingerprint-v2.4.md` | `fix/fingerprint-v2.4` | Fingerprint sur DCT/QIM via `FBlockChannel`, simulation SEC-D04 | Fait (284 tests ; 0 fausse accusation) |
| 06 | `06_integration-develop.md` | `perf/embedding-memoire` (fusion de `develop`) | Intègre le module watermark (Nour) et l'adapte à l'API crypto v2.4 | Fait (291 tests, 6 modules) |
| 07 | `07_restructuration-middleware.md` | `chore/middleware-structure` | `backend/` → `middleware/` en **3 modules** : `core` (jar commun), `api` (war `api-1.0.war` : tout le code développé, en packages), `iam` (war `iam-1.0.war`) ; tests ArchUnit (refus par défaut, frontières entre packages) | Fait (306 + 7 tests ; simulateur déplacé dans src/test) |
| 08 | `08_ci-cd-secdevops.md` | `chore/ci-cd` | CI (build, ArchUnit, gitleaks, CodeQL, dependency-review, SBOM, ShellCheck, banc d'attaques, NIST GCM) ; CD (WildFly dans le runner, test de fumée, ZAP, banc de charge SRE) ; scripts WildFly fournis isolés dans `scripts/wildfly/fournis/` + nos copies et `MODIFICATIONS.md` ; domaine deSEC avec CAA, OCSP stapling ; install / deploy / update | Fait (CI 10 jobs verts ; CD dev vert : WildFly 42, TLS 1.3, test de fumée, banc de charge, ZAP ; correctif TLS 1.3 `cipher-suite-names`) |
| 09 | `09_embedding-fond-zero-delta.md` | `fix/embedding-fond-zero` | Embedding : fond à 0 (copie en entier signé 16 bits, valeurs négatives seulement dans la RONI) et pas QIM proportionnel à la profondeur (Δ = 12 × 2^(bits − 8)) pour la robustesse en 12 bits | Fait (12 bits : 20/20 ; banc bloquant : attribution, PSNR, faux positifs) |
| 10 | `10_dicom-stego-corpus.md` | `feat/dicom-stego` | dicom : lecture sûre (SEC-D02, F01, F02, F04), écriture de copie (SEC-D07, mode signé, PixelPaddingValue) ; stego : jeton S (SEC-D01) ; corpus réel de 26 images, script avec SHA-256, banc sur images réelles, mesure T_SEARCH | Fait (26/26 lus ; 10/26 marquables, CT seulement ; 44 pièges, 200 mutations ; dcm4che 5.35.2) |
| 10b | `10b_stego-indistinguable-dicom-neutralisation.md` | `fix/stego-dicom-10b` | Jeton S indistinguable d'un aléa (aucun octet en clair, kid et version dans l'AAD) ; neutralisation du texte `<` `>` au lieu du rejet ; critères 1 à 5 du banc « Corpus réel » bloquants | Fait (431 + 7 tests ; χ² max 309 < 400,6 sur 10 000 jetons ; 5 neutralisés, 47 pièges rejetés ; critères 1 à 5 bloquants) |
| 10c | `10c_embedding-fonds-reels.md` | `fix/embedding-fonds-reels` | Garde au niveau du bloc avec masque stable (IRM, MG), remplissage exclu de la RONI (CT GE), profil v3 ; critère 6 du banc ; job corpus avec réessais, un seul run CI par commit | Fait (profil 4 : RONI par blocs, stabilité prouvée, 200/200 sur le corpus ; 440 + 7 tests ; aucun nouveau fichier marquable : Δ trop fort avec B = BitsStored) |
| 10d | `10d_profondeur-effective.md` | `fix/profondeur-effective` | Δ calculé sur la profondeur effective B_eff (mesurée sur l'original, stockée au registre) ; coût du vérificateur à 36 Mpx ; critère 6 sur CT et MR, MG limite documentée | Fait (20/26 marquables : CT GE, Philips, Siemens, IRM Siemens ; critères 1 à 6 verts et bloquants ; vérificateur 0,99 s à 36 Mpx ; 446 + 7 tests) |
| 11 | — | `fix/watermark-coherence` | `roiDigest` et `fCommit` uniques, clé publique par registre, messages sans valeur | Fait |
| 12 | — | `feat/core-security` | `core` : PASETO v4.public + PASERK (kid), clés JWK, filtre d'authentification, empreinte anti-vol, RBAC / ABAC (`@RequireAttribute`), ré-authentification 5 min, erreurs RFC 9457, `SafeLog` (anti-CRLF), corrélation, événements d'audit | Fait |
| 13 | — | `feat/iam` | iam fournisseur d'identité : OAuth 2.1 + PKCE, Argon2id, ralentissement progressif, temps constant, TOTP, émission PASETO, `/.well-known/jwks.json`, rotation, révocation ; PostgreSQL 18.7 ; clés dans Elytron | Fait |
| 14 | — | `feat/endpoints-metier` | Émission et vérification de bout en bout : JPA PostgreSQL (fin des registres en mémoire), anti-IDOR (404), cloisonnement, fichiers chiffrés sur la partition, audit persistant | Fait |
| 15 | — | `frontend1` | PWA (portefeuille, vérification), jeton en mémoire, service worker limité au shell, purge à la déconnexion, ALTCHA | Fait |
| 15b | — | `fix/pwa-iam-synchro` (PR #46) | Contrat unique entre la PWA et iam, banc de bout en bout contre le vrai iam, raisons de refus journalisées, outils de gestion des comptes | Fait |
| 16 | — | `feat/privacy` | Quatre yeux, table de correspondance sous justification, loi 2004-63, README de façade final | À rédiger |

Les lignes 11 à 16 donnent l'objet prévu, sans fichier publié. Ce qui a été livré : [état d'avancement](../etat-avancement.md).

**Règle :** chaque fichier contient le texte donné à Claude Code. Si un prompt est corrigé après usage, la version utilisée est conservée et la correction est ajoutée en fin de fichier, dans une section « Révision ». Un message ajouté pendant la session figure dans une section « Complément donné pendant la session ».

**Note de publication (07 et 08) :** pour la publication, les références à l'organisation de la revue ont été remplacées par un vocabulaire neutre (« la revue technique », « exigence ») et le dossier des scripts fournis porte son nom actuel, `scripts/wildfly/fournis/`. Le contenu technique est inchangé.

**Ce qui est publié :** le contexte (« Pourquoi »), le texte donné à Claude Code et les compléments. Les commandes locales de préparation et de commit, propres au poste de chaque membre, ne sont pas publiées.
