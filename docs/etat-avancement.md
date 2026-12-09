# État d'avancement

Mesures du 02/12/2026, sur la branche `feat/iam` (commit `4941ab9`). Référence : dossier v2.6
(`docs/MedImage-Trust_v2.6_complet.pdf`). Sources lues : le dossier, `docs/revue-coherence.md`, `docs/CORPUS.md`,
`docs/ci-cd.md`, les README et les documents des modules, `docs/prompts/`, `.github/workflows/`.

Statuts :

- **Fait** : exigence couverte et prouvée par un test nommé ou un job CI.
- **Partiel** : une partie manque, ou aucun test ne la prouve.
- **Absent** : rien dans le dépôt.
- **Écart assumé** : comportement différent du dossier, décidé et documenté.

« Reste à faire » renvoie au prompt prévu :

- 14 : émission et vérification de bout en bout avec PostgreSQL ;
- 15 : PWA ;
- 16 : vie privée.

Sinon, « hors périmètre », c'est-à-dire aucun prompt prévu.

## 1. Synthèse

1. 82 lignes (F01–F14, 51 SEC, AC01–AC12, 5 NF) : **17 Fait**, **51 Partiel**, **12 Absent**, **2 Écart assumé**.
2. Les autres écarts assumés touchent des lignes « Fait » ou « Partiel » : voir § 3.
3. Les briques sont testées (crypto, embedding, stégo, watermark, fingerprint, DICOM, journal, iam). L'assemblage manque.
4. Manque 1 : aucune émission ni vérification de bout en bout. Ni JPA, ni registre, ni archivage chiffré, ni route métier (prompt 14).
5. Manque 2 : la PR `feat/iam` est bloquée par le check requis ShellCheck (`create-account.sh`). La correction n'est ni commitée ni repassée en CI.
6. Manque 3 : rien n'a tourné sur un vrai serveur. Domaine, certificat, OCSP, CAA, systemd, sauvegardes et sonde sont absents.
7. Manque 4 : aucune PWA. Ni CSP, ni service worker, ni ALTCHA, ni validation de la RONI, ni Playwright (prompt 15).
8. Manque 5 : contrôles transverses absents. Traçabilité (SEC-C01), non-cumul des rôles (SEC10), `jdk.serialFilter` (SEC-A03), quota d'import (SEC-A05).

## 2. Exigences par domaine

Les contraintes non fonctionnelles (NF) sont rangées dans le domaine le plus proche.

### 2.1 Cryptographie

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC-K01 | Primitives JCA seules ; HKDF par `javax.crypto.KDF`. | Fait | `crypto/Hkdf`, `crypto/KeyDerivation` ; `HkdfTest.vecteurOfficielRfc5869Cas1`, `Ed25519SeedTest.rfc8032Test1`, `AesGcmNistVectorsTest` ; job build | — |
| SEC-K02 | Nonce de 96 bits par `SecureRandom`, sous-clé par image, échec fermé. | Fait | `crypto/AesGcm`, `crypto/CryptoService` ; `AesGcmTest.centMilleChiffrementsSansCollisionDeNonce`, `TokenSTest.centMilleNoncesSansDoublon`, `TokenSTest.formatExactSousCleEtAad` ; règle ArchUnit 8 (`ArchitectureRuleSelfTest`) | — |
| SEC-K03 | Formats binaires fixes avec étiquettes de domaine (MIT-W-v1, etc.). | Fait | `watermark/WatermarkPayload` (208 octets), `audit/AnchorService` ; `WatermarkMessagesTest.longueurInvalide`, `AnchorTest.formatFixeDe122Octets`, `KeyHierarchyTest.etiquettes` | — |
| SEC-K04 | Secrets dans le module crypto seulement ; `credential-reference` ; aucune route ne rend de clé. | Partiel | Contrat `crypto/KeyProvider`, seule implémentation `InMemoryKeyProvider` ; règles ArchUnit 3 et 6 ; `KeysTest.jwksHasNoPrivatePart` (iam) | Prompt 14 : écrire `ElytronKeyProvider` (absent) et le tester sur WildFly. |
| SEC-K05 | Registre des clés géré par le responsable sécurité ; kid inconnu, expiré ou révoqué refusé ; audité. | Partiel | `watermark/PublicKeyStatusRegistry` (mémoire) ; `WatermarkServiceTest.kidInconnuEstRefuse`, `kidRevoqueEstRefuseMemeSiLaDateDeWEstAnterieure`, `kidRetireValidePourUneCopieAnterieureAuRetraitSeulement` | Prompt 14 : registre persistant, écriture réservée au responsable sécurité, émission de `KEY_REGISTRY_CHANGE` (défini, jamais émis). |
| SEC-K06 | Vecteurs officiels en CI à chaque commit. | Fait | `HkdfTest` (RFC 5869), `Ed25519SeedTest.rfc8032Test1` (RFC 8032), `AesGcmNistVectorsTest.chiffrement` et `dechiffrement` (NIST GCM), `PasetoV4VectorsTest`, `TotpTest`, `PasswordHasherTest.rfc9106Vector` ; job build (check requis) | — |
| SEC-D01 | Jeton S en AES-256-GCM, nonce de 96 bits, AAD ; 20 copies ; 10^5 nonces. | Fait | `CryptoService.sealTokenS`, `stego/StegoService` ; `StegoServiceTest.twentyCopiesRightKeyGiveTheExpectedReference`, `missingOrWrongKeyFails`, `TokenSTest.centMilleNoncesSansDoublon`, `TokenSIndistinguishabilityTest` | Format 2 : voir § 3. Autorisation de l'extraction : voir AC04. |
| SEC-D05 | Cinq clés dérivées par HKDF de la KEK ; secrets dans le credential store Elytron ; kid ; rotation 1 → 2. | Partiel | `crypto/KeyDerivation` ; `KeyHierarchyTest.cinqClesDistinctes`, `kidSur16Bits` ; `CryptoServiceTest.rotationDeCleParKidConserveLaVerificationDesAnciensDocuments`, `seulLeKidActifPeutSignerApresRotation` | Prompt 14 : KEK dans le credential store ; kid actif et rotation pilotés par le registre. |
| SEC-A04 | Comparaisons de MAC, condensats et jetons en temps constant (`MessageDigest.isEqual`). | Partiel | `isEqual` dans `Hmac`, `WatermarkService`, `AuditVerifier`, `AnchorService`, `FingerprintCookie`, `Totp`, `Pkce`, `PasswordHasher` ; aucune règle ni test ne détecte un `equals` sur ces valeurs | Prompt 14 : règle ArchUnit ou CodeQL qui interdit `Arrays.equals` sur ces valeurs. |
| SEC-A06 | Aucun vidage de tas ; tableaux de clés effacés après usage. | Partiel | `Arrays.fill` dans `CryptoService` et `Ed25519` ; `HeapDumpOnOutOfMemoryError` absent du dépôt ; aucun test | Hors périmètre : contrôle des options JVM sur le serveur ; revue du module crypto. |
| F13 | Gestion des clés et registre des établissements. | Partiel | Voir SEC-D05, SEC-K05 ; rotation iam : `KeysTest.schedule` | Prompt 14. |

### 2.2 Embedding, stéganographie, watermark, fingerprint

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC-M01 | RONI déterministe (profil v2 du dossier) ; test de propriété sur 1 000 images. | Écart assumé | `embedding/RoniDetector`, `EmbeddingProfile` (profil 4 avec B_eff) ; `OtsuTest`, `ErosionTest`, `ProfileFourTest`, `MaskStabilityTest`, `MaskStabilityCorpusTest` (corpus), `InvariantPropertyTest.invariantsHoldOnRandomImages` (200 images) | Prompt 14 : porter le test de propriété à 1 000 images. |
| SEC-M02 | Validation humaine de la RONI proposée. | Absent | Aucune route, aucun écran | Prompt 14 (statut validé, audit) ; prompt 15 (écran). |
| SEC-M03 | Après marquage : ROI identique, écarts bornés, PSNR ≥ 40 dB, attributs d'interprétation inchangés. | Partiel | `FailClosedTest.roiWriteIsDetected`, `lsbDeviationIsDetected`, `DctQimTest`, `InvariantPropertyTest`, `DepthAndSignedOutputTest` ; point (c) non couvert (`embedding.md`, limite 10) | Prompt 14 : comparer l'en-tête de l'original et celui de la copie avant émission. |
| SEC-M04 | Refus de marquage motivés ; 12 images de refus. | Partiel | `RoniDetectorTest.burnedInRefused`, `overlayRefused`, `guardViolationRefused`, `roiTooSmallRefused`, `smallImageRefused`, `bodyTouchingEdgesRefused` ; corpus : 6 refus | Prompt 14 : jeu dédié de 12 images (non trouvé dans le dépôt). |
| SEC-M06 | Copie avec un nouveau SOP Instance UID en 2.25 ; source référencée. | Partiel | `dicom/DicomWriter` ; `DicomWriterTest.copyIsRebuiltWithoutPrivateElementsNorTrailingBytes` (préfixe `2.25.`) ; référence à la source : non vérifié | Prompt 14 : tester la référence à l'instance source. |
| SEC-D03 | W de 208 octets signé Ed25519 ; 200 falsifications rejetées, 50 copies valides acceptées ; motifs fermés. | Partiel | `watermark/WatermarkPayload`, `WatermarkService` ; `WatermarkServiceTest.detectsModifiedRoiMaskPartitionSAndSignature` et les tests `champ…` ; `EmissionPipelineTest.signatureDeWAltereeDonneSignatureInvalide`, `copieTransplanteeEstRefusee` | Prompt 14 : un test qui atteint 200 falsifications et 50 copies valides. |
| SEC-D04 | Code de Tardos sur 128 blocs F ; 3 000 collusions simulées ; 100 essais de bout en bout. | Fait | `fingerprint/*` ; `CollusionSimulationTest.threeThousandCollusionsPerStrategyMeetTheObjectives`, `EndToEndFingerprintTest.hundredEndToEndTrials`, `AttackBenchCriteriaTest` ; job banc de robustesse (requis) | Taux sous JPEG Q75 : voir AC03. |
| SEC-D07 | Copie reconstruite depuis l'original ; préambule de 128 octets nuls. | Fait | `dicom/DicomWriter` ; `DicomWriterTest.copyIsRebuiltWithoutPrivateElementsNorTrailingBytes` (préambule nul, `DICM`), `FailClosedTest.originalNeverModified` | — |
| SEC-D08 | Statut « non marquable » calculé par le système ; mode dégradé clinique seulement ; alerte à la 4e émission. | Partiel | `dicom/Markability` ; `DicomReaderTest.readableButNotMarkable`, `DicomWriterTest.nonMarkableOriginalIsRefused`, `AlertEngineTest.a4_quatriemeEmissionDegradeeOuRefusDeRoniEn24h` | Prompt 14 : émission en mode dégradé, réservée au flux clinique. |
| F04 | Proposition et validation de la RONI. | Partiel | Voir SEC-M01, SEC-M02 | Prompts 14 et 15. |
| F05 | Brique commune d'écriture et de lecture dans la RONI, avec contrôle des invariants. | Partiel | `embedding/EmbeddingSession` ; `FailClosedTest` (mutation), `EmbeddingSessionTest`, `LsbChannelTest`, `InvariantPropertyTest` ; dépend de SEC-M03 (c) | Prompt 14. |
| F06 | Axe stéganographie : produire et lire le jeton S. | Fait | `stego/StegoService` ; `StegoServiceTest` (8 tests), `TokenSTest` (7 tests) | — |
| F07 | Axe watermarking : signer et vérifier la preuve W. | Partiel | Voir SEC-D03, SEC-K05 | Prompt 14. |
| F08 | Axe fingerprinting : codes anti-collusion et analyse d'une copie suspecte. | Partiel | `fingerprint/*` ; `CollusionSimulationTest`, `ColluderAnalyzerTest` | Prompt 14 : refus du 65e destinataire ; analyse réservée au responsable sécurité et journalisée (`fingerprint.md`). |
| F09 | Émission clinique et mode dégradé. | Partiel | `EmissionPipelineTest.corpusCtEtIrmChaineCompleteOk` (chaîne sans registre ni transmission) | Prompt 14. |
| AC03 | ROI intacte, écarts bornés, PSNR ≥ 40 dB sur le corpus ; banc : F ≥ 95 %, fausse accusation ≤ 1 %. | Partiel | Rapport du corpus : PSNR de 61,3 à 85,7 dB ; job banc de robustesse ; `docs/ci-cd.md` : JPEG Q75 ≈ 70 % des bits F (avertissement), redimensionnement > 95 %, aucune fausse accusation | Hors périmètre : objectif de 95 % sous JPEG Q75 non atteignable sans casser la garde (`embedding.md`, limite 1) ; à reporter dans le dossier. |
| AC04 | Extraction du lien correcte avec clé et autorisation, impossible sans (20 copies). | Partiel | `StegoServiceTest.twentyCopiesRightKeyGiveTheExpectedReference`, `missingOrWrongKeyFails` | Prompt 14 : contrôle d'autorisation sur la route d'extraction. |
| AC05 | 200 falsifications rejetées avec le bon motif ; 50 copies valides acceptées. | Partiel | Voir SEC-D03 | Prompt 14. |
| AC06 | Taux publiés sur 3 000 collusions simulées ; 100 essais de bout en bout. | Fait | `CollusionSimulationTest.threeThousandCollusionsPerStrategyMeetTheObjectives`, `EndToEndFingerprintTest.hundredEndToEndTrials` | — |
| AC09 | Image non marquable : copie clinique avec alerte, export refusé, statut non forçable. | Partiel | `RoniDetectorTest`, `AlertEngineTest.a4_quatriemeEmissionDegradeeOuRefusDeRoniEn24h` | Prompt 14 (copie clinique) ; prompt 16 (export). |
| NF-MEM | Environ 216 Mo par traitement à 36 Mpx ; plafond de 250 Mio (§ 6.2). | Fait | `MemoryBudgetTest.fullSessionOn36Megapixels` (plafond 250 Mio, tas de 300 Mio) ; étape du job build ; relancé : réussi | — |

### 2.3 DICOM et corpus réel

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC-D02 | Contrôles d'entrée (préambule MZ/ELF/Mach-O, DICM, syntaxe, VR, profondeur ≤ 8, ≤ 5 000 éléments, PixelData) ; 20 fichiers valides et 30 piégés. | Fait | `dicom/DicomReader` (`MAX_ELEMENTS`, `MAX_HEADER_BYTES`) ; `DicomTrapTest.atLeastThirtyTraps`, `sequenceDepthEightIsAccepted`, `DicomCorpusTest` (26 fichiers réels) | — |
| SEC-F01 | Profil accepté : Explicit VR LE seul, une trame, MONOCHROME1/2, 8 ou 16 bits, CR/DX/CT/MR. | Écart assumé | `DicomReaderTest.implicitLittleEndianIsAccepted`, `mammographyIsAccepted` ; `DicomTrapTest` ; `ErrorLeakTest.everyReasonIsAuditSafe` | — (voir § 3) |
| SEC-F02 | Limites : 80 Mio, 36 Mpx, 8 192 par côté, en-tête 1 Mio, 5 000 éléments, profondeur 8 ; mémoire ≤ 250 Mio par traitement. | Fait | `DicomReader.MAX_FILE_BYTES` ; `EmbeddingLimitsTest.exactLimits`, `decompressionBombRejectedFast` ; `MemoryBudgetTest` ; `limits.cli` | — |
| SEC-F03 | SHA-256 calculé par le client et envoyé en en-tête ; upload en 120 s au plus. | Partiel | `limits.cli` (`read-timeout` 120 s) ; aucune route d'import, aucun contrôle d'en-tête | Prompt 14 : route d'import qui compare le SHA-256 du client. |
| SEC-F04 | Lecture en flux ; 30 s au plus ; fuzzing de 200 mutations. | Fait | `DicomReaderTest.blockedStreamTimesOut`, `slowStreamTimesOut` ; `DicomFuzzTest.seededMutationsNeverCrashNorOverrun` (200 mutations) | — |
| SEC05 | SHA-256 de l'original à l'import, recalculé avant chaque copie et chaque jour ; écart = blocage et alerte ; original jamais écrit. | Partiel | `FailClosedTest.originalNeverModified` ; `AlertEngineTest.a6_ecartDeSha256DUnOriginal` ; ni archivage ni recalcul | Prompt 14 : archivage, SHA-256 stocké, recalcul avant copie et quotidien. |
| SEC-P02 | Images synthétiques ou publiques dé-identifiées seulement ; `CORPUS.md`. | Fait | `docs/CORPUS.md` (26 fichiers TCIA, licences CC BY) ; `scripts/corpus/fetch-corpus.sh` (SHA-256 vérifiées) ; job corpus réel (requis) | — |
| F03 | Import, contrôle et archivage DICOM. | Partiel | Contrôle : voir SEC-D02 ; archivage absent | Prompt 14. |
| AC01 | 20 valides acceptés, 30 piégés rejetés, 200 mutations sous 30 s, image de 20 000 × 20 000 rejetée en moins de 2 s. | Fait | `DicomTrapTest.atLeastThirtyTraps`, `DicomCorpusTest`, `DicomFuzzTest`, `EmbeddingLimitsTest.decompressionBombRejectedFast` | — |
| AC02 | SHA-256 de l'original identique après 100 émissions. | Partiel | `FailClosedTest.originalNeverModified` (une émission) ; aucun test sur 100 émissions | Prompt 14. |

### 2.4 Identité et autorisations (core, iam)

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC01 | Identifiant unique et non réutilisable par compte ; chaque événement sensible lié à un acteur. | Partiel | `iam/db/001_iam.sql` (`account`) ; `JdbcPostgresTest.accounts` ; `AuditEventTest` (core) | Prompt 14 : événements métier liés à l'acteur. |
| SEC02 | Mot de passe et TOTP ; ralentissement progressif ; alerte au 20e échec ; temps constant ; OAuth 2.1 avec PKCE S256 ; Argon2id ; PASETO de 5 min ; cookie `__Secure-Fgp` ; ré-authentification à 5 min ; révocation ; rafraîchissement limité à 15 min et 8 h. | Partiel | iam : `EndToEndTest.fullChain`, `noEnumeration`, `tooLongRefusedWithoutArgon2id`, `clientBypassedPasswordAnd123456`, `secondFactorMandatory`, `refreshReplayRevokesFamily` ; `ThrottleTest.progression` ; `PasswordHasherTest.rfc9106Vector` ; `TotpTest.replay` ; `JdbcPostgresTest.refreshFamily`. core : `AccessTokenVerifierTest.lifetime`, `revoked` ; `FingerprintCookieTest.cookieAttributes` ; `AuthorizationFiltersTest.tooOld`. api : `AlertEngineTest.a1b_vingtEchecsEnUneHeure` | Prompt 14 : alimenter l'alerte A1B par les échecs d'iam. Prompt 15 : jeton gardé en mémoire par la PWA. SHA3-224 côté client : voir § 3. |
| SEC03 | Une seule fonction de politique (rôle, établissement, ressource, opération) ; 404 identique ; matrice 2 × 6 × 8 ; ArchUnit. | Partiel | `common/security/AttributeAuthorizationFilter` ; `AuthorizationFiltersTest.sameEtab`, `otherEtab` ; `ArchitectureRuleSelfTest` (règle 1) ; `WebXmlTest` | Prompt 14 : ressources réelles et matrice 2 × 6 × 8 automatisée. |
| SEC10 | Administrateur sans accès aux images, aux clés ni à l'écriture du journal ; responsable sécurité sans gestion des comptes ; rôles non cumulables ; notification en 60 s. | Partiel | `common/security/Roles` ; `AlertEngineTest.a5_toutChangementDePrivilegeAlerteACHaqueFois` ; le `CHECK roles` de `001_iam.sql` accepte le cumul | Prompt 14 : contrainte de non-cumul avec test ; refus de l'administrateur sur les ressources. |
| F01 | Authentification et sessions. | Partiel | Voir SEC02 ; job iam (PostgreSQL) | Prompt 15 : page de connexion. |
| F02 | Autorisation par rôle, établissement et ressource. | Partiel | Voir SEC03 | Prompt 14. |
| F14 | Administration des comptes et des rôles ; notification des changements de privilège. | Partiel | `iam/cli/CreateAccount` ; `scripts/iam/create-account.sh` échouait à `bash -n` au commit `4941ab9` ; aucune route d'administration | Commiter la correction du script et repasser la CI de la PR `feat/iam` ; routes d'administration : prompt 14 ; quatre yeux : prompt 16. |
| AC07 | Matrice d'autorisation complète ; aucun accès entre établissements. | Partiel | `AuthorizationFiltersTest.otherEtab` | Prompt 14. |

### 2.5 Audit et journaux

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC06 | Ligne du registre d'émission liée à un événement chaîné ; aucun UPDATE ni DELETE par l'application. | Partiel | Schéma `audit_log` : 36 contrôles SQL (`middleware/api/db/test`) ; job schéma du journal d'audit ; registre d'émission absent | Prompt 14. |
| SEC07 | Schéma de journal fixe ; alertes A1 à A7 en 60 s ; champs en liste blanche ; CR/LF neutralisés ; écriture par `SafeLog` seulement. | Partiel | `common/log/SafeLog` ; `SafeLogTest.crlfInjection`, `wholeLineIsBounded` ; `AuditEventTest` ; `AlertEngineTest` (A1 à A6) ; `AuditVerifierTest` (A7) ; règle ArchUnit 13 | Prompt 14 : chaîne d'api persistée (aujourd'hui en mémoire) ; envoi des alertes. |
| SEC09 | Journal en INSERT seul ; chaîne de hachage ; ancrage quotidien signé par K_log sur un volume séparé ; vérifications quotidiennes et à la demande. | Partiel | `AuditLogTest`, `AuditVerifierTest.reecritureCompleteDeLaChaineParUnSuperutilisateurDetecteeParLAncrage`, `AnchorTest`, `RetentionServiceTest` ; 36 contrôles SQL ; `JdbcPostgresTest.auditChain` | Prompt 14 : journal d'api en base ; planification de l'ancrage et de la vérification. |
| SEC-R04 | Alertes d'exploitation : rejets, erreurs 5xx, file saturée, vérification de plus de 26 h, restauration de plus de 30 jours. | Partiel | `AuditVerifierTest.pasDAlerteDansLes26HEtAlerteAuDela` ; autres conditions absentes | Hors périmètre : supervision du serveur. |
| F12 | Journal chaîné, ancrage et alertes A1 à A7. | Partiel | Voir SEC07, SEC09 | Prompt 14. |
| AC08 | Altération d'une ligne du journal détectée ; alertes A1 à A7 produites. | Fait | `AuditVerifierTest.modificationDUneLigneDetecteeAvecSaPosition`, `suppressionDUneLigneDetectee` ; `AlertEngineTest` (A1 à A6) ; `AuditVerifierTest` (A7) ; tests SQL | — (persistance : prompt 14) |

### 2.6 Erreurs

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC-A07 | Erreurs génériques par un `ExceptionMapper` global ; en-têtes `Server` et `X-Powered-By` supprimés. | Fait | `common/error/ThrowableMapper`, `WebApplicationExceptionMapper` ; `ExceptionMappersTest.throwableWithSql`, `forbiddenWithoutPrincipalBecomes401` ; test de fumée de `deploy.sh` et règles ZAP 10036 et 10037 en échec bloquant ; job CD dev réussi le 01/12/2026 | — |
| SEC08 | Fichier de plus de 80 Mio rejeté ; 4 traitements et file de 20 ; 429 ou 503 ; 20 requêtes par minute et par compte ; 30 s ; fils virtuels dans un `ManagedExecutorService` ; ALTCHA. | Partiel | `limits.cli` (`max-post-size` 81 Mio, pool `medimage-imaging` 4 et 20, 30 s) ; `Problems` (429, 503) ; `DicomReaderTest.blockedStreamTimesOut` ; quota par compte et ALTCHA absents | Prompt 14 : quota par compte et file réelle ; prompt 15 : ALTCHA. |

### 2.7 Données privées

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC-P01 | Seuls des identifiants opaques en base. | Partiel | `iam/db/001_iam.sql` (aucun nom de patient) ; `audit_log` (champs en liste blanche) ; tests SQL | Prompt 16 : table de correspondance sous justification ; prompt 14 : tables d'émission. |
| SEC-D06 | Dé-identification de l'export de recherche (PS3.15 Annexe E) ; BurnedInAnnotation=YES refusé. | Partiel | Refus d'annotation incrustée : `RoniDetectorTest.burnedInRefused`, `dicom/Markability` ; dé-identification absente | Prompt 16. |
| SEC-M05 | Export de recherche soumis à une attestation ; overlay refusé. | Partiel | `RoniDetectorTest.overlayRefused` ; attestation absente | Prompt 16. |
| SEC-F05 | Les destinataires ne reçoivent que des copies régénérées ; aucun chemin de fichier exposé. | Absent | Aucune route de téléchargement | Prompt 14. |
| F10 | Export de recherche : en-tête nettoyé, identifiants incrustés bloqués, protocole appliqué. | Partiel | S aléatoire du flux de recherche : `StegoService.embedWithoutToken`, `TokenSIndistinguishabilityTest.tokensAreIndistinguishableFromRandomS` ; aucun flux d'export | Prompt 16 (loi 2004-63 comprise). |
| F11 | Consultation d'une copie reçue : aperçu non diagnostique, aucun cache d'image. | Absent | Aucune route, aucun écran | Prompts 14 et 15. |

### 2.8 CI/CD et SecDevOps

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC-C01 | Revue des dépendances, CodeQL, détection de secrets, SBOM, fusion bloquée sur alerte haute, versions épinglées ; `tests/traceability.csv` contrôlé en CI. | Partiel | `ci.yml` : gitleaks, CodeQL, `dependency-review` (`fail-on-severity: high`), SBOM CycloneDX ; `versions.properties` ; ruleset `protection-main` (9 checks requis) ; `tests/traceability.csv` absent | Hors périmètre : créer `tests/traceability.csv` et son job ; réactiver les mises à jour de sécurité Dependabot (désactivées le 27/11/2026, `ci-cd.md`). |
| AC10 | CI verte : tests, CodeQL, dépendances, secrets, traçabilité. | Partiel | `main` verte (CI du 01/12/2026) ; PR `feat/iam` : ShellCheck en échec (run 46822515647) ; traçabilité absente | Commiter la correction et repasser ShellCheck sur la PR ; traçabilité : hors périmètre. |
| NF-MAINT | Tests unitaires par module, revue de code, traçabilité automatique (§ 9). | Partiel | 812 tests (core 216, api 520, iam 76) ; 13 règles ArchUnit ; `CODEOWNERS` ; traçabilité absente | Hors périmètre (traçabilité). |
| NF-COMPAT | Navigateurs récents sur ordinateur et tablette ; tests Playwright (§ 9). | Absent | `frontend/` vide | Prompt 15. |
| NF-ERGO | Distinguer opérations, résultats, erreurs et avertissements, notamment en mode dégradé (§ 9). | Absent | Aucune interface | Prompt 15. |

### 2.9 Infrastructure (domaine, TLS, serveur, déploiement)

| ID | Exigence (une phrase) | Statut | Preuve | Reste à faire |
|---|---|---|---|---|
| SEC04 | TLS 1.3 seul, HSTS, OCSP stapling ; domaine deSEC avec CAA Let's Encrypt et certificat wildcard ; AES-256-GCM au repos par fichier ; ni pixel ni identité en base ; aucune clé dans le frontend ; images `no-store` ; `/api` hors service worker. | Partiel | `tls.cli` (TLSv1.3) ; test de fumée de `deploy.sh` (TLS 1.2 refusé, HSTS) dans le job CD dev ; `FileEncryptionTest.deplaceRefuse` ; `NoStoreFilterPackagingTest`, `HealthResourceTest` ; OCSP, CAA, wildcard : contrôles de prod jamais exécutés | Prompt 14 : fichiers chiffrés sur la partition ; prompt 15 : service worker ; hors périmètre : domaine, CAA, certificat. |
| SEC-W01 | CSP stricte, `nosniff`, `frame-ancestors`, Referrer-Policy, CORS limité ; service worker limité au shell ; scan ZAP ; règle ESLint contre `dangerouslySetInnerHTML`. | Partiel | `nosniff` et CORS à origine exacte (`default-host.cli`, `MODIFICATIONS.md`) ; ZAP baseline dans le job CD dev (règles FAIL de `.zap/rules.tsv`) ; Referrer-Policy seulement dans `iam/rest/OAuthResource` ; aucune CSP ; aucun service worker ni ESLint | Prompt 15 : CSP, service worker, ESLint, tests de la PWA. |
| SEC-A01 | Console de gestion WildFly sur 127.0.0.1 seulement. | Partiel | Les scripts ne passent jamais `-bmanagement` (`scripts/README.md`) ; aucun balayage de ports | Hors périmètre : balayage de ports depuis l'extérieur, sur le serveur. |
| SEC-A02 | Services sous un compte dédié, avec durcissement systemd. | Absent | Aucune unité systemd ; WildFly lancé par `nohup` (`scripts/README.md`, limites) | Hors périmètre. |
| SEC-A03 | Aucune désérialisation Java native (`jdk.serialFilter "!*"`) ; DTO JSON-B. | Absent | Filtre absent du dépôt | Prompt 14 : filtre dans `standalone.conf` et test d'un flux sérialisé rejeté. |
| SEC-A05 | Import limité à 200 fichiers ou 2 Gio par compte et par jour ; 201e refusé (429) avec alerte. | Absent | Aucun quota | Prompt 14. |
| SEC-A08 | Requêtes paramétrées seulement (JPA) ; aucun droit DDL pour l'application. | Partiel | `iam/store/jdbc/JdbcIamStore` (requêtes préparées) ; rôles `NOLOGIN` sans DDL : `JdbcPostgresTest.accounts`, 32 contrôles SQL iam ; job CodeQL ; JPA absente | Prompt 14. |
| SEC-R01 | Sonde synthétique toutes les 60 s ; ≥ 99 % sur 7 jours. | Absent | — | Hors périmètre. |
| SEC-R02 | p95 < 2 s pour les requêtes ordinaires ; marquage et vérification ≤ 2, 10 et 20 s selon la taille. | Partiel | `LoadBench` (job CD dev) sur `/api/health` et `/api/whoami` ; `VerifierPerformanceTest.phantom36Mpx` (groupe perf, non relancé) | Prompt 14 : mesures d'import, de marquage et de vérification par classe de taille. |
| SEC-R03 | Sauvegarde quotidienne ; RPO ≤ 24 h ; RTO ≤ 2 h ; restauration démontrée. | Absent | — | Hors périmètre. |
| NF-PERF | Temps d'import, de marquage et de vérification mesurés par classe de taille sur le corpus (§ 9). | Partiel | `VerifierPerformanceTest.corpusFiles` (groupe perf, non relancé) ; vérificateur : 0,99 s au pire à 36 Mpx sur le poste de développement (`embedding.md`, limite 12) | Prompt 14. |
| AC11 | Démonstration de bout en bout P1 à P5 sur le serveur de démonstration. | Absent | Job `deploy-prod` : « prod non configurée » | Prompts 14 et 15 ; serveur : hors périmètre. |
| AC12 | Disponibilité ≥ 99 % sur 7 jours, seuils de SEC-R02 tenus, restauration démontrée. | Absent | — | Hors périmètre. |

## 3. Écarts avec la spécification

| Écart | Ce qui a changé | Pourquoi | Où c'est documenté |
|---|---|---|---|
| Cloudflare | Non documenté dans le dépôt : aucune mention dans le code, les scripts ni le dossier v2.6. Le dépôt prévoit deSEC (DNS-01, CAA). | Non vérifié. | Rien. À documenter avant tout déploiement. |
| Implicit VR LE et mammographie | Entrée : Explicit **et** Implicit VR LE ; sortie toujours en Explicit. La MG est lue (statut calculé). | Implicit VR LE est la syntaxe par défaut, non compressée, et fréquente dans les fichiers réels. | `middleware/api/docs/dicom.md` (décision 1) ; `docs/prompts/10_dicom-stego-corpus.md` ; `docs/CORPUS.md` |
| Jeton S, format 2 | Plus d'octet en clair (version, kid) : `S = nonce ‖ chiffré ‖ étiquette`. Version et kid passent dans l'AAD. | Indistinguabilité de S face à des octets aléatoires (SEC-D01). | `middleware/api/docs/stego.md` |
| Profil 4 de la RONI | Le profil 4 remplace le profil v2 : candidats `(T, h, j)`, bandes de stabilité, polarité, garde mise à l'échelle. | Masque stable entre l'original et la copie sur des fonds réels. | `middleware/api/docs/embedding.md` (décisions) |
| B_eff | Le pas de quantification Δ et l'écart F suivent la profondeur effective B_eff, et non BitsStored ; l'écart F maximal est Δ(B_eff), au lieu de 12. | Le pas fixe cassait l'attribution sur des images à dynamique réduite. | `embedding.md` (décision 21) ; `docs/prompts/10d_profondeur-effective.md` |
| Fenêtres du JPEG au banc | JPEG Q75 calculé dans la fenêtre de la dynamique réelle (bloquant) ; l'ancienne fenêtre fixe reste informative. | Plus proche du fenêtrage d'un visualiseur ; la fenêtre fixe ne rendait aucune accusation sur un fantôme 12 bits. | `docs/ci-cd.md` (« Deux scénarios JPEG ») |
| Révocation stricte | Une clé révoquée refuse toutes les copies, même antérieures. | La date de W est écrite par le signataire ; une clé volée peut antidater. | `middleware/api/docs/watermark.md` ; `docs/revue-coherence.md` (constat 6) |
| Même hôte pour api et iam | iam est servi sous `/iam` sur l'hôte d'api, et non sur un hôte `iam`. | Cookies sans attribut `Domain` ; un seul émetteur. | `scripts/README.md` ; `middleware/README.md` |
| SHA3-224 côté client retiré | Le formulaire envoie le mot de passe sous TLS ; la politique NIST et Argon2id sont appliqués par le serveur. | Un condensat non salé devient le mot de passe ; le serveur doit voir le mot de passe pour appliquer la politique. | `middleware/iam/docs/iam.md` (§ Mots de passe) |
| Clés d'iam en PKCS#12 | Magasin PKCS#12 géré par Elytron, au lieu du credential store. | `generate-key-pair` du credential store ne propose pas Ed25519. | `middleware/iam/docs/iam.md` (§ Clés) |

Écart de documentation : le `README.md` racine cite un dossier v2.4, absent du dépôt. Seul le v2.6 est présent.

## 4. Chiffres vérifiés (relancés le 02/12/2026)

| Mesure | Commande | Résultat |
|---|---|---|
| Tests par module | `mvn -B -f middleware/pom.xml clean verify` | BUILD SUCCESS : core **216**, api **520**, iam **76** (812 au total), 0 échec, 0 ignoré |
| Groupes exclus de `verify` | `api/pom.xml`, `iam/pom.xml` | api : `memory`, `corpus`, `perf` ; iam : `postgres` |
| Mémoire | groupe `memory`, `-Xmx300m` | 1 test, réussi |
| Corpus réel | groupe `corpus`, sur les 26 fichiers du manifeste (SHA-256 identiques) | 49 tests, réussis ; **20 fichiers marquables sur 26** (15 CT, 5 MR Siemens) ; 6 non marquables (5 MR GE, 1 MG), conformes au statut attendu |
| Tests SQL d'api | `middleware/api/db/test/run.sh` (PostgreSQL 18.2) | **36** contrôles, tous passés |
| Tests SQL d'iam | `middleware/iam/db/test/run.sh` | **32** contrôles, tous passés |
| Tests JDBC d'iam | groupe `postgres` (`JdbcPostgresTest`) | **8** tests, 0 sauté |
| Analyse du script de création de compte | `bash -n scripts/iam/create-account.sh` | **Échec** au commit `4941ab9` (chaîne entre apostrophes non fermée). Réussi sur l'arbre de travail modifié, non commité, en fin de rédaction |
| CI de la PR `feat/iam` | run 46822515647 | 11 jobs verts, **ShellCheck en échec** |
| Dernier CD sur `main` | run du 01/12/2026 | Réussi : installation, test de fumée, LoadBench, ZAP |

Jobs CI (`.github/workflows/ci.yml`) :

- build (avec l'étape mémoire) ;
- fournis ;
- gitleaks ;
- CodeQL ;
- dependency-review ;
- SBOM ;
- ShellCheck ;
- actionlint ;
- audit-schema ;
- iam-postgres ;
- attack-bench ;
- corpus.

CD (`cd.yml`) :

- deploy-dev ;
- deploy-prod, à la demande et avec approbation manuelle.

Checks requis du ruleset `protection-main`, lus le 02/12/2026 et identiques à `docs/ci-cd.md` (9) :

- build ;
- gitleaks ;
- CodeQL (Java) ;
- SBOM CycloneDX ;
- ShellCheck ;
- scripts de base fournis intacts ;
- revue des dépendances (PR) ;
- banc de robustesse ;
- corpus réel.

Non requis :

- actionlint ;
- schéma du journal d'audit ;
- iam (PostgreSQL).

Les tests du groupe `perf` n'ont pas été relancés : non vérifié.

## 5. Risques connus et limites

- **Rien n'a tourné sur un vrai serveur.** WildFly n'a tourné que dans le runner du job CD dev, avec un certificat autosigné. Ne sont vérifiés nulle part : le déploiement de prod, OCSP stapling, CAA, le certificat Let's Encrypt, systemd, les sauvegardes et la sonde. Les fournisseurs de core et iam (Elytron, sources de données, contexte `/iam`) ne sont vérifiés que par ce job.
- **Fusion bloquée.** ShellCheck est un check requis et échoue sur `create-account.sh` (run 46822515647). Une correction existe dans l'arbre de travail, non commitée ; ShellCheck n'a pas été relancé : non vérifié. La création du premier administrateur passe par ce script.
- **État en mémoire.** Chaîne d'audit d'api, registre des clés publiques, compteurs par IP et par identifiant inconnu d'iam : propres à un nœud, perdus au redémarrage.
- **Superutilisateur PostgreSQL.** Les triggers ne l'arrêtent pas ; seul l'ancrage signé hors base le détecte. Les dernières lignes après le dernier ancrage peuvent disparaître sans détection (fenêtre d'un jour, `audit.md`).
- **Robustesse de F.** JPEG Q75 laisse environ 70 % des bits F ; l'attribution tient au banc (20 copies sur 20), mais l'objectif de 95 % du dossier n'est pas atteint. Recadrage à gauche ou en haut non compensé.
- **Couverture du corpus.** Ni CR ni DX ; une seule MG ; 6 séries. 6 fichiers sur 26 sont non marquables.
- **Volumes de test inférieurs au dossier.** Propriété RONI sur 200 images au lieu de 1 000 ; 200 falsifications et 50 copies de SEC-D03 non atteintes ; jeu de 12 images de refus non identifié.
- **Dépendances d'un tiers :**
  - corpus téléchargé depuis l'API publique TCIA (NBIA v1), avec un cache CI indexé par le manifeste ;
  - liste NCSC prise d'une copie SecLists ;
  - deSEC et Let's Encrypt pour le domaine et le certificat ;
  - images Docker `postgres:18` et action ZAP.
- **Quotas.** Minutes et cache de GitHub Actions ; limites de l'API TCIA (le script de téléchargement gère le code 429) ; limites de Let's Encrypt. Aucun de ces quotas n'a été mesuré : non vérifié.
- **Mises à jour de sécurité.** Les mises à jour de sécurité Dependabot sont désactivées (`ci-cd.md`) ; seule la revue des dépendances bloque une PR.
- **Plateforme.** Java SE 25 : WildFly le recommande, mais la compatibilité EE 11 n'est revendiquée que sur SE 17 et 21 (dossier, § 13).
