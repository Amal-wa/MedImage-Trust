# État d'avancement

État au 1er janvier 2027, comparé au [dossier v2.6](MedImage-Trust_v2.6_complet.pdf). Les choix qui diffèrent du dossier sont dans
[Écarts avec la spécification](ecarts-specification.md).

- **Fait** : un test le prouve, avec les effectifs demandés.
- **À prouver** : le code existe, la mesure demandée manque.
- **Partiel** : une partie manque. Le détail n'est pas toujours donné.
- **Absent** : rien n'existe encore.
- **Contredit** : le code fait autre chose que le dossier.

Ces états viennent de [`tests/traceability.csv`](../tests/traceability.csv), contrôlé à chaque passage de la [CI](ci-cd.md#traçabilité). Ce fichier couvre
aussi les objectifs, les critères d'acceptation, les règles, les fonctions et les besoins.

« Banc » : scénarios joués par la PWA contre un vrai WildFly et une vraie base ([`frontend/e2e-iam`](../frontend/e2e-iam)).

## En bref

Les cinq parcours du dossier fonctionnent sur la version de démonstration. Sur le banc : transmission, export de recherche, analyse et
extraction du lien. Une version est déployée en production par la chaîne CD. Il manque surtout une
sonde de disponibilité et des copies hors du serveur.

## Exigences transverses

| Exigence | État | Preuve, ou ce qui manque |
|---|---|---|
| SEC01 Identité de chaque acteur | À prouver | `AccountResourceTest`, `AuditAdaptersTest`, `AttributionPostgresTest` |
| SEC02 Connexion à deux facteurs | Contredit | `EndToEndTest`, `TotpTest`, `ThrottleTest`, `AttemptLimitTest`, banc |
| SEC03 Droits vérifiés à chaque appel | À prouver | `AccessMatrixTest`, `TenantIsolationTest`, banc |
| SEC04 Chiffrement des échanges et du stockage | À prouver | `EncryptedFileStoreTest`, test de fumée de `deploy.sh`, `service-worker.spec.ts` |
| SEC05 Original intact | Fait | `ImagePostgresTest`, `OversightPostgresTest.originals` |
| SEC06 Registre des émissions | Fait | `EmissionPostgresTest`, tests SQL `003` à `005` |
| SEC07 Journal et alertes | Fait | `SignInAlertsPostgresTest`, `ActivityAlertsPostgresTest`, `AlertEngineTest`, `SafeLogTest`, `OversightPostgresTest`, banc. Aucun envoi hors de l'application |
| SEC08 Limites de charge | Partiel | `UsageLimitsPostgresTest`, `ProcessingQueueTest`, `ImageResourceTest`, banc. Pas de preuve de travail (ALTCHA) |
| SEC09 Journal chaîné et ancré | Fait | `OversightPostgresTest`, tests SQL `001` et `002`. Copie des ancrages hors du serveur à régler |
| SEC10 Séparation des rôles | À prouver | `AccountResourceTest`, `AccessMatrixTest`, `AdministratorAttemptPostgresTest`, test SQL `004` d'iam |

## Marques et images

| Exigence | État | Preuve, ou ce qui manque |
|---|---|---|
| SEC-D01 Référence de dossier chiffrée (S) | Fait | `StegoServiceTest`, `TokenSTest` |
| SEC-D02 Contrôle des fichiers reçus | Fait | `DicomTrapTest`, `DicomFuzzTest` |
| SEC-D03 Preuve signée (W) | Fait | `WatermarkServiceTest`, `EmissionPipelineTest`, `CopyCheckPostgresTest` |
| SEC-D04 Code du destinataire (F) | Partiel | `CollusionSimulationTest`, banc de robustesse. Le bon destinataire est retrouvé, mais 73 à 75 % des bits seulement survivent à JPEG Q75, au lieu de 95 %. |
| SEC-D05 Clés séparées, renouvelables | Fait | `KeyHierarchyTest`, `ApiAdminPostgresTest`, `OversightPostgresTest.rotation` |
| SEC-D06 Export de recherche | Fait | `ResearchHeaderTest`, `ResearchExportPostgresTest`, banc |
| SEC-D07 Copie reconstruite | Fait | `DicomWriterTest` |
| SEC-D08 Image non marquable | Fait | `UnmarkedCopyRulePostgresTest`, `EmissionPostgresTest`, test SQL `013`, `emission.test.tsx`, banc |
| SEC-M01 Zone stable après marquage | À prouver | `MaskStabilityTest`, `InvariantPropertyTest`, corpus réel |
| SEC-M02 Validation par une personne | Fait | `ImagePostgresTest`, `roni.test.tsx`, banc |
| SEC-M03 Contrôle après marquage | Contredit | `FailClosedTest`, `CopyMakerTest`, `DicomWriterTest` |
| SEC-M04 Refus sans contournement | À prouver | `RoniDetectorTest`, `ImagePostgresTest` |
| SEC-M05 Attestation avant export | Fait | `ResearchExportPostgresTest`, `export.test.tsx` |
| SEC-M06 Nouvelle identité de la copie | Fait | `DicomWriterTest`, `EmissionPipelineTest`, `ResearchHeaderTest` |

## Fichiers, web, vie privée, clés

| Exigence | État | Preuve, ou ce qui manque |
|---|---|---|
| SEC-F01 Profils DICOM acceptés | Fait | `DicomReaderTest`, `DicomTrapTest` |
| SEC-F02 Tailles maximales | Fait | `EmbeddingLimitsTest`, `MemoryBudgetTest`, `ImageResourceTest` |
| SEC-F03 Empreinte du fichier contrôlée | Fait | `ImageResourceTest`, `upload.test.ts` |
| SEC-F04 Lecture bornée | À prouver | `DicomReaderTest`, `DicomFuzzTest` |
| SEC-F05 Original jamais servi | Fait | `EmissionPostgresTest`, banc |
| SEC-W01 Protection de la page | Fait | `csp.spec.ts`, `xss.test.tsx`, test de fumée, ZAP |
| SEC-P01 Aucune identité en base | À prouver | `ImagePostgresTest`, schéma [V7](../middleware/api/db/migration/V7__api_core.sql) |
| SEC-P02 Images synthétiques ou publiques | À prouver | [CORPUS.md](CORPUS.md), `synthetic.test.ts` |
| SEC-K01 Primitives éprouvées | À prouver | `HkdfTest`, `AesGcmNistVectorsTest`, `PasetoV4VectorsTest` |
| SEC-K02 Nonces uniques | Fait | `TokenSTest` |
| SEC-K03 Formats fixes et étiquetés | Fait | `WatermarkSignedMessageTest`, `KeyHierarchyTest` |
| SEC-K04 Secrets protégés | Partiel | `KekStoreTest`, `MaskedStorePasswordTest`. Stockage des mots de passe de certains magasins à renforcer |
| SEC-K05 Registre des clés publiques | À prouver | `OversightPostgresTest.revocation`, `ApiAdminPostgresTest.keyRotation`, `keys.test.tsx`, test SQL `012`, banc |
| SEC-K06 Vecteurs officiels en CI | Fait | job `build` |
| SEC-C01 Contrôles de la chaîne de livraison | À prouver | [contrôles requis](ci-cd.md#contrôles-requis) |

## Exploitation et architecture

| Exigence | État | Preuve, ou ce qui manque |
|---|---|---|
| SEC-R01 Disponibilité mesurée | Absent | Messages d'indisponibilité (`errors.test.tsx`). Aucune sonde régulière |
| SEC-R02 Temps de réponse | À prouver | `LoadBench` ne joue que `/health` et `/whoami` sans jeton. Restent les requêtes connectées, et les traitements par classe de taille |
| SEC-R03 Sauvegarde et restauration | Partiel | Sauvegarde quotidienne, export et restauration des clés (`exportAndRestore`). Copie hors du serveur et mesure de la restauration à faire |
| SEC-R04 Alertes d'exploitation | À prouver | `OperationsWatchPostgresTest`, `ServerErrorsTest`, `OversightPostgresTest.restoreTestAge`, test SQL `012`. Erreurs comptées en nombre, pas en part ([écart](ecarts-specification.md#serveur-et-livraison)) |
| SEC-A01 Console fermée | À prouver | Console sur `127.0.0.1`. Analyse des ports depuis l'extérieur à faire |
| SEC-A02 Services durcis | Partiel | WildFly : service dédié et durci. PostgreSQL : à compléter |
| SEC-A03 Aucune désérialisation Java | Fait | `scripts/ci/checks-test.sh`, `scripts/ci/update-wildfly-test.sh`, test de fumée, banc. Trois classes du JDK permises ([écart](ecarts-specification.md#serveur-et-livraison)) |
| SEC-A04 Comparaisons en temps constant | À prouver | `MessageDigest.isEqual` dans le code ; relecture, sans test dédié |
| SEC-A05 Quota quotidien d'import | À prouver | `UsageLimitsPostgresTest`, test SQL `009`, banc |
| SEC-A06 Mémoire et clés | À prouver | Aucun vidage de tas configuré ; tableaux de clés effacés dans `crypto` |
| SEC-A07 Erreurs génériques | À prouver | `ExceptionMappersTest`, test de fumée |
| SEC-A08 Requêtes paramétrées, rôle sans DDL | Fait | règle ArchUnit 14, `DatabaseRolesTest` |

Les effectifs exacts des objectifs O1 à O6 sont rejoués par le [banc des objectifs](ci-cd.md#banc-des-objectifs).

## Ce qui reste

Liste non exhaustive :

1. **Copies hors du serveur** : base, fichiers chiffrés, ancrages. L'export des clés reste à faire à la main.
2. **Conservation** : ni suppression ni durée pour les images. La purge du journal existe dans le code, mais elle n'est pas activée : la durée reste à
   décider avec la confidentialité.
3. **Exploitation** : sonde de disponibilité, exercice de restauration mesuré.
4. **Connexion servie par iam** : aujourd'hui, la PWA saisit le mot de passe puis l'envoie à iam.
5. **Reprise** : une émission en cours lors d'un arrêt du serveur est à redemander.
