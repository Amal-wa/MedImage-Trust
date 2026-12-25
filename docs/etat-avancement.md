# État d'avancement

État au 25 décembre 2026, comparé au [dossier v2.6](MedImage-Trust_v2.6_complet.pdf). Les choix qui diffèrent du dossier sont dans
[Écarts avec la spécification](ecarts-specification.md).

- **Fait** : le code existe et un test le prouve.
- **Partiel** : une partie manque, ou n'est pas prouvée. Le détail n'est pas toujours donné.

« Banc » : scénarios joués par la PWA contre un vrai WildFly et une vraie base ([`frontend/e2e-iam`](../frontend/e2e-iam)).

## En bref

Les cinq parcours du dossier fonctionnent sur la version de démonstration. Sur le banc : transmission, export de recherche, analyse et
extraction du lien. Une version est déployée en production par la chaîne CD. Il manque surtout une
sonde de disponibilité et des copies hors du serveur.

## Exigences transverses

| Exigence | État | Preuve, ou ce qui manque |
|---|---|---|
| SEC01 Identité de chaque acteur | Partiel | `AccountResourceTest`, `AuditAdaptersTest`. Les tâches du serveur partagent l'acteur `system` |
| SEC02 Connexion à deux facteurs | Partiel | `EndToEndTest`, `TotpTest`, `ThrottleTest`, `AttemptLimitTest`, banc |
| SEC03 Droits vérifiés à chaque appel | Fait | `AccessMatrixTest`, `TenantIsolationTest`, banc |
| SEC04 Chiffrement des échanges et du stockage | Fait | `EncryptedFileStoreTest`, test de fumée de `deploy.sh`, `service-worker.spec.ts` |
| SEC05 Original intact | Fait | `ImagePostgresTest`, `OversightPostgresTest.originals` |
| SEC06 Registre des émissions | Fait | `EmissionPostgresTest`, tests SQL `003` à `005` |
| SEC07 Journal et alertes | Partiel | `SignInAlertsPostgresTest`, `ActivityAlertsPostgresTest`, `AlertEngineTest`, `SafeLogTest`, `OversightPostgresTest`, banc. Aucun envoi hors de l'application |
| SEC08 Limites de charge | Partiel | `UsageLimitsPostgresTest`, `ProcessingQueueTest`, `ImageResourceTest`, banc. Pas de preuve de travail (ALTCHA) |
| SEC09 Journal chaîné et ancré | Partiel | `OversightPostgresTest`, tests SQL `001` et `002`. Copie des ancrages hors du serveur à régler |
| SEC10 Séparation des rôles | Partiel | `AccountResourceTest`, test SQL `004` d'iam |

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
| SEC-D08 Image non marquable | Fait | `EmissionPostgresTest`, `emission.test.tsx`, banc |
| SEC-M01 Zone stable après marquage | Fait | `MaskStabilityTest`, `InvariantPropertyTest`, corpus réel |
| SEC-M02 Validation par une personne | Fait | `ImagePostgresTest`, `roni.test.tsx`, banc |
| SEC-M03 Contrôle après marquage | Fait | `FailClosedTest`, `CopyMakerTest`, `DicomWriterTest` |
| SEC-M04 Refus sans contournement | Fait | `RoniDetectorTest`, `ImagePostgresTest` |
| SEC-M05 Attestation avant export | Fait | `ResearchExportPostgresTest`, `export.test.tsx` |
| SEC-M06 Nouvelle identité de la copie | Fait | `DicomWriterTest`, `EmissionPipelineTest`, `ResearchHeaderTest` |

## Fichiers, web, vie privée, clés

| Exigence | État | Preuve, ou ce qui manque |
|---|---|---|
| SEC-F01 Profils DICOM acceptés | Fait | `DicomReaderTest`, `DicomTrapTest` |
| SEC-F02 Tailles maximales | Fait | `EmbeddingLimitsTest`, `MemoryBudgetTest`, `ImageResourceTest` |
| SEC-F03 Empreinte du fichier contrôlée | Fait | `ImageResourceTest`, `upload.test.ts` |
| SEC-F04 Lecture bornée | Fait | `DicomReaderTest`, `DicomFuzzTest` |
| SEC-F05 Original jamais servi | Fait | `EmissionPostgresTest`, banc |
| SEC-W01 Protection de la page | Fait | `csp.spec.ts`, `xss.test.tsx`, test de fumée, ZAP |
| SEC-P01 Aucune identité en base | Fait | `ImagePostgresTest`, schéma [V7](../middleware/api/db/migration/V7__api_core.sql) |
| SEC-P02 Images synthétiques ou publiques | Fait | [CORPUS.md](CORPUS.md), `synthetic.test.ts` |
| SEC-K01 Primitives éprouvées | Fait | `HkdfTest`, `AesGcmNistVectorsTest`, `PasetoV4VectorsTest` |
| SEC-K02 Nonces uniques | Fait | `TokenSTest` |
| SEC-K03 Formats fixes et étiquetés | Fait | `WatermarkSignedMessageTest`, `KeyHierarchyTest` |
| SEC-K04 Secrets protégés | Partiel | `KekStoreTest`, `MaskedStorePasswordTest`. Stockage des mots de passe de certains magasins à renforcer |
| SEC-K05 Registre des clés publiques | Fait | `OversightPostgresTest.revocation`, `keys.test.tsx`, banc |
| SEC-K06 Vecteurs officiels en CI | Fait | job `build` |
| SEC-C01 Contrôles de la chaîne de livraison | Fait | [contrôles requis](ci-cd.md#contrôles-requis) |

## Exploitation et architecture

| Exigence | État | Preuve, ou ce qui manque |
|---|---|---|
| SEC-R01 Disponibilité mesurée | Partiel | Messages d'indisponibilité (`errors.test.tsx`). Aucune sonde régulière |
| SEC-R02 Temps de réponse | Partiel | `LoadBench` : requêtes ordinaires sous 2 s, bloquant au CD. Pas de mesure par classe de taille d'image |
| SEC-R03 Sauvegarde et restauration | Partiel | Sauvegarde quotidienne, export et restauration des clés (`exportAndRestore`). Copie hors du serveur et mesure de la restauration à faire |
| SEC-R04 Alertes d'exploitation | Partiel | Vérification du journal trop ancienne (`VERIFICATION_STALE`). Ni taux de rejets, ni taux d'erreurs, ni file saturée, ni essai de restauration ancien |
| SEC-A01 Console fermée | Partiel | Console sur `127.0.0.1`. Analyse des ports depuis l'extérieur à faire |
| SEC-A02 Services durcis | Partiel | WildFly : service dédié et durci. PostgreSQL : à compléter |
| SEC-A03 Aucune désérialisation Java | Fait | `scripts/ci/checks-test.sh`, `scripts/ci/update-wildfly-test.sh`, test de fumée, banc. Trois classes du JDK permises ([écart](ecarts-specification.md#serveur-et-livraison)) |
| SEC-A04 Comparaisons en temps constant | Fait | `MessageDigest.isEqual` dans le code ; relecture, sans test dédié |
| SEC-A05 Quota quotidien d'import | Fait | `UsageLimitsPostgresTest`, test SQL `009`, banc |
| SEC-A06 Mémoire et clés | Fait | Aucun vidage de tas configuré ; tableaux de clés effacés dans `crypto` |
| SEC-A07 Erreurs génériques | Fait | `ExceptionMappersTest`, test de fumée |
| SEC-A08 Requêtes paramétrées, rôle sans DDL | Fait | règle ArchUnit 14, `DatabaseRolesTest` |

Les volumes demandés par certains critères (par exemple 200 falsifications ou 100 émissions de suite) ne sont pas tous rejoués à
l'identique. Les tests prouvent le comportement sur moins de cas.

## Ce qui reste

Liste non exhaustive :

1. **Copies hors du serveur** : base, fichiers chiffrés, ancrages. L'export des clés reste à faire à la main.
2. **Conservation** : ni suppression ni durée pour les images. La purge du journal existe dans le code, mais elle n'est pas activée : la durée reste à
   décider avec la confidentialité.
3. **Exploitation** : sonde de disponibilité, alertes de R04, exercice de restauration mesuré.
4. **Connexion servie par iam** : aujourd'hui, la PWA saisit le mot de passe puis l'envoie à iam.
5. **Reprise** : une émission en cours lors d'un arrêt du serveur est à redemander.
6. **Contrôle automatique de traçabilité** entre exigences et tests : prévu par le dossier, absent.
