# medimage-watermark — preuve d'origine W (SEC-D03)

> Ancien `README.md` du module Maven `medimage-watermark`, devenu le package `tn.medimagetrust.watermark` du module `api` (voir [`../../README.md`](../../README.md)). Les commandes se lancent depuis la racine du dépôt.

Responsable : Nour. Charge W binaire fixe de 208 octets, étiquette `MIT-W-v1`, signée Ed25519 par l'établissement
émetteur, vérifiée en échec fermé (CU06). Référence : dossier v2.4 (`docs/MedImage-Trust_v2.4_complet.pdf`), §8.3
(format) et §8.4 (vérification V1 à V7).

Dépend de `crypto` (voir [`crypto.md`](crypto.md)) et d'`embedding` (voir [`embedding.md`](embedding.md)).

## Format (inchangé)

| Offset | Octets | Champ |
|---|---|---|
| 0 | 1 | version `0x01` |
| 1 | 2 | kid (entier 0 à 65 535, gros-boutiste) |
| 3 | 4 | issuerId |
| 7 | 16 | emissionId (UUID) |
| 23 | 8 | issuedAt (secondes UNIX UTC) |
| 31 | 1 | flow (`0x01` clinique, `0x02` recherche) |
| 32 | 32 | roiDigest |
| 64 | 32 | maskDigest |
| 96 | 32 | sDigest |
| 128 | 16 | fCommit |
| 144 | 64 | signature Ed25519 sur `"MIT-W-v1" ‖ 0x00 ‖ octets 0 à 143` |

Les 208 octets sont tous utilisés : W n'a aucun champ réservé, donc la version du format du jeton S ne peut pas y être
portée. Elle est fournie à part par l'appelant : `StegoService.TOKEN_S_VERSION` pour l'instant (voir « Points à
brancher »).

## Signature

`CryptoService.signBytes` signe les octets tels quels, sans préfixe. `WatermarkPayload.buildSignedInput` pose
`"MIT-W-v1" ‖ 0x00` devant l'en-tête de 144 octets : le message signé fait exactement 153 octets, avec le préfixe
ajouté une seule fois. Seul le kid actif signe. `WatermarkSignedMessageTest` le vérifie.

## Vérification

### `verifyWatermark(w, roiDigest, maskDigest, sDigest)`

Ordre des contrôles, en échec fermé :

| Contrôle | Refus |
|---|---|
| V3 : longueur, version, code de flux, kid | `PREUVE_ABSENTE` |
| V4 : kid absent du registre, clé sans clé publique, kid d'un autre émetteur | `CLE_INCONNUE` |
| V4 : clé expirée ou révoquée à `issuedAt` | `CLE_EXPIREE_OU_REVOQUEE` |
| V5 : signature Ed25519 invalide | `SIGNATURE_INVALIDE` |
| V6 : `maskDigest` différent | `MASQUE_MODIFIE` |
| V6 : `roiDigest` différent | `ROI_MODIFIEE` |
| V6 : `sDigest` différent | `PARTITION_S_MODIFIEE` |

La signature est vérifiée avec la clé publique du registre (`PublicKeyStatusRegistry`), jamais avec la KEK (SEC-K05).
Les condensats sont comparés en temps constant (SEC-A04). Une clé révoquée refuse toutes les copies, même celles
émises avant la révocation (exception d'api, par le registre : plus bas).

### Révocation : refus total (décision de sécurité, écart au dossier v2.6, à reporter dans la v2.7)

| | Dossier v2.6 (§8.4, V4 ; exigence de non-répudiation, CA 07 et CA 20) | Implémentation |
|---|---|---|
| Kid révoqué | refus si la révocation est **antérieure à l'émission** ; une copie émise avant reste valide | refus de **toutes** les copies signées par ce kid, quelle que soit leur date |
| Date comparée | date d'émission | aucune : `KeyMetadata.isValidAt` refuse `REVOKED` avant tout test de date ; `revokedAt` est informatif (journal, affichage) et n'entre pas dans la décision |

Raisons :

- la date de W (`issuedAt`) est écrite par le signataire lui-même. Avec une clé volée, un attaquant signe une copie
  datée d'avant la révocation : la règle du dossier l'accepterait ;
- une clé révoquée est présumée compromise : rien ne permet de distinguer, avec W seul, une copie légitime antérieure
  d'une copie antidatée.

Conséquence : une révocation invalide aussi les copies légitimes émises avant elle ; elles doivent être réémises avec
la nouvelle clé. Une simple rotation (`EXPIRED` avec `validTo`) n'a pas cet effet : les copies signées avant le retrait
restent valides (test `kidRetireValidePourUneCopieAnterieureAuRetraitSeulement`). Le refus total est vérifié par
`kidRevoqueEstRefuseMemeSiLaDateDeWEstAnterieure`.

**Exception par le registre** (phase 3b, `CopyCheckService.beforeRevocation`, hors de ce package). api accepte une copie
signée par un kid révoqué si sa date d'inscription au **registre d'émission**, écrite par la base et non par le
signataire, précède `revokedAt`, et si l'empreinte de W est celle du registre. La date lue dans W ne compte jamais. Voir
[`controle-copies.md`](controle-copies.md).

Prévu en phase 4b (table `signing_key`, voir [`schema.md`](schema.md)) :

- émettre `KEY_REGISTRY_CHANGE` (déjà dans `EventType` et dans le `CHECK` SQL) à chaque écriture du registre des clés
  (ajout, rotation, révocation, CU17). L'outil `ApiAdmin` (`key-new`, `key-restore`) l'émet déjà ; la révocation et
  l'enregistrement d'une clé par la PWA arrivent en phase 4b. Lecture du registre : `PostgresKeyRegistry`.

Émetteur différent de celui de la clé : le dossier (§8.4, V4) ne prévoit que « inconnu, expiré ou révoqué ». Un
émetteur qui ne possède pas ce kid n'est ni une expiration ni une révocation : la paire (kid, émetteur) est absente du
registre, d'où `CLE_INCONNUE`. `CLE_EXPIREE_OU_REVOQUEE` reste réservé au cycle de vie de la clé, pour ne pas lancer
à tort une enquête de rotation ou de compromission.

Une signature valide mais faite par la clé d'un autre kid est refusée (`SIGNATURE_INVALIDE`) : la vérification
utilise la clé publique que le registre associe au kid écrit dans W, jamais une autre.

### `verifyCopy(copie, effectiveBits)`

Nom conservé, pas renommé en `verifyWatermark` : `verifyWatermark` existe déjà et vérifie les 208 octets de W avec des
condensats fournis ; `verifyCopy` prend une image, cherche le masque, lit W et S et recalcule les condensats avant
d'appeler `verifyWatermark`. Les deux noms disent ce que reçoit chaque méthode (une preuve, une copie) ; une
surcharge `verifyWatermark(PixelImage, int)` mêlerait deux niveaux sous un même nom.

Pour chaque masque de `RoniDetector.anyCandidate(copie, effectiveBits, …)`, un seul en mémoire à la fois :

1. `Partitions.of(candidat)`, puis lecture de W et de S par `LsbChannel.reader(...)` ;
2. filtre peu coûteux : un W de format invalide écarte le candidat avant tout calcul de condensat ;
3. condensats recalculés par `Digests` (`roiDigest`, `maskDigest`, `sDigest`) ;
4. `verifyWatermark` avec ces condensats.

Le premier candidat valide gagne. Sinon la copie est refusée avec le motif du candidat allé le plus loin dans les
contrôles, pour qu'un octet modifié garde son bon motif. Sans candidat lisible, ou avec un B_eff hors de 8 à 16, le
motif est `PREUVE_ABSENTE`.

`effectiveBits` (B_eff) est fourni par l'appelant, lu dans le registre, et n'est jamais calculé sur la copie. Il ne
fixe que les coupes de premier plan du masque : sur une image bien contrastée, un B_eff valide mais différent donne
le même masque. Il ne peut en aucun cas faire accepter une autre identité que celle signée.

### `VerifiedEmission`

`VerificationResult.emission()` renvoie un `VerifiedEmission` après un succès, vide sinon. Il porte les champs de W et
`emissionIdBytes()` (UUID sur 16 octets gros-boutiste) : c'est l'entrée de `stego` (ouverture du jeton S) et de
`fingerprint` (lecture de F). Les tableaux sont copiés et `toString()` ne montre aucune valeur.

## Sources uniques

| Donnée | Source | Rôle de watermark |
|---|---|---|
| `roiDigest`, `maskDigest`, `sDigest` | `embedding.Digests` | utilisés tels quels, plus aucun calcul dupliqué |
| `fCommit` | `FingerprintService.prepare(...)` | fourni par l'appelant, jamais recalculé |
| clé publique et statut du kid | `PublicKeyStatusRegistry` | lecture seule |

## Messages d'erreur

`WatermarkFormatException` (hérite de `IllegalArgumentException`) porte un message fixe, sans chiffre ni valeur, et un
`Code` fermé : `VERSION_NON_SUPPORTEE`, `KID_HORS_PLAGE`, `LONGUEUR_INVALIDE`, `DATE_HORS_PLAGE`, `TYPE_DE_FLUX_INCONNU`. Aucune valeur
(kid, octets, longueur) ne peut donc atteindre un journal.

### Alternative à la règle ArchUnit « pas de message concaténé »

La règle est tenue par un test sur les sources, `WatermarkMessagesTest.aucunMessageDExceptionParConcatenation`, et non
par ArchUnit :

- **Pourquoi pas ArchUnit** : il lit le bytecode. Depuis Java 9, `"a" + x` est compilé en `invokedynamic`
  (`StringConcatFactory`) ; ArchUnit voit l'appel au constructeur de l'exception mais ne peut pas relier son argument
  à cette concaténation. Une règle « aucun appel à `StringBuilder` / `String.format` » donnerait de faux positifs
  ailleurs et laisserait passer `invokedynamic`.
- **Ce que fait le test** : il parcourt `src/main/java/tn/medimagetrust/watermark/*.java` et échoue si un argument
  de `new …Exception(...)` contient un `+`.
- **Complément** : les autres tests de `WatermarkMessagesTest` vérifient à l'exécution que chaque
  `WatermarkFormatException` a un message fixe sans chiffre, et un `Code` fermé.
- **Limite** : un message construit ailleurs puis passé en variable n'est pas vu ; la revue de code reste
  nécessaire pour ce cas.

## Points à brancher (hors de ce package)

1. **Registre** : B_eff et clé publique du kid viennent de l'appelant (registre).
2. **Version du jeton S — `StegoService.TOKEN_S_VERSION`, à brancher en phase 3a (`emission.token_version`).** W n'a pas de champ libre et S
   ne contient la version qu'en AAD : l'appelant de `StegoService.extract` la fournit. Pour l'instant c'est la
   constante `StegoService.TOKEN_S_VERSION` (égale à `CryptoService.TOKEN_FORMAT_VERSION`), utilisée à l'émission et
   dans `EmissionPipelineTest`. En phase 3a, elle doit être lue dans le registre d'émission, enregistrée avec
   l'émission, pour qu'un futur format 3 ne casse pas la lecture des copies émises en format 2. Le commentaire de
   `StegoService` qui disait la version « portée par W » est corrigé.
3. **UUID de `fingerprint`** : `Messages.uuidBytes` n'est pas utilisable depuis `watermark`. Une méthode publique est
   à ajouter dans `fingerprint` ; en attendant, les tests recopient l'encodage (UUID sur 16 octets gros-boutiste).
4. **V1 et V7** (contrôles d'entrée DICOM et journalisation) relèvent de `dicom` et de la couche REST.

## Tests

`mvn -B -f middleware/pom.xml -pl api test -Dtest='tn.medimagetrust.watermark.**,tn.medimagetrust.pipeline.**'` :
52 tests (plus 2 du corpus, exclus par défaut).

| Classe | Tests | Couverture |
|---|---|---|
| `WatermarkServiceTest` | 21 | charge valide, refus par motif, clé du registre (connue, inconnue, révoquée, retirée), signature valide d'un autre kid, un octet modifié dans chacun des 11 champs, condensats recalculés différents, `VerifiedEmission` |
| `WatermarkSignedMessageTest` | 3 | message signé exact, seul le kid actif signe, kid du registre sur 16 bits |
| `WatermarkMessagesTest` | 5 | messages sans valeur, codes de `WatermarkFormatException`, pas de concaténation |
| `pipeline.EmissionPipelineTest` | 23 (+2 corpus) | voir ci-dessous |

`EmissionPipelineTest` est dans `tn.medimagetrust.pipeline` : il relie dicom, fingerprint, stego et watermark comme
le fera la couche d'orchestration, ce que la règle R5 interdit au code de production de watermark.

- **12 cas au niveau de l'image** (sans DICOM) : copie acceptée, jeton S rouvert avec l'émission vérifiée, fCommit de
  fingerprint, image non marquée, pixel de ROI modifié, S remplacée, signature de W altérée, copie nulle, clé retirée,
  clé révoquée, B_eff hors plage, B_eff différent.
- **Chaîne complète du point 8** (`EmissionChain`, test uniquement) :
  - émission : `dicom.read` → `EmbeddingSession.open` (masque, B_eff) → `fingerprint.prepare` (code F, fCommit) →
    écriture de F → `stego.embed` → condensats → W signé → `finish()` → `dicom.writeCopy` ;
  - vérification : `dicom.read` → `watermark.verifyCopy` → `stego.extract` (référence de dossier) →
    `fingerprint.analyze` (lecture de F, attribution).
  - Les registres sont **en mémoire, dans `src/test` uniquement** : registre d'émission indexé par le SOPInstanceUID
    de la copie (B_eff, émission, destinataire), destinataires par image, clés publiques.
  - Cas couverts : fantôme 12 bits OK (bonne référence, seul le bon destinataire accusé) ; un octet modifié dans le
    fichier DICOM, dans la ROI (`ROI_MODIFIEE`), dans W (4 positions, `SIGNATURE_INVALIDE`) ou dans S (3 positions,
    `PARTITION_S_MODIFIEE`) ; W d'une copie greffé dans la copie d'une autre image (refus) ; deux destinataires de la
    même image, chacun attribué à sa copie et jamais à l'autre.
  - Corpus (`@Tag("corpus")`, `-Dgroups=corpus`, ignoré sans `MEDIMAGE_CORPUS_DIR`) : `ct-01-ge.dcm` et
    `mr-02-siemens.dcm`, deux destinataires chacun, vérification, référence et attribution.