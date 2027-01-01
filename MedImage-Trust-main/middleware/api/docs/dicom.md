# Package `dicom` : lecture sûre et écriture de la copie

Package `tn.medimagetrust.dicom` (module api). Seul package autorisé à utiliser dcm4che (règle ArchUnit 12) ; il ne
dépend que d'`embedding` (règle 10). Exigences : SEC-D02, SEC-D07, SEC-F01, SEC-F02, SEC-F04, SEC-F05, SEC-M03,
SEC-M04 (dossier v2.6, §6.1, §6.2 et tableau des décisions DICOM).

## API

| Élément | Rôle |
|---|---|
| `DicomReader.read(InputStream, long declaredSize)` | lecture et contrôle ; renvoie un `DicomImage` ou lève `DicomRejectedException` |
| `DicomReader(DicomAuditSink)`, `DicomReader(DicomAuditSink, ExecutorService, Duration)` | délai de 30 s sur des fils virtuels ; en production, le `ManagedExecutorService` borné du serveur (pool `medimage-imaging`) |
| `DicomImage` | attributs utiles (syntaxe, modalité, profondeurs, représentation, photométrie, `RescaleIntercept`, `PixelPaddingValue`, `PixelPaddingRangeLimit`, `SOPInstanceUID`), statut `Markability`, image `PixelImage` pour l'embedding |
| `Markability` | `MARKABLE`, ou lisible mais non marquable : `BURNED_IN_ANNOTATION`, `OVERLAY_PRESENT`, `CURVE_PRESENT` |
| `DicomRejectedException` | motif fermé (`reason()`), message fixe sans chiffre ni valeur du fichier, aucune cause, code d'audit `DICOM_REJECTED:<MOTIF>` |
| `DicomAuditSink` | événements `DICOM_SUSPICIOUS_PREAMBLE` (fichier rejeté) et `DICOM_SUSPICIOUS_TEXT` (fichier suspect accepté) ; la couche REST les relie au journal d'audit (dicom ne dépend pas d'audit) ; un événement ne porte jamais de valeur du fichier |
| `DicomImage.suspiciousText()` | `true` si un attribut texte contient `<` ou `>` : fichier accepté, valeur non fiable |
| `DicomWriter.writeCopy(DicomImage, EmbeddingResult, OutputStream)` | écrit la copie reconstruite ; renvoie le nouveau `SOPInstanceUID` |
| `DicomImage.signedCopyImage(B, PixelRepresentation)` | relecture d'une copie signée dans le domaine de l'émission, pour la vérification |

## Ordre des contrôles

Tout est contrôlé avant l'allocation des pixels, dans cet ordre ; le premier écart rejette le fichier.

| # | Contrôle | Motif |
|---|---|---|
| 1 | taille annoncée ≤ 80 Mio ; jamais plus d'octets lus que la taille annoncée | `FILE_TOO_LARGE`, `SIZE_MISMATCH` |
| 2 | préambule : `MZ` (PE), `7F 45 4C 46` (ELF), `FE ED FA CE`, `FE ED FA CF`, `CE FA ED FE`, `CF FA ED FE` (Mach-O) ; événement d'audit | `SUSPICIOUS_PREAMBLE` |
| 3 | `DICM` à l'offset 128 | `NOT_DICOM` |
| 4 | en-tête lu en flux par dcm4che, arrêté avant PixelData, sous un garde qui voit chaque élément **avant** la lecture de sa valeur : en-tête ≤ 1 Mio (méta-informations comprises), ≤ 5 000 éléments (items compris), profondeur de séquence ≤ 8, longueur paire et multiple de la taille de la représentation (2 pour US, SS, OW ; 4 pour UL, SL, FL, AT, OL, OF ; 8 pour FD, SV, UV, OD, OV), longueur indéfinie réservée à SQ, UN et aux items, fragments refusés ; textes sans caractère de contrôle interdit par le VR ; un `<` ou un `>` ne rejette pas : fichier accepté et signalé (`DICOM_SUSPICIOUS_TEXT`) | `HEADER_TOO_LARGE`, `TOO_MANY_ELEMENTS`, `SEQUENCE_TOO_DEEP`, `MALFORMED`, `SUSPICIOUS_TEXT` |
| 4 bis | syntaxe de transfert : Explicit VR LE ou Implicit VR LE, identique dans les méta-informations et le flux | `UNSUPPORTED_TRANSFER_SYNTAX` |
| 5 | profil : `NumberOfFrames` absent ou 1, `SamplesPerPixel` 1, MONOCHROME1 ou MONOCHROME2, `BitsAllocated` 8 ou 16, 8 ≤ `BitsStored` ≤ `BitsAllocated`, `HighBit = BitsStored − 1`, `PixelRepresentation` 0 ou 1 ; `Rows`, `Columns` ≥ 1 et ≤ 8 192, produit ≤ 36 000 000 ; modalité CR, DX, CT, MR ou MG ; `SOPClassUID`, `SOPInstanceUID` présents | `UNSUPPORTED_PROFILE`, `IMAGE_TOO_LARGE`, `MALFORMED`, `UNSUPPORTED_MODALITY` |
| 6 | PixelData présent au niveau 0, longueur définie = `Rows × Columns × octets` (plus 1 octet de bourrage si ce nombre est impair), VR OW (ou OB en 8 bits) ; lecture par blocs de 64 Kio directement dans le tableau `char[]` de `PixelImage` (`PixelImage.filled`), sans copie intermédiaire de la taille de l'image ; chaque valeur dans la profondeur déclarée | `PIXEL_DATA_MISSING`, `PIXEL_DATA_LENGTH_MISMATCH`, `PIXEL_DATA_TRUNCATED`, `PIXEL_VALUE_OUT_OF_RANGE` |
| 7 | `BurnedInAnnotation = YES`, groupe 60xx (overlay), groupe 50xx (courbe), `PixelPaddingRangeLimit` : lisible, non marquable | statut `Markability` |
| 8 | `PixelPaddingValue` (et `PixelPaddingRangeLimit`) exposés en valeur stockée ; `PixelPaddingValue` transmis à l'embedding, qui exclut ces pixels de la RONI | `PIXEL_VALUE_OUT_OF_RANGE` si hors profondeur |

Délai : toute la lecture tourne dans une tâche soumise à l'exécuteur, sous un délai de 30 s (SEC-F04). Le flux borné
vérifie l'échéance à chaque lecture ; à l'expiration, la tâche est interrompue, le flux fermé et le fichier rejeté
(`TIMEOUT`), sans bloquer l'appelant. Les octets qui suivent PixelData ne sont jamais interprétés.

Toute exception de dcm4che ou d'entrée-sortie devient un rejet à motif fermé (`MALFORMED`, ou le motif du garde) :
ni le type ni le message de l'exception d'origine ne sont conservés (ils pourraient citer le fichier).

## Écriture de la copie (SEC-D07)

La copie est **reconstruite** : attributs analysés plus pixels marqués, jamais d'octet brut du fichier reçu.

- préambule de 128 octets nuls, `DICM`, méta-informations régénérées (`Attributes.createFileMetaInformation`) ;
- syntaxe de sortie : toujours Explicit VR Little Endian ;
- retirés à tous les niveaux de séquence : éléments privés (groupe impair, créateurs compris), éléments `UN`, groupes
  `0000` à `0007`, tout ce qui suit PixelData ;
- retirés : `SmallestImagePixelValue`, `LargestImagePixelValue`, `SmallestPixelValueInSeries`,
  `LargestPixelValueInSeries` (type 3 ; les valeurs extrêmes changent avec le marquage) ;
- nouveau `SOPInstanceUID` `2.25.<entier non signé des 128 bits d'un UUID aléatoire>` (PS3.5 B.2), repris dans
  `MediaStorageSOPInstanceUID` ;
- copie clinique : image dérivée, avec la référence de sa source (ci-dessous) ;
- rien après le dataset.

Valeur écrite : valeur de l'embedding moins `storedValueOffset()`, donc exactement la valeur stockée d'origine pour tout
pixel non modifié. En mode non signé, tous les attributs d'interprétation sont identiques. En mode signé, seuls
`PixelRepresentation = 1`, `BitsAllocated = 16`, `BitsStored = 16`, `HighBit = 15` changent (dérogation SEC-M03 c,
voir `embedding.md`) ; un original 8 bits est réécrit sur 2 octets par pixel ; `PixelPaddingValue` passe en `SS` avec
la même valeur.

### Image dérivée et image source (SEC-M06)

Une copie clinique, marquée ou non, dit qu'elle est dérivée et de quelle image. Attributs de DICOM PS3.3, modules General Image et General
Reference :

| Attribut | Valeur |
|---|---|
| `ImageType` (0008,0008) | première valeur `DERIVED` ; les autres sont celles de la source, sinon `SECONDARY` |
| `DerivationDescription` (0008,2111) | texte fixe, en ASCII, après celui de la source s'il y en a un |
| `SourceImageSequence` (0008,2112) | un élément : classe et identifiant de la source, et son rôle, code DCM 121322. Remplace celui de la source |

**Une copie de recherche n'a aucun de ces liens** : ni séquence, ni description, ni identifiant de la source. Sa liste d'autorisation
bloque l'export s'ils apparaissent (`ResearchHeaderTest.noReferenceToTheSource`).

Les marques ne portent que sur les pixels, et le registre retrouve une copie par son propre identifiant : l'en-tête ajouté ne change ni les
marques, ni la vérification. Une copie émise avant ce changement se vérifie comme avant
(`EmissionPipelineTest.copieAuFormatPrecedentToujoursVerifiee`). Son format est reproduit octet pour octet, d'après l'empreinte relevée avec
l'ancien code (`DicomWriterTest.previousFormatIsReproducedExactly`).

## En-tête d'une copie de recherche (SEC-D06)

`ResearchHeader`, liste `MIT-RECH-v2`, écrite dans `DeidentificationMethod`. C'est une **liste d'autorisation stricte** :
l'en-tête est construit à neuf. Un attribut absent de la liste ne sort jamais, qu'il soit connu ou non.

| Traitement | Attributs |
|---|---|
| Gardés, valeur contrôlée | `SOPClassUID` (8 classes admises), `Modality`, `SamplesPerPixel`, `PhotometricInterpretation`, `Rows`, `Columns`, `BitsAllocated`, `BitsStored`, `HighBit`, `PixelRepresentation`, `PixelPaddingValue`, `PixelPaddingRangeLimit`, `PixelSpacing`, `ImagerPixelSpacing`, `PixelAspectRatio`, `RescaleIntercept`, `RescaleSlope`, `RescaleType`, `WindowCenter`, `WindowWidth`, `VOILUTFunction`, `PresentationLUTShape`, `LossyImageCompression` |
| Présents mais vides (la norme les exige) | nom, identifiant, naissance, sexe, date, heure et numéro d'étude, numéro de demande, médecin |
| Remplacés | UID d'étude, de série et de repère : pseudonyme calculé avec une clé (`K_uid`), le même pour un même protocole, différent d'un protocole à l'autre. UID d'image : neuf à chaque export |
| Constantes | `ImageType` = `DERIVED\SECONDARY`, `PatientIdentityRemoved` = `YES`, `DeidentificationMethod`, `LongitudinalTemporalInformationModified` = `REMOVED` |
| Supprimés | tout le reste : balises privées, séquences, dates et heures, textes libres, appareil, établissement, position dans la série |

- **Valeur inattendue dans un attribut gardé** (type, nombre de valeurs, plage, code inconnu) : export annulé. Exception :
  une unité `RescaleType` inconnue devient `US` (non précisée).
- **`ModalityLUTSequence` présente** : export annulé. Sans elle, l'image serait mal lue ; avec elle, une séquence sortirait.
- **Texte incrusté** : image refusée si l'en-tête le déclare (`BurnedInAnnotation` ou `RecognizableVisualFeatures` autre que
  `NO`), ou si la personne l'a signalé à la validation de la RONI. Sinon, l'attestation reste obligatoire.
- **Relecture** : le fichier produit est relu avec la même liste. Un attribut en trop annule l'export.
- **Fichier** : préambule et méta-informations écrits à neuf, rien après le jeu de données.

**Options du profil DICOM PS3.15 (annexe E)**

- **Aucune conformité n'est revendiquée**, ni au profil de base, ni à une option. Aucun code de profil n'est écrit dans la copie
  (`DeidentificationMethodCodeSequence` est absente).
- Aucune option n'est appliquée : ni option « Retain » (dates, caractéristiques du patient, appareil, établissement, UID,
  balises privées sûres), ni option « Clean » (pixels, visage reconnaissable, graphiques, contenu structuré, textes).
- La liste s'inspire du profil de base sur trois points : identité vidée, UID remplacés de façon cohérente, dates supprimées. Le
  tableau E.1-1 n'a pas été comparé ligne à ligne.
- Les pixels ne sont pas nettoyés. L'option « Clean Pixel Data » ne s'applique donc pas : il y a un refus et une attestation.

**Risques résiduels.** Un texte incrusté que personne n'a déclaré ni vu n'est pas détecté. Les dimensions, l'espacement et le
fenêtrage peuvent aider à reconnaître un type d'appareil. Une anatomie rare peut rester reconnaissable.

## Décisions de conception

1. **Syntaxes de transfert.** Entrée : Explicit VR Little Endian (1.2.840.10008.1.2.1) **et** Implicit VR Little Endian
   (1.2.840.10008.1.2) ; sortie : toujours Explicit VR Little Endian ; tout le reste est rejeté
   (`UNSUPPORTED_TRANSFER_SYNTAX`). Implicit VR LE est la syntaxe par défaut de DICOM, non compressée, et la seule de
   la mammographie VICTRE du corpus ; les représentations viennent alors du dictionnaire de dcm4che, et le garde
   applique les mêmes bornes. **Écart avec le dossier v2.6 §6.1** (Explicit VR LE seulement).
2. **Modalité MG.** Acceptée en plus de CR, DX, CT, MR : mammographie 2D, image unique monochrome, même profil de
   pixels. **Écart avec le dossier v2.6 §6.1 et SEC-F01** (CR, DX, CT, MR).
3. **Représentation signée.** Pour `PixelRepresentation = 1`, l'image donnée à l'embedding vaut
   `valeur stockée + 2^(B − 1)` : décalage exact et réversible, qui garde tous les rapports de valeurs (Otsu, garde,
   condensats, Δ(B)) ; `DicomWriter` le retire. Le `PixelPaddingValue` subit le même décalage.
4. **Relecture d'une copie signée.** `signedCopyImage(B, PixelRepresentation)` a besoin de B **et** de la
   représentation de l'original : pour un original signé, la valeur stockée de la copie vaut valeur de l'embedding
   moins 2^(B − 1). Les deux valeurs viennent du registre d'émission, jamais de la copie : le registre doit donc aussi
   enregistrer `PixelRepresentation` de l'original (colonne `emission.pixel_representation`, V8).
5. **Plage de remplissage (profil 4).** `PixelPaddingValue` et `PixelPaddingRangeLimit` sont transmis
   ensemble à l'embedding (`PixelImage.withPixelPaddingRange`, même décalage que les pixels) : toute valeur de la plage
   est du remplissage, jamais modifiée, et son bloc n'entre pas dans la RONI. `PADDING_RANGE_UNSUPPORTED` est supprimé.
   Une limite sans `PixelPaddingValue` est incohérente (PS3.3 C.7.5.1.1.2) : rejet `MALFORMED`.
6. **Annotation, overlay, courbe** : statuts distincts d'un rejet (image valide, aucune copie marquée), SEC-M04.
7. **Textes : neutralisation des balises, rejet des caractères de contrôle (SEC-D02).**
   - Un caractère de contrôle interdit par le VR (tout caractère sous 0x20 sauf tabulation et sauts de ligne en LT,
     ST, UT, et le NUL final d'un UI ; DEL 0x7F) rejette le fichier (`SUSPICIOUS_TEXT`), comme les longueurs
     incohérentes et tous les autres pièges.
   - Un `<` ou un `>` (balise, `<script>`…) ne rejette plus le fichier : il est accepté, `DicomImage.suspiciousText()`
     vaut `true` et l'événement `DICOM_SUSPICIOUS_TEXT` (« fichier suspect ») est émis une fois, sans la valeur. Si le
     même fichier contient aussi un caractère de contrôle interdit, le rejet l'emporte, sans signalement.
   - La valeur reste une donnée non fiable : jamais interprétée, jamais concaténée dans une requête, un chemin ou un
     message ; la copie écrite la conserve telle quelle (elle appartient à l'en-tête d'origine).
   - **L'échappement à l'affichage est à la charge de la PWA**, avec une CSP stricte (SEC-W01) : toute
     valeur d'en-tête DICOM est insérée comme texte (`textContent`), jamais comme HTML.
   - Raison : `<` et `>` sont des caractères légitimes des répertoires de caractères DICOM (par exemple « SEUIL > 40
     HU » dans une description) ; les rejeter refusait des fichiers valides sans protéger l'affichage, qui doit de
     toute façon échapper toute donnée non fiable.
   Les représentations `UN` ne sont pas contrôlées à la lecture et sont retirées de la copie.
8. **Comptage.** Les bornes d'en-tête portent sur méta-informations, jeu de données et séquences ; un item de
   séquence compte pour un élément.
9. **Délai.** Exécuteur à fils virtuels par défaut, injectable (`ManagedExecutorService` en production) ; échéance
   vérifiée à chaque lecture et entre deux blocs de pixels.
10. **dcm4che.** `dcm4che-core` **5.35.2**, absent de Maven Central (recherche Central : aucun résultat ; repo1 : 404).
    Dépôt officiel `https://www.dcm4che.org/maven2/` (HTTPS), déclaré dans `middleware/pom.xml` et limité au groupe
    `org.dcm4che` par le filtre de dépôts de Maven Resolver (`middleware/.mvn/maven.config`,
    `middleware/.mvn/rrf/groupId-dcm4che.txt`) ; `--strict-checksums` et `checksumPolicy` `fail`. La 5.36.0 publie
    `dcm4che-core` mais pas son POM parent `dcm4che-parent:5.36.0` (404 sur le dépôt) : elle n'est pas résolvable.
    `slf4j-api` 2.0.18 (version du parent 5.35.2) en `provided`, fourni par WildFly.

## Écarts avec le dossier v2.6

| Sujet | Dossier v2.6 | Implémentation | Raison |
|---|---|---|---|
| Syntaxes d'entrée | Explicit VR LE seulement (§6.1) | Explicit VR LE et Implicit VR LE ; sortie Explicit | décision 1 |
| Modalités | CR, DX, CT, MR (§6.1, SEC-F01) | CR, DX, CT, MR, MG | décision 2 |
| Registre d'émission | B enregistré | B et `PixelRepresentation` de l'original | décision 4 |

## Tests

| Test | Contenu |
|---|---|
| `DicomTrapTest` | 47 fichiers piégés rejetés, générés octet par octet (PE, ELF, 4 Mach-O, DICM absent, tailles, longueurs impaires ou aberrantes, longueur indéfinie hors séquence, profondeur 9, plus de 5 000 éléments dans le jeu de données et dans les méta-informations, en-tête et méta-informations au-delà de 1 Mio, JPEG, Big Endian, Deflate, Rows × Columns, multi-image, RGB, PALETTE COLOR, 32 bits, caractères de contrôle (BEL, DEL, ESC en LT, NUL dans un LO, balise mêlée à un caractère de contrôle), PixelData absent, tronqué, trop long, trop court, encapsulé, valeurs hors profondeur…) : motif attendu, message fixe sans valeur du fichier, événement d'audit pour les préambules seulement. 5 textes à balise neutralisés (`<script>` en LO et en UT, `<img onerror>` en PN, `>` seul, `<script>` dans un item de séquence) : acceptés, `DICOM_SUSPICIOUS_TEXT` émis une fois, valeur absente des événements, sorties, journaux et `toString` |
| `DicomFuzzTest` | 200 mutations à graine fixe : 0 plantage non maîtrisé, 0 dépassement du délai |
| `DicomReaderTest` | Explicit et Implicit VR LE, 8 bits à nombre de pixels impair, représentation signée, `PixelPaddingValue`, MG, statuts non marquables, délai (flux bloqué, flux lent) |
| `DicomWriterTest` | SEC-D07 (élément privé, séquence privée, octets de fin, valeurs extrêmes : absents de la copie ; copie identique hors RONI, `SOPInstanceUID`, dérivation et attributs signés) ; SEC-M06 (image dérivée, source désignée, format précédent) ; mode signé 12 bits et 8 bits à fond nul, original signé : attributs 1 / 16 / 16 / 15, valeurs négatives relues, mêmes blocs W, S, F |
| `DicomCorpusTest` (`@Tag("corpus")`) | corpus réel de `docs/CORPUS.md` (voir ci-dessous) |

## Corpus réel

26 fichiers (`docs/CORPUS.md`), tous lus sans rejet. Résultat des tests de corpus :

| Fichiers | Syntaxe | Modalité | BitsAllocated / B | PixelRepresentation | PixelPaddingValue | Statut |
|---|---|---|---|---|---|---|
| ct-01-ge (5) | Explicit VR LE | CT | 16 / 16 (B_eff 12) | 1 | −2000 | marquable, copie non signée |
| ct-02-philips (5) | Explicit VR LE | CT | 16 / 12 | 0 | — | marquable, copie signée, PSNR ≥ 61,3 dB |
| ct-03-siemens (5) | Explicit VR LE | CT | 16 / 12 | 0 | — | marquable, copie signée, PSNR ≥ 61,2 dB |
| mr-01-ge (5) | Explicit VR LE | MR | 16 / 16 (B_eff 10) | 1 | 0 | non marquable : `GUARD_VIOLATION` (3 coupes) ou `FINAL_CHECK_FAILED:PADDING_PRODUCED` (p20, p35) |
| mr-02-siemens (5) | Explicit VR LE | MR | 16 / 12 (B_eff 8) | 0 | — | marquable, copie signée |
| mg-01-victre (1) | Implicit VR LE | MG | 16 / 16 (B_eff 16) | 0 | — | non marquable : `EMBEDDING_RANGE_UNSUPPORTED` (16 bits réellement utilisés, pas de mode signé) |

Causes détaillées (profil 4) : [`embedding.md`](embedding.md), « Profil 4 : corpus ».

## Limites connues

- Corpus sans radiographie (CR, DX) ; une seule mammographie.
- 6 fichiers du corpus sur 26 ne sont pas marquables : 5 IRM GE (bandes de stabilité
  occupées, ou valeur de remplissage 0 produite par le marquage d'un fond voisin de 0) et la MG (16 bits réellement
  utilisés, pas de mode signé). Ce sont des refus de l'embedding, en échec fermé, pas des rejets de lecture.
- Les balises sont acceptées et signalées : la sûreté de l'affichage repose sur l'échappement de la PWA et sa CSP
  (`xss.test.tsx`, `csp.spec.ts`).
