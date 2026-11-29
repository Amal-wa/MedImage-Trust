# Prompt Claude Code 10 — Lecture et écriture DICOM sûres, stéganographie (jeton S), corpus d'images réelles

## Pourquoi
- L'embedding sait marquer un tableau de pixels, mais **aucun code ne lit ni n'écrit encore de fichier DICOM**. C'est le rôle du package `dicom` (dossier v2.6, §6 ; SEC-D02, SEC-D07, SEC-F01, SEC-F02, SEC-F04, SEC-M04).
- Le **jeton S** (lien chiffré vers le dossier patient) n'est pas encore caché dans la partition S (dossier §4.2 ; SEC-D01).
- Le prompt 09 a laissé trois points à traiter côté fichier : écriture des attributs du mode signé (`PixelRepresentation`, `BitsAllocated`, `BitsStored`, `HighBit`), lecture réelle de `PixelPaddingValue`, et mesure de `T_SEARCH` sur des images réelles.
- Un **corpus de 6 images réelles** (fantômes et patientes virtuelles, licences CC BY) est prêt : il faut l'intégrer et faire tourner le banc de robustesse dessus.

## Prompt

Tu travailles sur le dépôt **MedImage-Trust** (Jakarta EE 11, WildFly 42, Java 25), branche `feat/dicom-stego`, créée depuis `main`. Le code est dans `middleware/`, en 3 modules Maven (`core`, `api`, `iam`). Le module `api` contient les packages `crypto`, `embedding`, `fingerprint`, `watermark`, `audit` et `api.rest`. Le dossier de spécification v2.6 est dans `docs/` (§4.2, §6, et les exigences SEC-D01, SEC-D02, SEC-D07, SEC-F01, SEC-F02, SEC-F04, SEC-M03, SEC-M04). Lis `middleware/api/docs/embedding.md` (décisions 11 à 14 : Δ(B), mode signé, B fourni par le registre).

Ta tâche : créer les packages **`dicom`** et **`stego`** dans `api`, intégrer le **corpus d'images réelles** et faire tourner le banc de robustesse dessus.

### Règles impératives
1. **Ni `git commit` ni `git push`.**
2. **Ne lis aucun fichier hors du dépôt**, sauf : le dossier du corpus passé par la variable d'environnement `MEDIMAGE_CORPUS_DIR`, et les téléchargements de l'API publique TCIA faits par le script du point 4.
3. **Aucun fichier `.dcm` réel dans le dépôt** (dépôt public). Le dépôt contient seulement `docs/CORPUS.md` et le script de téléchargement.
4. **Toute valeur lue dans un fichier est non fiable** : elle n'est jamais exécutée, jamais concaténée dans une requête ou un chemin, jamais renvoyée dans un message d'erreur (SEC-D02, SEC-F01).
5. **Échec fermé** : au moindre doute sur un fichier, rejet avec un motif générique ; jamais de lecture « au mieux ».
6. Ne modifie pas les packages `crypto`, `embedding`, `fingerprint`, `watermark`, `audit`, sauf ce qui est explicitement demandé. Aucun test supprimé ni affaibli. Les sorties 8 bits de l'embedding restent identiques.
7. Messages, Javadoc et documentation en français, ton d'ingénierie.
8. Bibliothèque DICOM : **dcm4che** (`dcm4che-core`, dernière version stable). Vérifie où elle est publiée. Si elle n'est pas sur Maven Central, ajoute **seulement** son dépôt officiel en HTTPS, limité aux groupes `org.dcm4che`, avec les sommes de contrôle strictes déjà actives, et dis-le-moi.

### 1. Package `dicom` : lecture sûre
Une classe d'entrée unique, `DicomReader.read(InputStream, long declaredSize)`, qui renvoie un `DicomImage` (attributs utiles + `PixelImage`) ou lève `DicomRejectedException` avec un **code** (jamais une valeur du fichier). Contrôles **dans cet ordre, avant toute allocation des pixels** (SEC-D02, SEC-F02, SEC-F04) :
1. **Taille** du fichier ≤ 80 Mio.
2. **Préambule** de 128 octets : rejet s'il commence par `MZ` (0x4D5A), `0x7F 'E' 'L' 'F'` ou une signature Mach-O (`FE ED FA CE`, `FE ED FA CF`, `CE FA ED FE`, `CF FA ED FE`) → code `SUSPICIOUS_PREAMBLE` + événement d'audit.
3. **`DICM`** à l'offset 128.
4. **Lecture de l'en-tête en flux** (dcm4che, arrêt avant PixelData) avec bornes : en-tête hors PixelData ≤ 1 Mio, ≤ 5 000 éléments, profondeur de séquence ≤ 8, cohérence VR / longueur.
5. **Profil accepté** (SEC-F01) : image unique (`NumberOfFrames` absent ou 1), `SamplesPerPixel` = 1, `MONOCHROME1` ou `MONOCHROME2`, `BitsAllocated` 8 ou 16, `Rows` et `Columns` ≤ 8 192 et `Rows × Columns` ≤ 36 000 000, modalités autorisées. Syntaxes de transfert : voir « Décisions » ci-dessous.
6. **Longueur de PixelData** = `Rows × Columns × octets par pixel`, puis seulement lecture des pixels dans le `char[]` de `PixelImage` (aucune copie supplémentaire pleine taille).
7. `BurnedInAnnotation` = YES, overlay ou courbe présents → l'image est lisible mais **non marquable** (SEC-M04, statut distinct du rejet).
8. Expose `PixelPaddingValue` (et `PixelPaddingRangeLimit` s'il existe) à l'embedding, qui exclut déjà ces pixels (décision du prompt 09).
- Toute la lecture tourne avec un **délai de 30 s** (SEC-F04) ; un dépassement donne un rejet, pas un blocage.

### 2. Package `dicom` : écriture de la copie (SEC-D07, SEC-M03, SEC-M06)
`DicomWriter.writeCopy(DicomImage original, EmbeddingResult marked, OutputStream out)` :
- **reconstruit** le fichier à partir des attributs analysés de l'original et des pixels marqués ; ne recopie jamais d'octets bruts fournis par l'utilisateur ;
- **préambule de 128 octets à zéro** ; aucune donnée après la fin du jeu de données ;
- **supprime les éléments privés** (groupes impairs) : ils peuvent cacher des données ; note-le dans les décisions ;
- **nouveau `SOPInstanceUID`** (forme `2.25.<entier dérivé d'un UUID aléatoire>`), l'original n'est jamais écrit ;
- écrit en **Explicit VR Little Endian** ;
- applique les attributs du mode signé quand `marked.signedOutput()` est vrai : `PixelRepresentation` 1, `BitsAllocated` 16, `BitsStored` 16, `HighBit` 15 ; un original 8 bits est réécrit sur 2 octets par pixel ;
- tous les autres attributs d'interprétation restent identiques (SEC-M03 c).

### 3. Package `stego` : jeton S (SEC-D01, dossier §4.2)
- `StegoService.embed(...)` : reçoit la **référence de dossier opaque** (16 octets), l'identifiant d'émission, l'émetteur, le `kid` et la clé, appelle **`crypto.sealTokenS`** (format existant, ne le change pas) et écrit les **64 octets** dans la partition S par l'API de l'embedding.
- **Flux recherche sans autorisation** : S est rempli de 64 octets de `SecureRandom`, pour qu'on ne puisse pas distinguer les deux cas.
- `StegoService.extract(...)` : lit S, puis ouvre le jeton avec l'**identifiant d'émission fourni par l'appelant** (en pratique lu dans W, ce qui sera branché au prompt 14 : ne dépends pas du package `watermark`). Échec (étiquette GCM, AAD, clé) → une seule exception générique, aucune donnée partielle.
- Tests SEC-D01 : 20 copies, extraction avec la bonne clé → la référence attendue ; sans clé ou mauvaise clé → échec ; jeton **transplanté** sur une autre image → échec (AAD) ; S aléatoire (flux recherche) → échec ; la référence n'apparaît jamais en clair dans les pixels ni dans les journaux.

### 4. Corpus réel (`docs/CORPUS.md`, `scripts/corpus/`)
- Transforme `docs/CORPUS-brouillon.md` en **`docs/CORPUS.md`** : tableau (fichier, collection, fabricant, UID de série et d'instance, licence, SHA-256), sources, mention « fantômes et patientes virtuelles, aucune donnée de patient », DOI à compléter s'ils manquent. Supprime le brouillon.
- **`scripts/corpus/fetch-corpus.sh`** (bash, ShellCheck, `set -euo pipefail`) : télécharge chaque fichier par l'API publique NBIA v1 (`getSingleImage`, noms de collection encodés pour l'URL), vérifie son **SHA-256** (échec si différent), écrit dans `$MEDIMAGE_CORPUS_DIR`. Ajoute un équivalent PowerShell commenté, `fetch-corpus.ps1`, pour les postes Windows.
- Étends le corpus pour les mesures : en plus des 6 fichiers, **4 coupes supplémentaires par série** CT et MR (positions 20 %, 35 %, 65 %, 80 % de la pile), soit **26 fichiers**. Ajoute-les à `CORPUS.md` avec leurs SHA-256 (calcule-les au premier téléchargement et dis-moi lesquels sont nouveaux).
- Tests marqués `@Tag("corpus")`, exclus par défaut, sautés proprement si `MEDIMAGE_CORPUS_DIR` est absent.
- **CI** : un job `corpus` qui met le corpus en cache (`actions/cache`, clé = SHA-256 de `docs/CORPUS.md`), le télécharge si besoin, puis lance les tests `corpus`. Bloquant.

### 5. Tests
- **Corpus** : chaque fichier est lu sans erreur ; affiche pour chacun la syntaxe de transfert, la modalité, `BitsAllocated`, `BitsStored`, `PixelRepresentation`, `PhotometricInterpretation`, `RescaleIntercept`, `PixelPaddingValue`. Marquage + écriture + relecture : ROI identique, PSNR ≥ 40 dB, nouveau `SOPInstanceUID`, préambule à zéro, aucun élément privé, attributs d'interprétation identiques (ou ceux du mode signé), statut « non marquable » justifié quand c'est le cas.
- **Fichiers piégés** (générés dans les tests, pas commités) : au moins 30 (préambule PE, ELF, Mach-O ; `DICM` absent ; longueurs incohérentes ; séquences imbriquées au-delà de 8 ; plus de 5 000 éléments ; PixelData tronqué ou trop long ; `Rows × Columns` trop grand ; multi-frame ; RGB ; JPEG compressé ; 32 bits ; chaîne `<script>` dans un attribut texte). Tous rejetés avec le bon code ; **aucun message ne contient une valeur du fichier**.
- **Fuzzing** (SEC-F04) : 200 mutations aléatoires (graine fixe) d'un fichier valide : 0 plantage non maîtrisé, 0 dépassement de 30 s.
- **SEC-D07** : un fichier valide auquel on ajoute des octets après le jeu de données et un élément privé : la copie n'en contient aucun, et elle est identique à l'original hors pixels de la RONI marqués, `SOPInstanceUID` et attributs du mode signé.
- **Mode signé** : écriture puis relecture d'une copie signée (fantôme 12 bits et 8 bits à fond nul) avec dcm4che : attributs 1 / 16 / 16 / 15, valeurs négatives relues correctement, mêmes blocs W, S, F que l'original avec le B du registre.

### 6. Banc de robustesse sur le corpus réel
- Ajoute au banc une section **« Corpus réel »** : pour chaque fichier marquable, N copies (N = 5 par défaut), attaques JPEG Q75 et redimensionnement 75 %, avec le B du registre (la profondeur de l'original).
- Tableau : fichier, modalité, B, bits F relus, vrai destinataire accusé, faux positifs, PSNR minimal, et les cas « non marquable » avec leur motif.
- **Critères** : pour cette première mesure, la section corpus est **rapportée sans être bloquante** ; les critères bloquants des fantômes ne changent pas. Propose-moi (sans l'appliquer) les critères à rendre bloquants d'après les résultats.
- **`T_SEARCH`** : mesure sur le corpus combien d'images sont refusées pour `MASK_UNSTABLE` et dis-moi si la mise à l'échelle de `T_SEARCH` avec B est nécessaire (ne la change pas).

### 7. ArchUnit
- `dicom` peut dépendre de `embedding` (pour `PixelImage` et `EmbeddingResult`) et de rien d'autre du projet.
- `stego` peut dépendre de `crypto` et `embedding`, pas de `watermark` ni de `fingerprint`.
- `dicom` est le **seul** package autorisé à utiliser `org.dcm4che3`.
- Mets à jour `middleware/README.md` (graphe des dépendances, règles).

### Décisions à appliquer (et à documenter dans `api/docs/dicom.md`)
- **Syntaxes de transfert** : le dossier v2.6 (§6.1, SEC-F01) n'accepte que l'Explicit VR Little Endian (1.2.840.10008.1.2.1). Beaucoup de fichiers réels sont en **Implicit VR Little Endian (1.2.840.10008.1.2)**, également non compressé. Décision : **accepter ces deux syntaxes en entrée**, toujours **écrire en Explicit VR Little Endian** ; tout le reste (compressé, big endian) reste rejeté.
- **Modalités** : SEC-F01 cite CR, DX, CT, MR, alors que le §6.2 du dossier prend en charge la mammographie (4 000 × 6 000) et que le corpus en contient une. Décision : **ajouter MG** à la liste.
- Ces deux écarts au dossier sont listés dans `api/docs/dicom.md` (« Décisions de conception ») pour être reportés dans la prochaine version du dossier.

### Vérifications finales
- `mvn -B -f middleware/pom.xml clean verify` : tout passe, ArchUnit compris.
- Tests `corpus` avec `MEDIMAGE_CORPUS_DIR` défini : tout passe.
- Test mémoire : passe toujours (`-Dgroups=memory -DargLine=-Xmx300m`).
- `bash -n` et (si disponible) ShellCheck sur `scripts/corpus/*.sh`.
- Aucun `.dcm` suivi par git : `git ls-files '*.dcm'` ne renvoie rien.

### Résumé attendu
- pour chaque fichier du corpus : syntaxe, modalité, B, `PixelRepresentation`, `PixelPaddingValue`, statut (marquable ou motif) ;
- le tableau du banc sur le corpus réel, et ta proposition de critères ;
- le résultat `T_SEARCH` ;
- la version de dcm4che et son dépôt ;
- les écarts au dossier (syntaxes, MG) et tout ce que tu n'as pas pu faire ou vérifier.

**Aucun commit, aucun push.**
