# medimage-embedding — brique commune d'incorporation (profil 4)

> Ancien `README.md` du module Maven `medimage-embedding`, devenu le package `tn.medimagetrust.embedding` du module `api` (voir [`../../README.md`](../../README.md)). Les commandes se lancent depuis la racine du dépôt.


Référence : dossier **v2.4**, `docs/MedImage-Trust_v2.4_complet.pdf` : §4.1 (profil d'incorporation v2), tableau
SEC-M (intégrité diagnostique), conditions G2 à G7 (« conditions pour marquer une image ») et §8.3 (formats binaires).
Le PDF v2.3 est obsolète.

## Rôle

Ce module est la base commune des modules `watermark`, `stego` et `fingerprint`. Il :

1. trouve la zone où l'on a le droit d'écrire (**RONI**), de façon déterministe ;
2. la découpe en partitions **W** (26 blocs), **S** (8 blocs) et **F** (le reste, au moins 256 blocs) ;
3. écrit et relit les bits : QIM sur DCT 8 × 8 pour F, substitution du bit 0 (LSB) pour S et W ;
4. vérifie les invariants avant de rendre une copie marquée (échec fermé).

Il ne connaît **aucune clé** et **aucun format de charge utile**. Il écrit les octets (S, W) ou les bits et dithers
(F) qu'on lui donne. Il ne lit pas le DICOM : `medimage-dicom` lui fournira un `PixelImage`. Aucune dépendance hors
JDK (JUnit en test). Package : `tn.medimagetrust.embedding`.

## Classes

| Classe | Visibilité | Rôle |
|---|---|---|
| `EmbeddingProfile` | publique | Toutes les constantes du profil 4 (une seule classe) ; seul point de calcul de Δ(B), de l'écart F maximal, de la dérive ε d'une somme de bloc, de la dérive `D_q` d'un pixel et des coupes de stabilité. |
| `EmbeddingLimits` | publique | `checkDimensions(rows, cols, bitsStored)` : contrôle O(1), **avant toute allocation**. |
| `PixelImage` | publique (classe finale) | Image immuable en `char[]` : non signée, ou copie signée en complément à deux (`signed()`, `signedFromShorts(...)`) ; seul endroit des conversions (`encode`, `decode`) ; `PixelPaddingValue` facultatif ; copie défensive en entrée et en sortie, validation complète ; `fromInts(...)` pour les tests et les petits appels. |
| `Photometric` | publique (enum) | `MONOCHROME1`, `MONOCHROME2` (information seulement). |
| `RoniDetector` | publique | `detect(image)` avec refus ; `candidates(marked)` pour le vérificateur (T ± 4, sans refus). |
| `RoniProfile` | publique | Seuil T, polarité, blocs RONI en ordre raster, masque par pixel, `profileVersion = 3`. |
| `BackgroundPolarity` | publique (enum) | `DARK` (fond si q ≤ T) ou `LIGHT` (fond si q > T). |
| `Partitions` | publique | Découpage 26 / 8 / reste ; géométrie des blocs. |
| `FBlockChannel` | publique (interface) | Canal F donné au module fingerprint. |
| `FBlockReader` | publique | `FBlockChannel` en lecture seule sur une copie suspecte (recadrage → `UNREADABLE`), au pas Δ(B) de la profondeur B **du registre**. |
| `LsbChannel` | publique | `readS()`, `readW()` ; `reader(image, partitions)` en lecture seule. Écriture seulement via la session. |
| `Digests` | publique | `roiDigest`, `maskDigest`, `sDigest` (SHA-256 de la JCA). |
| `EmbeddingSession` | publique | Orchestration F → S → condensats → W → `finish()` avec contrôle final ; passage en mode signé ou refus si F sort de la plage. |
| `EmbeddingResult` | publique (record) | Résultat de `finish()` : copie, profondeur B à enregistrer dans le registre, `signedOutput`, attributs DICOM à appliquer en mode signé. |
| `EmbeddingException` | publique | `Reason` (liste fermée) et `FinalCheck` (sous-motif du contrôle final), `auditCode()`. |
| `Otsu` | paquet | Seuil d'Otsu déterministe. |
| `QimBlockCodec` | paquet | DCT-II orthonormée 8 × 8, QIM avec dither, écriture et lecture d'un bloc. |
| `Bits` | paquet | Masques compactés, 1 bit par pixel dans un `long[]`. |

## Utilisation

```java
// medimage-dicom, juste après la lecture des dimensions dans l'en-tête, avant de décoder les pixels :
EmbeddingLimits.checkDimensions(rows, cols, bitsStored);

// Émission (module web) :
EmbeddingSession s = EmbeddingSession.open(image);      // RONI + partitions, ou EmbeddingException
FBlockChannel f = s.fChannel();                           // donné au module fingerprint
//   f.write(fIndex, bits8, dither8) pour 128 blocs choisis secrètement dans [0, f.classSize())
s.writeS(token64);                                        // stego : 64 octets
byte[] roi = s.roiDigest(), mask = s.maskDigest(), sd = s.sDigest();
s.writeW(proof208);                                       // watermark : 208 octets, en dernier
EmbeddingResult r = s.finish();                           // contrôle final, ou FINAL_CHECK_FAILED
PixelImage copie = r.image();                             // copie marquée (signée si r.signedOutput())
int bEff = r.effectiveBits();                             // registre : B_eff (fixe Δ, l'écart F, D_q)
int bs = r.bitsStored();                                  // registre : BitsStored de l'original (et PixelRepresentation)
r.pixelAttributes();                                      // mode signé : PixelRepresentation 1, BitsAllocated 16,
                                                          //   BitsStored 16, HighBit 15

// Analyse d'une fuite (module fingerprint) : B_eff vient du registre, jamais de la copie.
FBlockChannel lu = FBlockReader.of(suspect, partitionsDeLEmission, bEffDuRegistre);

// Vérification (module watermark) :
for (RoniProfile cand : RoniDetector.candidates(suspect, bEffDuRegistre)) {
    // Partitions.of(cand) peut lever TOO_FEW_RONI_BLOCKS : candidat à écarter (preuve absente).
    byte[] w = LsbChannel.reader(suspect, Partitions.of(cand)).readW();
    // garder le candidat dont la signature W se vérifie avec Digests.maskDigest(cand) ...
}
```

Les refus sont des constantes d'`enum` stables, à journaliser telles quelles via `medimage-audit` :
`e.auditCode()` vaut par exemple `TOO_FEW_RONI_BLOCKS` ou `FINAL_CHECK_FAILED:ROI_MODIFIED` (format
`[A-Za-z0-9._:-]{1,64}`, alphabet de la ressource du journal). Les messages sont des textes fixes **sans aucun chiffre** (ni dimension, ni valeur de pixel).

| `Reason` | Quand |
|---|---|
| `TOO_FEW_RONI_BLOCKS` | moins de 290 blocs candidats (fond connexe au bord, érodé, sans remplissage, sans premier plan voisin), y compris quand le remplissage occupe le fond |
| `GUARD_VIOLATION` | profil 4 : aucune coupe `(h, j)` permise n'a ses bandes de stabilité vides (blocs, pixels, polarité), ou la coupe retenue laisse moins de 290 blocs |
| `ROI_TOO_SMALL` | ROI < 5 % des pixels |
| `BURNED_IN_ANNOTATION` | `BurnedInAnnotation = YES` |
| `OVERLAY_PRESENT` | overlay présent |
| `IMAGE_TOO_LARGE` | `rows × cols > 36 000 000`, ou un côté > 8 192 |
| `INVALID_INPUT` | entrée malformée (longueurs, valeurs, nuls, index, dithers) |
| `F_DEVIATION_EXCEEDED` | l'insertion F écarterait un pixel de plus de Δ(B) |
| `EMBEDDING_RANGE_UNSUPPORTED` | la couche F sortirait de `[0, 2^B − 1]` et aucune copie sans écrêtage n'est possible : B = 16, ou valeur hors de `[−32 768, 32 767]` |
| `FINAL_CHECK_FAILED` | contrôle final ; sous-motif `FinalCheck` ci-dessous |
| `ILLEGAL_STATE` | ordre non respecté, écriture après `finish()`, session en échec |

`FinalCheck` : `ROI_MODIFIED`, `RANGE_OUTSIDE_RONI`, `UNUSED_BLOCK_MODIFIED`, `DEVIATION_EXCEEDED`, `PSNR_TOO_LOW`,
`S_READBACK_MISMATCH`, `W_READBACK_MISMATCH`, `F_READBACK_MISMATCH`, `MASK_UNSTABLE`, et depuis le profil 4
`BLOCK_SUM_DRIFT` (somme d'un bloc de la RONI déplacée de plus de ε) et `PADDING_PRODUCED` (valeur de remplissage
produite dans la RONI) : les deux hypothèses de l'argument de stabilité, vérifiées sur chaque copie.

## Algorithme (profil 4)

Profil 4 (prompt 11) : la RONI est décidée **par blocs** 8 × 8 complets alignés sur (0, 0), sur des statistiques que
le marquage ne peut pas faire basculer. Notations : `S_b` somme des 64 valeurs décodées du bloc `b` ; `q = valeur >> 2`
(décalage arithmétique, négatif pour une copie signée) ; ε = `BLOCK_SUM_DRIFT` = 96 ; `D_q = Δ(B)/4 + 1` (49 en
12 bits). Le remplissage (`PixelPaddingValue`, ou la plage jusqu'à `PixelPaddingRangeLimit`) n'est ni corps ni RONI.

1. **Seuil.** Otsu `T` sur l'histogramme des moyennes de blocs en niveaux de q, `floor(S_b / 256)`, blocs de
   remplissage exclus, du plus petit au plus grand q représentable (mêmes règles d'égalité qu'au profil 3).
2. **Distance d'un bloc au seuil**, positive du côté du fond : `d_b = 256 (T + 1) − S_b` (fond sombre) ou
   `d_b = S_b − 256 (T + 1) + 1` (fond clair). Bloc du côté du fond si `d_b ≥ 1`.
3. **Polarité** : majorité des pixels du bord de l'image (comme au profil 3 ; égalité : fond sombre).
4. **Fond connexe** au bord de la grille des blocs, 4-connexité ; les blocs de remplissage sont traversables (hors
   du champ). **Érosion** d'un bloc : carré de 3 × 3 blocs, l'extérieur compte comme du fond.
5. **Premier plan** pour la coupe `h` (`h` de 0 à 7) : pixel hors remplissage du côté du corps à plus de
   `H_h = h × D_q` niveaux de q (`q > T + H_h` en fond sombre, `q < T − H_h` en fond clair). Un bloc dont le
   voisinage de 3 × 3 blocs (bandes incomplètes du bord comprises) contient un pixel de premier plan est exclu : la
   RONI reste à au moins 8 pixels de tout pixel de premier plan.
6. **Candidats** : blocs érodés, sans remplissage, sans premier plan voisin. **RONI** = candidats de distance
   `d_b ≥ C_j`, `C_j = 2ε (j + 1)` (`j` de 0 à 3).
7. **Choix de la coupe par l'émetteur** : première coupe `(h, j)`, `h` croissant puis `j` croissant, telle que
   - bande des blocs vide : aucun candidat de distance dans `[C_j − ε, C_j + ε)` ;
   - bande des pixels vide : aucun pixel de la RONI à moins de `D_q` niveaux de la coupe de premier plan
     (`q ≤ T + H_h − D_q` en fond sombre) ;
   - polarité stable : `|sombres − clairs| > 2F` au bord, F nombre de pixels du bord situés dans la RONI et à moins de
     `D_q` niveaux du seuil ;
   - RONI d'au moins 290 blocs ;
   - **politique de prudence** : `H_h` au plus la moitié de l'écart entre `T` et la moyenne des blocs du côté du corps
     (`h = 0` toujours permis). Une image à faible contraste garde le refus du profil 3 (fantôme `lowContrast`).
8. Refus, dans cet ordre : `BURNED_IN_ANNOTATION`, `OVERLAY_PRESENT`, puis `TOO_FEW_RONI_BLOCKS` (aucune coupe permise
   n'atteint 290 candidats) ou `GUARD_VIOLATION` (aucune coupe à bandes vides), puis `ROI_TOO_SMALL`.

`candidates(copie)` : seuils `T, T−1, T+1, …, T−4, T+4` (`T` = Otsu de la copie), et pour chacun les 32 coupes
`(h, j)` ; masques identiques dédoublonnés. Le vérificateur ne contrôle pas les bandes : il applique chaque coupe et
compare le masque au condensat signé dans W. Le profil retient `cutIndex() = 4h + j`.

## Profondeur effective B_eff (prompt 12)

`B_eff = max(8, ceil(log2(vmax − vmin + 1)))`, plafonnée à `BitsStored`, où `vmin` et `vmax` sont pris sur les pixels
de l'original hors remplissage (`PixelPaddingValue` et sa plage) ; image entièrement de remplissage : 8
(`PixelImage.effectiveBits()`). Elle est calculée **une seule fois, sur l'original, à l'émission**
(`EmbeddingSession.open`), et remplace B partout où le profil en dépend :

| Grandeur | Profil 4 (prompt 11) | Profil 4 avec B_eff (prompt 12) |
|---|---|---|
| pas de la QIM | Δ(BitsStored) | Δ(B_eff) = 12 × 2^(B_eff − 8) |
| écart F maximal | Δ(BitsStored) | Δ(B_eff) |
| dérive d'un pixel `D_q`, coupes de premier plan | Δ(BitsStored)/4 + 1 | Δ(B_eff)/4 + 1 |
| pic du PSNR (contrôle final) | 2^BitsStored − 1 | 2^B_eff − 1, la dynamique réellement visible (plus strict) |
| plage des valeurs écrites, mode signé | `BitsStored` | inchangé : `BitsStored` ; le mode signé ne s'active que si une valeur sort de cette plage |
| `roiDigest`, relecture d'une copie signée | `BitsStored` | inchangé |

**Contrat du registre d'émission** (table `emission`, V8 ; écrit par `EmissionService`) : le registre enregistre `B_eff`
(`EmbeddingResult.effectiveBits()`) **à la place de B**, et garde `BitsStored` (`EmbeddingResult.bitsStored()`) et
`PixelRepresentation` de l'original (module dicom). Le vérificateur ne recalcule jamais `B_eff` : il la lit dans le
registre et la passe à `FBlockReader.of(copie, partitions, B_eff)` et à `RoniDetector.candidates(copie, B_eff)`. Une
copie attaquée ne peut donc pas la modifier ; un `B_eff` faux fourni par l'appelant fait échouer l'attribution
(`EffectiveDepthTest`).

Le seuil, l'Otsu, la polarité et les blocs ne dépendent pas de `B_eff` : seules les coupes de premier plan
(`H_h = h × D_q`) et la bande des pixels en dépendent, et le vérificateur utilise la même valeur que l'émetteur.
L'argument de stabilité ci-dessous vaut donc tel quel, avec `D_q = Δ(B_eff)/4 + 1`.

## Stabilité du masque (SEC-M01) : argument

Hypothèses, toutes vérifiées sur chaque copie par le contrôle final : (H1) la ROI est identique bit à bit ; (H2) un
pixel de la RONI bouge d'au plus `D_q` niveaux de q (F : au plus Δ(B), multiple de 4, plus un écartement d'au plus 1
du remplissage ; S et W : 1) ; (H3) la somme de chaque bloc de la RONI bouge d'au plus ε = 96 (S et W : 64 × 1 ; F :
la QIM ne touche que les rangs zigzag 6 à 13, la composante continue et donc la somme sont exactes avant arrondi,
l'arrondi des 64 pixels ajoute au plus 32, l'écartement du remplissage au plus 64 ; contrôle `BLOCK_SUM_DRIFT`) ;
(H4) aucun pixel modifié ne prend une valeur de remplissage (écartement dans F, contrôle `PADDING_PRODUCED`).

Soit `(T, h, j)` le choix de l'émetteur. Sur la copie, avec les mêmes paramètres :

1. **Remplissage** : les blocs de remplissage sont identiques (pixels hors RONI inchangés, H4 dans la RONI).
2. **Premier plan** : identique. Un pixel de premier plan n'est jamais dans la RONI (son bloc est exclu), donc
   inchangé ; un pixel de la RONI est à plus de `D_q` niveaux de la coupe (bande des pixels vide) et, par H2, ne la
   franchit pas ; les autres pixels sont inchangés. Le voisinage « premier plan » de chaque bloc est donc identique.
3. **Côté des blocs** : un bloc de la RONI a `d_b ≥ C_j + ε` (bande des blocs vide) et, par H3, `d_b' ≥ C_j ≥ 2ε ≥ 1` :
   il reste du côté du fond ; les autres blocs sont inchangés.
4. **Polarité** : seuls les pixels du bord situés dans la RONI bougent, et seuls ceux à moins de `D_q` du seuil peuvent
   changer de côté ; l'écart `|sombres − clairs| > 2F` garantit la même majorité.
5. **Parcours et érosion** : fonctions des seuls côtés des blocs et du remplissage, donc identiques ; candidats
   identiques.
6. **Coupe de marge** : les candidats hors RONI sont inchangés, de distance `< C_j − ε < C_j` ; ceux de la RONI ont
   `d_b' ≥ C_j`. La RONI recalculée est identique.

Il reste le seuil : la copie retrouve `T` si son Otsu est à ± 4 de `T` (`T_SEARCH`, inchangé). L'Otsu porte sur les
moyennes de blocs, qui bougent d'au plus 1,5 valeur (0,375 niveau de q) dans la RONI : beaucoup plus stable que
l'histogramme des pixels. Le contrôle final vérifie que le masque d'origine est bien parmi les candidats
(`MASK_UNSTABLE` sinon, échec fermé).

Pourquoi des bandes et non une marge fixe : un bloc exclu n'est pas modifié, un bloc inclus l'est. Avec une règle
unique `d ≥ C`, un bloc inclus de distance juste au-dessus de `C` peut passer dessous sur la copie : il faut qu'aucun
candidat ne tombe à moins de ε de la coupe, d'où le choix parmi plusieurs coupes à bandes disjointes. Même raisonnement
pour les pixels et la coupe de premier plan, avec `D_q`.

### Profil 4 : diagnostic du corpus (prompt 11, avant le changement de profil)

Garde pixel par pixel du profil 3 (`g = 4 × 2^(B − 8)` niveaux de q), sur les 16 fichiers non marquables :

| Fichiers | B | T | Polarité | Blocs avant garde | Blocs avec remplissage | Pixels hors garde | Blocs hors garde (bord du corps / bord du remplissage / fond) | Blocs restants si exclusion |
|---|---|---|---|---|---|---|---|---|
| ct-01-ge (5) | 16 | 7 941 | sombre | 580 | 580 (tous) | 0 | 0 | 0 |
| mr-01-ge | 16 | 8 222 | sombre | 3 271 | 1 212 | 131 776 | 2 059 (202 / 214 / 1 643) | 0 |
| mr-01-ge-p20 / p35 / p65 / p80 | 16 | 8 227 à 8 246 | sombre | 3 164 à 3 266 | 1 220 à 1 224 | 124 416 à 130 688 | 1 944 à 2 042 (157-205 / 214 / 1 573-1 623) | 0 |
| mr-02-siemens (5) | 12 | 18 à 22 | sombre | 2 766 à 2 773 | 0 | 177 024 à 177 472 | 2 766 à 2 773 (114 / 0 / 2 652-2 659) | 0 |
| mg-01-victre | 16 | 6 917 | sombre | 39 436 | 0 | 56 | 1 (1 / 0 / 0) | 39 435 |

Lecture : CT GE, l'Otsu sur les pixels séparait le remplissage (−2 000) du reste, le « fond » n'était que le
remplissage ; IRM, **tous** les blocs violaient la garde (Siemens : `T` = 18 à 22 q, inférieur à la garde de 64 q
elle-même) ; MG, un seul bloc fautif. Exclure les blocs fautifs pixel par pixel ne rendait que la MG marquable, et la
règle « moyenne du bloc à une marge ≥ garde(B) » de même (IRM Siemens : `T − moyenne` < 20 q < 64 q).

### Profil 4 : corpus

Avec la profondeur effective (prompt 12) ; entre parenthèses, l'état du prompt 11.

| Fichiers | BitsStored → B_eff (plage utile) | T | D_q | demi-contraste | Statut | Cause |
|---|---|---|---|---|---|---|
| ct-02-philips (5), ct-03-siemens (5) | 12 → 12 (0 à 2 844) | 125 à 157 | 49 | 55 à 60 | marquable (inchangé) | masque identique dans 100 marquages sur 100 |
| ct-01-ge (5) | 16 → 12 (0 à 2 077) | 8 325 | 49 | 58 | **marquable** (GUARD_VIOLATION) | coupe `h = 0` à bandes vides, 954 à 963 blocs ; copie non signée ; masque identique 100/100 |
| mr-02-siemens (5) | 12 → 8 (0 à 226) | 18 à 22 | 4 | 9 | **marquable** (GUARD_VIOLATION) | coupe `h = 0`, 2 763 à 2 772 blocs ; copie signée ; masque identique 100/100 |
| mr-01-ge, p65, p80 | 16 → 10 (1 à 557) | 8 221 | 13 | 13 | GUARD_VIOLATION (inchangé) | `h = 0` : bande de pixels occupée ; `h = 1` (`H = 13`, au demi-contraste) : bandes de blocs occupées pour toutes les coupes de marge |
| mr-01-ge-p20, p35 | 16 → 10 | 8 243, 8 246 | 13 | — | FINAL_CHECK_FAILED:PADDING_PRODUCED (GUARD_VIOLATION) | une coupe à bandes vides existe, mais le fond touche la valeur de remplissage 0 : le marquage (bit de poids faible de S ou W) produirait 0, copie refusée par le contrôle final |
| mg-01-victre | 16 → 16 (399 à 56 384) | 6 935 | 769 | 3 113 | EMBEDDING_RANGE_UNSUPPORTED (inchangé) | 16 bits réellement utilisés : Δ(16) = 3 072, la couche F sortirait de `[0, 65 535]`, pas de mode signé possible en 16 bits |

## Profondeur effective B_eff (prompt 12)

`B_eff = max(8, ceil(log2(vmax − vmin + 1)))`, plafonnée à `BitsStored`, où `vmin` et `vmax` sont pris sur les pixels
de l'original hors remplissage (`PixelPaddingValue` et sa plage) ; image entièrement de remplissage : 8
(`PixelImage.effectiveBits()`). Elle est calculée **une seule fois, sur l'original, à l'émission**
(`EmbeddingSession.open`), et remplace B partout où le profil en dépend :

| Grandeur | Profil 4 (prompt 11) | Profil 4 avec B_eff (prompt 12) |
|---|---|---|
| pas de la QIM | Δ(BitsStored) | Δ(B_eff) = 12 × 2^(B_eff − 8) |
| écart F maximal | Δ(BitsStored) | Δ(B_eff) |
| dérive d'un pixel `D_q`, coupes de premier plan | Δ(BitsStored)/4 + 1 | Δ(B_eff)/4 + 1 |
| pic du PSNR (contrôle final) | 2^BitsStored − 1 | 2^B_eff − 1, la dynamique réellement visible (plus strict) |
| plage des valeurs écrites, mode signé | `BitsStored` | inchangé : `BitsStored` ; le mode signé ne s'active que si une valeur sort de cette plage |
| `roiDigest`, relecture d'une copie signée | `BitsStored` | inchangé |

**Contrat du registre d'émission** (table `emission`, V8 ; écrit par `EmissionService`) : le registre enregistre `B_eff`
(`EmbeddingResult.effectiveBits()`) **à la place de B**, et garde `BitsStored` (`EmbeddingResult.bitsStored()`) et
`PixelRepresentation` de l'original (module dicom). Le vérificateur ne recalcule jamais `B_eff` : il la lit dans le
registre et la passe à `FBlockReader.of(copie, partitions, B_eff)` et à `RoniDetector.candidates(copie, B_eff)`. Une
copie attaquée ne peut donc pas la modifier ; un `B_eff` faux fourni par l'appelant fait échouer l'attribution
(`EffectiveDepthTest`).

Le seuil, l'Otsu, la polarité et les blocs ne dépendent pas de `B_eff` : seules les coupes de premier plan
(`H_h = h × D_q`) et la bande des pixels en dépendent, et le vérificateur utilise la même valeur que l'émetteur.
L'argument de stabilité ci-dessous vaut donc tel quel, avec `D_q = Δ(B_eff)/4 + 1`.

## Stabilité du masque (SEC-M01) : argument

Hypothèses, toutes vérifiées sur chaque copie par le contrôle final : (H1) la ROI est identique bit à bit ; (H2) un
pixel de la RONI bouge d'au plus `D_q` niveaux de q (F : au plus Δ(B), multiple de 4, plus un écartement d'au plus 1
du remplissage ; S et W : 1) ; (H3) la somme de chaque bloc de la RONI bouge d'au plus ε = 96 (S et W : 64 × 1 ; F :
la QIM ne touche que les rangs zigzag 6 à 13, la composante continue et donc la somme sont exactes avant arrondi,
l'arrondi des 64 pixels ajoute au plus 32, l'écartement du remplissage au plus 64 ; contrôle `BLOCK_SUM_DRIFT`) ;
(H4) aucun pixel modifié ne prend une valeur de remplissage (écartement dans F, contrôle `PADDING_PRODUCED`).

Soit `(T, h, j)` le choix de l'émetteur. Sur la copie, avec les mêmes paramètres :

1. **Remplissage** : les blocs de remplissage sont identiques (pixels hors RONI inchangés, H4 dans la RONI).
2. **Premier plan** : identique. Un pixel de premier plan n'est jamais dans la RONI (son bloc est exclu), donc
   inchangé ; un pixel de la RONI est à plus de `D_q` niveaux de la coupe (bande des pixels vide) et, par H2, ne la
   franchit pas ; les autres pixels sont inchangés. Le voisinage « premier plan » de chaque bloc est donc identique.
3. **Côté des blocs** : un bloc de la RONI a `d_b ≥ C_j + ε` (bande des blocs vide) et, par H3, `d_b' ≥ C_j ≥ 2ε ≥ 1` :
   il reste du côté du fond ; les autres blocs sont inchangés.
4. **Polarité** : seuls les pixels du bord situés dans la RONI bougent, et seuls ceux à moins de `D_q` du seuil peuvent
   changer de côté ; l'écart `|sombres − clairs| > 2F` garantit la même majorité.
5. **Parcours et érosion** : fonctions des seuls côtés des blocs et du remplissage, donc identiques ; candidats
   identiques.
6. **Coupe de marge** : les candidats hors RONI sont inchangés, de distance `< C_j − ε < C_j` ; ceux de la RONI ont
   `d_b' ≥ C_j`. La RONI recalculée est identique.

Il reste le seuil : la copie retrouve `T` si son Otsu est à ± 4 de `T` (`T_SEARCH`, inchangé). L'Otsu porte sur les
moyennes de blocs, qui bougent d'au plus 1,5 valeur (0,375 niveau de q) dans la RONI : beaucoup plus stable que
l'histogramme des pixels. Le contrôle final vérifie que le masque d'origine est bien parmi les candidats
(`MASK_UNSTABLE` sinon, échec fermé).

Pourquoi des bandes et non une marge fixe : un bloc exclu n'est pas modifié, un bloc inclus l'est. Avec une règle
unique `d ≥ C`, un bloc inclus de distance juste au-dessus de `C` peut passer dessous sur la copie : il faut qu'aucun
candidat ne tombe à moins de ε de la coupe, d'où le choix parmi plusieurs coupes à bandes disjointes. Même raisonnement
pour les pixels et la coupe de premier plan, avec `D_q`.

### Profil 4 : diagnostic du corpus (prompt 11, avant le changement de profil)

Garde pixel par pixel du profil 3 (`g = 4 × 2^(B − 8)` niveaux de q), sur les 16 fichiers non marquables :

| Fichiers | B | T | Polarité | Blocs avant garde | Blocs avec remplissage | Pixels hors garde | Blocs hors garde (bord du corps / bord du remplissage / fond) | Blocs restants si exclusion |
|---|---|---|---|---|---|---|---|---|
| ct-01-ge (5) | 16 | 7 941 | sombre | 580 | 580 (tous) | 0 | 0 | 0 |
| mr-01-ge | 16 | 8 222 | sombre | 3 271 | 1 212 | 131 776 | 2 059 (202 / 214 / 1 643) | 0 |
| mr-01-ge-p20 / p35 / p65 / p80 | 16 | 8 227 à 8 246 | sombre | 3 164 à 3 266 | 1 220 à 1 224 | 124 416 à 130 688 | 1 944 à 2 042 (157-205 / 214 / 1 573-1 623) | 0 |
| mr-02-siemens (5) | 12 | 18 à 22 | sombre | 2 766 à 2 773 | 0 | 177 024 à 177 472 | 2 766 à 2 773 (114 / 0 / 2 652-2 659) | 0 |
| mg-01-victre | 16 | 6 917 | sombre | 39 436 | 0 | 56 | 1 (1 / 0 / 0) | 39 435 |

Lecture : CT GE, l'Otsu sur les pixels séparait le remplissage (−2 000) du reste, le « fond » n'était que le
remplissage ; IRM, **tous** les blocs violaient la garde (Siemens : `T` = 18 à 22 q, inférieur à la garde de 64 q
elle-même) ; MG, un seul bloc fautif. Exclure les blocs fautifs pixel par pixel ne rendait que la MG marquable, et la
règle « moyenne du bloc à une marge ≥ garde(B) » de même (IRM Siemens : `T − moyenne` < 20 q < 64 q).

### Profil 4 : corpus

| Fichiers | B (plage réelle, bits utiles) | T | D_q | demi-contraste | Statut | Cause |
|---|---|---|---|---|---|---|
| ct-02-philips (5), ct-03-siemens (5) | 12 (0 à 2 844, 12) | 125 à 157 | 49 | 55 à 60 | marquable | coupe `h = 0` à `h = 1`, masque identique dans 200 marquages sur 200 |
| ct-01-ge (5) | 16 (0 à 2 077, 12) | 8 325 | 769 | 58 | GUARD_VIOLATION | le remplissage est exclu et l'Otsu sépare enfin l'air du tissu (957 candidats), mais `h = 0` a sa bande de pixels occupée et `h ≥ 1` (`H ≥ 769`) dépasserait le demi-contraste (58) |
| mr-01-ge (5) | 16 (1 à 557, 10) | 8 221 | 769 | 13 | GUARD_VIOLATION | même cause : `D_q(16)` sans rapport avec la dynamique utile |
| mr-02-siemens (5) | 12 (0 à 226, 8) | 18 | 49 | 9 | GUARD_VIOLATION | bande de pixels et polarité instables à `h = 0` ; `h = 1` (`H = 49`) dépasserait le demi-contraste (9) |
| mg-01-victre | 16 (399 à 56 384, 16) | 6 935 | 769 | 3 113 | EMBEDDING_RANGE_UNSUPPORTED | RONI trouvée à `h = 1`, mais la couche F sortirait de `[0, 65 535]` (fond vers 400, Δ(16) = 3 072) et le mode signé est impossible en 16 bits |

## Couche F : QIM sur DCT 8 × 8

- DCT-II orthonormée : `M[u][x] = α(u)·cos((2x+1)uπ/16)`, `α(0) = √(1/8)`, sinon `√(2/8)` ; `C = M·F·Mᵀ`.
- Porteurs, rangs zigzag JPEG 6 à 13, (ligne, colonne) : (0,3) (1,2) (2,1) (3,0) (4,0) (3,1) (2,2) (1,3). Le bit
  `j` de `bits8` va au porteur `j`.
- Pas : `Δ(B) = 12 × 2^(B − 8)` (`EmbeddingProfile.qimDelta`), B = profondeur effective de l'original : 12 en 8 bits,
  48 en 10 bits, 192 en 12 bits, 3 072 en 16 bits.
- Insertion : `c' = Δ·round((c − d − bΔ/2)/Δ) + d + bΔ/2`, avec `round(x) = floor(x + 0,5)`, `d ∈ [0, Δ)`.
- Extraction : réseau le plus proche ; égalité → 0 (marge de décision Δ/4).
- Après DCT inverse : arrondi `floor(x + 0,5)`, **sans bornage**, puis contrôle écart ≤ Δ(B)
  (`F_DEVIATION_EXCEEDED`). Borne théorique : (Δ/2) × (3·√2/8 + 5/4) ≈ 0,89 Δ (10,7 pour Δ = 12, soit ≤ 11 après
  arrondi).
- Plage : si une valeur du bloc sort de `[0, 2^B − 1]`, la session passe en mode signé (B ≤ 15) ou refuse
  (`EMBEDDING_RANGE_UNSUPPORTED`) ; jamais d'écrêtage.
- Bloc écrit d'un coup : en cas de refus, rien n'est écrit (et la session passe en échec).

## Condensats : encodage exact (à reproduire à l'identique dans `watermark`)

**Origine.** Les trois formules viennent du §8.3 de la v2.4, qui précise seulement « version 1, big-endian ». Le reste
de l'encodage **ne vient pas du dossier** mais de la spécification de ce module :

- les tailles des champs : 4 octets pour `rows` et `cols`, 1 pour `bitsStored`, 2 par pixel ;
- l'absence de terminateur et de préfixe de longueur pour les étiquettes ;
- le compactage du masque (bit de poids fort d'abord, dernier octet complété par des zéros).

Ces choix sont figés par les vecteurs fixes ci-dessous. Le module watermark doit les reprendre de ce README ou de la
classe `Digests`, pas du PDF.

```
roiDigest  = SHA-256( "MIT-ROI-v1"  ‖ rows ‖ cols ‖ bitsStored ‖ p(i0) ‖ p(i1) ‖ … )
maskDigest = SHA-256( "MIT-MASK-v1" ‖ rows ‖ cols ‖ m[0] ‖ m[1] ‖ … )
sDigest    = SHA-256( S[0..63] )
```

| Champ | Encodage |
|---|---|
| étiquettes | octets ASCII de la chaîne, **sans** terminateur ni préfixe de longueur (10 et 11 octets) |
| `rows`, `cols` | entier non signé sur 4 octets, gros-boutiste |
| `bitsStored` | 1 octet (8 à 16) |
| pixels hors RONI | chaque pixel `i` tel que `!inRoni(i)`, en ordre raster `i = r × cols + c`, sur 2 octets gros-boutiste (valeur stockée) |
| masque | 1 bit par pixel, `1` = RONI, ordre raster ; 8 pixels par octet, **bit de poids fort d'abord** (pixel `i` → octet `i >> 3`, bit `0x80 >> (i & 7)`) ; dernier octet complété par des zéros ; `⌈rows × cols / 8⌉` octets |
| S | les 64 octets tels qu'écrits |

Le masque est le masque **par pixel de la RONI** (union des blocs RONI), pas le masque érodé. `maskDigest` ne contient
pas `bitsStored` (conforme au §8.3).

Vecteurs fixes (image 16 × 16, 12 bits, `pixel = 17·r + c`, RONI = blocs 0 et 3 ; voir `DigestsTest`, recalculés par
une implémentation Python indépendante) :

| Condensat | Valeur |
|---|---|
| `roiDigest` | `f1512a464cb98064ff8ca59726ee5301211cb94b761dc5893835e9617a079549` |
| `maskDigest` | `1f3b65c09c2938ca9acb4d2cf37601a64b53e455e68300756f4437e690833401` |
| `sDigest(64 × 0x00)` | `f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b` |

## Interface pour le module fingerprint

```java
public interface FBlockChannel {
    int UNREADABLE = -1;
    int classSize();                                         // nombre de blocs de la classe F (≥ 256)
    double qimDelta();                                       // Δ(B) : de l'original à l'émission, du registre à l'analyse
    void write(int fIndex, boolean[] bits8, double[] dither8);
    int[] read(int fIndex, double[] dither8);                // 0, 1 ou UNREADABLE (×8 si le bloc sort de l'image)
}
```

- À l'émission : `session.fChannel()`. Au plus **128 blocs**, chacun écrit **une seule fois**, avant `writeS`.
- À l'analyse d'une fuite : `FBlockReader.of(copieSuspecte, partitionsDeLEmission, bDuRegistre)`. Δ est celui de la
  profondeur B enregistrée à l'émission, jamais lu dans la copie (attributs modifiables, `BitsStored = 16` pour une
  copie signée). Les partitions de l'émission
  doivent donc être recalculables (`Partitions.of(RoniDetector.detect(original))`) ou conservées. Seul un recadrage à
  droite ou en bas est géré (`UNREADABLE`) ; un recadrage à gauche ou en haut décale la grille.
- `dither8` : 8 valeurs finies dans `[0, qimDelta())`, dérivées de K_F par le module fingerprint ; ce module ne voit
  aucune clé. Les tirages ne dépendent pas de Δ : seule l'échelle change (identiques en 8 bits).

**Ce qui change par rapport à l'ancien `FPartition` (v2.3, encore dans `medimage-fingerprint`)** — je n'ai pas touché
au code de ce module, voici seulement les écarts à reprendre :

| | `FPartition` (v2.3) | `FBlockChannel` (v2.4) |
|---|---|---|
| Unité | 1 pixel | 1 bloc 8 × 8 = 8 bits |
| Insertion | LSB du pixel | QIM (Δ(B), 12 en 8 bits) sur les rangs zigzag 6 à 13 de la DCT |
| Classe F | pixels de la RONI de rang modulo 10 dans [4, 9] | blocs de la RONI après les 26 W et les 8 S |
| Taille minimale | 6 144 pixels (`MIN_F_CLASS_PIXELS`) | 256 blocs (`MIN_F_CLASS_BLOCKS`) |
| Capacité utilisée | 3 072 bits (1 024 symboles × 3 répétitions) | 128 blocs × 8 = 1 024 bits : **1 bit par symbole, sans répétition** |
| Paramètre de lecture | rang | indice de bloc + 8 dithers |
| Robustesse | aucune (LSB fragile) | robuste à un bruit faible (voir mesures) |

Conséquences pour `FingerprintParams` : `REPETITIONS = 3`, `CODE_BITS = 3 072` et `MIN_F_CLASS_PIXELS = 6 144` ne
correspondent plus à la v2.4. L'adaptateur devra faire `symbole i → (bloc secret i / 8, bit i % 8)`, tirer les
128 blocs dans `[0, classSize())` (libellé `MIT-POS-v1`) et les dithers par bloc.

## Mesures

Obtenues avec `MeasurementsTest` (lignes `[MESURE]` de la sortie de `mvn -B test`), JDK 25, Windows 11, poste
portable, profil 3. Les temps sont indicatifs et ne sont pas vérifiés par les tests.

| Mesure | Profil 2 (Δ = 12) | Profil 3 (Δ(B)) |
|---|---|---|
| Bits F mal relus sans bruit, **fond à 0**, 12 bits (20 sessions × 128 blocs, 20 480 bits) | **6,34 %** (bornage) | **0 %** (mode signé) |
| Sessions annulées par le contrôle final, fond à 0 | **100 %** (`FINAL_CHECK_FAILED:F_READBACK_MISMATCH`) | **0 %** |
| Bits F mal relus sans bruit, fond vers 200 | 0 % ; 0 session annulée | 0 % ; 0 session annulée |
| PSNR, 12 bits, 512 × 512, 50 marquages | moyen 84,94 dB ; minimal 84,73 dB | moyen 61,45 dB ; minimal 61,10 dB |
| PSNR minimal, 8 bits, 256 × 256 (cas défavorable), 20 marquages | 54,57 dB | 54,57 dB (identique) |
| Bits F relus après bruit gaussien σ = 1 / 1,5 / 2 × 2^(B − 8) (12 bits, 4 096 bits) | 99,39 % / 94,36 % / **86,40 %** (σ absolu, Δ = 12) | 99,66 % / 95,61 % / **86,67 %** (σ × 16, Δ = 192) |

Le PSNR 12 bits baisse d'environ 23 dB : c'est l'effet attendu d'un pas 16 fois plus grand (20 log10 16 ≈ 24 dB), et
il rejoint celui des images 8 bits (≈ 61 dB sur les mêmes fantômes au banc de robustesse), bien au-dessus du critère de
40 dB.
| Temps 512 × 512 : détection seule (`int[]` → `char[]` et masques en bits) | ≈ 3,0 ms → ≈ 5,6 ms |
| Temps 512 × 512 : session complète (F 128 blocs, S, W, contrôle final) | ≈ 30,4 ms → ≈ 14 ms |
| Session complète sur 36 Mpx (6 000 × 6 000, 16 bits), `-Xmx300m` | open ≈ 1,1 s ; F, S, W ≈ 0,3 s ; finish ≈ 1,0 s |
| `mvn -B test` sur le module (85 tests au moment de cette mesure, test mémoire exclu ; 110 aujourd'hui dans le package `embedding`) | ≈ 20 à 30 s |

La détection est un peu plus lente (lecture des masques bit à bit). La session est deux fois plus rapide : le
contrôle final s'arrête au premier masque candidat identique, au lieu de calculer les 9 masques candidats.

## Bilan mémoire (36 Mpx)

Budget du dossier v2.4 (§ « Mémoire ») : original 72 Mo + copie 72 Mo + masque 36 Mo + tampon 36 Mo ≈ 216 Mo par
traitement (4 traitements simultanés, tas de 2 Gio) ; plafond absolu 250 Mio. Pour n = 36 000 000 pixels
(6 000 × 6 000) :

| Tableau | Type | Taille | Durée de vie |
|---|---|---|---|
| Pixels de l'appelant (avant construction) | `char[n]` | 68,7 Mio | jusqu'à la fin du constructeur de `PixelImage`, si l'appelant le libère |
| Original (`PixelImage`, seule copie gardée pour le contrôle « ROI bit à bit ») | `char[n]` | 68,7 Mio | toute la session |
| Copie de travail de la session | `char[n]` | 68,7 Mio | de `open` à `finish` ; devient ensuite l'image marquée, **sans troisième copie** (`PixelImage.adopt`) |
| Fond connexe au bord (parcours) | `long[n/64]` | 4,3 Mio | pendant chaque calcul de masque |
| File du parcours (anneau fixe) | `int[2^20]` | 4,0 Mio | pendant le parcours |
| Masque « en attente » (débordement de la file) | `long[n/64]` | 4,3 Mio | seulement si la frontière dépasse 2^20 pixels |
| Masque temporaire de l'érosion | `long[n/64]` | 4,3 Mio | pendant l'érosion |
| Compteurs de l'érosion, indices du bord | `int[cols]`, `int[2(rows+cols)]` | 0,1 Mio | pendant le calcul |
| Indices des blocs RONI (avant et après réduction) | `int[≤ n/64]` | ≤ 2 × 2,1 Mio | pendant `fullBlocks` |
| Histogramme d'Otsu | `long[≤ 16 384]` | 0,1 Mio | pendant le seuil |
| Profil RONI gardé (masque par pixel + indices de blocs) | `long[n/64]` + `int[]` | 4,3 + 2,1 Mio | toute la session |
| Partitions (blocs W, S, F) | `int[]` | ≤ 2,1 Mio | toute la session |
| Masque compacté pour `maskDigest` | `byte[n/8]` | 4,3 Mio | pendant le calcul du condensat |
| Profil candidat du contrôle final (un seul à la fois) | `long[n/64]` + `int[]` | 6,4 Mio | pendant la comparaison |
| Blocs F, S, W écrits, blocs F utilisés | `int[128]`, `long[classe/64]` | < 0,1 Mio | session / contrôle final |

Pic estimé (pendant `finish`) : original 68,7 + copie 68,7 + profil 6,4 + partitions 2,1 + calcul d'un masque candidat
≤ 12,6 + profil candidat 6,4 ≈ **165 Mio ≈ 173 Mo**, sous les 216 Mo du dossier et le plafond de 250 Mio. Le pic est
estimé sans compter les pixels de l'appelant, qui ne coexistent avec l'original que dans le constructeur, avant la
session (137 Mio au plus à ce moment-là).

**Mesuré** (`MemoryBudgetTest`, `mvn -B -f middleware/pom.xml -pl api test "-Dgroups=memory" "-DargLine=-Xmx300m"`, JDK 25,
G1) :

| Étape | Tas vivant après GC | Pic des pools du tas (borne haute, déchets compris) |
|---|---|---|
| Image construite | 69,0 Mio | — |
| `open` (détection, partitions) | 147,2 Mio | 147,0 Mio |
| F, S, condensats, W | 147,3 Mio | 160,0 Mio |
| `finish` (contrôle final) | 147,3 Mio | 174,3 Mio |

Aucune `OutOfMemoryError` avec un tas de 300 Mio. Pic mesuré : 147,3 Mio retenus, 174,3 Mio au plus en comptant les
déchets pas encore collectés (182,8 Mo), sous les 216 Mo.

Ce qui a changé pour y arriver : pixels en `char[]` (2 octets au lieu de 4) dans `PixelImage` et dans toutes les
copies de travail ; masques compactés d'un bit par pixel ; file de parcours de taille fixe (aucun
`ArrayDeque<Integer>`, aucun tableau `int` de taille n) ; lecteurs `LsbChannel.reader` et `FBlockReader.of` sans copie
de l'image (elle est immuable) ; image marquée construite sans copie à partir de la copie de travail ; contrôle final
qui garde un seul masque candidat à la fois. Depuis le profil 4, la détection ne travaille que sur la grille des
blocs (une somme, deux niveaux extrêmes et deux bits par bloc : 6,7 Mio à 36 Mpx) et un `RoniProfile` garde un bit par
bloc (70 Kio à 36 Mpx) au lieu d'un bit par pixel : `RoniDetector.candidates` peut garder ses 288 profils au plus.

## Exigence → test(s)

Les classes de test portent `@Tag` avec l'identifiant. Pour lancer une exigence : `mvn -B -f middleware/pom.xml -pl api test -Dgroups=SEC-M01`.

| Exigence (v2.4) | Ce qui est prouvé | Test(s) |
|---|---|---|
| SEC-M01 | RONI déterministe du profil 4 ; masque recalculé sur la copie identique à l'original (même seuil et même coupe), et dans les candidats : fantômes (dont fond bruité près du seuil, blocs à la marge, remplissage) et corpus réel (20 marquages par fichier marquable) | `OtsuTest`, `RoniDetectorTest`, `ErosionTest`, `PartitionsTest`, `MaskStabilityTest`, `InvariantPropertyTest`, `ProfileFourTest`, `MaskStabilityCorpusTest` (corpus) |
| SEC-M03 (a) et (b) | contrôle automatique : ROI identique, écart ≤ 1 (S, W) et ≤ Δ(B) (F), PSNR ≥ 40 dB (MAX = 2^B − 1 de l'original) ; mutation d'écriture détectée ; jamais d'écrêtage : mode signé (valeurs hors plage seulement dans la RONI) ou refus explicite ; sorties 8 bits identiques au profil 2. Le point (c), attributs d'interprétation inchangés, **n'est pas couvert ici** (limite 10), sauf la dérogation documentée du mode signé | `FailClosedTest`, `EmbeddingSessionTest`, `LsbChannelTest`, `DctQimTest`, `InvariantPropertyTest`, `DepthAndSignedOutputTest`, `NonRegression8BitTest`, `NonRegression8BitChainTest` |
| SEC-M04, SEC-D08 | refus « non marquable » calculé par le système, sans option pour forcer | `RoniDetectorTest` |
| SEC-M05 | refus si annotation incrustée ou overlay (condition G2) | `RoniDetectorTest` |
| SEC-M06, SEC-D07 | l'original n'est jamais écrit ; la copie ne contient que l'original et les marques | `FailClosedTest`, `InvariantPropertyTest` |
| SEC-D02, SEC-F02 | dimensions contrôlées avant allocation (bombe rejetée < 2 s), entrées malformées rejetées | `EmbeddingLimitsTest` |
| SEC-D02, SEC-F01 | messages d'erreur sans valeur de l'image ; motifs compatibles avec le journal d'audit | `ErrorLeakTest` |
| SEC-D03 | condensats signés par W : encodage figé, sensibles à la ROI et au masque, insensibles à F | `DigestsTest`, `EmbeddingSessionTest`, `LsbChannelTest` |
| SEC-D04 | couche F : 8 bits par bloc par QIM sur DCT au pas Δ(B_eff), 128 blocs, lecture d'une copie recadrée ; B_eff calculée sur l'original et fournie par le registre (un B_eff faux fait échouer l'attribution) ; copie signée relue : mêmes blocs W, S et F | `DctQimTest`, `PartitionsTest`, `EmbeddingSessionTest`, `MeasurementsTest`, `DepthAndSignedOutputTest`, `RegistryDepthTest`, `EffectiveDepthTest` |

La correspondance suit les conditions G de la v2.4 (« conditions pour marquer une image ») :

| Condition | Exigences |
|---|---|
| G2 : ni annotation incrustée, ni overlay | SEC-M04, SEC-M05 |
| G3 : RONI du profil 4, ROI ≥ 5 % | SEC-M01, SEC-M04 |
| G4 : au moins 290 blocs, bandes de stabilité vides (blocs ε, pixels `D_q`, polarité) | SEC-M04, SEC-D08 |
| G6 : après marquage, ROI identique, écarts ≤ 1 et ≤ Δ(B), PSNR ≥ 40 dB | SEC-M03 |
| G7 : original jamais écrit | SEC-M06 |

## Décisions de conception

Choix retenus là où la v2.4 laisse une marge, avec leur raison.

1. **Garde : remplacée au profil 4 par des décisions de blocs à bandes de stabilité** (décisions 16 à 20). Au profil 3,
   un seul pixel de la RONI à moins de `guardQ(B)` niveaux du seuil faisait refuser l'image ; la variante « exclure le
   bloc fautif » était écartée parce que le masque aurait dépendu de la garde. Le profil 4 la rend possible en décidant
   sur des grandeurs que le marquage ne fait pas basculer, et en prouvant que le vérificateur retrouve la décision.
2. **Dimensions : limite de 8 192 par côté** (`MAX_DIMENSION`), en plus de `rows × cols ≤ 36 000 000`, parce
   que la v2.4 (SEC-F02) l'exige. `rows` ou `cols` ≤ 0 → `INVALID_INPUT` ; dimensions trop grandes ou produit qui
   déborde d'un `int` → `IMAGE_TOO_LARGE` (calcul en `long`). `bitsStored` hors de [8, 16] → `INVALID_INPUT`.
3. **Égalités d'Otsu** : moyenne entière des seuils ex aequo (voir Algorithme). Avec la règle « premier maximum »
   (celle de nombreuses bibliothèques), le seuil tombe au sommet du bruit du fond : les pixels de fond les plus clairs
   sont alors à moins de la garde du seuil, et une image à fond bien séparé (comme le fantôme normal) serait refusée
   pour `GUARD_VIOLATION`. C'est un choix d'implémentation que la v2.4 ne fixe pas ; le vérificateur utilise le même
   code, donc il reste cohérent. L'histogramme d'une copie signée couvre toute la plage d'un entier signé 16 bits :
   un décalage d'indices ne change ni la variance inter-classes ni la moyenne des seuils ex aequo.
   Histogramme à une seule valeur : `T` = cette valeur.
4. **Ordre et forme des candidats** : `T, T−1, T+1, …` (le plus probable d'abord), polarité recalculée pour chaque
   seuil, seuils hors limites ignorés, doublons supprimés. Le résultat est une liste de `RoniProfile`.
5. **Session plus stricte que la spécification du module** : au plus 128 blocs F, chacun écrit une seule fois ; F
   interdit après S ; S et W écrits une seule fois ; `finish()` exige S et W. F n'est pas obligatoire (0 à 128 blocs) :
   le nombre de blocs F écrits relève de la couche fingerprint, pas de la session. **Toute** exception (même une entrée
   invalide) place la session en échec définitif.
6. **Sous-motifs ajoutés au contrôle final** : `DEVIATION_EXCEEDED` (écarts ≤ 1 et ≤ Δ(B), SEC-M03 b),
   `UNUSED_BLOCK_MODIFIED` (« les blocs réservés mais non utilisés ne sont pas modifiés », §4.1) et
   `RANGE_OUTSIDE_RONI` (valeur hors de `[0, 2^B − 1]` ailleurs que dans la RONI d'une copie signée). Ordre des
   contrôles : ROI et plage, écarts, PSNR, relectures S, W, F, masque.
7. **Arrondis** : `floor(x + 0,5)` pour la QIM et la DCT inverse ; égalité de distance à l'extraction → bit 0.
8. **`Photometric` n'intervient pas dans la détection** : la polarité vient du bord, comme le dit la v2.4.
9. **Mémoire à 36 Mpx.** `PixelImage` stocke des `char[]`, les masques sont compactés à 1 bit par pixel, et l'image
   marquée reprend la copie de travail sans copie. Pic estimé ≈ 165 Mio (173 Mo). Le mode signé n'ajoute aucun
   tableau : la copie signée occupe le même `char[]`.
   **Mesuré** sur 6 000 × 6 000 à 16 bits avec `-Xmx300m` (profil 3) : 147,2 Mio vivants, 174,2 Mio au plus en
   comptant les déchets (182,7 Mo), sous le budget de 216 Mo du dossier et le plafond de 250 Mio (voir « Bilan
   mémoire »).
   Conséquences sur l'interface : le constructeur de `PixelImage` reçoit un `char[]`, et `pixels()` renvoie un
   `char[]` ; `PixelImage.fromInts(...)` garde l'entrée en `int[]`. `PixelImage` est une classe finale et non plus un
   `record` (mêmes accesseurs), pour pouvoir reprendre la copie de travail sans troisième copie.
10. **SHA-256 indisponible** (impossible dans une JVM conforme) → `ILLEGAL_STATE`, pour rester dans la liste fermée
    des motifs.
11. **Pas QIM proportionnel à la profondeur : Δ(B) = 12 × 2^(B − 8)** (profil 3). B est la profondeur effective de
    l'original (`BitsStored`, de 8 à 16). Raison : avec un pas fixe de 12 valeurs stockées, une image 12 bits recevait
    un pas 16 fois plus petit, relativement à sa dynamique, qu'une image 8 bits ; JPEG Q75 (passage en 8 bits) et le
    redimensionnement à 75 % effaçaient F (≈ 50 % des bits, aucune attribution au banc de robustesse). Avec Δ(B), le
    pas relatif est le même pour toutes les profondeurs, et le PSNR (MAX = 2^B − 1) reste le même (≈ 61 dB sur les
    fantômes 512 × 512, en 8 comme en 12 bits). Pour B = 8, Δ reste 12 et toutes les sorties sont identiques au
    profil 2 (empreintes SHA-256 relevées sur `main`, `NonRegression8BitTest`, `NonRegression8BitChainTest`).
    Un seul point de calcul, `EmbeddingProfile` ; ce qui en dépend :
    - le pas de la QIM et la plage des dithers `[0, Δ)` (`QimBlockCodec`, `FBlockChannel.qimDelta()`, dithers tirés par
      `FingerprintEmbedder` à l'échelle du canal) ;
    - l'écart maximal d'un pixel F, `maxFDeviation(B) = Δ(B)` (`F_DEVIATION_EXCEEDED`, contrôle final) ;
    - au profil 3, la garde `guardQ(B) = 4 × 2^(B − 8)` niveaux de q, plus large que l'écart F exprimé en q
      (`3 × 2^(B − 8)`) ; au profil 4, la dérive d'un pixel `D_q = Δ(B)/4 + 1` et les bandes de stabilité
      (décisions 16 à 20) ;
    - le seuil de décision à l'extraction, Δ/4, qui découle du réseau.
    La fenêtre de recherche du seuil des candidats (`T_SEARCH`) n'est pas mise à l'échelle (limite 5).
12. **Δ fourni par le registre, jamais lu dans l'image analysée.** `finish()` renvoie un `EmbeddingResult` dont
    `bitsStored()` est la profondeur B à enregistrer dans le registre d'émission ; à l'analyse,
    `FBlockReader.of(copie, partitions, B)` reçoit cette valeur. Raison : un attaquant peut modifier les attributs de
    la copie, et une copie signée porte `BitsStored = 16`. Un Δ de 8 bits appliqué à une copie 12 bits rend les bits
    F aléatoires (≈ 50 %) et l'attribution échoue (`RegistryDepthTest`).
13. **Copie en entier signé 16 bits quand F sortirait de la plage.** Chaque bloc F est calculé sans bornage. Si une
    valeur sort de `[0, 2^B − 1]` (fond nul, fond saturé) :
    - B ≤ 15 et toutes les valeurs dans `[−32 768, 32 767]` : la copie passe en **mode signé**. Les valeurs sont
      écrites telles quelles dans le même `char[]` (complément à deux, conversions dans `PixelImage` seulement) ; les
      pixels de la ROI gardent exactement leur valeur ; seuls des pixels de la RONI peuvent devenir négatifs ou
      dépasser `2^B − 1`, ce que le contrôle final vérifie (`RANGE_OUTSIDE_RONI`). `EmbeddingResult.signedOutput()`
      est vrai et `pixelAttributes()` donne les attributs à appliquer par le module dicom : `PixelRepresentation = 1`,
      `BitsAllocated = 16`, `BitsStored = 16`, `HighBit = 15`. `BitsAllocated` passe à 16 pour un original 8 bits
      stocké sur 8 bits (un échantillon de 8 bits ne peut pas porter un entier signé 16 bits) ; il vaut déjà 16 pour
      un original de 9 à 15 bits. Tous les autres attributs d'interprétation restent inchangés : c'est la seule
      dérogation documentée à SEC-M03 (c), et elle porte sur ces quatre attributs seulement.
    - B = 16, ou valeur hors de `[−32 768, 32 767]` : refus `EMBEDDING_RANGE_UNSUPPORTED`, aucune copie.
    `PixelImage.bitsStored()` reste B pour une copie signée : `roiDigest` inclut `bitsStored` et doit rester celui que
    W signe. Raison : échec fermé sans écrêtage. Au profil 2, le bornage silencieux à 0 cassait 6,34 % des bits F sur
    un fond nul, et le contrôle final annulait 100 % des copies : ces images (scanner, IRM) étaient non marquables.
    La règle vaut aussi en 8 bits : une image 8 bits à fond nul est désormais marquée en mode signé, alors que le
    profil 2 l'annulait ; une copie 8 bits produite sans sortie de plage est identique au profil 2.
14. **Détection de la RONI sur une copie signée.** `q` est calculé sur la valeur décodée (décalage arithmétique) : un
    pixel négatif a un `q` négatif et tombe dans le fond sombre ; une valeur supérieure à `2^B − 1` reste du côté du
    fond clair. Vérifié sur une copie signée relue avec `BitsStored = 16` et avec `BitsStored = B` : mêmes blocs W, S
    et F que l'original.
15. **Remplissage (profil 4).** Les pixels égaux à `PixelPaddingValue`, ou dans `[PixelPaddingValue,
    PixelPaddingRangeLimit]` (`PixelImage.withPixelPaddingRange`), ne sont jamais modifiés ; un bloc qui en contient
    n'entre pas dans la RONI ; ils ne comptent ni comme corps ni comme RONI (exclus de l'Otsu, du vote de polarité par
    blocs et du premier plan ; traversables pour la connexité). Ce n'est plus un motif de refus
    (`PIXEL_PADDING_IN_RONI` est supprimé) : seule la capacité décide (`TOO_FEW_RONI_BLOCKS`). La couche F écarte d'au
    plus 1 une valeur qui tomberait dans le remplissage ; le contrôle final refuse toute valeur de remplissage produite
    dans la RONI (`PADDING_PRODUCED`). Le module dicom transmet la plage (`PADDING_RANGE_UNSUPPORTED` est supprimé).
16. **Profil 4 : RONI par blocs.** Somme des blocs (dérive ε connue) pour le côté du fond, la connexité et l'érosion ;
    Otsu sur les moyennes de blocs ; érosion d'un bloc entier (au moins 8 px, comme l'érosion de 8 px du profil 3).
    Raison : une décision par pixel bascule sous le marquage (dérive `D_q` = 49 niveaux de q en 12 bits), une
    moyenne de bloc presque pas (0,375 niveau). `PROFILE_VERSION` passe de 3 à 4 ; aucune émission réelle n'existe,
    aucune compatibilité avec le profil 3 n'est gardée.
17. **Marge des blocs : ε et non garde(B).** La marge exigée d'un bloc est celle de sa dérive (bandes de largeur 2ε),
    pas la garde pixel par pixel `garde(B)` (64 niveaux de q en 12 bits). Raison : c'est la dérive de la statistique
    décidée qui fixe la stabilité ; une marge de `garde(B)` sur la moyenne rendrait l'IRM Siemens impossible par
    construction (`T` = 18 niveaux), sans gain de stabilité. La protection du corps ne repose pas sur cette marge mais
    sur le premier plan (décision 18).
18. **Premier plan au pixel, à 8 px.** Les pixels du côté du corps au-delà de `H_h` excluent leur voisinage de 3 × 3
    blocs : aucun pixel de la RONI à moins de 8 px d'un pixel du corps (test du fantôme normal conservé tel quel). La
    coupe `h > 0` admet dans la RONI du bruit de fond au-delà du seuil (IRM), jamais au-delà de `T + H_h` ;
    **politique de prudence** : `H_h` au plus la moitié de l'écart entre le seuil et la moyenne du corps, pour qu'un
    corps peu contrasté reste du premier plan (sinon refus, comme au profil 3 sur le fantôme `lowContrast`).
19. **Polarité au pixel, avec contrôle de stabilité.** La majorité des pixels du bord est gardée du profil 3 : une
    majorité par blocs inversait la polarité du fantôme dont le corps touche les quatre bords (51 % de pixels sombres
    au bord, mais une majorité de blocs du bord du côté du corps, chaque bloc voyant 8 px de profondeur). Le contrôle
    `|sombres − clairs| > 2F` rend la décision prouvablement stable.
20. **Bornes de vérification.** Le vérificateur essaie 9 seuils × 8 coupes de premier plan × 4 coupes de marge, chaque
    essai en O(nombre de blocs) après un seul parcours des pixels. Mesure (prompt 12, `VerifierPerformanceTest`,
    `-Dgroups=perf`, poste de développement) : fantôme de 36 Mpx, 0,18 s pour la détection, 0,99 s pour les 288
    essais du pire cas (masque absent) et 0,99 s pour `candidates` complet ; corpus, 0,14 s au plus (MG). Sous la cible
    de 10 s et le délai de 30 s (SEC-F04) : aucune optimisation n'a été nécessaire, le résultat est inchangé.
21. **Profondeur effective B_eff (prompt 12).** Voir « Profondeur effective B_eff ». Raison : avec B = `BitsStored`,
    Δ et la dérive des pixels étaient sans rapport avec la dynamique réelle (CT GE et IRM : 12, 10 et 8 bits utiles dans
    des conteneurs de 16 et 12 bits) ; la RONI ne pouvait pas être choisie sans exposer le corps. B_eff est calculée
    sur l'original seulement et vient du registre à la vérification. Le pic du PSNR suit B_eff : c'est la dynamique
    visible, et le contrôle devient plus strict.
22. **Fantômes : sorties changées seulement si B_eff ≠ BitsStored.** Empreintes SHA-256 identiques à `main` pour les
    fantômes 8 bits (normal, fond clair, fond nul), fond clair, fond nul et fond saturé 12 bits (B_eff = 12), et refus
    inchangé du fond nul 16 bits ; sorties changées pour le fantôme normal 12 bits et le corps couvrant le bord (valeurs
    de 160 à 2 200 : B_eff = 11, Δ = 96), et le fantôme à faible contraste passe de `GUARD_VIOLATION` à marquable
    (valeurs de 160 à 344 : B_eff = 8, Δ = 12). Le refus `GUARD_VIOLATION` reste testé sur le même contraste étalé sur
    toute la plage 12 bits (`Phantoms.lowContrastFullRange`, B_eff = 12).

## Limites connues

1. **Bruit gaussien et JPEG Q75 : objectif « ≥ 95 % des bits » non atteint.** À bruit relatif égal (σ/Δ), le taux ne
   dépend pas de B : pour σ = 2 × 2^(B − 8), la marge de décision Δ/4 vaut 1,5 σ, théorie 1 − 2Q(1,5) ≈ 86,6 % (le
   test l'encadre entre 83 % et 90 %) ; les 95 % sont atteints vers σ ≈ 1,45 × 2^(B − 8). Au banc de robustesse
   (`AttackBench`, voir [`docs/ci-cd.md`](../../../docs/ci-cd.md)), JPEG Q75 laisse ≈ 70 % des bits F en 8 comme en
   12 bits, mais le vrai destinataire est accusé dans 20 copies sur 20, sans faux positif ; le redimensionnement à
   75 % dépasse 95 % des bits dans les deux profondeurs. Augmenter encore Δ relativement à la dynamique n'est pas
   possible sans casser la garde (donc SEC-M01) et l'imperceptibilité.
2. **B = 16 : aucune copie si F sort de la plage.** Il n'existe pas de représentation sur 16 bits plus large : une
   image 16 bits dont le fond est à moins de ≈ 0,89 × Δ(16) ≈ 2 740 valeurs de 0 ou de 65 535 peut être refusée
   (`EMBEDDING_RANGE_UNSUPPORTED`), selon les bits écrits. Les images médicales en `BitsStored = 12` (cas courant du
   scanner et de l'IRM) passent en mode signé.
3. **Mode signé, côté module dicom (non testé sans lui).** L'écriture des attributs `PixelRepresentation = 1`,
   `BitsAllocated = 16`, `BitsStored = 16`, `HighBit = 15` (pour un original 8 bits : réécriture des pixels sur
   2 octets) et la relecture d'une copie signée relèvent du module dicom (prompt 10). Une copie
   relue doit être construite par `PixelImage.signedFromShorts(…)` avec la profondeur B **du registre** : `roiDigest`
   inclut `bitsStored`, et un `BitsStored = 16` lu dans la copie donnerait un autre condensat que celui signé par W.
   La détection de la RONI, elle, ne dépend pas de cette valeur (testé avec 16 et avec B).
4. **Remplissage : testé sur des images synthétiques, et sur le CT GE du corpus (non marquable pour une autre raison,
   voir 11).** Ancienne rédaction, conservée pour l'historique : L'exclusion et le refus sont testés avec
   `PixelImage.withPixelPaddingValue` ; la lecture réelle de l'attribut, sa conservation dans la copie et sa transmission
   au vérificateur ne peuvent pas être testées sans le module dicom. Si un pixel de la RONI prenait, après marquage,
   la valeur de remplissage (fond proche de cette valeur), le vérificateur exclurait son bloc sur la copie : le contrôle
   final refuserait alors l'émission (`MASK_UNSTABLE`, échec fermé). Ce cas n'a pas été observé sur les fantômes.
5. **Fenêtre de recherche du seuil non mise à l'échelle.** Les candidats restent `T − 4 … T + 4` quel que soit B. Avec
   Δ(B), l'Otsu de la copie peut s'écarter davantage du seuil d'origine en niveaux de q ; sur une image dont le fond et
   le corps sont nettement séparés, le masque ne dépend pas du seuil choisi dans l'intervalle (tests sur fond normal,
   nul et saturé). Sinon, le contrôle final refuse (`MASK_UNSTABLE`, échec fermé). Élargir la fenêtre multiplierait
   les candidats, et la mémoire du vérificateur.
6. **Corps qui couvre la majorité du bord (profil §4.1).** La polarité s'inverse et le corps est pris pour du fond ;
   l'image est **acceptée** avec une « RONI » dans le corps (`RoniDetectorTest.knownLimitation…`, disque de rayon 300
   dans 512 × 512). Seule la validation humaine obligatoire (SEC-M02) rattrape ce cas. Un disque un peu plus petit
   (rayon 285), qui touche les quatre bords sans en couvrir la majorité, est refusé (`TOO_FEW_RONI_BLOCKS`).
7. **Point d'injection de défaut** : `EmbeddingSession.injectFault` (visibilité paquet) sert au test de mutation
   SEC-M03. Pour qu'aucun autre code ne puisse l'appeler, il faudrait sceller le paquet (`module-info.java`) au moment
   de l'intégration dans `medimage-web`.
8. **Incohérence relevée dans la v2.4** (non corrigée ici : ce module ne modifie pas le dossier de conception) : §8.4
   V3 dit encore « lire W dans la classe W (rangs 0 à 2 modulo 10) », un reste de la v2.3. Ce module lit W dans les
   26 blocs W.
9. **Écarts avec `medimage-fingerprint`** (v2.3, non modifié) : `FPartition` et `FingerprintParams` (voir le tableau de
   l'interface). Le commentaire du `pom.xml` parent « à venir : … medimage-embedding … » n'a pas été retouché : la
   seule modification du parent est l'ajout du module et de son entrée `dependencyManagement`.
10. **SEC-M03 (c) : aucun module ne le couvre pour l'instant.** Le point (c) exige des attributs d'interprétation
    inchangés : Rows, Columns, BitsAllocated, BitsStored, HighBit, PixelRepresentation, PhotometricInterpretation,
    PixelSpacing, RescaleSlope et Intercept, WindowCenter et Width, VOI LUT, PixelPaddingValue, orientation et
    position. Ce module ne voit que les pixels et deux indicateurs (annotation incrustée, overlay) : il ne peut pas faire
    ce contrôle. Il faut l'attribuer à `medimage-dicom` ou à `medimage-web`, par une comparaison de l'en-tête de
    l'original et de la copie avant l'émission, en tolérant seulement la dérogation du mode signé (décision 13 :
    PixelRepresentation, BitsAllocated, BitsStored et HighBit). Sinon
    SEC-M03 reste partiellement couvert.
11. **Dynamique réelle : traitée au prompt 12 par B_eff (décision 21).** Restent non marquables sur le corpus : l'IRM
    GE (B_eff = 10 ; bandes de stabilité occupées, ou valeur de remplissage 0 atteinte par le marquage d'un fond voisin
    de 0, `PADDING_PRODUCED`) et la MG VICTRE (16 bits réellement utilisés, limite 2). B_eff est une propriété de
    l'image entière : une seule valeur aberrante (pixel saturé, marqueur incrusté) la remonte à `BitsStored`.
12. **Coût du vérificateur.** 288 combinaisons `(T, h, j)` au plus, en O(blocs) chacune : 0,99 s au pire à 36 Mpx sur
    le poste de développement (décision 20) ; un `candidates` complet peut garder jusqu'à 288 profils (un bit par bloc
    chacun). Mesure à refaire sur la machine de production.
