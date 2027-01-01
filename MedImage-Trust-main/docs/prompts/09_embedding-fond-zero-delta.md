# Prompt Claude Code 09 — Embedding : fond nul (copie en entier signé) et pas QIM proportionnel à la profondeur

## Pourquoi
Deux limites connues de l'embedding, mesurées par le banc de robustesse (SEC-D04) :
1. **Fond nul.** Quand le fond de la RONI vaut 0 (ou le maximum de la plage), une partie des écarts QIM des blocs F sortirait des valeurs stockables. Elle est écrêtée, et des bits F sont perdus.
2. **Images 12 bits.** Le pas QIM est fixe (Δ = 12) quelle que soit la profondeur. En 12 bits (0 à 4 095), l'écart est minuscule : après un JPEG Q75 ou un redimensionnement à 75 %, on ne relit que 50 % des bits F, et **aucun** destinataire n'est identifié (0/20). En 8 bits, le même code identifie 20/20. Les images de scanner et d'IRM sont justement en 12 bits.

Décisions (dossier v2.6, §4.1 et SEC-M03 c) :
- copie en **entier signé 16 bits** quand l'écrêtage serait nécessaire, avec des valeurs négatives **seulement dans la RONI** ;
- **Δ = 12 × 2^(B − 8)**, où B est la profondeur de l'original (8 bits : 12, inchangé ; 12 bits : 192).

## Prompt

Tu travailles sur le dépôt **MedImage-Trust** (Jakarta EE 11, WildFly 42, Java 25), branche `fix/embedding-fond-zero`, créée depuis `main`. Le code est dans `middleware/`, en 3 modules Maven (`core`, `api`, `iam`). L'embedding est le package `tn.medimagetrust.embedding` du module `api`. Sa documentation est dans `middleware/api/docs/embedding.md`, et le dossier de spécification dans `docs/` (v2.6, §4.1 et exigence SEC-M03).

Ta tâche : corriger deux limites connues de l'embedding, sans rien changer d'autre.

### Règles impératives
1. **Ni `git commit` ni `git push`.**
2. **Ne lis aucun fichier hors du dépôt.**
3. **Échec fermé** : si une copie ne peut pas être marquée sans écrêtage ni sortie de plage, l'émission est **refusée** avec un code d'erreur explicite. Jamais d'écrêtage silencieux.
4. **La ROI reste identique bit à bit** dans tous les cas. Le contrôle final existant (ROI identique, PSNR ≥ 40 dB, écarts bornés) reste en place et doit passer.
5. **Images 8 bits : comportement inchangé.** Pour B = 8, Δ reste 12 et aucune sortie ne change : les tests existants passent sans modification de leurs valeurs attendues.
6. Aucun test supprimé ni affaibli. Pas de nouveau tableau de la taille de l'image (budget mémoire : le test `memory` doit toujours passer avec `-Xmx300m`).
7. Règles ArchUnit inchangées : `embedding` ne dépend toujours d'aucun autre package du projet.
8. Messages, Javadoc et documentation en français, dans un ton d'ingénierie (décisions de conception, limites connues).

### 1. Pas QIM proportionnel à la profondeur
- **Δ(B) = 12 × 2^(B − 8)**, où B = profondeur effective de l'**original** (BitsStored, borné à [8, 16]). Garde un seul point de calcul (`EmbeddingProfile` ou équivalent) et supprime toute utilisation directe de la constante 12 ailleurs.
- La **zone morte** et toutes les tolérances liées à Δ (contrôle « ≤ 12 dans les blocs F », seuil de décision à l'extraction, etc.) suivent Δ(B). Liste-moi chaque endroit adapté.
- **Δ ne doit jamais être déduit de l'image analysée** : un attaquant peut modifier ses attributs, et une copie signée porte BitsStored = 16 (point 2). L'API d'extraction F reçoit **B (ou Δ) en paramètre**. Ce sera la valeur enregistrée dans le registre d'émission (prompt 14). Ajoute à `EmbeddingResult` la profondeur B utilisée, pour qu'elle puisse être enregistrée.
- Le PSNR est calculé par rapport au maximum de la plage de l'original : vérifie qu'il reste ≥ 40 dB en 12 bits.

### 2. Fond nul : copie en entier signé 16 bits
- Avant d'écrire les blocs F, calcule le bloc marqué dans un domaine signé (ou flottant) et détecte si une valeur sortirait de la plage stockable de l'original ([0, 2^B − 1]).
- **Si aucune valeur ne sort** : comportement actuel, sortie non signée, attributs inchangés.
- **Si au moins une valeur sort et que B ≤ 15** : la copie est produite en **mode signé** :
  - les valeurs sont écrites **sans écrêtage**, dans [−32 768, 32 767] ;
  - **seuls des pixels de la RONI** peuvent devenir négatifs ou dépasser 2^B − 1 : vérifie-le dans le contrôle final ;
  - les pixels de la ROI gardent exactement leur valeur ;
  - `EmbeddingResult` indique `signedOutput = true` et les attributs à appliquer par le module dicom (prompt 10) : PixelRepresentation = 1, BitsStored = 16, HighBit = 15. Tous les autres attributs d'interprétation restent inchangés (SEC-M03 c, seule dérogation documentée).
- **Si au moins une valeur sort et que B = 16** : refus, avec le code `EMBEDDING_RANGE_UNSUPPORTED`.
- **Mémoire** : pas de nouveau tableau pleine taille. Les pixels restent dans le `char[]` existant. En mode signé, le même `char[]` contient la représentation en complément à deux sur 16 bits (`(char) (short) v` à l'écriture, `(short) c` à la lecture). Encapsule ces conversions dans `PixelImage` (par exemple un indicateur `signed` et des accesseurs dédiés) ; aucun autre code ne doit les refaire.
- La détection de la RONI (q = pixel >> 2, Otsu, polarité du bord, érosion) doit rester correcte sur une copie signée relue : vérifie qu'un pixel négatif est classé comme fond.
- `PixelPaddingValue` : si l'original déclare une valeur de remplissage égale à la valeur du fond, ne modifie pas ces pixels ; s'ils sont nécessaires à la capacité, refuse avec un code explicite. Note-le dans « Limites connues » si le cas ne peut pas être testé sans le module dicom.

### 3. Tests (`api/src/test/java/tn/medimagetrust/embedding/`)
Réutilise les fantômes existants (`Phantoms`), sans les recopier ; ajoute les variantes nécessaires.
- **Δ(B)** : B = 8 → 12, B = 10 → 48, B = 12 → 192, B = 16 → 3 072.
- **Non-régression 8 bits** : sorties identiques octet par octet à celles de `main` sur les fantômes existants (empreinte SHA-256 des pixels avant et après la modification, notée dans le test).
- **Fond nul, 12 bits** : fantôme dont le fond vaut exactement 0.
  - sans la correction (mode non signé forcé par un paramètre de test), au moins un écrêtage est détecté ;
  - avec la correction : `signedOutput = true`, aucun écrêtage, ROI identique, valeurs négatives seulement dans la RONI, PSNR ≥ 40 dB, 100 % des bits F relus sans attaque.
- **Fond saturé** (fond = 2^B − 1, polarité inversée) : même attente, valeurs > 2^B − 1 seulement dans la RONI.
- **B = 16 avec sortie de plage** : refus `EMBEDDING_RANGE_UNSUPPORTED`, aucune copie produite.
- **Extraction avec un mauvais Δ** (Δ de 8 bits appliqué à une copie 12 bits) : l'attribution échoue. Cela prouve que Δ doit venir du registre.
- **Détection de la RONI sur une copie signée relue** : mêmes blocs W, S et F que sur l'original.
- **Mémoire** : le test `memory` passe toujours (`-Dgroups=memory -DargLine=-Xmx300m`).

### 4. Banc de robustesse
- Le banc passe B à l'extraction comme le fera le registre.
- Relance-le (20 copies) et donne-moi le tableau complet, 8 et 12 bits, avant et après.
- Attendu en 12 bits : un résultat comparable au 8 bits (attribution du vrai destinataire sous JPEG Q75 et redimensionnement à 75 %), faux positifs ≤ 1 %, PSNR ≥ 40 dB.
- Ne change pas les critères bloquants. Si l'attribution en 12 bits atteint 20/20 sous les deux attaques, propose-moi (sans l'appliquer) de rendre l'attribution bloquante.
- Mets à jour la section « Cause de l'échec en 12 bits » du rapport : elle devient « Correction appliquée », avec les nouveaux chiffres.

### 5. Documentation
- `api/docs/embedding.md` :
  - « Décisions de conception » : Δ(B) et sa raison, mode signé et ses conditions, Δ fourni par le registre et jamais lu dans l'image ;
  - « Limites connues » : retire le fond nul et la robustesse 12 bits, ajoute ce qui reste (B = 16 avec sortie de plage, PixelPaddingValue si non testé) ;
  - tableau « Exigence → test(s) » mis à jour.
- `middleware/README.md` : retire ces deux écarts de la liste.

### Vérifications finales
- `mvn -B -f middleware/pom.xml clean verify` : tout passe, ArchUnit compris.
- Test mémoire : passe.
- Banc de robustesse : rapport produit, tableau avant / après.
- `git status` : seulement `middleware/` (et le rapport s'il est suivi).

### Résumé attendu
- les fichiers modifiés et les endroits adaptés à Δ(B) ;
- les nouveaux tests, par cas ;
- le tableau du banc avant / après ;
- la confirmation que les sorties 8 bits sont identiques à `main` ;
- ce que tu n'as pas pu faire ou vérifier.

**Aucun commit, aucun push.**
