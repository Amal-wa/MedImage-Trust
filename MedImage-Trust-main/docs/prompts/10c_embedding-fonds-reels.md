# Prompt Claude Code 10c — Rendre marquables les vraies IRM, mammographies et CT GE ; fiabiliser le job corpus

## Pourquoi
Le banc « Corpus réel » (prompt 10) montre que **16 fichiers sur 26 sont non marquables** :
- **IRM (GE, Siemens) et mammographie (VICTRE)** : `GUARD_VIOLATION`. Le bruit réel du fond place des pixels de la RONI près du seuil, et la règle actuelle refuse **toute l'image** dès qu'**un seul pixel** viole la garde (prompt 01, étape 7, « lecture littérale » ; la variante « exclure le bloc » était déjà notée).
- **CT GE** : `PIXEL_PADDING_IN_RONI`. Le remplissage hors du champ de reconstruction (−2000) touche la RONI.

En pratique, la plateforme ne marque aujourd'hui que des CT. Le critère 6 du banc (une série marquable par modalité) échoue.

En plus, le job CI `corpus` a échoué sur un délai de connexion à TCIA : il faut des réessais, et un seul run CI par commit.

## Prompt

Tu travailles sur le dépôt **MedImage-Trust**, branche `fix/embedding-fonds-reels`, créée depuis `main`. Lis d'abord `middleware/api/docs/embedding.md` (profil RONI, garde, `T_SEARCH`, décisions du prompt 09 : Δ(B), garde et écart F mis à l'échelle avec B, mode signé), `dicom.md`, `docs/CORPUS.md` et le rapport du banc « Corpus réel ».

### Règles impératives
1. **Ni `git commit` ni `git push`.**
2. **Ne lis aucun fichier hors du dépôt**, sauf le dossier `MEDIMAGE_CORPUS_DIR`.
3. **Aucun invariant de sécurité affaibli** :
   - ROI identique bit à bit (SEC-M03) ;
   - écarts bornés : ≤ 1 dans W et S, ≤ écart F(B) dans F ;
   - PSNR ≥ 40 dB ;
   - **masque recalculé sur la copie identique à celui de l'original (SEC-M01)** ;
   - aucune option pour forcer un marquage (SEC-M04).
4. Si une modalité ne peut pas devenir marquable sans affaiblir un invariant, **elle reste non marquable**. Explique pourquoi dans le résumé, sans contourner.
5. Aucun test supprimé ni affaibli. Messages, Javadoc et documentation en français, ton d'ingénierie.

### 1. Diagnostic d'abord (pas de code de production à cette étape)
Pour chaque fichier non marquable du corpus, mesure et mets dans le résumé :
- seuil T, polarité, nombre de blocs RONI avant la garde ;
- nombre de pixels et de **blocs** qui violent la garde, et leur position (bord du corps, fond bruité, autre) ;
- nombre de blocs restants si l'on **exclut les blocs fautifs** au lieu de refuser l'image, comparé au minimum de 290 ;
- pour le CT GE : nombre de blocs touchés par le remplissage, et blocs restants si on les exclut.

### 2. Garde au niveau du bloc, avec masque stable
**Objectif** : exclure de la RONI les blocs fautifs au lieu de refuser toute l'image, **sans** que le masque recalculé sur la copie change.

La difficulté : un bloc gardé dans la RONI est modifié par le marquage. Avec une règle « pixel par pixel », il peut basculer de l'autre côté de la marge sur la copie, et le masque ne serait plus identique.

**Piste à évaluer en priorité** : décider l'appartenance d'un bloc sur une **statistique que le marquage ne change pas, ou presque**. F ne modifie que les coefficients AC (rangs zigzag 6 à 13) : le coefficient DC, donc la **moyenne du bloc**, est inchangé, à l'arrondi et au bornage près. W et S changent chaque pixel d'au plus 1. Une règle du type « moyenne du bloc du côté du fond, à une marge ≥ garde(B) du seuil » devrait être stable, à condition de borner aussi l'effet du marquage sur l'Otsu de la copie (déjà couvert par `T_SEARCH`) et sur la connexité au bord.

Tu peux proposer une autre règle si elle est plus simple ou plus sûre, à condition de **prouver la stabilité** :
- un argument écrit dans `embedding.md` (pourquoi le marquage ne peut pas faire changer la décision) ;
- les tests du point 4.

**Version du profil** : si la détection change, passe `PROFILE_VERSION` à **3**. Aucune émission réelle n'existe encore, donc il n'y a pas de compatibilité v2 à garder. Documente le changement.

### 3. Remplissage (CT GE)
- Les pixels égaux à `PixelPaddingValue` (ou dans `[PixelPaddingValue, PixelPaddingRangeLimit]`) ne sont **jamais modifiés**, et un bloc qui en contient **n'entre pas dans la RONI**. Ce n'est plus un motif de refus de l'image.
- Ces pixels ne comptent ni comme corps ni comme RONI. La ROI reste « tout ce qui n'est pas RONI », donc le remplissage y reste intact.
- Le refus reste si la capacité tombe sous 290 blocs (`TOO_FEW_RONI_BLOCKS`).

### 4. Tests
- **Stabilité du masque (SEC-M01)** : sur **chaque fichier marquable du corpus**, 20 marquages aléatoires (graine fixe), le masque recalculé sur la copie est **identique** à celui de l'original dans 100 % des cas. Fais de même sur les fantômes, et ajoute un fantôme « fond bruité près du seuil ».
- **Cas limite** : un fantôme où des blocs sont juste à la marge. Ils sont exclus ou inclus de la même façon sur l'original et sur la copie.
- **Remplissage** : fantôme avec un disque de remplissage autour du champ (style CT GE). Pixels de remplissage inchangés, blocs exclus, marquage réussi si la capacité suffit.
- **Non-régression** : les tests existants passent. Si les sorties des fantômes changent à cause du profil v3, dis-le et justifie-le.
- **Refus restants** : chaque motif de SEC-M04 reste testé (`TOO_FEW_RONI_BLOCKS`, `ROI_TOO_SMALL`, annotation incrustée, overlay…).

### 5. Corpus et banc
- Mets à jour la colonne « Statut attendu » de `docs/CORPUS.md` avec les nouveaux statuts mesurés.
- Relance le banc « Corpus réel » (5 copies par fichier marquable, JPEG Q75 et redimensionnement 75 %). Les critères 1 à 5 doivent rester verts sur **tous** les fichiers marquables, y compris les nouveaux IRM et MG.
- **Critère 6** : s'il est atteint (au moins une série marquable en CT, MR et MG), rends-le **bloquant**. Sinon, laisse-le rapporté et explique ce qui manque.

### 6. Job CI `corpus` plus fiable
- `fetch-corpus.sh` : réessais réseau, `curl --retry 5 --retry-all-errors --retry-delay 10 --connect-timeout 30 --max-time 300`. Le contrôle SHA-256 reste strict (un fichier différent arrête le job). Même logique dans `fetch-corpus.ps1`.
- `actions/cache` : ajoute `restore-keys` pour réutiliser un ancien cache. Le script ne télécharge que les fichiers manquants ou de SHA-256 différent.
- **Un seul run par commit** : déclencheurs de `ci.yml` = `push` sur `main` seulement + `pull_request` (toutes branches) + `workflow_dispatch`. Vérifie que les noms des checks requis par le ruleset `protection-main` ne changent pas ; s'ils changent, dis-le-moi.

### Vérifications finales
- `mvn -B -f middleware/pom.xml clean verify` : tout passe, ArchUnit compris.
- Tests `corpus` et banc avec `MEDIMAGE_CORPUS_DIR` : tout passe.
- Test mémoire : passe toujours (`-Dgroups=memory -DargLine=-Xmx300m`).
- `bash -n` sur `scripts/corpus/*.sh`. Aucun `.dcm` suivi par git.

### Résumé attendu
- le diagnostic du point 1, fichier par fichier ;
- la règle retenue et l'argument de stabilité ;
- le tableau des statuts **avant / après** pour les 26 fichiers ;
- le banc « Corpus réel » complet après correction ;
- l'état du critère 6 ;
- les changements CI et l'effet sur les checks requis ;
- les écarts au dossier v2.6 à reporter dans la v2.7, et tout ce que tu n'as pas pu faire ou vérifier.

**Aucun commit, aucun push.**
