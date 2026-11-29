# Prompt Claude Code 10d — Profondeur effective (B_eff) pour Δ, coût du vérificateur, critère 6 ajusté

## Pourquoi
Le prompt 10c a mis en place le profil 4 (RONI par blocs, stabilité prouvée), mais aucune IRM ni le CT GE n'est devenu marquable. La cause mesurée : **Δ(B) est calculé avec B = BitsStored**, alors que la plage réelle de l'image est bien plus petite.

| Fichier | B déclaré | Plage réelle |
|---|---|---|
| CT GE | 16 | 12 bits |
| IRM GE | 16 | 10 bits |
| IRM Siemens | 12 | 8 bits |

Avec B = 16, la marque F est aussi forte que le contraste entre le fond et le corps.

**Décision** : Δ se calcule sur une **profondeur effective B_eff**, mesurée sur l'original hors remplissage et enregistrée dans le registre à la place de BitsStored. C'est la pratique courante : la force d'un tatouage s'adapte à la dynamique réelle du signal, pas à la taille du conteneur.

**Mammographie** : elle utilise vraiment 16 bits, et F sortirait de la plage (pas de mode signé possible à 16 bits). Elle reste une **limite documentée**, sans contournement. Le critère 6 exige donc CT et MR, et MG est rapporté sans bloquer.

## Prompt

Tu travailles sur le dépôt **MedImage-Trust**, branche `fix/profondeur-effective`, créée depuis `main` (profil 4 du prompt 10c). Lis d'abord `middleware/api/docs/embedding.md` (profil 4, « Stabilité du masque », Δ(B), mode signé), `dicom.md`, `docs/CORPUS.md` et le rapport du banc.

### Règles impératives
1. **Ni `git commit` ni `git push`.**
2. **Ne lis aucun fichier hors du dépôt**, sauf le dossier `MEDIMAGE_CORPUS_DIR`.
3. **Aucun invariant affaibli** : ROI identique bit à bit, écarts bornés, PSNR ≥ 40 dB, masque recalculé identique (SEC-M01), aucune option pour forcer (SEC-M04), contrôles finaux du profil 4 (`BLOCK_SUM_DRIFT`, `PADDING_PRODUCED`) conservés.
4. Si un fichier reste non marquable, il reste refusé, avec le motif réel. Aucun contournement.
5. Aucun test supprimé ni affaibli. Messages, Javadoc et documentation en français, ton d'ingénierie.

### 1. Profondeur effective B_eff
- **Définition** : `B_eff = max(8, ceil(log2(vmax − vmin + 1)))`, où `vmin` et `vmax` sont pris sur les pixels de l'original **hors remplissage** (`PixelPaddingValue` et plage). Plafonné à BitsStored.
- Calculée **une seule fois, sur l'original**, à l'émission. Elle remplace B dans Δ(B), la garde, l'écart F et D_q. **Le vérificateur ne la recalcule jamais** : elle vient du registre, comme B aujourd'hui. Une copie attaquée ne peut donc pas la modifier.
- **Registre** : remplace le champ B par `B_eff`, et garde BitsStored et `PixelRepresentation` de l'original (déjà prévus pour le prompt 14). Documente le contrat dans `embedding.md`.
- **Valeurs écrites** : la copie garde la plage de BitsStored de l'original. Le mode signé ne s'active que si une valeur sort de cette plage, comme aujourd'hui.
- **PSNR** : calcule-le avec le pic `2^B_eff − 1`. C'est plus strict que le pic de BitsStored, et c'est le pic réellement visible.
- **Fantômes** : pour ceux où B_eff = BitsStored, les sorties doivent rester identiques (même empreinte SHA-256 qu'avant). Dis-moi lesquels changent et pourquoi.

### 2. Tests
- B_eff : plage 0–2 077 → 12 ; plage 1–557 → 10 ; plage 0–226 → 8 ; plage pleine 16 bits → 16 ; remplissage ignoré (un fantôme avec remplissage à −2000 et plage utile sur 10 bits → 10).
- **B_eff vient du registre** : vérification avec un mauvais B_eff (fourni par l'appelant) → l'attribution échoue.
- **Stabilité (SEC-M01)** : 20 marquages par fichier marquable du corpus, masque recalculé identique dans 100 % des cas.
- Tous les tests du profil 4 passent toujours.

### 3. Coût du vérificateur (SEC-F04 : 30 s par traitement)
- Mesure le temps de la recherche du masque (les 288 combinaisons (T, h, j)) sur un fantôme de **36 Mpx** (6 000 × 6 000) et sur les fichiers du corpus.
- Si le pire cas dépasse **10 s** sur la machine de test, optimise : par exemple sommes de blocs calculées une seule fois et réutilisées, ordre des essais qui commence par la combinaison la plus probable, arrêt dès que W se vérifie. Le résultat doit rester identique.
- Ajoute un test de performance marqué `@Tag("perf")`, exclu par défaut, avec la mesure dans le rapport.

### 4. Corpus et banc
- Mets à jour « Statut attendu » dans `docs/CORPUS.md`, et ajoute une colonne **B_eff**.
- Relance le banc « Corpus réel ». Les critères 1 à 5 restent verts sur tous les fichiers marquables, nouveaux compris.
- **Critère 6** devient « au moins une série marquable en **CT et en MR** ». Il est **bloquant** s'il est atteint. MG est rapporté à part, comme limite documentée (« 16 bits réellement utilisés, pas de mode signé possible »).

### Vérifications finales
- `mvn -B -f middleware/pom.xml clean verify` : tout passe, ArchUnit compris.
- Tests `corpus` et banc avec `MEDIMAGE_CORPUS_DIR` : tout passe.
- Test mémoire : passe toujours (`-Dgroups=memory -DargLine=-Xmx300m`).
- Aucun `.dcm` suivi par git.

### Résumé attendu
- B_eff de chaque fichier du corpus, et le tableau des statuts **avant / après** ;
- le banc « Corpus réel » complet (bits lus, attribution, faux positifs, PSNR) pour chaque modalité marquable ;
- les temps du vérificateur (36 Mpx et corpus), avant et après optimisation ;
- l'état du critère 6 ;
- les fantômes dont les sorties ont changé ;
- les écarts au dossier v2.6 à reporter dans la v2.7, et tout ce que tu n'as pas pu faire ou vérifier.

**Aucun commit, aucun push.**

---

## Complément donné pendant la session

Après le rapport, la fenêtre de l'attaque JPEG du banc avait été changée pour faire passer un critère bloquant. Pour garder ce changement visible, ce message a été donné dans la même session :

> Garde la fenêtre JPEG [vmin, vmin + 2^B_eff − 1] comme scénario bloquant. Ajoute au rapport du banc, sans le rendre bloquant, l'ancien scénario (fenêtre fixe sur toute la plage stockée), pour les fantômes et le corpus, avec les mêmes colonnes. Documente les deux dans le rapport. Ni commit ni push.
