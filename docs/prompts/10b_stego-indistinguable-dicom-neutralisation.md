# Prompt Claude Code 10b — Jeton S indistinguable, neutralisation du texte DICOM, banc « Corpus réel » bloquant

## Pourquoi
Le prompt 10 a laissé trois points :
- **Jeton S distinguable** : l'octet de version et le `kid` sont en clair. On distingue donc un jeton d'un S aléatoire, ce que le dossier (§4.2, flux recherche) interdit.
- **Rejet trop strict** : un vrai fichier avec `<` ou `>` dans une description est rejeté. SEC-D02 dit « rejetés **ou neutralisés** ».
- **Banc « Corpus réel »** : les critères 1 à 5 passent, ils doivent devenir bloquants. Le critère 6 (une série marquable par modalité) reste rapporté seulement (traité au prompt 10c).

## Prompt

Tu travailles sur le dépôt **MedImage-Trust**, branche `fix/stego-dicom-10b`, créée depuis `main` (qui contient le travail du prompt 10 : packages `dicom` et `stego`, corpus réel, banc). Lis d'abord `middleware/api/docs/stego.md`, `middleware/api/docs/dicom.md`, `middleware/api/docs/embedding.md` et le rapport du banc.

### Règles impératives
1. **Ni `git commit` ni `git push`.**
2. **Ne lis aucun fichier hors du dépôt**, sauf le dossier `MEDIMAGE_CORPUS_DIR`.
3. Aucun test supprimé ni affaibli, sauf les cas de pièges `<script>` du point 2, dont l'attendu change (rejet → accepté et signalé).
4. Messages, Javadoc et documentation en français, ton d'ingénierie.
5. Aucune valeur lue dans un fichier ni aucun octet de jeton dans un message d'erreur ou un journal.

### 1. Jeton S indistinguable d'un aléa (dossier §4.2, SEC-D01)
**Objectif** : les 64 octets de S doivent être indistinguables d'octets aléatoires sans la clé, que S contienne un jeton ou du `SecureRandom`.

**Format à appliquer** (modifie `crypto.sealTokenS` / `openTokenS` ; le changement de format est autorisé ici) :
- `S = nonce (12 octets) ‖ chiffré (36 octets) ‖ étiquette GCM (16 octets)` = **64 octets, aucun octet en clair**.
- Clair chiffré (36 octets) = référence de dossier opaque (16 octets) ‖ version du format (1 octet) ‖ 19 octets à zéro. Les zéros sont vérifiés à l'ouverture, et tout écart donne un échec générique.
- **AAD** = étiquette de contexte ‖ version ‖ identifiant d'émission ‖ émetteur ‖ `kid`. Le `kid` et la version ne sont plus dans S : l'appelant les fournit, en pratique lus dans W (branché au prompt 14).
- Nonce de 96 bits issu de `SecureRandom`, sous-clé par émission (HKDF) inchangée.
- Compare avec la proposition de `stego.md`. Si tu y vois une raison de préférer l'autre format, dis-le-moi dans le résumé **sans l'appliquer**.

**Tests** :
- tous les tests SEC-D01 existants passent (20 copies, bonne et mauvaise clé, jeton transplanté, 10^5 nonces sans doublon) ;
- mauvais `kid` ou mauvaise version fournis par l'appelant → échec ;
- clair modifié (octets de bourrage non nuls) → échec ;
- **indistinguabilité** : sur 10 000 jetons, aucune position d'octet n'est constante, et un test du χ² par position (graine fixe, seuil documenté) ne distingue pas les jetons de 10 000 S aléatoires ;
- le test « S aléatoire (flux recherche) → échec d'extraction » passe toujours.

Mets à jour `stego.md` (format, raisons, écart au dossier v2.6 à reporter dans la v2.7).

### 2. Neutralisation au lieu du rejet (SEC-D02)
- Une valeur texte contenant `<`, `>` ou une chaîne de type `<script>` **n'entraîne plus de rejet**. Le fichier est accepté, la valeur reste une **donnée non fiable** (jamais interprétée), et un **événement d'audit « fichier suspect »** est émis (`DicomAuditSink`), sans la valeur.
- Restent rejetés : caractères de contrôle interdits par le VR, longueurs incohérentes, et tous les autres pièges actuels.
- Documente dans `dicom.md` que l'échappement à l'affichage est à la charge de la PWA (prompt 15), avec CSP stricte (SEC-W01).
- Tests : les pièges `<script>` deviennent « acceptés + signalés » ; le message et le journal ne contiennent jamais la valeur ; les 47 pièges sont toujours couverts.

### 3. Banc « Corpus réel » : critères 1 à 5 bloquants
- Rends **bloquants** les critères 1 à 5 que tu as proposés dans le rapport du prompt 10. Le **critère 6** (une série marquable par modalité) reste **rapporté sans bloquer**, avec la mention « traité au prompt 10c ».
- Le job CI `corpus` échoue si un critère bloquant échoue, avec un message qui nomme le critère.
- Ajoute un test du code de sortie (critère violé → code non nul), sur le modèle de `AttackBenchCriteriaTest`.

### Vérifications finales
- `mvn -B -f middleware/pom.xml clean verify` : tout passe, ArchUnit compris.
- Tests `corpus` avec `MEDIMAGE_CORPUS_DIR` : tout passe, banc vert sur les critères 1 à 5.
- Test mémoire : passe toujours (`-Dgroups=memory -DargLine=-Xmx300m`).

### Résumé attendu
- le format final de S et ta comparaison avec la proposition de `stego.md` ;
- les résultats du test d'indistinguabilité ;
- la liste des pièges dont l'attendu a changé ;
- le texte exact des critères 1 à 5 rendus bloquants, et du critère 6 ;
- tout ce que tu n'as pas pu faire ou vérifier.

**Aucun commit, aucun push.**

---

## Complément donné pendant la session

La session s'est arrêtée en cours de route (limite d'utilisation atteinte), après le code de production du point 1. Message donné à la reprise (`claude --continue`) :

> Reprends le prompt 10b là où tu t'es arrêté, dans l'ordre de ta liste : points 1 à 6. Mêmes règles : ni commit ni push, aucun test supprimé ni affaibli, aucune valeur ni octet de jeton dans un message ou un journal. Termine par le résumé demandé dans le prompt 10b.
