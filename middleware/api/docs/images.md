# Import, aperçu et RONI

Six opérations (`ImageResource`, `ImageService`), rôles clinicien et spécialiste. Contrat :
`frontend/openapi/medimage.yaml`. Image absente, d'un autre établissement ou identifiant mal formé : même **404**.

## Import (`POST /api/images`)

| Contrôle, dans l'ordre | Refus |
|---|---|
| Type `application/dicom` | 415 |
| `Repr-Digest` (`sha-256=:…=:`) et `Content-Length` présents et bien formés | 400 |
| 80 Mio au plus, selon la taille annoncée, avant toute lecture | 413 |
| Une place d'envoi libre sur trois | 503, `Retry-After: 15` ; corps lu et jeté, pour que la réponse arrive au client |
| Corps reçu en 120 s au plus | 408 |
| Corps exactement de la taille annoncée | 400 |
| SHA-256 calculé par le serveur égal à `Repr-Digest` | 422, audit |
| Lecture DICOM stricte (`DicomReader`) | 422, audit |

Puis, dans la même requête : analyse de la RONI, chiffrement, événement d'audit, ligne en base. L'original n'est donc pas
déchiffré une seconde fois et aucune image ne reste en attente après un arrêt. L'état `analyse_en_cours` reste au
contrat, mais la PWA ne le voit pas en pratique.

- **Rien du fichier n'est gardé en base**, sauf modalité, dimensions, bits et empreinte. Ni nom, ni description, ni nom
  de fichier.
- **Référence de dossier** : UUID tiré au hasard, sans lien avec le fichier. Donnée au clinicien seulement, à l'import et
  à la lecture d'une image, jamais dans la liste. À reporter dans le dossier du patient : c'est elle que l'extraction du
  lien rendra (phase 3b).
- **Audit d'abord** : journal indisponible, 503, rien n'est enregistré et le fichier chiffré est supprimé. Base en échec
  après l'audit : fichier supprimé, second événement d'échec (`not_recorded`).

| Constat de l'analyse | État et motif |
|---|---|
| RONI proposée (290 blocs au moins) | `roni_proposee` |
| `BurnedInAnnotation` = YES | `non_marquable`, `annotation_incrustee` |
| Overlay ou courbe | `non_marquable`, `overlay_present` |
| Pas assez de blocs | `non_marquable`, `capacite_insuffisante` |
| Zone utile trop petite | `non_marquable`, `roi_insuffisante` |

## Aperçu et masque

PNG écrits par `PreviewRenderer` : aucune métadonnée, `Cache-Control: no-store`, plus grand côté réduit à 2 048 pixels.
Aperçu en 8 bits, fenêtre par les valeurs de rang 0,5 % et 99,5 % ; il n'est pas diagnostique. L'empreinte de l'original
est contrôlée après déchiffrement. Le masque est recalculé et comparé à celui de la base : tout écart arrête l'affichage.

Aperçu d'une image à annotation incrustée déclarée : **409**, car ses pixels peuvent porter un nom. Un texte incrusté
**non déclaré** n'est pas détecté : la personne qui valide atteste son absence. Elle le voit donc à l'écran avant.

## Décision (`POST /api/images/{id}/decision-roni`)

Corps strict, sans autre champ :

- `{"decision":"valider","aucunTexteIncruste":true}` → `marquable` ;
- `{"decision":"refuser","motif":"…"}` → `non_marquable`, `roni_refusee`. Motifs : `zone_utile_couverte`,
  `masque_incorrect`, `texte_incruste`, `qualite_insuffisante`, `autre`.

Une seule décision par image, garantie par la base ; la seconde reçoit **409**. Refus définitif en v1 : l'image se
réimporte. La même personne peut importer et valider.

## Audit

| Événement commun | Journal | Alerte |
|---|---|---|
| `IMPORT` réussi, refusé | `FILE_IMPORTED`, `FILE_REJECTED` | A2 (fichiers refusés) |
| `RONI_VALIDATED` | `ROI_VALIDATED` | — |
| `RONI_REFUSED` | `ROI_REFUSED` | A4 (refus répétés) |

La ressource est l'identifiant de l'image ou un motif codé, jamais une valeur du fichier.

## Tests

`ImageResourceTest` (entrées HTTP), `PreviewRendererTest` (PNG), `ImagePostgresTest` (parcours, cloisonnement,
concurrence, audit en panne, fichier altéré), `AccessMatrixTest` (droits), banc réel `frontend/e2e-iam/images-iam.spec.ts`
(PWA, vrai serveur, charge à taille maximale).
