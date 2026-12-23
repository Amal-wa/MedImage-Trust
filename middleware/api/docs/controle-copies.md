# Vérification, extraction du lien, analyse d'une fuite

`CopyCheckResource`, `CopyCheckService`. Contrat : `frontend/openapi/medimage.yaml`.

| Opération | Qui | Réponse |
|---|---|---|
| `POST /api/verifications` (CU06) | spécialiste, responsable sécurité | 202, verdict |
| `POST /api/extractions-lien` (CU05) | clinicien **habilité** (`extraction_lien`), authentification récente | 200, référence de dossier |
| `POST /api/analyses?imageId=` (CU08) | responsable sécurité, authentification récente | 202, rapport |

Règles d'envoi : celles de l'import (`images.md`), dans les mêmes trois places. Le calcul est fait pendant l'envoi : le 202 porte
déjà le résultat. Le calcul attend une des deux places partagées avec les
émissions ; 30 s sans place : 503, `Retry-After: 15`. Seul son demandeur peut le relire. **Le fichier envoyé n'est jamais gardé** ; son empreinte l'est.

Audit écrit **avant** la réponse : journal indisponible, 503, rien n'est rendu.

## Vérification

La copie est cherchée au registre par l'empreinte de son identifiant SOP. Les paramètres de lecture viennent du registre,
jamais de la copie.

| Cas | Verdict et motif |
|---|---|
| Preuve valide, et c'est celle du registre (émission, clé, empreinte de W) | `conforme`, `preuve_valide` |
| Copie inconnue du registre | `non_conforme`, **sans motif** |
| Copie émise sans marque, ou preuve d'une autre copie | `non_conforme`, `preuve_absente` |
| Zone modifiée | `roi_modifiee`, `masque_modifie`, `partition_s_modifiee`, `signature_invalide` |
| Fichier refusé par le lecteur DICOM | `non_conforme`, `format_invalide` |
| Clé révoquée | `cle_revoquee`, sauf exception |

**Clé révoquée.** Refus total par défaut. Une copie reste conforme seulement si le registre prouve son émission **avant** la
révocation, avec la même empreinte de W. Une clé volée peut antidater une preuve, pas le registre.

La fonction `emission_registry_lookup` lit le registre de tous les établissements. Elle ne rend que ce que la vérification
demande : ni destinataire, ni image.

## Extraction du lien

Rend la référence de dossier opaque de l'image (`image.case_ref`), jamais un nom. Même **404** dans tous ces cas : pas
d'habilitation, copie inconnue ou altérée, copie d'un autre établissement, copie sans jeton. Sans habilitation, le fichier est jeté
sans être lu. Chaque refus est inscrit ; le troisième en une heure lève l'alerte A3. Le journal porte l'identifiant de
l'émission, pas la référence.

## Analyse d'une fuite

La personne désigne l'image d'origine par son identifiant technique : la copie suspecte peut avoir perdu ses marques. Elle
n'a pas accès aux images ; l'identifiant est au journal et sur la page de l'image.

1. L'original est relu et comparé à son empreinte ; son masque aussi. Écart : arrêt, alerte A6.
2. Le code lu dans la copie est comparé à celui de chaque destinataire de l'image.
3. Le seuil tient compte du nombre de comparaisons, même si la clé a changé entre deux émissions.

| Résultat | Sens |
|---|---|
| `attribue` | au moins un destinataire au-dessus du seuil ; lui seul est cité |
| `incertain` | personne au-dessus du seuil, ou la preuve W désigne quelqu'un d'autre ; aucun nom, aucun score |
| `impossible` | aucune copie marquée de cette image, ou copie illisible |

La base refuse aussi un accusé dont le score ne dépasse pas le seuil (RM09).

**Niveau de confiance : indicatif.** Il vient du rapport du score au seuil : `elevee` à partir de 2, `moyenne` à partir de 1,25,
`faible` en dessous. Ces deux bornes sont un choix d'affichage. Ce n'est pas une probabilité, et aucune décision ne doit s'y
fier. La PWA et le contrat portent la même mention. **Un rapport n'est pas une preuve.**

## Tests

`CopyCheckServiceTest`, `CopyCheckPostgresTest` (vraies copies, deux établissements), `AccessMatrixTest`, SQL `005`,
`analysis.test.tsx`, `verification.test.tsx`, banc réel `frontend/e2e-iam/verification-iam.spec.ts`.
