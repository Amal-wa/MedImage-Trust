# Émission et réception

Flux clinique, entre deux établissements ou dans le même. Contrat : `frontend/openapi/medimage.yaml`. L'export de recherche
arrive en phase 3b.

## Demande (`POST /api/emissions`)

Clinicien, authentification de moins de 5 minutes. Corps strict : `imageId`, `destinataireId`, `modeDegradeAccepte`.

| Contrôle, dans l'ordre | Refus |
|---|---|
| Image de l'établissement ; destinataire joignable (annuaire actif, relation d'échange ouverte, deux établissements actifs) | 404 |
| RONI validée, ou image non marquable avec accord explicite | 409 |
| Copie non marquée : autorisée par l'établissement | 409, `degraded-mode-forbidden` |
| Copie marquée : 64 destinataires au plus par image | 409, `recipient-limit` |
| Émetteur déclaré, KEK des deux établissements présentes | 503, `service-not-configured`, audit et alerte |
| Une place dans la file (20) | 503, `Retry-After: 15` |

Acceptée : **202**, suivi par `GET /api/emissions/{id}`, pour le demandeur seulement. `GET /api/destinataires?flux=` ne
donne que les destinataires joignables.

## Traitement

1. Tout est relu en base : état, annuaire, clés.
2. Original déchiffré, comparé à son empreinte. Écart : annulation, alerte A6.
3. Copie marquée (`CopyMaker`) : le masque recalculé doit être **celui validé par une personne**. F (destinataire), S
   (référence de dossier chiffrée), W (preuve signée), fichier reconstruit, nouvel identifiant.
4. Copie relue depuis ses octets et vérifiée comme le fera le destinataire (SEC-M03).
5. Deux fichiers chiffrés : celui de l'émetteur avec sa KEK ; celui du destinataire avec la KEK de **son** établissement.
6. Une seule transaction : registre, dépôt, un événement d'audit dans chaque chaîne, fin du traitement.

Aucune copie en clair n'est écrite sur le disque. En échec, les deux fichiers chiffrés sont supprimés. Si la réponse de la
base se perd pendant la validation, le registre est relu ; s'il est illisible, les fichiers sont gardés.

`api_app` ne choisit pas la KEK du destinataire : `deposit_targets()` la donne, et `deposit_reception()` refuse toute autre.
La base refuse aussi que les deux établissements partagent le même fichier.

| Motif d'annulation | Cause |
|---|---|
| `original_altere` | original illisible ou différent de son empreinte |
| `controle_copie_echec` | copie relue non conforme, ou masque différent du masque validé |
| `marquage_echec` | erreur pendant le marquage |
| `image_non_marquable`, `mode_degrade_interdit` | état ou politique changés pendant l'attente |
| `service_non_configure` | clé devenue absente |
| `depot_refuse` | destinataire devenu injoignable |
| `delai_depasse` | plus de 5 minutes, attente comprise ; la base refuse alors l'enregistrement |

Contrôle final des pixels en échec : l'image devient non marquable (SEC-M04).

## Mode dégradé, jamais silencieux

- Seulement pour une image **non marquable**, avec accord dans la demande et politique active (interdite par défaut).
- Un marquage en échec **annule** l'émission. Il ne devient jamais une copie non marquée.
- Un accord donné pour une image marquable est sans effet : la copie est marquée.
- La copie garde les pixels, mais c'est un fichier reconstruit, avec un nouvel identifiant : jamais l'original.
- `COPY_ISSUED_DEGRADED` et l'alerte `DEGRADED_EMISSION` sont écrits **par la base, dans la transaction du dépôt** : pas de
  copie non marquée sans alerte. La quatrième en 24 h (refus de RONI compris) lève A4.
- L'émetteur voit un avertissement avant et après ; le destinataire voit « copie non marquée ».

Point d'attention : une image à annotation incrustée déclarée peut sortir ainsi. Ses pixels peuvent porter un nom. Le
dossier l'admet en flux clinique. L'aperçu de cette copie est refusé (409) ; le fichier reste téléchargeable.

## Réception

Spécialiste ou chercheur **destinataire** : tout autre compte, même du même établissement, reçoit le 404 d'une copie
inexistante.

| Opération | Particularité |
|---|---|
| `GET /api/reception` | page par curseur |
| `GET /api/reception/{id}` | détail |
| `…/apercu` | non diagnostique ; événement `COPY_VIEWED` |
| `…/copie` | fichier DICOM ; événement `COPY_DOWNLOADED` |

Audit écrit **avant** l'envoi : journal indisponible, 503 et aucun octet. Fichier comparé à son empreinte à chaque lecture ;
écart : 500 générique, alerte A6 chez le destinataire.

## Mémoire

Deux émissions calculées à la fois, les autres attendent ; deux copies envoyées à la fois, puis 503. Une tâche en file ne
garde que des identifiants. Mesures : `docs/revue-coherence.md`, section 18.

## Tests

`CopyMakerTest`, `DicomWriterTest`, `EmissionPostgresTest` (deux établissements, vrais fichiers chiffrés), `AccessMatrixTest`,
SQL `004_api_policy_deposit_test.sql`, banc réel `frontend/e2e-iam/reception-iam.spec.ts`.
