# Émission et réception

Flux clinique et export de recherche, entre deux établissements ou dans le même. Contrat : `frontend/openapi/medimage.yaml`.

```mermaid
sequenceDiagram
    participant C as Clinicien (H1)
    participant A as api
    participant B as Base et fichiers
    participant S as Spécialiste (H2)
    C->>A: émettre l'image vers le spécialiste
    A->>B: relation ouverte ? zone validée ? clés présentes ?
    A-->>C: 202, en file
    A->>B: lit l'original de H1, compare son empreinte
    A->>A: écrit les marques F, S, W, relit la copie
    A->>B: deux fichiers chiffrés (clé de H1, clé de H2)
    A->>B: une transaction : registre, dépôt, deux journaux
    S->>A: ouvrir la boîte de réception
    A-->>S: ses copies seulement
    S->>A: télécharger
    A->>B: écrit au journal d'abord
    A-->>S: fichier DICOM
    S->>A: vérifier la copie
    A-->>S: verdict et motif
```

## Demande (`POST /api/emissions`)

Clinicien, authentification de moins de 5 minutes. Corps strict : `imageId`, `destinataireId`, `modeDegradeAccepte`, et
selon la [cause](#règle-par-cause) `attestationAucunTexteVisible` ou `motifNonMarquee`.

| Contrôle, dans l'ordre | Refus |
|---|---|
| Limite du compte (20 par minute) | 429, `rate-limited` ; alerte `EMISSION_LIMITED` dès le premier refus ([limites](limites.md)) |
| Image de l'établissement ; destinataire joignable (annuaire actif, relation d'échange ouverte, deux établissements actifs) | 404 |
| RONI validée, ou image non marquable avec accord explicite | 409 |
| Copie non marquée : autorisée par l'établissement | 409, `degraded-mode-forbidden` |
| Copie non marquée : cause permise, avec l'attestation | 409, `unmarked-copy-forbidden` ou `attestation-required` |
| Copie non marquée : cause soumise au réglage de l'établissement, avec un motif | 409, `burned-in-forbidden` ou `unmarked-reason-required` |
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
| `image_non_marquable`, `mode_degrade_interdit` | état, cause ou politique changés pendant l'attente |
| `attestation_absente` | la cause, changée pendant l'attente, exige une attestation |
| `service_non_configure` | clé devenue absente |
| `depot_refuse` | destinataire devenu injoignable |
| `texte_incruste_interdit` | autorisation retirée pendant l'attente |
| `refusee_par_destinataire` | le destinataire refuse les copies non marquées |
| `protocole_non_autorise`, `identifiant_residuel` | export de recherche, voir plus bas |
| `delai_depasse` | plus de 5 minutes, attente comprise ; la base refuse alors l'enregistrement. Ou calcul de plus de 30 s (SEC08), arrêté à l'étape suivante |

Contrôle final des pixels en échec : l'image devient non marquable (SEC-M04), sans copie non marquée possible ; elle se réimporte.

## Mode dégradé, jamais silencieux

- Seulement pour une image **non marquable**, avec accord dans la demande. L'établissement peut l'interdire
  (`policy --degraded off`) ; permis à sa déclaration.
- **La cause décide** de ce qu'il faut en plus. Le statut et la cause viennent du système, jamais de la demande.
- Un marquage en échec **annule** l'émission. Il ne devient jamais une copie non marquée.
- Un accord donné pour une image marquable est sans effet : la copie est marquée.
- La copie garde les pixels, mais c'est un fichier reconstruit, avec un nouvel identifiant : jamais l'original.
- `COPY_ISSUED_DEGRADED` et l'alerte `DEGRADED_EMISSION` sont écrits **par la base, dans la transaction du dépôt** : pas de
  copie non marquée sans alerte. La quatrième en 24 h (refus de RONI compris) lève A4, comptée en base : un redémarrage n'efface rien.
- L'émetteur voit un avertissement avant et après ; le destinataire voit « copie non marquée ».

### Règle par cause

| Cause | Copie clinique non marquée |
|---|---|
| `capacite_insuffisante`, `marquage_impossible` | permise par défaut, avec l'attestation « aucun texte visible » |
| `overlay_present`, `roi_insuffisante`, `roni_refusee`, `annotation_incrustee` | interdite par défaut ; possible avec le réglage de l'établissement, et un motif à chaque demande |
| toute autre cause, ou aucune | interdite, quel que soit le réglage |

Une seule liste en Java, `UnmarkedCopyRule`. La base a la sienne, `unmarked_copy_rule()` (V21), et refuse l'enregistrement
elle-même. `UnmarkedCopyRulePostgresTest` compare les deux. La règle est contrôlée à la demande, puis de nouveau au traitement et à
l'enregistrement.

**Attestation.** La personne regarde l'aperçu, puis atteste qu'aucun texte n'y est visible : champ `attestationAucunTexteVisible`,
valeur `true` seulement. Sans elle, le serveur refuse. Elle est gardée au registre et au journal de l'émetteur
(`EMISSION:<id>:atteste`), avec son auteur. Le destinataire ne la reçoit pas. Si une personne a déjà signalé du texte dans
l'image, l'attestation ne suffit plus : réglage et motif.

**Réglage de l'établissement.** Ces images peuvent montrer un nom, ou leur zone utile n'est pas sûre. Pour les autoriser, il faut les
deux réglages :

```bash
bash $a policy --tenant <uuid> --degraded on
bash $a burned-in --tenant <uuid> --active on
```

Dans la PWA : paramètre `texte_incruste`. Son nom et sa colonne (`burned_in_emission_allowed`) viennent de sa première portée, le
texte incrusté ; il couvre maintenant les quatre causes. La demande donne un motif de la liste fermée : `urgence`,
`avis_diagnostique`, `continuite_soins`. Il est gardé au registre et au journal, avec l'alerte A4. Aperçu refusé au destinataire
(409) pour une annotation déclarée ; le fichier reste téléchargeable.

### Images importées avant l'essai de marquage

L'[essai de marquage](images.md#essai-de-marquage) ne se fait qu'à l'import. Rien ne change pour une image déjà importée ou validée :

- elle garde son état, et son émission suit le même chemin qu'avant ;
- si le marquage échoue, l'émission est annulée. Selon l'échec, l'image devient non marquable, cause `controle_copie_echec` ou
  `profil_non_pris_en_charge`. Ces causes ne permettent aucune copie non marquée ;
- **réimporter le fichier** refait l'analyse. Si le marquage est impossible, la cause devient `marquage_impossible`, et la copie non
  marquée est permise avec l'attestation.

### Choix du destinataire

Un établissement peut refuser toute copie non marquée (acceptées par défaut) :

```bash
bash $a unmarked-copies --tenant <uuid> --accept off
```

La fonction de dépôt vérifie ce choix : rien n'est déposé, l'émission finit `annulee`, motif `refusee_par_destinataire`.
`COPY_REFUSED` est inscrit dans les deux chaînes. Les copies marquées passent toujours.

## Export de recherche (`POST /api/exports-recherche`)

Clinicien **habilité** (`export_recherche`), authentification récente. Corps strict : `imageId`, `laboratoireId`,
`protocoleId`, `attestationAucunIdentifiantIncruste`.

| Contrôle | Refus |
|---|---|
| Attestation « aucun identifiant incrusté » (RM08) | 422 |
| Habilitation, image, laboratoire joignable, protocole actif de ce laboratoire | même 404 |
| Image non marquable : jamais de copie non marquée en recherche (RM05) | 409 |
| Texte incrusté déclaré dans l'en-tête, ou signalé à la validation de la RONI | 409 |

Même traitement que l'émission clinique, avec deux différences :

- **En-tête reconstruit par une liste d'autorisation stricte**, `MIT-RECH-v2` (`ResearchHeader`) : seuls sortent les attributs
  nécessaires à la lecture de l'image, valeur contrôlée. Ni balise privée, ni séquence, ni date. UID remplacés. Le résultat est
  relu avec la même liste ; un attribut en trop annule l'export (`identifiant_residuel`). Aucune conformité à PS3.15 n'est
  revendiquée. Liste exacte : [`dicom.md`](dicom.md).
- **Jeton de liaison** posé seulement si le protocole l'autorise (RM02). Sans lui, personne ne peut réidentifier la copie.

L'événement d'audit est `COPY_ISSUED`, dans les deux chaînes. Le suivi se fait par `GET /api/emissions/{id}`.

## Réception

**Copie reçue, relation fermée** : la copie reste lisible par son destinataire. C'est voulu : elle fait partie de son dossier, et
une copie déjà téléchargée ne peut pas être rappelée. La fermeture arrête les dépôts suivants, même en file, et écrit
`EXCHANGE_CLOSED` dans les deux chaînes, une seule fois.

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
garde que des identifiants. Une émission garde deux images au plus en mémoire : la copie est chiffrée au fil de l'écriture,
puis relue sans l'original. Mesures : [mémoire et charge](../../../docs/mesures.md#mémoire-et-charge).

## Tests

`UnmarkedCopyRulePostgresTest` (chaque cause × réglage × motif × attestation, par l'API et directement en base), `CopyMakerTest`,
`DicomWriterTest`, `ResearchHeaderTest`, `EmissionPostgresTest` et `ResearchExportPostgresTest` (deux
établissements, vrais fichiers chiffrés), `AccessMatrixTest`, SQL `004`, `005` et `013`, banc réel
`frontend/e2e-iam/reception-iam.spec.ts` et `verification-iam.spec.ts`.
