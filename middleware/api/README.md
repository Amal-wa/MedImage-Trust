# api

`api-1.0.war` : tout le métier. Images, marques, émission, réception, vérification, audit, clés.

| Package (`tn.medimagetrust`) | Rôle | Document |
|---|---|---|
| `api.rest` | points d'accès, matrice des droits, limites par compte | [droits](docs/droits.md), [limites](docs/limites.md) |
| `api.images` | import, aperçu, décision sur la zone | [images](docs/images.md) |
| `api.emission` | émission, export de recherche, réception | [émission](docs/emission.md) |
| `api.checks` | vérification, extraction du lien, analyse d'une fuite | [contrôle des copies](docs/controle-copies.md) |
| `api.keys`, `api.storage`, `api.jobs` | clés maîtresses, fichiers chiffrés, file de traitement | [stockage](docs/stockage.md) |
| `api.journal`, `audit` | journal chaîné, ancrages, contrôles quotidiens, alertes | [audit](docs/audit.md), [schéma du journal](docs/audit-schema.md) |
| `api.data`, `api.policy` | accès à la base, réglages d'un établissement | [schéma](docs/schema.md) |
| `api.cli` | outil d'administration (`api-admin.sh`) | [mise en production](../../docs/mise-en-production.md) |
| `crypto` | seul package qui manipule des clés | [crypto](docs/crypto.md) |
| `dicom` | lecture sûre, écriture de la copie | [dicom](docs/dicom.md) |
| `embedding` | zone de marquage, écriture des bits | [embedding](docs/embedding.md) |
| `watermark`, `stego`, `fingerprint` | les trois marques | [W](docs/watermark.md), [S](docs/stego.md), [F](docs/fingerprint.md) |

Le contrat des points d'accès est dans [`frontend/openapi/medimage.yaml`](../../frontend/openapi/medimage.yaml). Il est comparé au code à
chaque build, et au vrai serveur sur le banc.

## Tester

Depuis la racine du dépôt :

```shell
mvn -B -f middleware/pom.xml -pl api -am test
```

Un seul package, ici `crypto` :

```shell
mvn -B -f middleware/pom.xml -pl api -am test "-Dtest=tn.medimagetrust.crypto.**" "-Dsurefire.failIfNoSpecifiedTests=false"
```

Tests avec base, mémoire et corpus : [middleware](../README.md#construire-et-tester). Tests SQL : `db/test/run.sh`. Banc de robustesse :
[CI/CD](../../docs/ci-cd.md#banc-de-robustesse).
