# Registres métier d'api

Schéma : `middleware/api/db/migration/V6__api_metier.sql`. Code : package `tn.medimagetrust.store`.
Tests : `db/test/003_api_metier_test.sql` (SQL), `ApiRegistresPostgresTest`, `TenantKeysPostgresTest`
(groupe `postgres`), `ApiSchemaSyncTest`, `EncryptedFileStoreTest`, `ElytronKeyProviderTest`.

## Tables

Dix tables, chacune avec `tenant_id` (clé étrangère vers `tenant`), sécurité au niveau des lignes `ENABLE` +
`FORCE` et la politique `<table>_tenant` sur `medimage_current_tenant()` (lecture et écriture).

| Table | Contenu | Écriture |
|---|---|---|
| `etablissement` | identifiant d'émetteur (32 bits, unique sur la plateforme), libellé | outil des clés (`iam_admin`) |
| `image` | condensat, modalité, dimensions, profil de pixels, RONI proposée, kid de stockage | api ; état seul modifiable |
| `decision_roni` | décision sur la RONI (valider, refuser + motif) | api, ajout seul |
| `destinataire` | compte d'un tenant autorisé pour un flux | api ; libellés et `actif` modifiables |
| `emission` | registre des émissions (SEC06) | api ; un seul passage `en_cours` → état final |
| `copie_recue` | copie reçue, côté destinataire | fonction `livrer_copie` seulement, ajout seul |
| `cle_publique` | clés publiques Ed25519 brutes (`signature_w`, `ancrage_journal`) | outil des clés, api (admin) |
| `traitement` | vérifications et analyses asynchrones | api ; résultat écrit une fois |
| `alerte` | alertes A1 à A7 | service d'audit, ajout seul |
| `parametre` | paramètres bornés du tenant | api (admin) ; lus par le service d'audit |

Aucun rôle d'application n'a `DELETE` ni `TRUNCATE` ; des déclencheurs refusent aussi la suppression et la
modification des tables en ajout seul. `issued_at` d'une émission est posé par la base, à la seconde (la charge W le
porte en secondes).

## Rôles et sources de données

| Compte de connexion | Groupes | Source WildFly | Unité |
|---|---|---|---|
| `medimage_api` | `revocation_reader`, `api_app`, `app_role` | `MedImageDS` | `revocation`, `api` |
| `medimage_audit` | `audit_maint_role`, `app_role` | `MedImageAuditDS` | `audit` |
| `medimage_admin` | `iam_admin`, `app_role`, `migration_reader` | (outils) | `api` (outil des clés) |

`api_owner` (NOLOGIN) possède les tables et la fonction de livraison. Mots de passe : magasin d'identifiants Elytron
`medimage-db` (prod), fichiers de `$MIT_BASE/iam` (dev).

## Livraison d'une copie

Seule écriture hors du tenant de session. `livrer_copie(emission, kid_stockage)` (SECURITY DEFINER, propriétaire
`api_owner`) s'exécute dans la transaction de l'émetteur : elle lit l'émission `en_cours` et le destinataire actif du
même flux, vérifie le tenant destinataire (actif) et le compte (existant, non verrouillé, rôle du flux :
`specialiste` pour `clinique`, `chercheur` pour `recherche`), écrit `copie_recue` sous le tenant destinataire, puis
rend le tenant de session à l'émetteur. L'application ne choisit jamais le tenant destinataire : il vient de la ligne
`destinataire`. Tout refus lève `42501` et annule toute la transaction (émission comprise).

## Listes fermées

Les `CHECK … IN (…)` de V6, les énumérations Java (`Flux`, `EtatEmission`, …) et les énumérations du contrat
`frontend/openapi/medimage.yaml` sont égaux (`ApiSchemaSyncTest`). Écarts voulus, internes, absents du contrat :
l'état `echec` d'une émission (livraison interrompue) et les règles `A1B` (montrée `A1`), `ANCHOR_FAILURE` et
`VERIFICATION_STALE` (montrées `A7`).

## Originaux chiffrés

`EncryptedFileStore` : `<medimage.storage.dir>/<tenant>/<id de l'image>`, chiffré par `CryptoService.encryptFile`
sous la clé du tenant et le kid de stockage de l'image. Racine et dossiers en 700 (refus sinon), fichiers en 600,
écriture atomique (fichier temporaire forcé sur disque puis renommé), jamais remplacés. À la lecture, déchiffrement
puis contrôle du SHA-256 enregistré : tout écart signale `ORIGINAL_HASH_MISMATCH` et l'alerte A6, puis refuse.

## Clés des tenants

`ElytronKeyProvider` lit les KEK dans le magasin Elytron `medimage.keys.store` (type `PropertiesCredentialStore`,
600) : une KEK par tenant et par kid, alias `kek-<tenant>-<kid>`, kid actif = le plus grand. Les autres clés en sont
dérivées. `InMemoryKeyProvider` reste réservé aux tests. Création et rotation : `scripts/prod/tenant-keys.sh` (outil
`TenantKeys`), jamais par HTTP. Libellé public d'une clé : `<issuer>.<kid>.<usage>`.

## Genèse de la chaîne d'audit

`audit_chain_genesis(tenant)` (SECURITY DEFINER) rend 32 octets nuls pour la chaîne historique du tenant par défaut
(`legacy_chain`), `audit_genesis(tenant)` sinon ; tenant inconnu : erreur `22023`. Une chaîne d'un autre tenant qui
partirait de zéros est refusée par le déclencheur d'insertion du journal (constat 55).
