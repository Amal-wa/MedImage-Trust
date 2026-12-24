# Matrice des droits d'api

Source unique : `api/rest/AccessMatrix.java` (dossier v2.6, annexe G). Un endpoint sans règle empêche api de démarrer ;
une règle sans endpoint fait échouer `AccessMatrixTest`.

## Ordre des contrôles

1. Sans jeton valide : **401**, sans événement d'audit (un client anonyme ne remplit pas la chaîne).
2. Rôle interdit, ou opération absente de la matrice : **404**, événement `ACCESS_DENIED` (`role_denied` ou
   `not_in_matrix`) avec le nom de l'opération seulement.
3. Opération sensible et authentification de plus de 5 minutes : **401** avec demande de ré-authentification.
4. Ressource absente, d'un autre établissement ou d'un autre propriétaire : **404**, même corps que le cas 2.

Un 403 levé ailleurs dans le code (`WebApplicationExceptionMapper`) est aussi inscrit dans l'audit (`forbidden`).
Audit impossible : la réponse devient 503, l'opération n'a pas lieu.

## Droits

R : ré-authentification de moins de 5 minutes. Rôle `service` : 404 partout, sauf `whoami`.

| Opérations | Rôles |
|---|---|
| `GET /health` | publique |
| `GET /whoami` | tous |
| Images : liste, import, lecture, aperçu, masque et décision RONI | clinicien, specialiste |
| Destinataires, protocoles, lecture d'une émission | clinicien |
| Émission clinique, export de recherche, extraction du lien patient (R) | clinicien |
| Réception : liste, lecture, aperçu, téléchargement | specialiste, chercheur |
| Vérification | specialiste, responsable_securite |
| Analyse de fuite (R), lecture de l'analyse | responsable_securite |
| Alertes, journal, vérification de la chaîne | responsable_securite |
| Paramètres ; modification (R) | administrateur |
| Clés ; enregistrement, renouvellement, révocation (R) | responsable_securite |

En plus du rôle, l'export de recherche et l'extraction du lien exigent une habilitation nominative (table
`capability`, commande `capability` de `scripts/prod/api-admin.sh`). `/admin/comptes` est servi par iam (`middleware/iam/docs/iam.md`).

Le jeton est aussi comparé à l'état du compte à chaque requête : compte désactivé ou rôles changés, **401** tout de suite (version des
rôles, V13).

## Paramètres, clés, journal

| Opération | Règles |
|---|---|
| `PUT /admin/parametres/{cle}` | liste fermée : `emission_degradee`, `deuxieme_personne`, `texte_incruste`, `refus_copies_non_marquees` ; valeur `oui` ou `non` ; alerte A5 écrite dans la même transaction |
| `POST /cles`, `POST /cles/{kid}/renouvellement` | **aucun corps** : la clé est tirée sur le serveur, jamais reçue. 409 si le kid actif n'est pas celui attendu, 429 après 5 nouvelles clés en 24 h |
| `POST /cles/{kid}/revocation` | motif d'une liste fermée ; date écrite par la base, jamais par le client ; définitive |
| `GET /journal`, `GET /alertes` | curseur : numéro d'entrée, analysé avant toute lecture ; absent, première page ; mal formé, 400 |
| `POST /journal/verification` | une seule à la fois, sinon 503 et `Retry-After` |

## Tests

`AccessMatrixTest` lit le contrat de la PWA (`frontend/openapi/medimage.yaml`) et parcourt **chaque rôle × chaque
endpoint** : 31 opérations, 6 rôles, sans jeton, rôle inconnu, authentification ancienne, audit en panne. Il utilise les
vraies ressources depuis la phase 4b ; les classes factices (`MatrixStubs`) n'existent plus. Phase 2 : les six opérations des images. Phase 3a : destinataires, émissions et réception (`EmissionResource`,
`ReceptionResource`). Phase 3b : protocoles, export de recherche, vérification, extraction, analyse (`CopyCheckResource`).
Phase 4b : `JournalResource`, `AlertResource`, `ParameterResource`, `KeyResource` ; tests `OversightResourceTest` et
`OversightPostgresTest`.
