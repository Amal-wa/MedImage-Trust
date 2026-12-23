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
`capability`, commande `capability` de `scripts/prod/api-admin.sh`). `/admin/comptes` sera servi par iam (phase 4a).

## Tests

`AccessMatrixTest` lit le contrat de la PWA (`frontend/openapi/medimage.yaml`) et parcourt **chaque rôle × chaque
endpoint** : 31 opérations, 6 rôles, sans jeton, rôle inconnu, authentification ancienne, audit en panne. Les
endpoints pas encore écrits sont représentés par des classes factices de test (`MatrixStubs`), remplacées phase par
phase. Phase 2 : les six opérations des images. Phase 3a : destinataires, émissions et réception (`EmissionResource`,
`ReceptionResource`). Phase 3b : protocoles, export de recherche, vérification, extraction, analyse (`CopyCheckResource`).
