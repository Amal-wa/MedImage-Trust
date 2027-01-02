# Schéma des données métier d'api

Migrations `V7__api_core.sql`, `V8__api_emission_exchange.sql`, `V9__api_policy_deposit.sql`,
`V10__api_unmarked_copies_analysis.sql`, `V14__api_admin_keys_audit.sql`, `V15__api_platform_key_orphans_exports.sql`,
`V16__security_alerts.sql`, `V17__usage_limits.sql`, `V18__alerte_qualification.sql`, `V19__emission_degradee_permise.sql` et
`V21__copie_non_marquee_par_cause.sql`. Tests SQL : `db/test/003` à `013`.
Journal d'audit : [`audit-schema.md`](audit-schema.md).

## Règles communes

- `tenant_id` partout, sécurité au niveau des lignes `ENABLE` + `FORCE`, clés étrangères `(tenant_id, id)` : une ligne
  ne peut pas désigner l'objet d'un autre établissement.
- Propriétaire `api_owner` (NOLOGIN). `api_app` (WildFly) : ni DDL, ni `DELETE`, droits par colonne ; dates écrites par
  la base. `api_admin` (outil en ligne de commande) : données de référence et numéros de clés, jamais les images.
- Aucune donnée de santé, aucune métadonnée DICOM identifiante : identifiants, empreintes, dimensions, modalité.
- La référence de dossier (`image.case_ref`) est un UUID opaque tiré à l'import.

## Tables

| Table | Contenu | Écrite par |
|---|---|---|
| `tenant_issuer` | numéro d'émetteur de W, libellé | outil |
| `tenant_policy` | émission dégradée autorisée, copie non marquée avec motif autorisée (`burned_in_emission_allowed`), copies non marquées refusées à la réception, deuxième personne exigée pour valider la RONI ; pas de ligne : non partout. Quotas d'import, bornés ; vides : valeurs par défaut | outil, `tenant_policy_set`, `tenant_quota_set` |
| `kek_key` | kid (unique sur la plateforme), tenant, actif ou retiré ; jamais un octet de clé | outil, `kek_activate` |
| `signing_key` | registre des clés publiques (W, ancrages), validité, révocation | outil, `kek_activate`, `signing_key_revoke` |
| `platform_kek` | KEK de la plateforme : kid, clé publique d'ancrage, active ou retirée, date du dernier export ; jamais un octet de clé | outil |
| `kek_reservation` | numéro de clé réservé avant la création de la clé ; limite de 5 par 24 heures | `kek_reserve` |
| `image` | image importée : empreinte, dimensions, état, fichier chiffré et son kid, masque RONI proposé | api |
| `roni_decision` | une décision par image, liée à l'empreinte du masque ; absence de texte incrusté attestée | api |
| `recipient`, `protocol`, `capability` | annuaire, protocoles, habilitations | outil |
| `processing_job` | traitements, avec échéance ; lus par leur demandeur | api |
| `tenant_exchange` | relations d'échange autorisées ; pas de ligne : aucun dépôt | outil |
| `emission` | copies émises : destinataire, empreintes, paramètres de marquage, dégradé oui ou non, motif ou attestation d'une copie non marquée ; ajout seul | api |
| `reception` | copies reçues | `deposit_reception` seulement |
| `verification_result` | verdict, motif, empreinte du fichier contrôlé ; ajout seul | api |
| `security_counter` | connexions refusées récentes, par compte et par origine ; clés HMAC, ni adresse ni identifiant | fonctions de V16 |
| `security_alert` | compteur de chaque alerte sur les comptes, les limites, et de A2 à A4 ; une ligne par entrée du journal | fonctions de V16 |
| `audit_refusal_budget` | refus déjà écrits au journal dans la fenêtre, refus à résumer | fonctions de V16 |
| `usage_counter` | requêtes d'un compte par famille, dans la minute | `usage_take` |
| `import_usage` | fichiers et octets importés dans la journée, par compte et par établissement | `import_take` |
| `server_error_minute` | réponses 5xx par application et par minute ; table de la plateforme, sans tenant | `server_error_add` |
| `analysis_result`, `analysis_accusation` | résultat, seuil ; destinataires au-dessus du seuil seulement ; ajout seul | api |

Une image ne devient `marquable` qu'après une décision « valider » du **même** masque : contrôle fait par la base.

## Kid et registre

Le kid est sur 16 bits et unique sur la plateforme : la séquence `kek_kid_seq` ne redonne jamais un numéro. W ne porte
que le kid : la fonction `signing_key_lookup(kid)` rend la clé publique, quel que soit l'établissement, et rien d'autre.
Aucun droit de lecture directe sur les clés d'un autre établissement.

## Paramètres et clés demandés par la PWA (V14)

`api_app` n'a **aucun droit d'écriture** sur `tenant_policy`, `kek_key` ni `signing_key`. Quatre fonctions `SECURITY DEFINER`, propriétaire
`api_owner`, `search_path` fixé, toutes limitées au tenant de la session. Chacune écrit son événement d'audit dans la même transaction.

| Fonction | Effet |
|---|---|
| `tenant_policy_set(réglage, valeur, …)` | un réglage d'une liste fermée ; alerte A5 ; valeur inchangée : rien |
| `kek_reserve(kid remplacé, …)` | réserve un numéro, sous verrou, si le kid actif est bien celui attendu |
| `kek_activate(kid, clés publiques, …)` | active un kid réservé depuis moins de 10 minutes et retire l'ancien |
| `signing_key_revoke(kid, motif, …)` | révocation datée par la base, définitive |

Création d'une clé, en trois temps : réserver, écrire la KEK dans le magasin, activer. Un arrêt au milieu laisse au pire une KEK inutilisée
dans le magasin : jamais un kid actif sans KEK.

## Clé de la plateforme, exports, orphelins (V15)

| Fonction | Effet | Réservée à |
|---|---|---|
| `kek_exported(kid…)` | date l'export de ces kid, établissements et plateforme ; un kid inconnu ou répété : tout est refusé | `api_admin` |
| `orphan_files(fichiers…)` | parmi ces fichiers, ceux qu'aucune image, émission ni réception ne désigne, tous établissements confondus | `api_app` |

`orphan_files` appartient à `platform_owner`, qui ne lit que la colonne `file_id` de ces trois tables. La base refuse un kid commun à la
plateforme et à un établissement, une deuxième clé active, le retour d'une clé retirée et toute suppression.

`audit_chain_tenants()` rend la liste des chaînes pour les contrôles quotidiens : des identifiants, rien d'autre.

## Alertes et limites (V16, V17)

Aucun compte de l'application n'écrit ces cinq tables. Des fonctions `SECURITY DEFINER`, propriétaire `api_owner`, `search_path` fixé, sont
la seule voie. Aucun seuil n'est en base : ils viennent d'`AlertPolicy` et d'`UsagePolicy` (core), en paramètres.

| Fonction | Effet | Réservée à |
|---|---|---|
| `login_refused(…)` | compte un refus de connexion, lève les alertes dues, dit si le refus s'écrit un par un | `iam_app` |
| `login_succeeded(…)` | alerte si la réussite suit une série de refus ; la série repart de zéro | `iam_app` |
| `security_alert(…)` | alerte dans la chaîne du tenant de la session, ou compteur de l'alerte ouverte | `api_app`, `iam_app`, `iam_admin` |
| `audit_refusal_allowed(…)` | place au journal pour un refus | `api_app`, `iam_app` |
| `security_watch_sweep(…)` | résume les refus non écrits, retire les compteurs inactifs depuis une heure | `iam_app` |
| `usage_take(…)` | compte une requête ; rend l'attente si elle est refusée | `api_app`, `iam_app` |
| `import_take(…)` | réserve un import dans les quatre quotas, ou aucun | `api_app` |
| `tenant_quota_set(…)` | change un quota, avec son événement et l'alerte A5 | `api_app` |

V21 ajoute la cause `marquage_impossible` et `unmarked_copy_rule()`, la [règle par cause](emission.md#règle-par-cause) d'une copie non
marquée. `emission_check_insert()` l'applique, et `deposit_reception()` écrit l'attestation au journal.

V20 ajoute trois règles d'exploitation à `security_alert` et l'alerte A5 à `kek_activate()` et `signing_key_revoke()`, dans la même
transaction que le changement. Elle ajoute aussi trois fonctions, pour que ces alertes ne comptent rien dans l'application :

| Fonction | Effet | Réservée à |
|---|---|---|
| `server_error_add(…)` | compte une réponse 5xx dans sa minute, retire les minutes trop anciennes | `api_app`, `iam_app` |
| `server_error_count(…)` | réponses 5xx d'une application dans la fenêtre | `api_app`, `iam_app` |
| `processing_jobs_waiting(…)` | nombre de traitements en cours depuis trop longtemps, tous établissements confondus | `api_app` |

`processing_jobs_waiting` appartient à `platform_owner`, qui ne lit de `processing_job` que l'état et deux dates.

A2, A3 et A4 n'ont pas de table : api compte les entrées récentes d'un compte dans `audit_log` (index `audit_log_by_actor`), puis appelle
`security_alert`.

`api_owner` ne lit du journal que le numéro des entrées. Ordre des verrous : lignes de compteur, puis chaîne de l'établissement, puis
chaîne de la plateforme.

## Dépôt chez un autre établissement

`deposit_reception(émission, corrélation, fichier, kid)` est la seule écriture d'api hors de son tenant. `SECURITY DEFINER`,
propriétaire `api_owner`, `search_path` fixé. Elle :

1. lit l'émission dans le tenant de la session seulement ;
2. exige deux tenants actifs, un destinataire actif et une relation d'échange active pour ce flux ;
3. exige un fichier différent de celui de l'émetteur, chiffré avec la KEK **active du destinataire** ;
4. insère **une** ligne de réception ;
5. écrit un événement dans la chaîne d'audit de chaque établissement et, pour une copie non marquée, une alerte dans celle
   de l'émetteur ;
6. ne rend rien : ni ligne, ni compteur. Tout refus a le même message.

`deposit_targets(flux)` rend les destinataires joignables et le numéro de leur KEK active, rien d'autre.

Copie non marquée refusée par le destinataire : `deposit_reception` lève l'erreur `MT001`, rien n'est écrit, puis
`deposit_refused(traitement, corrélation)` inscrit `COPY_REFUSED` dans les deux chaînes.

Fermeture d'une relation d'échange : un déclencheur inscrit `EXCHANGE_CLOSED` dans les deux chaînes, quel que soit l'outil
qui ferme la relation.

`emission_registry_lookup(empreinte du SOP)` sert à vérifier une copie d'un autre établissement : identifiant d'émission,
clé, empreinte de W, paramètres de lecture, date d'inscription. Ni destinataire, ni image, ni compte.

Une image a 64 destinataires au plus pour ses copies marquées : contrôle fait par la base, sous verrou.

Chez le destinataire, l'événement porte l'acteur `system` : ni le compte ni la corrélation de l'émetteur ne passent.
Les deux chaînes sont verrouillées dans un ordre fixe : deux dépôts croisés ne se bloquent pas. L'appelant n'écrit
aucun événement d'audit avant elle dans la même transaction.

## Tests

- SQL (`003` à `009`) : droits par colonne, RLS sur chaque table, dépôt refusé sans relation ou vers un tenant suspendu, aucune
  donnée de l'autre tenant lisible par la fonction.
- Java, groupe `postgres` (`ApiPostgresTest`) : entités conformes au schéma, isolation, tenant forgé refusé, huit
  écrivains sur une chaîne, dépôts croisés simultanés. `DatabaseRolesTest` : aucune table sans `ENABLE` + `FORCE`.
