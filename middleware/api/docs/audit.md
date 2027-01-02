# Journal d'audit

Package `tn.medimagetrust.audit` du module [api](../README.md), branché dans `api.journal`.

Journal chaîné, ancrage signé et alertes A1 à A7. Dépend seulement de `crypto`
(SHA-256, JCS, Ed25519) et du format commun de core. Exigences : SEC07, SEC09, SEC-R04, SEC02 (A1B), MT10/11/15/16/28.

## Règle de journalisation

`actor`, `resource`, `correlationId` sont des **identifiants opaques** :
`[A-Za-z0-9._:-]{1,64}` pour l'acteur et la ressource (pas de `@` : jamais une adresse), `[A-Za-z0-9-]{1,64}` pour la
corrélation. Ce sont les listes de core (`common.audit.AuditEvent`, la ressource y est limitée à 40 caractères pour le
préfixe `TYPE:`) et du `CHECK` SQL ; `AuditIdentifiersSyncTest` prouve l'égalité. Passer l'identifiant du compte, jamais le nom saisi, un nom de fichier ou un attribut DICOM
(l'événement est rejeté à la construction).

## Format

```
canonique   = JCS({actor, corr, digest, resource, result, seq, ts(ms), type})
entry_hash  = SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ prev_hash ‖ canonique)      prev_hash(1) = genèse du tenant
ancrage     = "MIT-LOG-v1" ‖ 0x00 ‖ 0x01 ‖ kid(2) ‖ jour(4) ‖ lastSeq(8) ‖ headHash(32) ‖ Ed25519(64)   (122 octets)
```

## Dans api

| Élément | Classe | Rôle |
|---|---|---|
| Stockage de la chaîne | `api.data.AuditRepository`, schéma [`audit-schema.md`](audit-schema.md) | ajout sous verrou, lecture par pages, `INSERT` et `SELECT` seulement |
| Clé d'ancrage | `api.journal.ChainKeys` | établissement avec une KEK active : K_log, dérivée d'elle ; sinon clé propre à cette chaîne, dérivée de la KEK de la plateforme (« MIT-KCHAIN-v1 », puis « MIT-CHAIN-v1 ») |
| Deux volumes | `api.journal.AnchorVolumes` | `<données>/anchors/<tenant>` ; copie : `medimage.anchors.copy.path`, sinon `<données>/anchors-copy/<tenant>` ; 700 et 600 |
| Vérification, ancrage | `api.journal.JournalService` | à la demande (`POST /journal/verification`, une à la fois, sinon 503) et chaque jour |
| Tâches quotidiennes | `api.journal.DailyChecks` | passage toutes les heures ; chaque contrôle une fois par jour (UTC), d'après le journal lui-même |
| Alertes sur les comptes et les limites | base : V16, V17, V20 | compteurs partagés par toutes les instances |
| Alertes d'exploitation | `api.journal.OperationsWatch`, `iam.ServerErrorWatch` | passage chaque minute ; chaîne de la plateforme |
| Outil | `ApiAdmin`, `journal-verify` | toutes les chaînes, code 3 en cas d'anomalie |

Ordre de chaque jour : vérifier, puis ancrer. **Une chaîne en anomalie n'est jamais ancrée** : l'ancrage ne doit pas valider une chaîne
modifiée. Puis chaque original est relu, un par un, et comparé à son empreinte (`INTEGRITY_FAILURE`, alerte A6). Enfin, l'export hors
ligne de la clé active et les fichiers orphelins ([`stockage.md`](stockage.md)). Un contrôle en échec n'empêche pas les suivants.

| Alerte | Cause |
|---|---|
| A7 | chaîne rompue, ancrage faux, absent d'un volume ou des deux (`ANCHOR_MISSING`) |
| `ANCHOR_FAILURE` | ancrage du jour impossible |
| `VERIFICATION_STALE` | plus de 26 heures sans vérification réussie ou non |
| A6 | original altéré ou illisible |
| `KEY_NOT_EXPORTED` | clé active sans export hors ligne ; chaîne de l'établissement, ou de la plateforme pour sa clé |
| `ORPHAN_FILES` | fichiers chiffrés sans ligne en base ; chaîne de la plateforme |
| `RESTORE_TEST_STALE` | plus de 30 jours sans essai de restauration déclaré par `api-admin.sh restore-tested` ; chaîne de la plateforme |

Chacune de ces alertes de contrôle est levée une fois par jour au plus et par règle. L'inscription `CHAIN_ANCHORED` au journal rend visible un ancrage effacé des
deux volumes.

**Auteur de chaque tâche** (SEC01) : `svc-originaux` pour la relecture des originaux, `svc-orphelins` pour les fichiers orphelins,
`system` pour la vérification, l'ancrage et les alertes, `cli:<utilisateur>` pour un outil lancé par une personne. Les entrées
d'avant restent sous `system`. Test : `AttributionPostgresTest`.

## Alertes d'exploitation (SEC-R04)

Dans la chaîne de la plateforme, une par cas et par heure, avec son compteur. Seuils : `AlertPolicy` de core.

| Alerte | Cause | Gravité |
|---|---|---|
| `SERVER_ERRORS` | 5 réponses 5xx en 5 minutes, 503 « occupé » compris ; api et iam séparément | haute |
| `QUEUE_SATURATED` | 20 traitements en cours créés depuis plus de 2 minutes, tous établissements confondus | haute |
| `REJECTIONS_SURGE` | fichiers rejetés en 15 minutes : plus de 3 fois la médiane des quarts d'heure des dernières 24 heures, et 10 au moins | moyenne |

**Aucun compteur n'est dans l'application** : un redémarrage n'efface rien, deux instances comptent ensemble et lèvent une seule alerte.

| Alerte | Compté dans |
|---|---|
| `SERVER_ERRORS` | `server_error_minute` (V20) : un nombre par application et par minute, gardé une heure |
| `QUEUE_SATURATED` | `processing_job` ; un traitement hors délai, laissé par un arrêt du serveur, n'est plus en cours |
| `REJECTIONS_SURGE` | le journal |

- Le dossier demande une part de 2 % d'erreurs. Elle obligerait à compter chaque requête en base : seules les erreurs sont comptées
  ([écart](../../../docs/ecarts-specification.md#serveur-et-livraison)).
- La minute entamée au début de la fenêtre est comprise : le décompte porte sur 5 à 6 minutes, jamais sur moins de 5.
- **L'appelant n'attend pas ce décompte.** Une tâche du serveur l'écrit après la réponse, une erreur à la fois. 32 erreurs au plus attendent
  leur écriture.
- Au-delà, ou si la base est injoignable : chaque réponse 5xx non comptée laisse une ligne dans le journal du serveur. Un arrêt du serveur
  peut perdre les dernières erreurs en attente.

Tests : `OperationsWatchPostgresTest` (redémarrage et deux instances compris), `SignInAlertsPostgresTest.serverErrorsOfIam`,
`ServerErrorsTest`.

## Alertes sur les comptes et les limites

Levées et comptées par la base (V16, V17, V20). Seuils : `AlertPolicy` et `UsagePolicy` de core, et nulle part ailleurs.

| Alerte | Cause | Gravité |
|---|---|---|
| `SUCCESS_AFTER_FAILURES` | connexion réussie juste après une série de refus : **à traiter en premier** | haute |
| `ORIGIN_FAILURES` | refus sur plusieurs comptes depuis une même origine | haute |
| A1B, A1 | refus répétés sur un compte : 20 en une heure, 5 en 5 minutes | haute, moyenne |
| A5 | rôle changé, second facteur retiré, administrateur créé ou réactivé, réglage ou quota changé ; clé créée, activée, révoquée, exportée ou restaurée (SEC-K05) ; images, clés ou journal demandés par un administrateur (SEC10) | moyenne |
| `EMISSION_LIMITED`, `LIMIT_EXCEEDED` | limite d'usage ([limites](limites.md)) | haute, moyenne |
| A2 | 3 fichiers refusés en une heure, par compte | moyenne |
| A3 | 3 extractions du lien patient refusées en une heure, par compte | haute |
| A4 | 4 copies non marquées ou refus de RONI en 24 heures, par compte | moyenne |

Détail des cas : [iam](../../iam/docs/iam.md#alertes-sur-les-comptes). Conduite à tenir :
[mise en production](../../../docs/mise-en-production.md#quand-une-alerte-arrive).

- **Une alerte par cas et par heure** (24 heures pour A4). La première est une entrée du journal, en ajout seul. Les répétitions font avancer son compteur
  dans `security_alert` ; l'écran Alertes le montre, avec la dernière date.
- **Dix cas par règle, par établissement et par heure.** Au-delà, une seule alerte « autres » les compte tous.
  `SUCCESS_AFTER_FAILURES`, `EMISSION_LIMITED` et A2 à A5 ne sont jamais regroupées ainsi.
- **A2, A3 et A4 se comptent dans le journal lui-même** (`AuditRepository.activityAlert`), sous le verrou de la chaîne. L'application ne garde
  aucun compteur : un redémarrage n'efface rien, deux instances comptent ensemble. Décompte impossible : l'opération est refusée. Seule
  exception, une copie non marquée déjà déposée : son alerte `DEGRADED_EMISSION` est écrite avec elle, et l'événement suivant la recompte
  pour A4. Tests : `ActivityAlertsPostgresTest`, `EmissionPostgresTest.degradedAlertSurvivesRestart`.

### Refus répétés

Un client peut provoquer des refus à volonté. Leur nombre au journal est donc borné, par quart d'heure :

| Plafond | Entrées |
|---|---|
| par compte ou par origine | 30 |
| par chaîne, tous auteurs confondus | 300 |

Au-delà, un refus reste un refus ; il est compté, puis résumé avec les autres dans une seule entrée `REFUSALS_SUMMARY`
(`refusals:<nombre>`), toutes les 5 minutes au plus. Les compteurs d'alerte, eux, voient tous les essais.

**Chaîne historique** (tenant par défaut) : les entrées d'avant V2 partent d'une genèse à zéro.
La base rend cette genèse pour ce seul tenant (`audit_chain_genesis()`) ; les entrées ne sont ni réécrites ni recalculées, et la chaîne
entière se vérifie et s'ancre comme les autres. Test : `OversightPostgresTest.legacyChain`.

**Chaînes sans clé d'établissement** (plateforme, laboratoire ou établissement non déclaré) : ancrées comme les autres, avec la KEK de la
plateforme (`api-admin.sh platform-key-new`). Une paire par chaîne : l'ancrage d'une chaîne ne vaut pour aucune autre. Le kid écrit dans
l'ancrage dit quelle clé l'a signé : un ancien ancrage reste valide quand l'établissement reçoit sa propre clé. Une clé absente du magasin
n'est jamais remplacée par l'autre. Sans KEK de plateforme : alerte `ANCHOR_FAILURE` chaque jour. Tests : `OversightPostgresTest`
(`platformAnchors`, `rewrittenPlatformChain`, `anchorOfAnotherChain`, `missingPlatformKey`).

Aucun compte n'appartient à la plateforme : ses alertes ne sont pas dans la PWA. `journal-verify` montre celles des 7 derniers jours.

## Limites assumées

* La preuve du journal repose sur l'ancrage quotidien. À régler en production : un second volume hors du serveur
  (`medimage.anchors.copy.path`), la KEK de la plateforme, et la recopie du journal du serveur
  ([mise en production](../../../docs/mise-en-production.md)).
* **Rétention** : `RetentionService` et `audit_purge_through()` existent et sont testés, mais aucune tâche ne les lance.
