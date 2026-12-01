# Schéma PostgreSQL du journal d'audit (prompt 14)

Fichier : [`../db/001_audit_log.sql`](../db/001_audit_log.sql) — tests : [`../db/test/`](../db/test/)
(`db/test/run.sh`, base jetable). Exigences : SEC07, SEC09, SEC-R04. Complète [`audit.md`](audit.md).

## Idée

Le journal est une **table en ajout seul**. La protection est faite en couches, pour qu'aucune ne soit seule :

| Couche | Ce qu'elle empêche | Contre qui |
|---|---|---|
| Droits : `app_role` = `INSERT`, `SELECT` seulement | modifier ou effacer une ligne | l'application compromise (injection SQL) |
| Triggers `UPDATE` et `TRUNCATE` : refus pour tout le monde | modifier ou vider la table | même le propriétaire de la table et le superutilisateur, par erreur ou par accident |
| Trigger `DELETE` : refus sauf depuis `audit_purge_through()` | effacer une ligne | idem ; la purge ne supprime qu'un **préfixe** et **jamais la tête** |
| Trigger `INSERT` : `seq = tête + 1`, `prev_hash = hash de la tête`, `entry_hash` **recalculé** par la base | insérer une ligne hors chaîne ou avec un faux hash | l'application compromise |
| Ancrage quotidien signé Ed25519 (`AnchorService`, hors base) | réécrire toute la chaîne | quelqu'un qui contrôle la base **mais pas** K_log ni les volumes d'ancrage |

Le hash est calculé dans la base avec la même formule que `AuditChain.java`
(`SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ prev_hash ‖ JCS({actor,corr,digest,resource,result,seq,ts,type}))`).
Vérifié : le hash d'une même entrée est identique en Java et en PostgreSQL.

## Rôles

| Rôle | Droits | Utilisé par |
|---|---|---|
| `app_role` | `SELECT`, `INSERT` sur `audit_log` | WAR `api` (`AuditStore`) |
| `audit_maint_role` | `SELECT` + `EXECUTE audit_purge_through` (aucun `DELETE`) | service d'audit mensuel (`AuditPurgeStore`) |
| propriétaire (`audit_owner`) | crée le schéma, ne sert pas à l'exécution | installation uniquement |

Les rôles sont créés `NOLOGIN` sans mot de passe : les comptes de connexion sont créés à l'installation
(`CREATE USER ... IN ROLE app_role`), jamais dans le dépôt.

## Pour l'implémentation Java (prompt 14)

* `PostgresAuditStore.append` : un seul `INSERT`. SQLState **23505** → `AuditConflictException` (écriture concurrente
  ou tête déjà avancée : relire la tête et réessayer). SQLState 23514 (hash ou valeur refusée) → `AuditException`
  (c'est un bogue ou une attaque, pas un conflit).
* `head()` = `ORDER BY seq DESC LIMIT 1`, `first()` = `ORDER BY seq ASC LIMIT 1`, `range()` = `WHERE seq BETWEEN ? AND ?`.
* `PostgresAuditStore.purgeThrough(seq)` : `SELECT audit_purge_through(?)`, avec la connexion du compte `audit_maint_role`.
* Deux sources de données (`app_role` et `audit_maint_role`) dans WildFly ; mots de passe dans le coffre Elytron.

## Tests

* SQL (`db/test/001_audit_log_test.sql`) : 27 contrôles. Chemin nominal ; trou de séquence, rejeu, mauvais `prev_hash`,
  faux `entry_hash`, champ modifié ; listes blanches (type libre, condensat invalide, CRLF, 65 caractères, espace) ;
  `UPDATE`, `DELETE`, `TRUNCATE` par chaque rôle, superutilisateur compris ; purge de la tête refusée ; chaîne qui
  continue après une purge. Retirer un trigger fait échouer les tests (testé).
* Concurrence : 8 écrivains × 25 ajouts → 200 lignes, 200 `seq` distincts, aucun maillon cassé.
* Java (`AuditSchemaSyncTest`) : les `CHECK` SQL sont identiques à `EventType` et `Result` ; `app_role` ne reçoit jamais
  `UPDATE`/`DELETE`/`TRUNCATE`. Tourne dans `mvn verify`.

## Limites assumées

* Un superutilisateur peut supprimer les triggers (`DROP TRIGGER`) : seul l'ancrage signé hors base le détecte.
* Suppression des dernières lignes après le dernier ancrage : fenêtre d'un jour (voir `audit.md`).
* PostgreSQL ≥ 14 (fonction `sha256()` native).
