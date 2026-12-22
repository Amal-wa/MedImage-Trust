# Schéma PostgreSQL du journal d'audit (prompt 14)

Fichier : [`../db/migration/V1__audit_log.sql`](../db/migration/V1__audit_log.sql) — tests : [`../db/test/`](../db/test/)
(`db/test/run.sh`, base jetable). Exigences : SEC07, SEC09, SEC-R04. Complète [`audit.md`](audit.md).

## Idée

Le journal est une **table en ajout seul**. La protection est faite en couches, pour qu'aucune ne soit seule :

| Couche | Ce qu'elle empêche | Contre qui |
|---|---|---|
| Droits : `app_role` = `INSERT`, `SELECT` seulement | modifier ou effacer une ligne | l'application compromise (injection SQL) |
| Triggers `UPDATE` et `TRUNCATE` : refus pour tout rôle | modifier ou vider la table | toute session, superutilisateur compris, **par erreur** ; pas un superutilisateur malveillant (voir « Limites ») |
| Trigger `DELETE` : accepté seulement si le drapeau de transaction `medimage.audit_purge` est posé **et** si `current_user` est le propriétaire de `audit_purge_through()` (`audit_owner`, `NOLOGIN`), c'est-à-dire depuis cette fonction | effacer une ligne hors purge | toute session qui pose le drapeau par `SET LOCAL` (contournement corrigé, voir ci-dessous) ; la purge ne supprime qu'un **préfixe** et **jamais la tête** |
| Trigger `INSERT` : `seq = tête + 1`, `prev_hash = hash de la tête`, `entry_hash` **recalculé** par la base | insérer une ligne hors chaîne ou avec un faux hash | l'application compromise |
| Ancrage quotidien signé Ed25519 (`AnchorService`, hors base) | réécrire toute la chaîne | quelqu'un qui contrôle la base **mais pas** K_log ni les volumes d'ancrage |

Le hash est calculé dans la base avec la même formule que `AuditChain.java`
(`SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ prev_hash ‖ JCS({actor,corr,digest,resource,result,seq,ts,type}))`).
Égalité gardée par un vecteur commun : [`../db/test/audit_hash_vectors.tsv`](../db/test/audit_hash_vectors.tsv) (entrées
fixes → `entry_hash` attendu) est recalculé par `AuditHashVectorsTest` (Java, `mvn verify`) et inséré par
`001_audit_log_test.sql` (PostgreSQL, le trigger refuse tout hash différent). Un changement d'un seul côté fait échouer
l'un des deux tests.

**Garde-fou `DELETE` (revue de cohérence, constat 1).** L'ancienne version ne testait que le drapeau
`medimage.audit_purge` : un `SET LOCAL medimage.audit_purge = 'on'` suffisait au propriétaire de la table ou au
superutilisateur pour effacer la tête, ou tout le journal. Le trigger exige maintenant aussi
`current_user = propriétaire de audit_purge_through()`. Ce propriétaire est `audit_owner`, rôle `NOLOGIN` créé par le
script, qui reçoit la table et les quatre fonctions en fin d'installation : aucun compte ne se connecte en propriétaire,
et un `DELETE` direct est refusé même drapeau posé (testé : tête, journal entier, rôle ayant le droit `DELETE`).

## Multi-tenant : une chaîne par tenant

Fichier : [`../db/migration/V2__audit_log_multi_tenant.sql`](../db/migration/V2__audit_log_multi_tenant.sql), après `V1`,
appliquée par Flyway avec le compte propriétaire des migrations (`docs/mise-en-production.md`, « Base de données ») ; tests : `db/test/002_audit_log_multi_tenant_test.sql` et
[`../db/test/audit_hash_vectors_tenants.tsv`](../db/test/audit_hash_vectors_tenants.tsv) (deux tenants, même vecteur
pour Java et SQL).

- Registre `tenant` (plateforme = UUID nul, tenant par défaut pour les lignes existantes), propriétaire
  `platform_owner` (`NOLOGIN`), illisible par `app_role`.
- `audit_log.tenant_id` non nul, clé `(tenant_id, seq)` : `seq` et `prev_hash` sont propres au tenant ; le trigger
  `INSERT` vérifie la tête **de la chaîne du tenant**. Première entrée : `prev_hash = audit_genesis(tenant)` =
  `SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ 0x00×32 ‖ '{"tid":"<uuid>"}')`, comme `AuditChainFormat.genesis` : une entrée
  recopiée d'une chaîne à l'autre ne se raccroche pas. La chaîne antérieure à la migration reste celle du tenant par
  défaut, partie de la genèse à zéro (`tenant.legacy_chain`).
- Sécurité au niveau des lignes `ENABLE` + `FORCE` : `tenant_id = medimage_current_tenant()` (réglage
  `medimage.tenant_id` posé par transaction ; absent : aucune ligne). Aucun rôle d'application n'a `BYPASSRLS`.
- Purge : `audit_purge_through(tenant, seq)`, chaîne par chaîne, mêmes garanties (préfixe, jamais la tête).
- Toute table future d'api suit la même règle : [`../../README.md`](../../README.md), « Multi-tenant ».

## Rôles

| Rôle | Droits | Utilisé par |
|---|---|---|
| `app_role` | `SELECT`, `INSERT` sur `audit_log` | WAR `api` (`AuditStore`) |
| `audit_maint_role` | `SELECT` + `EXECUTE audit_purge_through` (aucun `DELETE`) | service d'audit mensuel (`AuditPurgeStore`) |
| `audit_owner` (`NOLOGIN`) | propriétaire de `audit_log` et des fonctions ; `current_user` dans `audit_purge_through()` (`SECURITY DEFINER`) | personne ne s'y connecte |

Les rôles sont créés `NOLOGIN` sans mot de passe. Les comptes de connexion et leurs groupes sont listés dans
`middleware/db/roles.conf` et créés sur le serveur par `scripts/prod/bootstrap-postgres.sh` ; leurs mots de passe ne
sont jamais dans le dépôt. Aucun compte de l'application n'est membre de `audit_owner` (un membre pourrait faire
`SET ROLE audit_owner` et purger hors fonction). `medimage_owner`, le compte de Flyway, n'en est membre que
**pendant la fenêtre de migration** du déploiement (`scripts/prod/db-window.sh`, installé en
`/usr/local/sbin/medimage-db-window`) : au repos, il est `NOLOGIN` et membre d'aucun rôle, et le schéma `public`
appartient à `platform_owner`, pas à lui. Pendant la fenêtre (quelques secondes, 15 min au plus), il garde ses droits
sur la chaîne d'audit : risque restant, journalisé (journal système, DDL), que l'ancrage de la chaîne (prompt 14)
détectera. Voir `docs/revue-coherence.md`, constat 62.

## Pour l'implémentation Java (prompt 14)

* `PostgresAuditStore.append` : un seul `INSERT`. SQLState **23505** → `AuditConflictException` (écriture concurrente
  ou tête déjà avancée : relire la tête et réessayer). SQLState 23514 (hash ou valeur refusée) → `AuditException`
  (c'est un bogue ou une attaque, pas un conflit).
* `head()` = `ORDER BY seq DESC LIMIT 1`, `first()` = `ORDER BY seq ASC LIMIT 1`, `range()` = `WHERE seq BETWEEN ? AND ?`.
* `PostgresAuditStore.purgeThrough(seq)` : `SELECT audit_purge_through(?)`, avec la connexion du compte `audit_maint_role`.
* Deux sources de données (`app_role` et `audit_maint_role`) dans WildFly ; mots de passe dans le coffre Elytron.

## Tests

* SQL (`db/test/001_audit_log_test.sql`, lancé par `db/test/run.sh`) : 36 contrôles (lignes `ok`). Vecteurs communs
  Java / PostgreSQL (5 entrées, dont `LOGOUT` et `COPY_DOWNLOADED`) ; chemin nominal ; trou de séquence, rejeu, mauvais `prev_hash`, faux `entry_hash`, champ modifié ;
  listes blanches (type libre, condensat invalide, CRLF, 65 caractères, espace, `@` dans l'acteur) ; `UPDATE`, `DELETE`, `TRUNCATE` par
  chaque rôle, superutilisateur compris ; drapeau de purge posé à la main puis `DELETE` (tête, journal entier, rôle
  ayant le droit `DELETE`, rôle de maintenance) refusé, journal intact ; propriété à `audit_owner` (`NOLOGIN`) ; purge de
  la tête refusée ; chaîne qui continue après une purge. Le cas « superutilisateur devenu `audit_owner` » est exécuté
  puis annulé, pour que la limite reste visible. Retirer un trigger fait échouer les tests (testé).
* CI : job `audit-schema` de `ci.yml` (service PostgreSQL 18, `db/test/run.sh`) ; pas encore un check requis.
* Java (`AuditSchemaSyncTest`) : les `CHECK` SQL sont identiques à `EventType` et `Result` ; `app_role` ne reçoit jamais
  `UPDATE`/`DELETE`/`TRUNCATE`. `AuditHashVectorsTest` : vecteurs communs. `AuditIdentifiersSyncTest` : listes blanches
  d'acteur, de ressource et de corrélation identiques dans core, dans `AuditEvent` (api) et dans les `CHECK`. Tournent
  dans `mvn verify`.
* Concurrence : `AuditLogTest` (Java, magasin en mémoire `InMemoryAuditStore`) : 8 écrivains × 25 ajouts → 200 lignes,
  200 `seq` distincts, aucun maillon cassé. Sur PostgreSQL 18, `ApiPostgresTest` (groupe `postgres`) : 8 écrivains × 10
  ajouts avec une instance chacun, et dépôts croisés entre deux tenants ; chaînes recalculées en entier.
* `PostgresAuditStore` (api) écrit en une transaction : verrou de la chaîne, lecture de la tête, insertion. La genèse
  vient de `audit_chain_genesis()` (V7) : zéro pour une chaîne antérieure à V2, sinon `audit_genesis(tenant)`.

## Limites assumées

* **Les triggers ne protègent pas contre un superutilisateur.** Il peut prendre le rôle `audit_owner` (`SET ROLE`), poser
  le drapeau et effacer ; désactiver ou supprimer les triggers (`ALTER TABLE ... DISABLE TRIGGER`, `DROP TRIGGER`) ;
  réécrire la table. Les triggers arrêtent les erreurs et les rôles non privilégiés, pas un administrateur de la base
  malveillant. Ce cas est couvert par l'ancrage quotidien signé Ed25519 hors base (`AnchorService`), qui détecte toute
  réécriture de la chaîne déjà ancrée.
* Suppression des dernières lignes après le dernier ancrage : fenêtre d'un jour (voir `audit.md`).
* PostgreSQL ≥ 14 (fonction `sha256()` native).
