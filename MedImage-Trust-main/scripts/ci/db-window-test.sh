#!/usr/bin/env bash
# CI (job « iam (PostgreSQL) ») et poste : fenêtre de migration (constat 62 de docs/revue-coherence.md), avec le vrai
# script root (scripts/prod/db-window.sh, en mode test : sans root ni minuteur systemd) et le vrai chemin du
# déploiement (db_migrate_in_window de scripts/lib/db.sh, outil db-migrate), sur une base neuve préparée comme par
# scripts/prod/bootstrap-postgres.sh (rôles de middleware/db/roles.conf, propriétaire des migrations NOLOGIN).
#   1. au repos : le propriétaire ne peut pas se connecter, n'est membre d'aucun rôle propriétaire ; même dans une
#      session à son nom (SET SESSION AUTHORIZATION par le superutilisateur), il ne peut ni prendre audit_owner, ni désactiver les
#      déclencheurs ou la RLS forcée de audit_log, ni remplacer sa fonction de garde, ni supprimer la table ;
#   2. migration réussie dans la fenêtre : toutes les migrations appliquées, fenêtre refermée ;
#   3. migration qui échoue : fenêtre refermée, base inchangée (historique, aucune table créée) ;
#   4. déploiement interrompu (SIGTERM) pendant la migration : fenêtre refermée par le piège ;
#   5. info hors fenêtre par le compte d'administration (migration_reader) : réussit ; écriture refusée.
# Non couvert ici (pas de systemd ni de root) : minuteur de fermeture, sudo ; voir docs/mise-en-production.md.
#
# Usage : PGHOST=... PGUSER=<superutilisateur> [PGPASSWORD=...] scripts/ci/db-window-test.sh <nom de base neuve>
# Prérequis : grappe jetable sans mot de passe pour les comptes de test (trust) ; outil construit
# (mvn -B -f middleware/pom.xml -pl db package).
set -euo pipefail

MIT_SCRIPT="db-window-test"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "${MIT_REPO}/scripts/lib/db.sh"

[[ $# -eq 1 ]] || die "usage : $0 <nom de base neuve>"
DB="$1"
[[ "$DB" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "nom de base invalide : « $DB »"
db_check_tool "$MIT_REPO"
SU="${PGUSER:?PGUSER requis (superutilisateur de la grappe jetable)}"
OWNER="${DB}_owner"
ADMIN="${DB}_admin"
READER="migration_reader"
GROUPS_CSV="$(awk '$1 == "groupe" && $4 == "oui" {printf "%s%s", (n++ ? "," : ""), $2}' "$MIT_ROLES_CONF")"
[[ -n "$GROUPS_CSV" ]] || die "roles.conf : aucun rôle propriétaire"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/medimage-window.XXXXXX")"
cleanup() {
    rm -rf -- "$WORKDIR"
    [[ -n "${MIT_DB_CONNECTION:-}" ]] && rm -f "$MIT_DB_CONNECTION"
    return 0
}
trap cleanup EXIT

su_sql() {
    psql -X -q -At -v ON_ERROR_STOP=1 -U "$SU" -d "${2:-$DB}" -c "$1"
}

# --- Base neuve, rôles comme bootstrap-postgres.sh ---------------------------------------------------------------
psql -X -q -v ON_ERROR_STOP=1 -U "$SU" -d postgres <<SQL
DROP DATABASE IF EXISTS "${DB}";
SELECT format('DROP ROLE %I', r) FROM unnest(ARRAY['${OWNER}', '${ADMIN}']) r
 WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
CREATE ROLE "${OWNER}" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;
CREATE ROLE "${ADMIN}" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;
CREATE DATABASE "${DB}" OWNER "${OWNER}" ENCODING 'UTF8' TEMPLATE template0;
SQL
sql="REVOKE ALL ON DATABASE \"${DB}\" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE \"${DB}\" TO \"${OWNER}\", \"${ADMIN}\";"
while read -r name right _; do
    sql+="
SELECT format('CREATE ROLE %I NOLOGIN', '${name}') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${name}') \gexec
GRANT ${right/,/, } ON SCHEMA public TO \"${name}\";"
done < <(awk '$1 == "groupe" {print $2, $3, $4}' "$MIT_ROLES_CONF")
sql+="
ALTER SCHEMA public OWNER TO platform_owner;
GRANT USAGE, CREATE ON SCHEMA public TO \"${OWNER}\";
GRANT \"${READER}\" TO \"${ADMIN}\";"
psql -X -q -At -v ON_ERROR_STOP=1 -U "$SU" -d "$DB" <<<"$sql" > /dev/null

# --- Script de fenêtre en mode test ---------------------------------------------------------------------------------
mkdir -p "${WORKDIR}/releases"
cat > "${WORKDIR}/db-window.conf" <<CONF
OWNER=${OWNER}
DB=${DB}
PORT=${PGPORT:-5432}
OWNER_GROUPS=${GROUPS_CSV}
READER=${READER}
WINDOW_MINUTES=15
RELEASES=${WORKDIR}/releases
CONF
export MIT_DB_WINDOW_CONF="${WORKDIR}/db-window.conf"
export MIT_DB_WINDOW_CMD="bash ${MIT_REPO}/scripts/prod/db-window.sh"

# État du propriétaire : « connexion=<t|f> appartenances=<n> » (tous rôles confondus).
owner_state() {
    su_sql "SELECT 'connexion=' || CASE WHEN rolcanlogin THEN 't' ELSE 'f' END || ' appartenances=' ||
        (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid) FROM pg_roles r WHERE rolname = '${OWNER}'"
}

# Contrôles de repos : aucune connexion possible, aucune appartenance, aucun pouvoir sur la chaîne d'audit.
check_at_rest() {
    local when="$1" err stmt out
    [[ "$(owner_state)" == "connexion=f appartenances=0" ]] || die "${when} : état du propriétaire : $(owner_state)"
    if err="$(psql -X -q -At -U "$OWNER" -d "$DB" -c 'SELECT 1' 2>&1)"; then
        die "${when} : le propriétaire s'est connecté"
    fi
    [[ "$err" == *"not permitted to log in"* || "$err" == *"pas autoris"* ]] || die "${when} : refus inattendu : $err"
    # Session au nom du propriétaire (comme une session ouverte avant la fermeture, coupée par close) : rien sur l'audit.
    if [[ "$(su_sql "SELECT to_regclass('public.audit_log') IS NOT NULL")" == "t" ]]; then
        for stmt in "SET ROLE audit_owner" \
                    "ALTER TABLE audit_log DISABLE TRIGGER audit_log_insert_guard" \
                    "ALTER TABLE audit_log DISABLE TRIGGER ALL" \
                    "ALTER TABLE audit_log NO FORCE ROW LEVEL SECURITY" \
                    "CREATE OR REPLACE FUNCTION audit_log_check_insert() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'" \
                    "DROP TRIGGER audit_log_delete_guard ON audit_log" \
                    "DROP TABLE audit_log" \
                    "DROP TABLE audit_log CASCADE"; do
            if out="$(su_sql "SET SESSION AUTHORIZATION \"${OWNER}\"; ${stmt}" 2>&1)"; then
                die "${when} : le propriétaire a pu : ${stmt}"
            fi
            [[ "$out" == *"must be"* || "$out" == *"permission denied"* || "$out" == *"doit être"* || "$out" == *"droit refus"* ]] \
                || die "${when} : « ${stmt} » refusé pour une autre raison : ${out}"
        done
        [[ "$(su_sql "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'audit_log'::regclass AND NOT tgisinternal AND tgenabled = 'O'")" -ge 4 ]] \
            || die "${when} : déclencheurs de audit_log désactivés"
        [[ "$(su_sql "SELECT relforcerowsecurity FROM pg_class WHERE oid = 'audit_log'::regclass")" == "t" ]] \
            || die "${when} : RLS forcée retirée de audit_log"
    fi
    log "OK : ${when} : propriétaire NOLOGIN, membre d'aucun rôle, aucun pouvoir sur la chaîne d'audit"
}

history_count() {
    su_sql "SELECT CASE WHEN to_regclass('public.flyway_schema_history') IS NULL THEN 0
        ELSE (SELECT count(*) FROM flyway_schema_history) END"
}

# Copie de la racine (outil, configuration, migrations) avec une migration de plus, $2 (fichier SQL), version $1.
root_with_extra() {
    local version="$1" body="$2" root="${WORKDIR}/root-${1}-${RANDOM}"
    mkdir -p "${root}/middleware/db" "${root}/middleware/api/db" "${root}/middleware/iam/db"
    cp -R "${MIT_REPO}/middleware/db/flyway.conf" "${MIT_REPO}/middleware/db/target" "${root}/middleware/db/"
    cp -R "${MIT_REPO}/middleware/api/db/migration" "${root}/middleware/api/db/"
    cp -R "${MIT_REPO}/middleware/iam/db/migration" "${root}/middleware/iam/db/"
    printf '%s\n' "$body" > "${root}/middleware/iam/db/migration/V${version}__fenetre_test.sql"
    printf '%s\n' "$root"
}

expected=0
for dir in "${MIT_MIGRATION_DIRS[@]}"; do
    for file in "${MIT_REPO}/${dir}"/V*__*.sql; do
        [[ -f "$file" ]] && expected=$(( expected + 1 ))
    done
done

# --- 1. Repos avant toute migration ---------------------------------------------------------------------------------
db_window close >&2
check_at_rest "repos initial"

# --- 2. Migration réussie dans la fenêtre ---------------------------------------------------------------------------
PGUSER="$OWNER" PGPASSWORD="" db_temp_connection "$DB"
db_migrate_in_window "$MIT_REPO"
[[ "$(history_count)" == "$expected" ]] || die "après migration : $(history_count) migrations au lieu de ${expected}"
[[ "$(trap -p EXIT)" == *cleanup* ]] || die "piège EXIT de l'appelant non rétabli après la fenêtre"
log "OK : migration dans la fenêtre : ${MIT_DB_INFO}"
check_at_rest "après une migration réussie"

# --- 3. Migration qui échoue : fenêtre refermée, base inchangée ---------------------------------------------------
before="$(history_count)"
root="$(root_with_extra "$(( expected + 1 ))" "CREATE TABLE fenetre_ne_doit_pas_exister (id int);
SELECT 1 / 0;")"
status=0
# Sous-shell sans le piège de nettoyage de ce script (rétabli par db_migrate_in_window, il viderait WORKDIR).
( trap - EXIT; db_migrate_in_window "$root" ) > /dev/null 2>&1 || status=$?
(( status != 0 )) || die "la migration volontairement fausse a réussi"
[[ "$(history_count)" == "$before" ]] || die "après échec : historique modifié"
[[ "$(su_sql "SELECT to_regclass('public.fenetre_ne_doit_pas_exister') IS NULL")" == "t" ]] \
    || die "après échec : la table de la migration fausse existe"
log "OK : migration en échec (code ${status}) : base inchangée"
check_at_rest "après une migration en échec"

# --- 4. Interruption (SIGTERM) pendant la migration : fenêtre refermée par le piège --------------------------------
root="$(root_with_extra "$(( expected + 1 ))" "SELECT pg_sleep(4);")"
bash -c 'MIT_SCRIPT=db-window-test-tue; source "$1/scripts/lib/common.sh"; source "$1/scripts/lib/db.sh";
    MIT_DB_CONNECTION="$2"; db_migrate_in_window "$3"' _ "$MIT_REPO" "$MIT_DB_CONNECTION" "$root" > "${WORKDIR}/interruption.log" 2>&1 &
pid=$!
waited=0
# Fenêtre ouverte (journal de « open ») : le déploiement est interrompu pendant validate, migrate ou info.
until grep -q "open : réussie" "${WORKDIR}/interruption.log"; do
    (( waited < 120 )) || die "la fenêtre ne s'est pas ouverte : $(tail -n 5 "${WORKDIR}/interruption.log")"
    sleep 0.5
    waited=$(( waited + 1 ))
done
kill -TERM "$pid"
status=0
wait "$pid" || status=$?
[[ "$status" == "143" ]] || die "après SIGTERM : code ${status} au lieu de 143"
log "OK : déploiement interrompu (SIGTERM, code ${status})"
check_at_rest "après une interruption"

# --- 5. info hors fenêtre par le compte d'administration (lecture seule de l'historique) --------------------------
rm -f "$MIT_DB_CONNECTION"
PGUSER="$ADMIN" PGPASSWORD="" db_temp_connection "$DB"
info="$(db_check_info "$root")" || die "info par ${ADMIN} : $info"
log "OK : info hors fenêtre par ${ADMIN} (${READER}) : $info"
if out="$(psql -X -q -At -U "$ADMIN" -d "$DB" -c "DELETE FROM flyway_schema_history" 2>&1)"; then
    die "${ADMIN} a pu modifier l'historique des migrations"
fi
log "OK : ${ADMIN} ne peut pas modifier l'historique des migrations"

echo "Fenêtre de migration : repos, migration réussie, migration en échec, interruption, info hors fenêtre : tout est au vert."
