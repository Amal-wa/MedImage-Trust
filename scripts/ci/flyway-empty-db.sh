#!/usr/bin/env bash
# CI (job « iam (PostgreSQL) ») : l'outil de migration du dépôt (middleware/db/target/db-migrate.jar, construit par
# Maven ; scripts/lib/db.sh) sur une base VIDE, avec les migrations et la configuration commune, comme le déploiement :
#   1. validate (migrations en attente admises : la base est vide) ;
#   2. migrate : toutes les migrations appliquées, en une transaction ;
#   3. second migrate : aucune migration appliquée (0), version inchangée ;
#   4. validate (strict), puis info : aucune migration en attente ni en échec ;
#   5. clean refusé par l'outil (code 2), base intacte.
# Échec au premier écart.
#
# Usage : PGHOST=... PGUSER=... [PGPASSWORD=...] scripts/ci/flyway-empty-db.sh <nom de base neuve>
# Prérequis : mvn -B -f middleware/pom.xml -pl db package (outil construit).
set -euo pipefail

MIT_SCRIPT="flyway-empty-db"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "${MIT_REPO}/scripts/lib/db.sh"

[[ $# -eq 1 ]] || die "usage : $0 <nom de base neuve>"
DB="$1"
[[ "$DB" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "nom de base invalide : « $DB »"
db_check_tool "$MIT_REPO"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS \"$DB\"" -c "CREATE DATABASE \"$DB\""
db_temp_connection "$DB"
trap 'rm -f "$MIT_DB_CONNECTION"' EXIT

# Nombre de migrations du dépôt (les deux dossiers).
expected=0
for dir in "${MIT_MIGRATION_DIRS[@]}"; do
    for file in "${MIT_REPO}/${dir}"/V*__*.sql; do
        [[ -f "$file" ]] && expected=$(( expected + 1 ))
    done
done
(( expected > 0 )) || die "aucune migration trouvée"

# Valeur de la clé $2 dans la sortie « clé=valeur » $1 de migrate.
value_of() {
    sed -n "s/^$2=//p" <<<"$1"
}

db_validate "$MIT_REPO"
out="$(db_tool "$MIT_REPO" migrate)" || die "premier migrate en échec"
first="$(value_of "$out" migrations_appliquees)"
version="$(value_of "$out" version)"
[[ "$first" == "$expected" ]] || die "premier migrate : ${first} migrations appliquées au lieu de ${expected}"
log "OK : premier migrate : ${first} migrations appliquées, version ${version}"
out="$(db_tool "$MIT_REPO" migrate)" || die "second migrate en échec"
second="$(value_of "$out" migrations_appliquees)"
[[ "$second" == "0" ]] || die "second migrate : ${second} migrations appliquées au lieu de 0"
[[ "$(value_of "$out" version)" == "$version" ]] || die "second migrate : version changée"
log "OK : second migrate : aucune migration appliquée, version ${version} inchangée"
db_tool "$MIT_REPO" validate >&2 || die "validate après migration en échec"
info="$(db_check_info "$MIT_REPO")" || die "info : $info"
log "OK : info : $info"
status=0
db_tool "$MIT_REPO" clean 2>/dev/null || status=$?
[[ "$status" == "2" ]] || die "clean : code ${status} au lieu de 2 (refus)"
tables="$(psql -At -v ON_ERROR_STOP=1 -d "$DB" -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")"
(( tables > 0 )) || die "clean : la base a perdu ses tables"
log "OK : clean refusé (code 2), ${tables} tables intactes"
echo "Outil de migration sur base vide : validate, migrate (${first}), migrate (0), validate, info, clean refusé : tout est au vert."
