#!/usr/bin/env bash
# Applique le schéma du journal d'audit sur une base JETABLE par Flyway (mêmes migrations et même configuration que
# le déploiement : scripts/lib/db.sh), puis lance les tests SQL : chaque version (V1, V2 multi-tenant, puis V7 et V8,
# données métier, après les migrations d'iam V3 à V6), suivie de son test, dans l'ordre d'une installation puis d'une
# mise à jour (migrate --target <version>).
# Usage : PGHOST=... PGUSER=postgres [PGPASSWORD=...] db/test/run.sh [nom_base]   (superutilisateur requis : création de
# rôles et lecture des tables de test). Migrations : outil db-migrate du dépôt (construire d'abord :
# mvn -B -f middleware/pom.xml -pl db package).
set -euo pipefail
MIT_SCRIPT="audit-schema-test"
# shellcheck source=../../../../scripts/lib/common.sh
source "$(dirname "$0")/../../../../scripts/lib/common.sh"
# shellcheck source=../../../../scripts/lib/db.sh
source "${MIT_REPO}/scripts/lib/db.sh"
cd "$(dirname "$0")/.."
DB="${1:-medimage_audit_test}"
[[ "$DB" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "nom de base invalide : « $DB »"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS \"$DB\"" -c "CREATE DATABASE \"$DB\""
db_temp_connection "$DB"
trap 'rm -f "$MIT_DB_CONNECTION"' EXIT
for step in 1:001_audit_log 2:002_audit_log_multi_tenant 8:003_api_business; do
  db_tool "$MIT_REPO" migrate --target "${step%%:*}" >&2
  psql -q -t -v ON_ERROR_STOP=1 -d "$DB" -f "test/${step#*:}_test.sql" 2>&1 | grep -E 'NOTICE|ERROR'
done
