#!/usr/bin/env bash
# Applique le schéma d'iam sur une base JETABLE par Flyway (mêmes migrations et même configuration que le
# déploiement : scripts/lib/db.sh), puis lance les tests SQL : chaque version (V3, V4, V5 multi-tenant, puis V11 à V13 comptes), suivie
# de son test, dans l'ordre d'une installation puis d'une mise à jour (migrate --target <version>). Le schéma
# d'api (V1 journal d'audit, V2 registre des tenants) est appliqué d'abord, sans ses tests (api/db/test/run.sh) : V5
# exige la table tenant.
# Usage : PGHOST=... PGUSER=postgres [PGPASSWORD=...] db/test/run.sh [nom_base]   (superutilisateur requis : création de
# rôles et lecture des tables de test). Migrations : outil db-migrate du dépôt (construire d'abord :
# mvn -B -f middleware/pom.xml -pl db package).
set -euo pipefail
MIT_SCRIPT="iam-schema-test"
# shellcheck source=../../../../scripts/lib/common.sh
source "$(dirname "$0")/../../../../scripts/lib/common.sh"
# shellcheck source=../../../../scripts/lib/db.sh
source "${MIT_REPO}/scripts/lib/db.sh"
cd "$(dirname "$0")/.."
DB="${1:-medimage_iam_test}"
[[ "$DB" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "nom de base invalide : « $DB »"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS \"$DB\"" -c "CREATE DATABASE \"$DB\""
db_temp_connection "$DB"
trap 'rm -f "$MIT_DB_CONNECTION"' EXIT
db_tool "$MIT_REPO" migrate --target 2 >&2
for step in 3:001_iam 4:002_iam_stateless 5:003_iam_multi_tenant \
            11:004_iam_account_api 12:005_iam_sessions_password_reset 13:006_iam_roles_version; do
  db_tool "$MIT_REPO" migrate --target "${step%%:*}" >&2
  psql -q -t -v ON_ERROR_STOP=1 -d "$DB" -f "test/${step#*:}_test.sql" 2>&1 | grep -E 'NOTICE|ERROR'
done
