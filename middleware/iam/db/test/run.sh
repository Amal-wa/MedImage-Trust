#!/usr/bin/env bash
# Applique le schéma d'iam sur une base JETABLE puis lance les tests SQL : chaque version (001, 002, puis 003
# multi-tenant), suivie de son test, dans l'ordre d'une installation puis d'une mise à jour. Le schéma d'api
# (journal d'audit, puis registre des tenants : api/db/001 et 002) est appliqué d'abord, sans ses tests
# (api/db/test/run.sh) : 003 exige la table tenant.
# Usage : PGHOST=... PGUSER=postgres PGPASSWORD=... db/test/run.sh [nom_base]   (superutilisateur requis : création de rôles)
set -euo pipefail
cd "$(dirname "$0")/.."
DB="${1:-medimage_iam_test}"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS \"$DB\"" -c "CREATE DATABASE \"$DB\""
for version in 001_audit_log 002_audit_log_multi_tenant; do
  psql -q -v ON_ERROR_STOP=1 -d "$DB" -f "../../api/db/$version.sql"
done
for version in 001_iam 002_iam_stateless 003_iam_multi_tenant; do
  psql -q -v ON_ERROR_STOP=1 -d "$DB" -f "$version.sql"
  psql -q -t -v ON_ERROR_STOP=1 -d "$DB" -f "test/${version}_test.sql" 2>&1 | grep -E 'NOTICE|ERROR'
done
