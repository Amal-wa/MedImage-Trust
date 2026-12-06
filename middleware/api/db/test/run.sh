#!/usr/bin/env bash
# Applique le schéma du journal d'audit sur une base JETABLE puis lance les tests SQL : chaque version (001, puis
# 002 multi-tenant), suivie de son test, dans l'ordre d'une installation puis d'une mise à jour.
# Usage : PGHOST=... PGUSER=postgres PGPASSWORD=... db/test/run.sh [nom_base]   (superutilisateur requis : création de rôles)
set -euo pipefail
cd "$(dirname "$0")/.."
DB="${1:-medimage_audit_test}"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS \"$DB\"" -c "CREATE DATABASE \"$DB\""
for version in 001_audit_log 002_audit_log_multi_tenant; do
  psql -q -v ON_ERROR_STOP=1 -d "$DB" -f "$version.sql"
  psql -q -t -v ON_ERROR_STOP=1 -d "$DB" -f "test/${version}_test.sql" 2>&1 | grep -E 'NOTICE|ERROR'
done
