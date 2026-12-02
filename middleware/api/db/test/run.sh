#!/usr/bin/env bash
# Applique le schéma du journal d'audit sur une base JETABLE puis lance les tests SQL.
# Usage : PGHOST=... PGUSER=postgres PGPASSWORD=... db/test/run.sh [nom_base]   (superutilisateur requis : création de rôles)
set -euo pipefail
cd "$(dirname "$0")/.."
DB="${1:-medimage_audit_test}"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS \"$DB\"" -c "CREATE DATABASE \"$DB\""
psql -q -v ON_ERROR_STOP=1 -d "$DB" -f 001_audit_log.sql
psql -q -t -v ON_ERROR_STOP=1 -d "$DB" -f test/001_audit_log_test.sql 2>&1 | grep -E 'NOTICE|ERROR'
