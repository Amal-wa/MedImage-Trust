#!/usr/bin/env bash
# Applique le schéma d'iam sur une base JETABLE puis lance les tests SQL.
# Usage : PGHOST=... PGUSER=postgres PGPASSWORD=... db/test/run.sh [nom_base]   (superutilisateur requis : création de rôles)
set -euo pipefail
cd "$(dirname "$0")/.."
DB="${1:-medimage_iam_test}"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS \"$DB\"" -c "CREATE DATABASE \"$DB\""
psql -q -v ON_ERROR_STOP=1 -d "$DB" -f 001_iam.sql
psql -q -t -v ON_ERROR_STOP=1 -d "$DB" -f test/001_iam_test.sql 2>&1 | grep -E 'NOTICE|ERROR'
