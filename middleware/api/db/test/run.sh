#!/usr/bin/env bash
# Applique le schéma du journal d'audit sur une base JETABLE par Flyway (mêmes migrations et même configuration que
# le déploiement : scripts/lib/db.sh), puis lance les tests SQL : chaque version (V1, V2 multi-tenant, puis V7 à V21,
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
# Version de la base, puis test à lancer.
while read -r version test; do
  db_tool "$MIT_REPO" migrate --target "$version" </dev/null >&2
  psql -q -t -v ON_ERROR_STOP=1 -d "$DB" -f "test/${test}_test.sql" </dev/null 2>&1 | grep -E 'NOTICE|ERROR'
done <<'TESTS'
1 001_audit_log
2 002_audit_log_multi_tenant
8 003_api_business
9 004_api_policy_deposit
10 005_api_unmarked_copies_analysis
14 006_api_admin_keys_audit
15 007_api_platform_key_orphans_exports
16 008_security_alerts
17 009_usage_limits
18 010_avant_emission_degradee
19 011_emission_degradee_permise
20 012_operational_alerts
21 013_copie_non_marquee_par_cause
TESTS
