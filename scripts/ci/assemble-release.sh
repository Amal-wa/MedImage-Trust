#!/usr/bin/env bash
# Assemble dans un dossier neuf tout ce qui est livré sur le serveur, à l'image de /opt/medimage/releases/<sha>/ : le job
# deploy-prod copie ce dossier tel quel. scripts/ part sans ci/, dev/, corpus/ ni wildfly/fournis/, qui ne servent qu'à la
# CI et au poste. Le contenu est ensuite contrôlé par check-release.py.
#
# Usage : scripts/ci/assemble-release.sh <dossier, absent ou vide>
# Prérequis, à leur place dans le dépôt : WAR, cli-lib et outil de migration construits, middleware/wars.sha256,
# frontend/dist, frontend-dist.sha256, frontend/etablissements.json. Un fichier absent : arrêt.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEST="${1:?usage : $0 <dossier>}"

mkdir -p "$DEST"
[[ -z "$(ls -A "$DEST")" ]] || { echo "ERREUR : $DEST n'est pas vide" >&2; exit 1; }
DEST="$(cd "$DEST" && pwd)"
cd "$ROOT"

mkdir -p "$DEST"/middleware/{api,iam}/db/migration "$DEST/middleware/api/target" "$DEST/middleware/iam/target/cli-lib" \
    "$DEST/middleware/db/target/lib" "$DEST/frontend/security"

cp -R scripts "$DEST/"
rm -rf "$DEST/scripts/ci" "$DEST/scripts/dev" "$DEST/scripts/corpus" "$DEST/scripts/wildfly/fournis"

cp middleware/api/target/api-1.0.war "$DEST/middleware/api/target/"
cp middleware/iam/target/iam-1.0.war "$DEST/middleware/iam/target/"
cp middleware/iam/target/cli-lib/*.jar "$DEST/middleware/iam/target/cli-lib/"
cp middleware/db/target/db-migrate.jar "$DEST/middleware/db/target/"
cp middleware/db/target/lib/*.jar "$DEST/middleware/db/target/lib/"
# Migrations et configuration Flyway du même commit que les WAR, vérifiées sur le serveur comme eux.
cp middleware/db/flyway.conf middleware/db/roles.conf "$DEST/middleware/db/"
cp middleware/api/db/migration/*.sql "$DEST/middleware/api/db/migration/"
cp middleware/iam/db/migration/*.sql "$DEST/middleware/iam/db/migration/"
cp middleware/wars.sha256 "$DEST/middleware/"
(cd "$DEST" && sha256sum middleware/db/flyway.conf middleware/db/roles.conf middleware/api/db/migration/*.sql \
    middleware/iam/db/migration/*.sql > middleware/migrations.sha256)

# PWA testée en dev, en-têtes de www (gabarit @MIT_DOMAIN@) et liste des établissements.
cp -R frontend/dist "$DEST/frontend/"
cp frontend/security/www-headers.prod.cli "$DEST/frontend/security/"
cp frontend/etablissements.json "$DEST/frontend/"
cp frontend-dist.sha256 "$DEST/frontend/"
