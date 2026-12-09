#!/usr/bin/env bash
# Premier tenant et premier administrateur d'iam, sur le serveur de prod, une fois la base migrée par le déploiement.
#
# Usage (sur le serveur, en deploy, dans un terminal interactif) :
#   sudo -iu deploy
#   bash /opt/medimage/current/scripts/prod/create-first-admin.sh --tenant-name <nom> --login <identifiant> \
#        --etab <établissement> --issuer-id <entier > 0>
#
# Lance l'outil CreateAccount de la version active (/opt/medimage/current : WAR et bibliothèques d'iam) avec
# --create-tenant : le tenant est créé (identifiant aléatoire), puis le compte administrateur dedans.
#   - Mot de passe du compte : saisi par CreateAccount sur le terminal, sans écho, deux fois. Jamais en argument ni en
#     variable d'environnement ; sans terminal interactif, refus.
#   - Mot de passe de la base : fichier du compte d'administration (db.admin.password-file de prod.properties, 600),
#     jamais affiché.
#   - Affichage : identifiant du tenant et du compte ; puis, une seule fois, l'URI otpauth:// à enregistrer dans
#     l'application TOTP et les 10 codes de secours (la première connexion exige un code TOTP juste).
#   - Tenant déjà existant (même nom) : refus propre, rien n'est créé, code de sortie 3.
# Puis les clés du tenant (scripts/prod/tenant-keys.sh --init) : KEK kid 1 dans le magasin des KEK, établissement
# (--etab, identifiant d'émetteur --issuer-id, unique sur la plateforme) et clés publiques signature_w et
# ancrage_journal. Une clé manquante se rattrape en relançant tenant-keys.sh --tenant-name <nom> --init … seul.
# Échec fermé : base non migrée, version incomplète ou fichier absent : arrêt avec un message, rien n'est créé.
set -euo pipefail

MIT_SCRIPT="create-first-admin"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/db.sh"

TENANT_NAME=""
LOGIN=""
ETAB=""
ISSUER_ID=""

usage() {
    die "usage : $0 --tenant-name <nom> --login <identifiant> --etab <établissement> --issuer-id <entier > 0>"
}

while (( $# > 0 )); do
    case "$1" in
        --tenant-name) TENANT_NAME="${2:-}"; shift 2 || usage ;;
        --login) LOGIN="${2:-}"; shift 2 || usage ;;
        --etab) ETAB="${2:-}"; shift 2 || usage ;;
        --issuer-id) ISSUER_ID="${2:-}"; shift 2 || usage ;;
        *) usage ;;
    esac
done
[[ -n "$TENANT_NAME" && -n "$LOGIN" && -n "$ETAB" && "$ISSUER_ID" =~ ^[1-9][0-9]{0,9}$ ]] || usage

[[ "$(id -un)" == "deploy" ]] || die "à lancer en deploy (sudo -iu deploy)"
[[ -t 0 && -t 1 ]] || die "terminal interactif requis : le mot de passe est saisi au clavier, sans écho, deux fois"

RELEASE="$(readlink -f "${MIT_BASE}/current" 2>/dev/null || true)"
[[ -n "$RELEASE" && -d "$RELEASE" ]] || die "aucune version active (${MIT_BASE}/current) : lancer d'abord le déploiement"
PROPS="${RELEASE}/scripts/wildfly/prod.properties"
WAR="${RELEASE}/middleware/iam/target/iam-1.0.war"
CLI_LIB="${RELEASE}/middleware/iam/target/cli-lib"
KEYSTORE="${MIT_IAM_DIR}/iam-keys.p12"
[[ -f "$WAR" ]] || die "WAR d'iam absent de la version active : $WAR"
compgen -G "${CLI_LIB}/hibernate-core-*.jar" > /dev/null || die "bibliothèques de l'outil d'iam absentes : $CLI_LIB"
[[ -f "$KEYSTORE" && -s "${MIT_IAM_DIR}/keystore.pass" ]] || die "magasin de clés d'iam absent (${KEYSTORE})"
JDBC_VERSION="$(read_prop "${RELEASE}/scripts/wildfly/versions.properties" POSTGRESQL_JDBC_VERSION)"
PG_JDBC_JAR="${MIT_BASE}/wildfly/modules/org/postgresql/main/postgresql-${JDBC_VERSION}.jar"
[[ -f "$PG_JDBC_JAR" ]] || die "pilote PostgreSQL absent : $PG_JDBC_JAR"
URL="$(read_prop "$PROPS" db.url)"
DB_USER="$(read_prop "$PROPS" db.admin.user)"
PASSWORD_FILE="$(read_prop "$PROPS" db.admin.password-file)"
[[ -r "$PASSWORD_FILE" ]] || die "mot de passe du compte ${DB_USER} illisible ($PASSWORD_FILE) : lancer scripts/prod/bootstrap-postgres.sh"

# La base doit être à jour : aucune migration en attente ni en échec.
# Outil de migration de la version active (commande info seulement), avec le compte d'administration en lecture de
# l'historique : hors fenêtre de migration, le propriétaire ne peut pas se connecter.
db_reader_connection "$PROPS"
status=0
info="$(db_check_info "$RELEASE")" || status=$?
rm -f "$MIT_DB_CONNECTION"
(( status == 0 )) || die "base non prête : $info (lancer d'abord le déploiement)"
unset MIT_DB_CONNECTION info status

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(cd "$work" && jar xf "$WAR" WEB-INF/classes WEB-INF/lib) || die "lecture du WAR d'iam en échec"

# Le mot de passe du magasin de clés d'iam (clé AES du TOTP) passe par l'environnement de l'outil, comme pour WildFly
# (iam.env) ; le mot de passe du compte, lui, est saisi au clavier par CreateAccount.
status=0
MEDIMAGE_IAM_KEYSTORE_PASSWORD="$(cat "${MIT_IAM_DIR}/keystore.pass")" \
    java -Dmedimage.iam.keystore.path="$KEYSTORE" \
    -cp "${work}/WEB-INF/classes:${work}/WEB-INF/lib/*:${CLI_LIB}/*:${PG_JDBC_JAR}" \
    tn.medimagetrust.iam.cli.CreateAccount --jdbc-url "$URL" --db-user "$DB_USER" \
    --db-password-file "$PASSWORD_FILE" --create-tenant "$TENANT_NAME" --login "$LOGIN" --etab "$ETAB" \
    --roles administrateur || status=$?
(( status == 0 )) || exit "$status"

# Clés du tenant : même version active, même compte d'administration.
bash "${RELEASE}/scripts/prod/tenant-keys.sh" --tenant-name "$TENANT_NAME" --init --issuer-id "$ISSUER_ID" \
    --etablissement "$ETAB"
