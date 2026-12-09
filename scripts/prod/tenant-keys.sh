#!/usr/bin/env bash
# Clés d'un tenant sur le serveur de prod : KEK dans le magasin Elytron des KEK, établissement et clés publiques
# (signature_w, ancrage_journal) dans le registre. Appelé par create-first-admin.sh, ou seul.
#
# Usage (sur le serveur, en deploy, dans un terminal interactif) :
#   bash /opt/medimage/current/scripts/prod/tenant-keys.sh (--tenant <uuid> | --tenant-name <nom>) \
#        --init --issuer-id <entier > 0> --etablissement <libellé>
#   bash /opt/medimage/current/scripts/prod/tenant-keys.sh --tenant <uuid> --rotate
#
#   --init    : KEK kid 1 créée si elle manque, établissement (identifiant d'émetteur unique sur la plateforme) et clés
#               publiques du kid actif enregistrés s'ils manquent. Relancé : rien ne change.
#   --rotate  : nouvelle KEK (kid + 1), ses clés publiques actives, les précédentes « remplacee » (gardées pour vérifier
#               les anciennes copies). Rotation interrompue : relancer termine l'enregistrement, sans nouvelle KEK.
#
# La KEK est tirée par l'outil Java (SecureRandom) et écrite directement dans le magasin medimage.keys.store
# (prod.properties : propriété de deploy, compte de WildFly, mode 600, dossier 700) : jamais affichée, jamais en
# argument. Base : compte d'administration (db.admin.user, mot de passe dans db.admin.password-file, 600). Aucune
# route HTTP ne crée ni ne fait tourner une KEK. Sauvegarder le magasin hors du serveur après chaque --init ou
# --rotate (docs/mise-en-production.md, « Clés des tenants ») : sans lui, les originaux chiffrés sont illisibles.
# Code de sortie : 0 fait, 2 usage, 3 refus (rien d'écrit en base). Échec fermé : version incomplète, base non
# migrée, fichier absent : arrêt avec un message.
set -euo pipefail

MIT_SCRIPT="tenant-keys"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"

[[ "$(id -un)" == "deploy" ]] || die "à lancer en deploy (sudo -iu deploy)"
[[ -t 0 && -t 1 ]] || die "terminal interactif requis"

RELEASE="$(readlink -f "${MIT_BASE}/current" 2>/dev/null || true)"
[[ -n "$RELEASE" && -d "$RELEASE" ]] || die "aucune version active (${MIT_BASE}/current) : lancer d'abord le déploiement"
PROPS="${RELEASE}/scripts/wildfly/prod.properties"
WAR="${RELEASE}/middleware/api/target/api-1.0.war"
CLI_LIB="${RELEASE}/middleware/api/target/cli-lib"
[[ -f "$WAR" ]] || die "WAR d'api absent de la version active : $WAR"
compgen -G "${CLI_LIB}/hibernate-core-*.jar" > /dev/null || die "bibliothèques de l'outil d'api absentes : $CLI_LIB"
compgen -G "${CLI_LIB}/wildfly-elytron-credential-store-*.jar" > /dev/null \
    || die "API Elytron absente de l'outil d'api : $CLI_LIB"
JDBC_VERSION="$(read_prop "${RELEASE}/scripts/wildfly/versions.properties" POSTGRESQL_JDBC_VERSION)"
PG_JDBC_JAR="${MIT_BASE}/wildfly/modules/org/postgresql/main/postgresql-${JDBC_VERSION}.jar"
[[ -f "$PG_JDBC_JAR" ]] || die "pilote PostgreSQL absent : $PG_JDBC_JAR"
URL="$(read_prop "$PROPS" db.url)"
DB_USER="$(read_prop "$PROPS" db.admin.user)"
PASSWORD_FILE="$(read_prop "$PROPS" db.admin.password-file)"
KEYS_STORE="$(read_prop "$PROPS" medimage.keys.store)"
[[ -r "$PASSWORD_FILE" ]] || die "mot de passe du compte ${DB_USER} illisible ($PASSWORD_FILE) : lancer scripts/prod/bootstrap-postgres.sh"
[[ "$KEYS_STORE" == "${MIT_BASE}/keys/"* ]] || die "medimage.keys.store doit être dans ${MIT_BASE}/keys"

# Dossier du magasin : 700, deploy ; magasin existant : 600, deploy (sinon refus).
install -d -m 700 "$(dirname "$KEYS_STORE")"
[[ "$(stat -c '%U %a' "$(dirname "$KEYS_STORE")")" == "deploy 700" ]] \
    || die "dossier du magasin des KEK : deploy 700 attendu ($(dirname "$KEYS_STORE"))"
if [[ -e "$KEYS_STORE" ]]; then
    [[ "$(stat -c '%U %a' "$KEYS_STORE")" == "deploy 600" ]] || die "magasin des KEK : deploy 600 attendu ($KEYS_STORE)"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(cd "$work" && jar xf "$WAR" WEB-INF/classes WEB-INF/lib) || die "lecture du WAR d'api en échec"

status=0
(umask 077 && java -cp "${work}/WEB-INF/classes:${work}/WEB-INF/lib/*:${CLI_LIB}/*:${PG_JDBC_JAR}" \
    tn.medimagetrust.store.outil.TenantKeys --jdbc-url "$URL" --db-user "$DB_USER" \
    --db-password-file "$PASSWORD_FILE" --keys-store "$KEYS_STORE" "$@") || status=$?
if [[ -e "$KEYS_STORE" ]]; then
    chmod 600 "$KEYS_STORE"
fi
exit "$status"
