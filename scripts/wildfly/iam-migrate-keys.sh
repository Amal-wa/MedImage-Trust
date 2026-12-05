#!/usr/bin/env bash
# Migration idempotente du magasin de clés d'iam vers le format d'iam sans état (outil iam.cli.MigrateKeyStore).
# Appelée par install-wildfly.sh et par deploy.sh (donc aussi par scripts/prod/activate.sh), avant le test de fumée,
# par la fonction migrate_iam_keys de scripts/lib/common.sh.
#
# Un magasin créé avant iam sans état n'a ni clé symétrique (mit-local-…, codes et jetons de rafraîchissement) ni clé
# HMAC des compteurs de ralentissement (mit-throttle-hmac) : iam répondrait 503. Ce script :
#   - magasin complet : ne fait RIEN (aucun fichier écrit, aucune connexion à la base) ;
#   - sinon : ajoute seulement les clés qui manquent (clé symétrique active tout de suite, clé HMAC), sans toucher aux
#     clés de signature ni à la clé du TOTP, écrit un événement KEY_ROTATION (motif key_migration) par clé ajoutée
#     dans l'audit d'iam, puis remplace le magasin par un renommage atomique. Audit impossible : magasin inchangé,
#     code de sortie non nul (échec fermé : le déploiement s'arrête avant le test de fumée).
#
# Usage : scripts/wildfly/iam-migrate-keys.sh <magasin.p12>
# Variables : MEDIMAGE_IAM_KEYSTORE_PASSWORD (obligatoire, jamais en argument), JAVA_HOME (keytool, java, jar).
# Seulement si une clé manque : IAM_JDBC_URL, IAM_DB_USER (compte d'iam), IAM_DB_PASSWORD_FILE (fichier 600),
# PG_JDBC_JAR (pilote PostgreSQL) ; IAM_WAR et IAM_CLI_LIB comme pour scripts/iam/create-account.sh.
set -euo pipefail

STORE="${1:?usage : iam-migrate-keys.sh <magasin.p12>}"
: "${MEDIMAGE_IAM_KEYSTORE_PASSWORD:?MEDIMAGE_IAM_KEYSTORE_PASSWORD requis (jamais en argument)}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KEYTOOL="keytool"
JAVA="java"
JAR="jar"
if [[ -n "${JAVA_HOME:-}" ]]; then
    KEYTOOL="$JAVA_HOME/bin/keytool"
    JAVA="$JAVA_HOME/bin/java"
    JAR="$JAVA_HOME/bin/jar"
fi

if [[ ! -f "$STORE" ]]; then
    echo "ERREUR : magasin $STORE absent." >&2
    exit 1
fi

# Liste des alias (une ligne par entrée, commençant par l'alias suivi d'une virgule, quelle que soit la langue).
aliases="$("$KEYTOOL" -list -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD)"
missing=()
grep -q '^mit-local-[0-9]\{10\},' <<< "$aliases" || missing+=("clé symétrique mit-local")
grep -q '^mit-throttle-hmac,' <<< "$aliases" || missing+=("clé HMAC mit-throttle-hmac")
if (( ${#missing[@]} == 0 )); then
    echo "Magasin de clés d'iam déjà complet : rien à faire."
    exit 0
fi
echo "Migration du magasin de clés d'iam : ${missing[*]} à ajouter (clés de signature et du TOTP inchangées)."

: "${IAM_JDBC_URL:?IAM_JDBC_URL requis (audit de la migration)}"
: "${IAM_DB_USER:?IAM_DB_USER requis (compte de base de iam)}"
: "${IAM_DB_PASSWORD_FILE:?IAM_DB_PASSWORD_FILE requis (fichier du mot de passe de la base)}"
: "${PG_JDBC_JAR:?PG_JDBC_JAR requis (pilote JDBC PostgreSQL)}"
WAR="${IAM_WAR:-$ROOT/middleware/iam/target/iam-1.0.war}"
CLI_LIB="${IAM_CLI_LIB:-$ROOT/middleware/iam/target/cli-lib}"
if [[ ! -f "$WAR" ]] || ! compgen -G "$CLI_LIB/hibernate-core-*.jar" > /dev/null; then
    echo "ERREUR : WAR ou bibliothèques absents ($WAR, $CLI_LIB) ; construire avec : mvn -B -f middleware/pom.xml -DskipTests package" >&2
    exit 1
fi
if [[ ! -f "$PG_JDBC_JAR" ]]; then
    echo "ERREUR : pilote PostgreSQL absent ($PG_JDBC_JAR)." >&2
    exit 1
fi

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(cd "$work" && "$JAR" xf "$WAR" WEB-INF/classes WEB-INF/lib)
IAM_DB_PASSWORD_FILE="$IAM_DB_PASSWORD_FILE" "$JAVA" \
    -cp "$work/WEB-INF/classes:$work/WEB-INF/lib/*:$CLI_LIB/*:$PG_JDBC_JAR" \
    tn.medimagetrust.iam.cli.MigrateKeyStore --jdbc-url "$IAM_JDBC_URL" --db-user "$IAM_DB_USER" --keystore "$STORE"

if [[ -n "${JBOSS_CLI:-}" ]]; then
    "$JBOSS_CLI" --connect --command="/subsystem=elytron/key-store=medimage-iam-keys:load"
fi
echo "Magasin de clés d'iam migré : ${missing[*]} ajoutée(s), migration auditée."
