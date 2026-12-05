#!/usr/bin/env bash
# Rotation des clés d'iam (prompt 13 ; dossier v2.6 §8.2 : tous les 30 jours) : clé de signature des jetons d'accès
# (Ed25519, mit-sign-<activation>) et clé symétrique des codes d'autorisation et jetons de rafraîchissement
# (AES 256 bits utilisée en PASETO v4.local, mit-local-<activation>).
#
# Rotation en deux temps, sans état à part : les nouvelles clés sont ajoutées au magasin PKCS#12, avec une activation
# dans 10 min (au moins 5 min, durée du cache de jwks.json chez api).
#   1. tout de suite : iam PUBLIE la clé de signature dans /.well-known/jwks.json (elle ne signe pas encore) et
#      accepte déjà la clé symétrique en déchiffrement ;
#   2. à l'activation : elles deviennent les clés courantes ; l'ancienne clé de signature reste publiée 10 min (durée
#      de vie d'un jeton + 5 min), l'ancienne clé symétrique reste acceptée 8 h 05 (famille de rafraîchissement).
# Un magasin sans clé symétrique (créé avant iam sans état) en reçoit une active tout de suite.
#
# Audit : l'événement KEY_ROTATION est écrit par ce script (outil iam.cli.RecordKeyRotation), jamais déduit de la
# mémoire d'une instance. Les clés sont ajoutées à une COPIE du magasin ; l'outil vérifie la copie et écrit
# l'événement ; la copie remplace le magasin seulement ensuite. Audit impossible : le magasin reste inchangé (échec
# fermé, aucune rotation sans trace).
# iam relit le magasin quand il change (au plus toutes les 10 s) ; la ressource Elytron est rechargée (:load).
#
# Usage : scripts/wildfly/iam-rotate-key.sh <magasin.p12> [--init]
#   --init : crée le magasin (clé de signature et clé symétrique actives tout de suite, clé AES-256 du TOTP, clé
#            HMAC-SHA256 des compteurs de ralentissement). Pas d'événement d'audit : à l'installation, la base peut ne
#            pas exister encore (écart documenté). Un magasin plus ancien est complété par iam-migrate-keys.sh.
# Variables : MEDIMAGE_IAM_KEYSTORE_PASSWORD (obligatoire, jamais en argument), JBOSS_CLI (facultatif : rechargement
# de la ressource Elytron medimage-iam-keys), JAVA_HOME (keytool, java).
# Rotation (sans --init), pour l'audit : IAM_JDBC_URL, IAM_DB_USER (compte d'iam), IAM_DB_PASSWORD_FILE (fichier 600,
# jamais le mot de passe lui-même), PG_JDBC_JAR (pilote PostgreSQL) ; IAM_WAR et IAM_CLI_LIB comme pour
# scripts/iam/create-account.sh.
set -euo pipefail

STORE="${1:?usage : iam-rotate-key.sh <magasin.p12> [--init]}"
MODE="${2:-}"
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
LEAD_SECONDS=600

add_keys() {
    local store="$1" sign_activation="$2" local_activation="$3"
    "$KEYTOOL" -genkeypair -keyalg Ed25519 -alias "mit-sign-$sign_activation" -dname "CN=medimage-iam" \
        -validity 400 -storetype PKCS12 -keystore "$store" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
    "$KEYTOOL" -genseckey -keyalg AES -keysize 256 -alias "mit-local-$local_activation" \
        -storetype PKCS12 -keystore "$store" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
}

umask 077
now="$(date +%s)"
if [[ "$MODE" == "--init" ]]; then
    if [[ -e "$STORE" ]]; then
        echo "ERREUR : $STORE existe déjà." >&2
        exit 1
    fi
    activation="$now"
    "$KEYTOOL" -genseckey -keyalg AES -keysize 256 -alias mit-totp-aes \
        -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
    "$KEYTOOL" -genseckey -keyalg HmacSHA256 -keysize 256 -alias mit-throttle-hmac \
        -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
    add_keys "$STORE" "$activation" "$activation"
    chmod 600 "$STORE"
else
    if [[ ! -f "$STORE" ]]; then
        echo "ERREUR : magasin $STORE absent (créer d'abord avec --init)." >&2
        exit 1
    fi
    : "${IAM_JDBC_URL:?IAM_JDBC_URL requis (audit de la rotation)}"
    : "${IAM_DB_USER:?IAM_DB_USER requis (compte de base de iam)}"
    : "${IAM_DB_PASSWORD_FILE:?IAM_DB_PASSWORD_FILE requis (fichier du mot de passe de la base)}"
    : "${PG_JDBC_JAR:?PG_JDBC_JAR requis (pilote JDBC PostgreSQL)}"
    WAR="${IAM_WAR:-$ROOT/middleware/iam/target/iam-1.0.war}"
    CLI_LIB="${IAM_CLI_LIB:-$ROOT/middleware/iam/target/cli-lib}"
    if [[ ! -f "$WAR" ]] || ! compgen -G "$CLI_LIB/hibernate-core-*.jar" > /dev/null; then
        echo "ERREUR : WAR ou bibliothèques absents ($WAR, $CLI_LIB) ; construire avec : mvn -B -f middleware/pom.xml -DskipTests package" >&2
        exit 1
    fi
    activation=$((now + LEAD_SECONDS))
    local_activation="$activation"
    aliases="$("$KEYTOOL" -list -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD)"
    if ! grep -q '^mit-local-[0-9]\{10\},' <<< "$aliases"; then
        local_activation="$now"
    fi

    work="$(mktemp -d)"
    copy="$(mktemp "${STORE}.rotation.XXXXXX")"
    trap 'rm -rf "$work"; rm -f "$copy"' EXIT
    cp "$STORE" "$copy"
    add_keys "$copy" "$activation" "$local_activation"

    (cd "$work" && "$JAR" xf "$WAR" WEB-INF/classes WEB-INF/lib)
    IAM_DB_PASSWORD_FILE="$IAM_DB_PASSWORD_FILE" "$JAVA" \
        -cp "$work/WEB-INF/classes:$work/WEB-INF/lib/*:$CLI_LIB/*:$PG_JDBC_JAR" \
        tn.medimagetrust.iam.cli.RecordKeyRotation --jdbc-url "$IAM_JDBC_URL" --db-user "$IAM_DB_USER" \
        --keystore "$copy" --activation "$activation"

    chmod 600 "$copy"
    mv -f "$copy" "$STORE"
fi

if [[ -n "${JBOSS_CLI:-}" ]]; then
    "$JBOSS_CLI" --connect --command="/subsystem=elytron/key-store=medimage-iam-keys:load"
fi

echo "Clés mit-sign-$activation et mit-local ajoutées : publiées maintenant, actives le $(date -u -d "@$activation" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$activation") UTC."
