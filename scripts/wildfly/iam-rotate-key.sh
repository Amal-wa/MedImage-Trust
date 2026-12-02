#!/usr/bin/env bash
# Rotation de la clé de signature des jetons d'accès d'iam (prompt 13 ; dossier v2.6 §8.2 : tous les 30 jours).
#
# Rotation en deux temps, sans état à part : la nouvelle paire Ed25519 est ajoutée au magasin PKCS#12 sous l'alias
# mit-sign-<activation>, avec une activation dans 10 min (au moins 5 min, durée du cache de jwks.json chez api).
#   1. tout de suite : iam la PUBLIE dans /.well-known/jwks.json (elle ne signe pas encore) ;
#   2. à l'activation : elle devient la clé courante ; iam écrit l'événement d'audit KEY_ROTATION avant le premier
#      jeton signé ; l'ancienne reste publiée 10 min (durée de vie d'un jeton + 5 min), puis disparaît.
# iam relit le magasin quand il change (au plus toutes les 10 s) ; la ressource Elytron est rechargée (:load).
#
# Usage : scripts/wildfly/iam-rotate-key.sh <magasin.p12> [--init]
#   --init : crée le magasin (première clé active tout de suite, clé AES-256 du TOTP).
# Variables : MEDIMAGE_IAM_KEYSTORE_PASSWORD (obligatoire, jamais en argument), JBOSS_CLI (facultatif : rechargement
# de la ressource Elytron medimage-iam-keys), JAVA_HOME (keytool).
set -euo pipefail

STORE="${1:?usage : iam-rotate-key.sh <magasin.p12> [--init]}"
MODE="${2:-}"
: "${MEDIMAGE_IAM_KEYSTORE_PASSWORD:?MEDIMAGE_IAM_KEYSTORE_PASSWORD requis (jamais en argument)}"
KEYTOOL="keytool"
if [[ -n "${JAVA_HOME:-}" ]]; then
    KEYTOOL="$JAVA_HOME/bin/keytool"
fi
LEAD_SECONDS=600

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
else
    if [[ ! -f "$STORE" ]]; then
        echo "ERREUR : magasin $STORE absent (créer d'abord avec --init)." >&2
        exit 1
    fi
    activation=$((now + LEAD_SECONDS))
fi

"$KEYTOOL" -genkeypair -keyalg Ed25519 -alias "mit-sign-$activation" -dname "CN=medimage-iam" -validity 400 \
    -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
chmod 600 "$STORE"

if [[ -n "${JBOSS_CLI:-}" ]]; then
    "$JBOSS_CLI" --connect --command="/subsystem=elytron/key-store=medimage-iam-keys:load"
fi

echo "Clé mit-sign-$activation ajoutée : publiée maintenant, active le $(date -u -d "@$activation" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "$activation") UTC."
