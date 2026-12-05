#!/usr/bin/env bash
# Magasin de clés d'iam pour le DÉVELOPPEMENT : PKCS#12 avec une clé de signature Ed25519 (active tout de suite,
# alias mit-sign-<secondes Unix>), une clé symétrique de 256 bits des codes et jetons de rafraîchissement (alias
# mit-local-<secondes Unix>), la clé AES-256 du TOTP (alias mit-totp-aes) et la clé HMAC-SHA256 des compteurs de
# ralentissement (alias mit-throttle-hmac), générées par keytool (JDK).
#
# Usage : scripts/dev/iam-keys.sh
#   Dossier : $MEDIMAGE_DEV_KEYS_DIR, sinon .dev/iam/ à la racine du dépôt (ignoré par git : vérifié ci-dessous).
#   Le mot de passe est tiré au hasard et écrit dans keystore.env (droits 600), jamais affiché ni versionné.
#   Ensuite : export $(cat .dev/iam/keystore.env) et -Dmedimage.iam.keystore.path=.dev/iam/iam-keys.p12
# Ne jamais utiliser ce magasin en production (voir scripts/wildfly/iam-keys.cli).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIR="${MEDIMAGE_DEV_KEYS_DIR:-$ROOT/.dev/iam}"
STORE="$DIR/iam-keys.p12"
ENV_FILE="$DIR/keystore.env"
KEYTOOL="keytool"
if [[ -n "${JAVA_HOME:-}" ]]; then
    KEYTOOL="$JAVA_HOME/bin/keytool"
fi

if [[ -e "$STORE" ]]; then
    echo "Magasin déjà présent : $STORE (rien à faire ; supprimez-le pour en créer un neuf)."
    exit 0
fi

umask 077
mkdir -p "$DIR"

# Dans le dépôt, le dossier doit être ignoré par git AVANT d'y écrire une clé.
case "$DIR" in
    "$ROOT"/*)
        if ! git -C "$ROOT" check-ignore -q "$STORE"; then
            echo "ERREUR : $STORE ne serait pas ignoré par git ; aucune clé créée." >&2
            exit 1
        fi
        ;;
esac

password="$(head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
export MEDIMAGE_IAM_KEYSTORE_PASSWORD="$password"
now="$(date +%s)"

"$KEYTOOL" -genkeypair -keyalg Ed25519 -alias "mit-sign-$now" -dname "CN=medimage-iam-dev" -validity 3650 \
    -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
"$KEYTOOL" -genseckey -keyalg AES -keysize 256 -alias mit-totp-aes \
    -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
"$KEYTOOL" -genseckey -keyalg AES -keysize 256 -alias "mit-local-$now" \
    -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
"$KEYTOOL" -genseckey -keyalg HmacSHA256 -keysize 256 -alias mit-throttle-hmac \
    -storetype PKCS12 -keystore "$STORE" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
printf 'MEDIMAGE_IAM_KEYSTORE_PASSWORD=%s\n' "$password" > "$ENV_FILE"
chmod 600 "$STORE" "$ENV_FILE"

echo "Magasin de dev créé : $STORE"
echo "Mot de passe : $ENV_FILE (droits 600). Clé de signature active : mit-sign-$now."
