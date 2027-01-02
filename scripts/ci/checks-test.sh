#!/usr/bin/env bash
# CI (job « update-wildfly ») et poste : contrôles du test de fumée, magasin de clés d'iam et filtre de désérialisation, sans
# serveur, quelques secondes.
#   whoami : pc_check_whoami (lib/prod-checks.sh) n'accepte que 401 en application/problem+json, sans trace ; 404 est un échec ;
#   clés   : check_iam_keys (lib/common.sh) accepte un magasin créé par iam-rotate-key.sh --init, et refuse un magasin absent,
#            illisible (mot de passe faux ou absent, fichier coupé) ou privé d'une des quatre clés ; rien n'est écrit ;
#   filtre : liste de wildfly/serial-filter.txt valide et fermée ; bloc de standalone.conf idempotent, relu par le shell comme au
#            démarrage de WildFly ; vrai java : objet hors liste refusé, limites tenues ; absence ou différence du filtre dans la JVM
#            en service vue par serial_filter_active.
# Simulés : curl, jboss-cli.
#
# Usage : scripts/ci/checks-test.sh
# Prérequis : java 25.
set -euo pipefail

MIT_SCRIPT="checks-test"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/prod-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/prod-checks.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ok() {
    log "OK : $*"
}

# --- whoami ---------------------------------------------------------------------------------------------------------

# curl simulé : corps $FAKE_BODY dans le fichier de -o, « code type » sur la sortie ; $FAKE_CODE vide : aucune réponse.
curl() {
    local out=""
    while (( $# )); do
        [[ "$1" != "-o" ]] || out="$2"
        shift
    done
    [[ -n "$FAKE_CODE" ]] || return 7
    printf '%s' "$FAKE_BODY" > "$out"
    printf '%s %s' "$FAKE_CODE" "$FAKE_TYPE"
}

whoami_case() {
    local label="$1" want="$2" got=accepté
    FAKE_CODE="$3" FAKE_TYPE="$4" FAKE_BODY="$5"
    pc_check_whoami "https://api.medimage.test" > "$WORK/detail" || got=refusé
    [[ "$got" == "$want" ]] || die "whoami, ${label} : ${want} attendu, ${got} ($(cat "$WORK/detail"))"
    ok "whoami, ${label} : ${got}"
}

PROBLEM='{"type":"about:blank","title":"Authentification requise","status":401}'
whoami_case "401 problem+json" accepté 401 application/problem+json "$PROBLEM"
whoami_case "401 problem+json avec jeu de caractères" accepté 401 "application/problem+json;charset=UTF-8" "$PROBLEM"
whoami_case "404 (point d'accès absent)" refusé 404 application/problem+json "$PROBLEM"
grep -q "répond 404 au lieu de 401" "$WORK/detail" || die "whoami : message du 404 : $(cat "$WORK/detail")"
whoami_case "404 sans corps" refusé 404 "" ""
whoami_case "200" refusé 200 application/json '{}'
whoami_case "500" refusé 500 application/problem+json "$PROBLEM"
whoami_case "401 en HTML" refusé 401 text/html "<html></html>"
whoami_case "401 avec une trace d'appel" refusé 401 application/problem+json '{"title":"tn.medimagetrust.X(X.java:12)"}'
whoami_case "aucune réponse" refusé "" "" ""
unset -f curl

# --- magasin de clés d'iam ------------------------------------------------------------------------------------------

MIT_IAM_DIR="$WORK/iam"
if command -v cygpath > /dev/null 2>&1; then
    MIT_IAM_DIR="$(cygpath -m "$MIT_IAM_DIR")"
fi
KS="${MIT_IAM_DIR}/iam-keys.p12"
mkdir -p "$MIT_IAM_DIR"
openssl rand -hex 24 > "${MIT_IAM_DIR}/keystore.pass"
MEDIMAGE_IAM_KEYSTORE_PASSWORD="$(cat "${MIT_IAM_DIR}/keystore.pass")"
export MEDIMAGE_IAM_KEYSTORE_PASSWORD
bash "${MIT_CLI_DIR}/iam-rotate-key.sh" "$KS" --init > /dev/null 2>&1 || die "magasin d'essai non créé"
cp "$KS" "$WORK/complet.p12"
cp "${MIT_IAM_DIR}/keystore.pass" "$WORK/bon.pass"

# check_iam_keys refuse, avec le message $2, et n'écrit rien ; le bon magasin est remis ensuite.
keys_refused() {
    local before
    before="$(find "$MIT_IAM_DIR" -type f -exec sha256sum {} +)"
    if ( check_iam_keys ) 2> "$WORK/cles.log"; then die "magasin de clés ${1} : accepté"; fi
    grep -qF "$2" "$WORK/cles.log" || die "magasin de clés ${1} : message $(cat "$WORK/cles.log")"
    [[ "$(find "$MIT_IAM_DIR" -type f -exec sha256sum {} +)" == "$before" ]] || die "magasin de clés ${1} : fichiers modifiés"
    ok "magasin de clés ${1} : refusé"
    cp "$WORK/complet.p12" "$KS"
    cp "$WORK/bon.pass" "${MIT_IAM_DIR}/keystore.pass"
}

( check_iam_keys ) 2> "$WORK/cles.log" || die "magasin complet refusé : $(cat "$WORK/cles.log")"
cmp -s "$KS" "$WORK/complet.p12" || die "magasin complet modifié"
ok "magasin de clés complet : accepté, inchangé"
rm "$KS"
keys_refused "absent" "magasin de clés d'iam absent"
rm "${MIT_IAM_DIR}/keystore.pass"
keys_refused "sans mot de passe" "mot de passe du magasin de clés d'iam absent"
echo faux > "${MIT_IAM_DIR}/keystore.pass"
keys_refused "illisible (mot de passe faux)" "magasin de clés d'iam illisible"
head -c 200 "$WORK/complet.p12" > "$KS"
keys_refused "illisible (fichier coupé)" "magasin de clés d'iam illisible"
while read -r entry; do
    keytool -delete -alias "$entry" -storetype PKCS12 -keystore "$KS" \
        -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD > /dev/null 2>&1 || die "clé d'essai non retirée : ${entry}"
    keys_refused "incomplet (sans ${entry%-[0-9]*})" "incomplet (${KS}) : ${entry%-[0-9]*} absente(s)"
done < <(keytool -list -storetype PKCS12 -keystore "$WORK/complet.p12" \
    -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD 2> /dev/null | grep -oE '^mit-[a-z0-9-]+')
unset MEDIMAGE_IAM_KEYSTORE_PASSWORD

# --- filtre de désérialisation --------------------------------------------------------------------------------------

FILTER="$(serial_filter)"
[[ "$FILTER" == *';!*' && "$FILTER" == *maxdepth=* && "$FILTER" == *maxrefs=* && "$FILTER" == *maxbytes=* && "$FILTER" == *maxarray=* ]] \
    || die "filtre sans limites ou sans refus final : $FILTER"
ok "liste fermée : ${FILTER}"

# Une liste sans refus final, à joker, ou avec un caractère que le shell interprète, n'est jamais posée.
REAL_CLI_DIR="$MIT_CLI_DIR"
MIT_CLI_DIR="$WORK"
# shellcheck disable=SC2016
for bad in 'maxdepth=5' '*' 'java.**\n!*' 'maxdepth=5\n!*\n*' 'x$(id)\n!*' 'x`id`\n!*' "x'y\n!*" ''; do
    printf '%b\n' "$bad" > "$WORK/serial-filter.txt"
    if ( serial_filter ) > /dev/null 2>&1; then die "liste acceptée à tort : ${bad}"; fi
done
ok "liste ouverte, à joker ou mal formée : refusée"
MIT_CLI_DIR="$REAL_CLI_DIR"

mkdir -p "$WORK/wildfly/bin"
printf 'JAVA_OPTS="-Xms64m"\n' > "$WORK/wildfly/bin/standalone.conf"
[[ "$(tune_serial_filter "$WORK/wildfly")" == "modifié" ]] || die "bloc du filtre non écrit"
[[ "$(tune_serial_filter "$WORK/wildfly")" == "inchangé" ]] || die "bloc du filtre non idempotent"
# Même lecture que standalone.sh : le fichier est chargé, puis JAVA_OPTS est relu par eval.
unset JAVA_OPTS
# shellcheck source=/dev/null
source "$WORK/wildfly/bin/standalone.conf"
eval "printf '%s\n' ${JAVA_OPTS}" > "$WORK/args"
grep -qxF -- "-Djdk.serialFilter=${FILTER}" "$WORK/args" || die "filtre altéré par le shell : $(cat "$WORK/args")"
ok "bloc de standalone.conf : idempotent, transmis tel quel à java"

PROBE="${MIT_REPO}/scripts/ci/SerialFilterProbe.java"
if command -v cygpath > /dev/null 2>&1; then
    PROBE="$(cygpath -m "$PROBE")"
fi
java "-Djdk.serialFilter=${FILTER}" "$PROBE" > "$WORK/probe" || die "filtre : $(cat "$WORK/probe")"
ok "java : objets hors liste et trop grands refusés, le reste accepté"
if java "$PROBE" > "$WORK/probe"; then die "la preuve réussit sans filtre : elle ne prouve rien"; fi
ok "sans filtre, la même preuve échoue"

# JVM en service : jboss-cli simulé rend les propriétés du processus.
jboss_cli() {
    printf '{\n    "outcome" : "success",\n    "result" : {"java.vm.name" : "x", "jdk.serialFilter" : "%s"}\n}\n' "$SEEN"
}
SEEN="$FILTER"
serial_filter_active "$WORK/wildfly" || die "filtre actif non reconnu"
SEEN="${FILTER//\//\\/}"
serial_filter_active "$WORK/wildfly" || die "filtre actif non reconnu, avec des barres échappées"
for SEEN in "" "!org.exemple.Classe" "maxdepth=5;*" "${FILTER%;!\*}"; do
    if serial_filter_active "$WORK/wildfly"; then die "autre filtre pris pour celui du dépôt : ${SEEN}"; fi
done
jboss_cli() { return 1; }
if serial_filter_active "$WORK/wildfly"; then die "serveur injoignable pris pour un filtre actif"; fi
ok "filtre absent, différent ou illisible dans la JVM en service : signalé"

log "CONTROLES DU TEST DE FUMEE, MAGASIN DE CLES ET FILTRE : TOUS LES TESTS SONT PASSES"
