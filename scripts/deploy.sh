#!/usr/bin/env bash
# Complète au besoin le magasin de clés d'iam (migrate_iam_keys, idempotent), déploie les deux WAR et la PWA sur
# l'instance WildFly active, recharge, puis lance le test de fumée.
#
# Usage : scripts/deploy.sh <dev|prod>
#
# Variables : MIT_BASE (défaut /opt/medimage), MIT_WILDFLY_HOME (défaut $MIT_BASE/wildfly), MIT_DOMAIN (prod),
# MIT_API_WAR et MIT_IAM_WAR (défaut : middleware/api/target/api-1.0.war et middleware/iam/target/iam-1.0.war),
# MIT_IAM_CLI_LIB (défaut : middleware/iam/target/cli-lib, outil de migration du magasin de clés d'iam),
# MIT_FRONTEND_DIST (défaut : frontend/dist).
# Le test de fumée échoue au premier écart (code de sortie 1).
set -euo pipefail

MIT_SCRIPT="deploy"
# shellcheck source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
# shellcheck source=lib/prod-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/prod-checks.sh"

[[ $# -eq 1 ]] || die "usage : $0 <dev|prod>"
ENV_NAME="$1"
check_env "$ENV_NAME"
DOMAIN="$(domain_for "$ENV_NAME")"
# Valeur HSTS attendue : celle de <env>.properties (un seul endroit), appliquée par hsts.cli.
HSTS_EXPECTED="$(read_prop "${MIT_CLI_DIR}/${ENV_NAME}.properties" hsts.value)"
# api et iam : deux hôtes distincts (dossier v2.6, §7.1). L'émetteur d'iam est https://iam.<domaine>.
API_HOST="api.${DOMAIN}"
IAM_HOST="iam.${DOMAIN}"
ISSUER_EXPECTED="https://${IAM_HOST}"
HOME_WF="${MIT_WILDFLY_HOME:-${MIT_BASE}/wildfly}"
API_WAR="${MIT_API_WAR:-${MIT_REPO}/middleware/api/target/api-1.0.war}"
IAM_WAR="${MIT_IAM_WAR:-${MIT_REPO}/middleware/iam/target/iam-1.0.war}"
DIST="${MIT_FRONTEND_DIST:-${MIT_REPO}/frontend/dist}"

# Options curl : en dev, on fait confiance au seul certificat autosigné ; en prod, aux autorités du système.
CURL_TLS=()
if [[ "$ENV_NAME" == "dev" ]]; then
    CURL_TLS=(--cacert "${MIT_TLS_DIR}/medimage-dev.crt")
fi

# Échec du test de fumée : message précis, arrêt immédiat.
fail() {
    die "test de fumée : $*"
}

# --- Déploiement ---------------------------------------------------------------------------------------------------

deploy_wars() {
    local war
    for war in "$API_WAR" "$IAM_WAR"; do
        [[ -f "$war" ]] || die "WAR introuvable : $war (construire d'abord : mvn -B -f middleware/pom.xml package)"
        log "déploiement de $(basename "$war")"
        jboss_cli "$HOME_WF" --command="deploy --force ${war}" >/dev/null
    done
}

deploy_frontend() {
    local target="${MIT_SITES_DIR}/www"
    mkdir -p "$target"
    if [[ -d "$DIST" && -n "$(ls -A "$DIST" 2>/dev/null)" ]]; then
        log "copie de la PWA ($DIST) dans $target"
        find "$target" -mindepth 1 -delete
        cp -R "${DIST}/." "$target/"
    else
        log "AVERTISSEMENT : $DIST absent ou vide ; page de remplacement publiée (signalée comme telle)"
        find "$target" -mindepth 1 -delete
        placeholder_page "${target}/index.html" "www"
    fi
    [[ -f "${MIT_SITES_DIR}/admin/index.html" ]] || placeholder_page "${MIT_SITES_DIR}/admin/index.html" "admin"
}

# --- Test de fumée -------------------------------------------------------------------------------------------------

# En-têtes de réponse (minuscules) d'une requête GET sur l'URL $1.
headers_of() {
    curl -sS "${CURL_TLS[@]}" --max-time 10 -o /dev/null -D - "$1" | tr -d '\r' | tr '[:upper:]' '[:lower:]'
}

check_health() {
    local url="$1" body
    body="$(curl -fsS "${CURL_TLS[@]}" --max-time 10 "$url")" || fail "$url ne répond pas"
    [[ "$body" == '{"status":"UP"}' ]] || fail "$url répond « $body » au lieu de {\"status\":\"UP\"}"
    log "OK : $url → {\"status\":\"UP\"}"
}

# En-têtes communs aux quatre hôtes ($1 : nom de l'hôte, $2 : ses en-têtes) : nosniff (durcissement de add-api.cli
# pour api et iam), et aucun en-tête qui révèle le serveur ou sa version (durcissement de default-host.cli).
check_common_headers() {
    local host="$1" headers="$2"
    grep -Eq '^x-content-type-options: *nosniff' <<<"$headers" || fail "X-Content-Type-Options: nosniff absent sur $host"
    if grep -q '^x-powered-by:' <<<"$headers"; then
        fail "X-Powered-By présent sur $host : $(grep '^x-powered-by:' <<<"$headers")"
    fi
    if grep -Eq '^server: *[^ ]' <<<"$headers"; then
        fail "en-tête Server présent sur $host : $(grep '^server:' <<<"$headers")"
    fi
}

# Strict-Transport-Security présent une seule fois, avec exactement la valeur de <env>.properties (hsts.value).
check_hsts() {
    local host="$1" headers="$2" expected found
    expected="strict-transport-security: ${HSTS_EXPECTED,,}"
    found="$(grep '^strict-transport-security:' <<<"$headers" || true)"
    [[ -n "$found" ]] || fail "Strict-Transport-Security absent sur $host"
    [[ "$found" == "$expected" ]] \
        || fail "Strict-Transport-Security sur $host : « ${found#*: } » au lieu de « ${HSTS_EXPECTED} »"
}

check_headers() {
    local api_headers iam_headers www_headers admin_headers
    api_headers="$(headers_of "https://${API_HOST}/api/health")"
    iam_headers="$(headers_of "https://${IAM_HOST}/health")"
    www_headers="$(headers_of "https://www.${DOMAIN}/")"
    admin_headers="$(headers_of "https://admin.${DOMAIN}/")"
    check_hsts api "$api_headers"
    check_hsts iam "$iam_headers"
    check_hsts www "$www_headers"
    check_hsts admin "$admin_headers"
    grep -Eq '^cache-control:.*no-store' <<<"$api_headers" || fail "Cache-Control: no-store absent sur ${API_HOST}/api/health"
    # NoStoreFilter (medimage-core) doit aussi être découvert dans iam-1.0.war.
    grep -Eq '^cache-control:.*no-store' <<<"$iam_headers" || fail "Cache-Control: no-store absent sur ${IAM_HOST}/health"
    check_common_headers api "$api_headers"
    check_common_headers iam "$iam_headers"
    check_common_headers www "$www_headers"
    check_common_headers admin "$admin_headers"
    log "OK : HSTS « ${HSTS_EXPECTED} » (api, iam, www, admin), Cache-Control: no-store (api, iam) ; nosniff, ni X-Powered-By ni Server (api, iam, www, admin)"
}

# Jeu de clés publiques d'iam (prompt 13), sur l'hôte iam.<domaine> : 200, au moins une clé Ed25519 dont le kid
# est un identifiant PASERK k4.pid, aucune partie privée (champ « d »), Cache-Control: public, max-age=300.
check_jwks() {
    local url="${ISSUER_EXPECTED}/.well-known/jwks.json" body_file result code headers
    body_file="$(mktemp)"
    result="$(curl -sS "${CURL_TLS[@]}" --max-time 10 -o "$body_file" -D - -w '\n%{http_code}' "$url" | tr -d '\r')" \
        || { rm -f "$body_file"; fail "$url ne répond pas"; }
    code="$(tail -n 1 <<<"$result")"
    headers="$(tr '[:upper:]' '[:lower:]' <<<"$result")"
    [[ "$code" == "200" ]] || { rm -f "$body_file"; fail "$url répond $code au lieu de 200 (magasin de clés d'iam ?)"; }
    if ! grep -Eq '"kty":"OKP"' "$body_file" || ! grep -Eq '"crv":"Ed25519"' "$body_file" \
        || ! grep -Eq '"kid":"k4\.pid\.[A-Za-z0-9_-]{44}"' "$body_file"; then
        rm -f "$body_file"
        fail "$url : aucune clé Ed25519 avec un kid k4.pid"
    fi
    if grep -q '"d"' "$body_file"; then
        rm -f "$body_file"
        fail "$url publie une partie privée (champ d)"
    fi
    grep -Eq '^cache-control:.*public.*max-age=300' <<<"$headers" \
        || { rm -f "$body_file"; fail "$url : Cache-Control: public, max-age=300 absent"; }
    rm -f "$body_file"
    log "OK : $url → clé Ed25519 publiée (kid k4.pid), sans partie privée, cache de 300 s"
}

# Métadonnées du serveur d'autorisation (RFC 8414), sur l'hôte iam.<domaine> : 200, émetteur exact, et chaque
# point d'accès sur ce même hôte. L'émetteur de <env>.properties (lu aussi par api) doit être le même.
check_metadata() {
    local url="${ISSUER_EXPECTED}/.well-known/oauth-authorization-server" configured body field
    configured="$(read_prop "${MIT_CLI_DIR}/${ENV_NAME}.properties" medimage.iam.issuer)"
    configured="${configured//@MIT_DOMAIN@/${DOMAIN}}"
    [[ "$configured" == "$ISSUER_EXPECTED" ]] \
        || fail "medimage.iam.issuer vaut « $configured » au lieu de « $ISSUER_EXPECTED » (${ENV_NAME}.properties)"
    body="$(curl -fsS "${CURL_TLS[@]}" --max-time 10 "$url")" || fail "$url ne répond pas (RFC 8414)"
    for field in "\"issuer\":\"${ISSUER_EXPECTED}\"" \
        "\"authorization_endpoint\":\"${ISSUER_EXPECTED}/oauth/authorize\"" \
        "\"token_endpoint\":\"${ISSUER_EXPECTED}/oauth/token\"" \
        "\"revocation_endpoint\":\"${ISSUER_EXPECTED}/oauth/revoke\"" \
        "\"jwks_uri\":\"${ISSUER_EXPECTED}/.well-known/jwks.json\""; do
        grep -Fq "$field" <<<"$body" || fail "$url : champ attendu absent : $field"
    done
    log "OK : $url → émetteur ${ISSUER_EXPECTED}, points d'accès et jwks_uri sur ${IAM_HOST}"
}

# Code HTTP d'une requête GET sur l'URL $1 (000 si aucune réponse).
status_of() {
    curl -sS "${CURL_TLS[@]}" --max-time 10 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null || true
}

# Hôtes distincts : iam ne répond pas sur l'hôte d'api, api ne répond pas sur l'hôte d'iam, et ni l'un ni l'autre sur
# le domaine nu (hôte par défaut, www). Chaque chemin doit répondre 404, et jamais {"status":"UP"} ni un jeu de clés.
check_host_isolation() {
    local url code
    for url in "https://${API_HOST}/health" \
        "https://${API_HOST}/.well-known/jwks.json" \
        "https://${API_HOST}/.well-known/oauth-authorization-server" \
        "https://${API_HOST}/oauth/token" \
        "https://${API_HOST}/iam/health" \
        "https://${IAM_HOST}/api/health" \
        "https://${IAM_HOST}/api/whoami" \
        "https://${DOMAIN}/api/health" \
        "https://${DOMAIN}/iam/health" \
        "https://${DOMAIN}/health" \
        "https://${DOMAIN}/.well-known/jwks.json"; do
        code="$(status_of "$url")"
        [[ "$code" == "404" ]] || fail "$url répond $code au lieu de 404 (api et iam doivent rester sur deux hôtes distincts)"
    done
    log "OK : hôtes distincts : iam absent de ${API_HOST} et du domaine nu, api absent de ${IAM_HOST} et du domaine nu (404)"
}

check_redirect() {
    local result code location
    result="$(curl -sS --max-time 10 -o /dev/null -w '%{http_code} %{redirect_url}' "http://api.${DOMAIN}/api/health")"
    code="${result%% *}"
    location="${result#* }"
    [[ "$code" =~ ^30[1278]$ ]] || fail "HTTP ne redirige pas (code $code)"
    [[ "$location" == https://* ]] || fail "la redirection HTTP ne mène pas vers HTTPS ($location)"
    log "OK : HTTP → HTTPS ($code vers $location)"
}

# Poignée de main TLS 1.3 brute, avant tout curl : si elle échoue, les erreurs de curl (35 « unexpected eof ») ne
# disent rien de la cause. Aucun contrôle ne lit l'affichage de s_client, qui change d'une version d'OpenSSL à
# l'autre (3.0 sur le serveur Ubuntu 24.04 : ni « Protocol: TLSv1.3 » ni bloc SSL-Session quand l'entrée est fermée
# juste après une poignée de main TLS 1.3 ; 3.5 sur le runner) :
#  - protocole, chaîne et nom : code de sortie de s_client -tls1_3 -verify_return_error -verify_hostname
#    (lib/prod-checks.sh, pc_check_tls13) ; autorités : certificat autosigné en dev, magasin système en prod ;
#  - SAN <domaine> et *.<domaine> : openssl x509 -ext subjectAltName (pc_check_san).
# En dev, connexion à 127.0.0.1:443 avec l'indication SNI api.<domaine> (aucune résolution DNS requise).
check_handshake() {
    local host="api.${DOMAIN}" target="api.${DOMAIN}:443" ca="$PC_CA_FILE" detail
    if [[ "$ENV_NAME" == "dev" ]]; then
        target="127.0.0.1:443"
        ca="${MIT_TLS_DIR}/medimage-dev.crt"
    fi
    detail="$(pc_check_tls13 "$host" "$target" "$ca")" || fail "$detail"
    log "OK : $detail"
    detail="$(pc_check_san "$DOMAIN" "$host" "$target")" || fail "$detail"
    log "OK : $detail"
}

check_tls() {
    # TLS 1.2 doit être refusé, TLS 1.3 accepté.
    if curl -sS "${CURL_TLS[@]}" --max-time 10 --tlsv1.2 --tls-max 1.2 -o /dev/null \
        "https://api.${DOMAIN}/api/health" 2>/dev/null; then
        fail "TLS 1.2 est accepté"
    fi
    local target="api.${DOMAIN}:443"
    [[ "$ENV_NAME" == "dev" ]] && target="127.0.0.1:443"
    if openssl s_client -connect "$target" -servername "api.${DOMAIN}" -tls1_2 </dev/null >/dev/null 2>&1; then
        fail "TLS 1.2 est accepté (openssl s_client -tls1_2)"
    fi
    # Code de sortie seulement (pas l'affichage) : -tls1_3 n'offre que TLS 1.3.
    openssl s_client -connect "$target" -servername "api.${DOMAIN}" -tls1_3 </dev/null >/dev/null 2>&1 \
        || fail "TLS 1.3 n'est pas négocié"
    log "OK : TLS 1.2 refusé, TLS 1.3 négocié"
}

check_whoami() {
    local body_file result code type
    body_file="$(mktemp)"
    result="$(curl -sS "${CURL_TLS[@]}" --max-time 10 -o "$body_file" -w '%{http_code} %{content_type}' \
        "https://api.${DOMAIN}/api/whoami")"
    code="${result%% *}"
    type="${result#* }"
    # TODO(prompt-12) : rendre ce contrôle strict (supprimer la tolérance du 404 une fois /api/whoami livré).
    if [[ "$code" == "404" ]]; then
        rm -f "$body_file"
        echo "::warning::endpoint whoami absent (prompt 12)"
        log "avertissement : /api/whoami répond 404, endpoint whoami absent (prompt 12) ; contrôle non bloquant"
        return 0
    fi
    if [[ "$code" != "401" ]]; then
        rm -f "$body_file"
        fail "/api/whoami sans jeton répond $code au lieu de 401 (socle du prompt 12)"
    fi
    [[ "$type" == application/problem+json* ]] || { rm -f "$body_file"; fail "/api/whoami : type $type au lieu de application/problem+json"; }
    if grep -Eq 'Exception|	at |\.java:[0-9]+' "$body_file"; then
        rm -f "$body_file"
        fail "/api/whoami : la réponse contient une trace d'appel"
    fi
    rm -f "$body_file"
    log "OK : /api/whoami sans jeton → 401 application/problem+json, sans trace"
}

# Contrôles de prod (scripts/lib/prod-checks.sh), à la place de l'agrafage OCSP (fin d'OCSP chez Let's Encrypt) :
# chaîne vérifiée contre le magasin système (api, iam et domaine nu), SAN, expiration à plus de 14 jours, CAA limité à
# letsencrypt.org, DNSSEC validé par un résolveur validant.
check_prod_only() {
    local host detail
    command -v dig >/dev/null || fail "dig est requis en prod (paquet dnsutils / bind9-dnsutils)"
    for host in "$API_HOST" "$IAM_HOST" "$DOMAIN"; do
        detail="$(pc_check_chain "$host")" || fail "$detail"
        log "OK : $detail"
    done
    for host in "$API_HOST" "$IAM_HOST"; do
        detail="$(pc_check_san "$DOMAIN" "$host")" || fail "$detail"
        log "OK : $detail"
    done
    detail="$(pc_check_expiry "api.${DOMAIN}")" || fail "$detail"
    log "OK : $detail"
    detail="$(pc_check_caa "$DOMAIN")" || fail "$detail"
    log "OK : $detail"
    detail="$(pc_check_dnssec "$DOMAIN" "$API_HOST" "$IAM_HOST")" || fail "$detail"
    log "OK : $detail"
}

main() {
    [[ -x "${HOME_WF}/bin/jboss-cli.sh" ]] || die "WildFly introuvable : $HOME_WF (lancer d'abord install-wildfly.sh)"
    log "déploiement ${ENV_NAME} sur $HOME_WF (domaine ${DOMAIN})"
    # Magasin de clés d'iam au format d'iam sans état avant le test de fumée (idempotent ; rien à faire en général).
    migrate_iam_keys "$HOME_WF" "$ENV_NAME"
    deploy_wars
    deploy_frontend
    reload_wildfly "$HOME_WF"

    log "test de fumée"
    check_handshake
    check_health "https://${API_HOST}/api/health"
    check_health "https://${IAM_HOST}/health"
    check_jwks
    check_metadata
    check_host_isolation
    check_headers
    check_redirect
    check_tls
    check_whoami
    if [[ "$ENV_NAME" == "prod" ]]; then
        check_prod_only
    fi
    log "déploiement ${ENV_NAME} réussi : test de fumée au vert"
}

main
