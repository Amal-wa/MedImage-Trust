#!/usr/bin/env bash
# Test de fumée de prod par internet, depuis une machine extérieure (runner GitHub, poste) : ce que voit un client.
#
# Usage : scripts/prod/smoke-public.sh <domaine> [fichier-markdown]
#
# Tous les contrôles sont lancés, même après un échec ; chaque résultat est écrit dans un tableau markdown (sortie
# standard, ou le fichier donné, par exemple pour $GITHUB_STEP_SUMMARY). Code de sortie 1 si au moins un échoue.
# Contrôles : santé (api.<domaine>, iam.<domaine>), jeu de clés et métadonnées RFC 8414 d'iam, hôtes distincts (iam
# absent de l'hôte d'api et inversement), HSTS exact (valeur de scripts/wildfly/prod.properties) sur les cinq noms,
# redirection HTTP vers HTTPS, TLS 1.3 négocié, TLS 1.2 refusé, chaîne de certificat, SAN, expiration, CAA, DNSSEC
# (scripts/lib/prod-checks.sh), et un appel d'iam qui lit la base (redirection 303 avec error=access_denied attendue).
set -euo pipefail

MIT_SCRIPT="smoke-public"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/prod-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/prod-checks.sh"

[[ $# -ge 1 && $# -le 2 ]] || die "usage : $0 <domaine> [fichier-markdown]"
DOMAIN="$1"
OUT="${2:-/dev/stdout}"
is_domain_name "$DOMAIN" || die "nom de domaine invalide : « $DOMAIN »"
for tool in curl openssl dig; do
    command -v "$tool" >/dev/null || die "$tool est requis"
done
HSTS_EXPECTED="$(read_prop "${MIT_CLI_DIR}/prod.properties" hsts.value)"
# api et iam : deux hôtes distincts (dossier v2.6, §7.1).
API_HOST="api.${DOMAIN}"
IAM_HOST="iam.${DOMAIN}"
ISSUER="https://${IAM_HOST}"

ROWS=()
FAILED=0

# Lance le contrôle $2… sous le libellé $1 ; la fonction écrit son détail sur la sortie standard.
run_check() {
    local label="$1" detail
    shift
    if detail="$("$@" 2>&1)"; then
        ROWS+=("| ${label} | OK | ${detail//|/\\|} |")
        log "OK : ${label} : ${detail}"
    else
        ROWS+=("| ${label} | **ÉCHEC** | ${detail//|/\\|} |")
        log "ÉCHEC : ${label} : ${detail}"
        FAILED=1
    fi
}

sc_health() {
    local url="$1" body
    body="$(curl -fsS --max-time 15 "$url")" || { echo "$url ne répond pas"; return 1; }
    [[ "$body" == '{"status":"UP"}' ]] || { echo "$url répond « $body »"; return 1; }
    echo "$url → {\"status\":\"UP\"}"
}

sc_jwks() {
    local url="${ISSUER}/.well-known/jwks.json" body
    body="$(curl -fsS --max-time 15 "$url")" || { echo "$url ne répond pas en 200"; return 1; }
    if ! grep -q '"kty":"OKP"' <<<"$body" || ! grep -q '"crv":"Ed25519"' <<<"$body" \
        || ! grep -Eq '"kid":"k4\.pid\.[A-Za-z0-9_-]{44}"' <<<"$body"; then
        echo "$url : aucune clé Ed25519 avec un kid k4.pid"
        return 1
    fi
    if grep -q '"d"' <<<"$body"; then echo "$url publie une partie privée (champ d)"; return 1; fi
    echo "$url → clé Ed25519 (kid k4.pid), sans partie privée"
}

# Métadonnées RFC 8414 : émetteur exact, points d'accès et jwks_uri sur l'hôte d'iam.
sc_metadata() {
    local url="${ISSUER}/.well-known/oauth-authorization-server" body field
    body="$(curl -fsS --max-time 15 "$url")" || { echo "$url ne répond pas en 200"; return 1; }
    for field in "\"issuer\":\"${ISSUER}\"" \
        "\"authorization_endpoint\":\"${ISSUER}/oauth/authorize\"" \
        "\"token_endpoint\":\"${ISSUER}/oauth/token\"" \
        "\"revocation_endpoint\":\"${ISSUER}/oauth/revoke\"" \
        "\"jwks_uri\":\"${ISSUER}/.well-known/jwks.json\""; do
        grep -Fq "$field" <<<"$body" || { echo "$url : champ attendu absent : $field"; return 1; }
    done
    echo "$url → émetteur ${ISSUER}, points d'accès sur ${IAM_HOST}"
}

# Hôtes distincts : chaque chemin d'iam sur l'hôte d'api (et inversement, et sur le domaine nu) répond 404.
sc_host_isolation() {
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
        code="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)"
        [[ "$code" == "404" ]] || { echo "$url répond ${code} au lieu de 404"; return 1; }
    done
    echo "iam absent de ${API_HOST} et du domaine nu, api absent de ${IAM_HOST} et du domaine nu (404)"
}

sc_hsts() {
    local url found
    for url in "https://${API_HOST}/api/health" "${ISSUER}/health" "https://${DOMAIN}/" "https://www.${DOMAIN}/" \
        "https://admin.${DOMAIN}/"; do
        found="$(curl -sS --max-time 15 -o /dev/null -D - "$url" | tr -d '\r' \
            | grep -i '^strict-transport-security:' || true)"
        [[ -n "$found" ]] || { echo "${url} : Strict-Transport-Security absent"; return 1; }
        [[ "${found#*: }" == "$HSTS_EXPECTED" ]] \
            || { echo "${url} : « ${found#*: } » au lieu de « ${HSTS_EXPECTED} »"; return 1; }
    done
    echo "« ${HSTS_EXPECTED} » sur api, iam, domaine nu, www et admin"
}

sc_redirect() {
    local result code location
    result="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code} %{redirect_url}' "http://api.${DOMAIN}/api/health")" \
        || { echo "http://api.${DOMAIN} ne répond pas"; return 1; }
    code="${result%% *}"
    location="${result#* }"
    [[ "$code" =~ ^30[1278]$ && "$location" == https://* ]] || { echo "code $code vers « $location »"; return 1; }
    echo "HTTP → HTTPS ($code)"
}


# Base de données, vue d'internet : un appel d'iam qui lit la base répond l'erreur attendue (303 vers la
# redirect_uri avec error=access_denied), jamais 500 ni une base injoignable (pc_check_database). Client et
# redirect_uri : ceux de prod.properties, comme la PWA.
sc_database() {
    local client redirect
    client="$(read_prop "${MIT_CLI_DIR}/prod.properties" medimage.iam.client-id)"
    redirect="$(read_prop "${MIT_CLI_DIR}/prod.properties" medimage.iam.redirect-uris)"
    redirect="${redirect%%,*}"
    pc_check_database "$ISSUER" "$client" "${redirect//@MIT_DOMAIN@/${DOMAIN}}"
}

sc_tls12_refused() {
    if openssl s_client -connect "api.${DOMAIN}:443" -servername "api.${DOMAIN}" -tls1_2 </dev/null >/dev/null 2>&1; then
        echo "TLS 1.2 accepté (openssl s_client -tls1_2)"
        return 1
    fi
    if curl -sS --max-time 15 --tlsv1.2 --tls-max 1.2 -o /dev/null "https://api.${DOMAIN}/api/health" 2>/dev/null; then
        echo "TLS 1.2 accepté (curl --tls-max 1.2)"
        return 1
    fi
    echo "TLS 1.2 refusé (openssl et curl)"
}

main() {
    log "test de fumée public de ${DOMAIN}"
    run_check "santé ${API_HOST}" sc_health "https://${API_HOST}/api/health"
    run_check "santé ${IAM_HOST}" sc_health "${ISSUER}/health"
    run_check "jeu de clés d'iam" sc_jwks
    run_check "métadonnées RFC 8414" sc_metadata
    run_check "hôtes api et iam distincts" sc_host_isolation
    run_check "HSTS" sc_hsts
    run_check "HTTP vers HTTPS" sc_redirect
    run_check "TLS 1.3 négocié ${API_HOST}" pc_check_tls13 "$API_HOST"
    run_check "TLS 1.3 négocié ${IAM_HOST}" pc_check_tls13 "$IAM_HOST"
    run_check "TLS 1.2 refusé" sc_tls12_refused
    run_check "chaîne ${API_HOST}" pc_check_chain "$API_HOST"
    run_check "chaîne ${IAM_HOST}" pc_check_chain "$IAM_HOST"
    run_check "chaîne ${DOMAIN}" pc_check_chain "${DOMAIN}"
    run_check "SAN ${API_HOST}" pc_check_san "$DOMAIN" "$API_HOST"
    run_check "SAN ${IAM_HOST}" pc_check_san "$DOMAIN" "$IAM_HOST"
    run_check "expiration > ${PC_MIN_DAYS} jours" pc_check_expiry "$API_HOST"
    run_check "CAA" pc_check_caa "$DOMAIN"
    run_check "DNSSEC" pc_check_dnssec "$DOMAIN" "$API_HOST" "$IAM_HOST" "www.${DOMAIN}" "admin.${DOMAIN}"
    run_check "base de données (iam)" sc_database

    {
        echo "| Contrôle | Résultat | Détail |"
        echo "|---|---|---|"
        printf '%s\n' "${ROWS[@]}"
    } >> "$OUT"
    (( FAILED == 0 )) || die "test de fumée public : au moins un contrôle échoue"
    log "test de fumée public de ${DOMAIN} : tout est au vert"
}

main
