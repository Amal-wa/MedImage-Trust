#!/usr/bin/env bash
# Complète au besoin le magasin de clés d'iam (migrate_iam_keys, idempotent ; en prod, activate.sh l'a déjà fait avant
# la bascule, rien à faire ici), déploie les deux WAR et la PWA sur l'instance WildFly active, recharge, puis lance le
# test de fumée (en prod : base active, locale, migrations à jour, appel public qui lit la base).
#
# Usage : scripts/deploy.sh <dev|prod>
#
# Variables : MIT_BASE (défaut /opt/medimage), MIT_WILDFLY_HOME (défaut $MIT_BASE/wildfly), MIT_DOMAIN (prod),
# MIT_API_WAR et MIT_IAM_WAR (défaut : middleware/api/target/api-1.0.war et middleware/iam/target/iam-1.0.war),
# MIT_IAM_CLI_LIB (défaut : middleware/iam/target/cli-lib, outil de migration du magasin de clés d'iam),
# MIT_FRONTEND_DIST (défaut : frontend/dist ; build de production de la PWA, obligatoire),
# MIT_ETABLISSEMENTS_FILE (liste des établissements proposés à la connexion, publiée en /etablissements.json ;
# défaut : scripts/dev/etablissements.json en dev, frontend/etablissements.json de la version livrée en prod, écrit
# par le job deploy-prod depuis la variable MIT_ETABLISSEMENTS de l'environnement GitHub « prod »).
# Le test de fumée échoue au premier écart (code de sortie 1).
set -euo pipefail

MIT_SCRIPT="deploy"
# shellcheck source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
# shellcheck source=lib/prod-checks.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/prod-checks.sh"
# shellcheck source=lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/db.sh"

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
if [[ "$ENV_NAME" == "dev" ]]; then
    ETAB_FILE="${MIT_ETABLISSEMENTS_FILE:-${MIT_REPO}/scripts/dev/etablissements.json}"
else
    ETAB_FILE="${MIT_ETABLISSEMENTS_FILE:-${MIT_REPO}/frontend/etablissements.json}"
fi
WWW_ORIGIN="https://www.${DOMAIN}"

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

# Avant tout déploiement : build de production de la PWA et liste des établissements présents et valides.
check_frontend_inputs() {
    local reason
    [[ -f "${DIST}/index.html" && -f "${DIST}/sw.js" ]] \
        || die "build de la PWA absent ou incomplet : $DIST (construire d'abord : npm --prefix frontend ci && npm --prefix frontend run build)"
    [[ -f "$ETAB_FILE" ]] || die "liste des établissements absente : $ETAB_FILE (MIT_ETABLISSEMENTS_FILE ; voir docs/mise-en-production.md)"
    reason="$(validate_etablissements "$ETAB_FILE")" || die "liste des établissements invalide ($ETAB_FILE) : $reason"
}

deploy_frontend() {
    local target="${MIT_SITES_DIR}/www"
    mkdir -p "$target"
    log "copie de la PWA ($DIST) dans $target, liste des établissements ($ETAB_FILE)"
    find "$target" -mindepth 1 -delete
    cp -R "${DIST}/." "$target/"
    install -m 644 "$ETAB_FILE" "${target}/etablissements.json"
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

# En-têtes de la PWA sur www (SEC-W01, frontend/security/www-headers.<env>.cli) : CSP présente une seule fois, avec
# frame-ancestors 'none', Trusted Types, les origines api et iam de l'environnement, sans 'unsafe-inline' ni
# 'unsafe-eval' ; Referrer-Policy, COOP et CORP exacts.
check_www_headers() {
    local headers csp
    headers="$(headers_of "${WWW_ORIGIN}/")"
    [[ "$(grep -c '^content-security-policy:' <<<"$headers")" == "1" ]] \
        || fail "Content-Security-Policy absente ou en double sur www"
    csp="$(grep '^content-security-policy:' <<<"$headers")"
    grep -Fq "frame-ancestors 'none'" <<<"$csp" || fail "CSP de www sans frame-ancestors 'none' : $csp"
    grep -Fq "require-trusted-types-for 'script'" <<<"$csp" || fail "CSP de www sans Trusted Types : $csp"
    grep -Fq "connect-src 'self' https://api.${DOMAIN} https://iam.${DOMAIN}" <<<"$csp" \
        || fail "CSP de www : connect-src ne nomme pas api.${DOMAIN} et iam.${DOMAIN} : $csp"
    if grep -Eq "unsafe-inline|unsafe-eval" <<<"$csp"; then
        fail "CSP de www avec unsafe-inline ou unsafe-eval : $csp"
    fi
    grep -Eq '^referrer-policy: *no-referrer$' <<<"$headers" || fail "Referrer-Policy: no-referrer absent sur www"
    grep -Eq '^cross-origin-opener-policy: *same-origin$' <<<"$headers" || fail "Cross-Origin-Opener-Policy absent sur www"
    grep -Eq '^cross-origin-resource-policy: *same-origin$' <<<"$headers" || fail "Cross-Origin-Resource-Policy absent sur www"
    log "OK : www : CSP (frame-ancestors 'none', Trusted Types, sans unsafe-inline), Referrer-Policy, COOP, CORP"
}

# La vraie PWA est servie sur www (F-M1), et non la page de remplacement : point de montage React, script du build,
# service worker ; la liste des établissements publiée est celle du déploiement, valide (F-L8).
check_pwa() {
    local body served code
    body="$(curl -fsS "${CURL_TLS[@]}" --max-time 10 "${WWW_ORIGIN}/")" || fail "${WWW_ORIGIN}/ ne répond pas"
    if grep -q "Page de remplacement" <<<"$body"; then
        fail "${WWW_ORIGIN}/ sert la page de remplacement au lieu de la PWA"
    fi
    grep -q '<div id="root"></div>' <<<"$body" || fail "${WWW_ORIGIN}/ : point de montage de la PWA absent"
    grep -Eq '<script type="module"[^>]* src="/assets/index-[A-Za-z0-9_-]+\.js"' <<<"$body" \
        || fail "${WWW_ORIGIN}/ : script du build de la PWA absent"
    code="$(status_of "${WWW_ORIGIN}/sw.js")"
    [[ "$code" == "200" ]] || fail "${WWW_ORIGIN}/sw.js répond $code au lieu de 200"
    served="$(mktemp)"
    curl -fsS "${CURL_TLS[@]}" --max-time 10 -o "$served" "${WWW_ORIGIN}/etablissements.json" \
        || { rm -f "$served"; fail "${WWW_ORIGIN}/etablissements.json ne répond pas"; }
    cmp -s "$served" "$ETAB_FILE" || { rm -f "$served"; fail "${WWW_ORIGIN}/etablissements.json diffère de $ETAB_FILE"; }
    validate_etablissements "$served" >/dev/null || { rm -f "$served"; fail "${WWW_ORIGIN}/etablissements.json invalide"; }
    rm -f "$served"
    log "OK : www sert la PWA (build, service worker) et la liste des établissements du déploiement"
}

# En-têtes d'un préflight CORS (minuscules, avec la ligne d'état) : URL $1, origine $2, méthode demandée $3, en-têtes
# demandés $4.
preflight_of() {
    curl -sS "${CURL_TLS[@]}" --max-time 10 -o /dev/null -D - -X OPTIONS -H "Origin: $2" \
        -H "Access-Control-Request-Method: $3" -H "Access-Control-Request-Headers: $4" "$1" \
        | tr -d '\r' | tr '[:upper:]' '[:lower:]'
}

# Origines permises par iam (medimage.iam.allowed-origins) : un rafraîchissement depuis admin.<domaine> est refusé
# par le contrôle d'origine (403), le même depuis www passe ce contrôle (400 invalid_grant : aucun cookie envoyé).
check_iam_origins() {
    local url="https://${IAM_HOST}/oauth/token" client origin expected code
    client="$(read_prop "${MIT_CLI_DIR}/${ENV_NAME}.properties" medimage.iam.client-id)"
    for origin in "https://admin.${DOMAIN}" "$WWW_ORIGIN"; do
        expected=400
        [[ "$origin" == "$WWW_ORIGIN" ]] || expected=403
        code="$(curl -sS "${CURL_TLS[@]}" --max-time 10 -o /dev/null -w '%{http_code}' -H "Origin: ${origin}" \
            --data-urlencode "grant_type=refresh_token" --data-urlencode "client_id=${client}" "$url" 2>/dev/null)" \
            || code="000"
        [[ "$code" == "$expected" ]] || fail "rafraîchissement depuis ${origin} : $code au lieu de $expected"
    done
    log "OK : iam : origine ${WWW_ORIGIN} seule permise (admin.${DOMAIN} : 403)"
}

# CORS de la PWA sur api et iam (F-M2, scripts/wildfly/cors.cli) : le préflight d'un upload depuis www passe (2xx,
# origine exacte, cookies, repr-digest autorisé ; retry-after, x-correlation-id et www-authenticate exposés) ; depuis une
# autre origine (admin, sous-domaine voisin, site étranger), aucun en-tête CORS : le navigateur refuse.
check_cors() {
    local url headers origin
    for url in "https://${API_HOST}/api/health" "https://${IAM_HOST}/oauth/token"; do
        headers="$(preflight_of "$url" "$WWW_ORIGIN" POST "authorization,content-type,repr-digest")"
        grep -Eq '^http/[0-9.]+ 20[04]' <<<"$headers" || fail "préflight depuis www vers $url : $(head -n 1 <<<"$headers")"
        grep -Fxq "access-control-allow-origin: ${WWW_ORIGIN,,}" <<<"$headers" \
            || fail "préflight depuis www vers $url : Access-Control-Allow-Origin absent ou différent"
        grep -Eq '^access-control-allow-credentials: *true$' <<<"$headers" \
            || fail "préflight depuis www vers $url : Access-Control-Allow-Credentials absent"
        grep -Eq '^access-control-allow-headers:.*repr-digest' <<<"$headers" \
            || fail "préflight depuis www vers $url : repr-digest non autorisé"
        grep -Eq '^access-control-expose-headers:.*retry-after.*x-correlation-id.*www-authenticate' <<<"$headers" \
            || fail "réponse vers $url : retry-after, x-correlation-id ou www-authenticate non exposés"
        for origin in "https://admin.${DOMAIN}" "https://wwwx${DOMAIN}" "https://www.${DOMAIN}.example" \
            "https://medimage-cors-test.example"; do
            headers="$(preflight_of "$url" "$origin" POST "authorization,content-type,repr-digest")"
            if grep -q '^access-control-allow-origin:' <<<"$headers"; then
                fail "préflight depuis $origin vers $url accepté : $(grep '^access-control-allow-origin:' <<<"$headers")"
            fi
        done
    done
    log "OK : CORS : préflight d'upload depuis ${WWW_ORIGIN} accepté sur api et iam ; autres origines refusées"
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

# Base de prod, sur le serveur : PostgreSQL actif, à l'écoute de l'interface locale seulement, et aucune migration en
# attente ni en échec (commande info de l'outil de migration, compte d'administration en lecture de l'historique). Puis, par l'adresse publique d'iam, un appel qui lit
# la base répond l'erreur attendue, jamais 500 ni 503 (pc_check_database).
check_database() {
    local major url port lines local_addr bad="" info detail client redirect
    major="$(read_prop "${MIT_CLI_DIR}/versions.properties" POSTGRESQL_MAJOR)"
    systemctl is-active --quiet "postgresql@${major}-main.service" \
        || fail "PostgreSQL ${major} n'est pas actif (postgresql@${major}-main.service)"
    url="$(read_prop "${MIT_CLI_DIR}/${ENV_NAME}.properties" db.url)"
    [[ "$url" =~ ^jdbc:postgresql://localhost:([0-9]+)/ ]] || fail "db.url ne désigne pas localhost : $url"
    port="${BASH_REMATCH[1]}"
    lines="$(ss -ltnH "sport = :${port}")"
    [[ -n "$lines" ]] || fail "PostgreSQL n'écoute pas sur le port ${port}"
    while read -r _ _ _ local_addr _; do
        case "${local_addr%:*}" in
            127.0.0.1|'[::1]') ;;
            *) bad+="${local_addr} " ;;
        esac
    done <<<"$lines"
    [[ -z "$bad" ]] || fail "PostgreSQL écoute hors de l'interface locale : ${bad}"
    log "OK : PostgreSQL ${major} actif, à l'écoute de $(awk '{print $4}' <<<"$lines" | tr '\n' ' ')seulement"
    # Outil de migration de la version déployée (releases/<sha>/middleware/db/target), livré avec elle.
    # Compte d'administration (lecture de l'historique) : hors fenêtre, le propriétaire ne peut pas se connecter.
    db_reader_connection "${MIT_CLI_DIR}/${ENV_NAME}.properties"
    info="$(db_check_info "$MIT_REPO")" || { rm -f "$MIT_DB_CONNECTION"; fail "info des migrations : $info"; }
    rm -f "$MIT_DB_CONNECTION"
    unset MIT_DB_CONNECTION
    log "OK : info des migrations : $info"
    client="$(read_prop "${MIT_CLI_DIR}/${ENV_NAME}.properties" medimage.iam.client-id)"
    redirect="$(read_prop "${MIT_CLI_DIR}/${ENV_NAME}.properties" medimage.iam.redirect-uris)"
    redirect="${redirect%%,*}"
    redirect="${redirect//@MIT_DOMAIN@/${DOMAIN}}"
    detail="$(pc_check_database "$ISSUER_EXPECTED" "$client" "$redirect" "${CURL_TLS[@]}")" || fail "$detail"
    log "OK : $detail"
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
    check_database
}

main() {
    [[ -x "${HOME_WF}/bin/jboss-cli.sh" ]] || die "WildFly introuvable : $HOME_WF (lancer d'abord install-wildfly.sh)"
    log "déploiement ${ENV_NAME} sur $HOME_WF (domaine ${DOMAIN})"
    # Magasin de clés d'iam au format d'iam sans état avant le test de fumée (idempotent ; rien à faire en général).
    migrate_iam_keys "$HOME_WF" "$ENV_NAME"
    check_frontend_inputs
    # Serveur en cours de démarrage ou de rechargement (retour arrière après un échec) : attendu avant toute écriture.
    wait_running "$HOME_WF"
    deploy_wars
    deploy_frontend
    # En-têtes de la PWA et CORS (idempotents) : un serveur installé avant ces réglages les reçoit aussi.
    apply_web_config "$HOME_WF" "$ENV_NAME"
    reload_wildfly "$HOME_WF"

    log "test de fumée"
    check_handshake
    check_health "https://${API_HOST}/api/health"
    check_health "https://${IAM_HOST}/health"
    check_jwks
    check_metadata
    check_host_isolation
    check_headers
    check_www_headers
    check_pwa
    check_cors
    check_iam_origins
    check_redirect
    check_tls
    check_whoami
    if [[ "$ENV_NAME" == "prod" ]]; then
        check_prod_only
    fi
    log "déploiement ${ENV_NAME} réussi : test de fumée au vert"
}

main
