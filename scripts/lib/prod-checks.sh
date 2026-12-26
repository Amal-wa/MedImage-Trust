#!/usr/bin/env bash
# Contrôles de prod du certificat et du DNS, communs à deploy.sh prod (sur le serveur) et à
# scripts/prod/smoke-public.sh (depuis le runner, par internet) ; contrôles du serveur communs à deploy.sh dev et prod. Tests :
# scripts/ci/checks-test.sh.
# Ce fichier est chargé par « source » : il ne s'exécute pas seul.
# Chaque fonction écrit une ligne de détail sur la sortie standard et renvoie 0 (réussite) ou 1 (échec).
# Ils remplacent le contrôle d'agrafage OCSP : Let's Encrypt a arrêté son service OCSP en 2025 (docs/ci-cd.md).
# shellcheck shell=bash

# Résolveur DNS validant (DNSSEC) : 1.1.1.1 par défaut.
PC_RESOLVER="${MIT_DNS_RESOLVER:-1.1.1.1}"
# Magasin d'autorités du système (Ubuntu : paquet ca-certificates).
PC_CA_FILE="${MIT_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}"
# Durée de validité restante minimale du certificat, en jours.
PC_MIN_DAYS=14
# Seule autorité permise par CAA.
PC_CA_DOMAIN="letsencrypt.org"

# Certificat (PEM) présenté par $1:443 (ou par l'adresse $2, par exemple 127.0.0.1:443), avec l'indication SNI $1.
# Lu par openssl x509, jamais dans l'affichage de s_client (son format change d'une version d'OpenSSL à l'autre).
pc_peer_cert() {
    openssl s_client -connect "${2:-$1:443}" -servername "$1" </dev/null 2>/dev/null | openssl x509 2>/dev/null
}

# Poignée de main TLS 1.3 avec $1 (SNI et nom vérifié), à l'adresse $2 (défaut $1:443), autorités de confiance $3
# (défaut : magasin système). Indépendante du format d'affichage d'openssl (3.0 sur Ubuntu 24.04, 3.5 ensuite) :
# seul le code de sortie de s_client compte.
#  - protocole : -tls1_3 n'offre que TLS 1.3 ; un serveur qui ne le parle pas fait échouer la poignée de main ;
#  - chaîne et nom : -verify_return_error interrompt la poignée de main si la chaîne n'aboutit pas à une autorité de
#    $3 ou si le certificat ne couvre pas $1 (-verify_hostname).
pc_check_tls13() {
    local host="$1" target="${2:-$1:443}" ca="${3:-$PC_CA_FILE}" out
    [[ -r "$ca" ]] || { echo "autorités de confiance illisibles : $ca"; return 1; }
    if ! out="$(openssl s_client -connect "$target" -servername "$host" -tls1_3 -verify_return_error \
        -verify_hostname "$host" -CAfile "$ca" </dev/null 2>&1)"; then
        echo "poignée de main TLS 1.3 refusée sur ${target} (SNI ${host}) : protocole, chaîne ou nom ; $(grep -m1 -iE 'verify error|alert|error' <<<"$out" || echo 'aucun détail')"
        return 1
    fi
    echo "poignée de main TLS 1.3 sur ${target} (SNI ${host}), chaîne et nom vérifiés"
}

# Chaîne valide jusqu'à une autorité du magasin système, nom $1 couvert par le certificat : poignée de main
# interrompue (-verify_return_error) sinon.
pc_check_chain() {
    local host="$1" out
    [[ -r "$PC_CA_FILE" ]] || { echo "magasin d'autorités illisible : $PC_CA_FILE"; return 1; }
    if ! out="$(openssl s_client -connect "${host}:443" -servername "$host" -verify_return_error \
        -verify_hostname "$host" -CAfile "$PC_CA_FILE" </dev/null 2>&1)"; then
        echo "chaîne refusée pour ${host} : $(grep -m1 -E 'verify error|Verify return code' <<<"$out" || echo 'poignée de main impossible')"
        return 1
    fi
    if ! grep -q 'Verify return code: 0 (ok)' <<<"$out"; then
        echo "chaîne non vérifiée pour ${host} : $(grep -m1 'Verify return code' <<<"$out" || echo 'code absent')"
        return 1
    fi
    echo "chaîne valide jusqu'au magasin système, nom ${host} vérifié"
}

# Le certificat présenté par $2 (à l'adresse $3, défaut $2:443) couvre $1 et *.$1 (SAN, noms exacts, lus par
# openssl x509 -ext subjectAltName).
pc_check_san() {
    local domain="$1" host="$2" cert sans
    cert="$(pc_peer_cert "$host" "${3:-}")"
    [[ -n "$cert" ]] || { echo "aucun certificat lu sur ${host}:443"; return 1; }
    sans="$(openssl x509 -noout -ext subjectAltName <<<"$cert" 2>/dev/null | tr ',' '\n' | sed -E 's/^ *//')"
    if ! grep -Fxq "DNS:${domain}" <<<"$sans" || ! grep -Fxq "DNS:*.${domain}" <<<"$sans"; then
        echo "SAN incomplet sur ${host} (attendu : DNS:${domain} et DNS:*.${domain}) : $(tr '\n' ' ' <<<"$sans")"
        return 1
    fi
    echo "SAN : ${domain} et *.${domain}"
}

# Le certificat présenté par $1 expire dans plus de PC_MIN_DAYS jours.
pc_check_expiry() {
    local host="$1" cert end
    cert="$(pc_peer_cert "$host")"
    [[ -n "$cert" ]] || { echo "aucun certificat lu sur ${host}:443"; return 1; }
    end="$(openssl x509 -noout -enddate <<<"$cert" | cut -d= -f2)"
    if ! openssl x509 -noout -checkend $(( PC_MIN_DAYS * 86400 )) <<<"$cert" >/dev/null; then
        echo "le certificat de ${host} expire dans moins de ${PC_MIN_DAYS} jours (${end})"
        return 1
    fi
    echo "expiration : ${end} (plus de ${PC_MIN_DAYS} jours)"
}

# CAA de $1 : au moins une étiquette issue, et toutes les étiquettes issue et issuewild désignent letsencrypt.org.
pc_check_caa() {
    local domain="$1" records line tag value issue_count=0
    records="$(dig +short CAA "$domain" "@${PC_RESOLVER}" 2>/dev/null)"
    [[ -n "$records" ]] || { echo "aucun enregistrement CAA pour ${domain} (résolveur ${PC_RESOLVER})"; return 1; }
    while read -r _ tag value; do
        [[ -n "$tag" ]] || continue
        value="${value//\"/}"
        case "$tag" in
            issue|issuewild)
                if [[ "$value" != "$PC_CA_DOMAIN" && "$value" != "${PC_CA_DOMAIN};"* ]]; then
                    echo "CAA ${tag} autorise une autre autorité que ${PC_CA_DOMAIN} : « ${value} »"
                    return 1
                fi
                [[ "$tag" == "issue" ]] && issue_count=$(( issue_count + 1 ))
                ;;
        esac
    done <<<"$records"
    (( issue_count > 0 )) || { echo "CAA sans étiquette issue pour ${domain}"; return 1; }
    line="$(tr '\n' ' ' <<<"$records")"
    echo "CAA limité à ${PC_CA_DOMAIN} : ${line}"
}

# Réponse DNSSEC validée (drapeau ad du résolveur validant) pour l'enregistrement A de chaque nom donné.
pc_check_dnssec() {
    local name out
    for name in "$@"; do
        out="$(dig +dnssec +noall +comments A "$name" "@${PC_RESOLVER}" 2>/dev/null)"
        grep -q 'status: NOERROR' <<<"$out" || { echo "${name} : réponse DNS en erreur ($(grep -m1 -o 'status: [A-Z]*' <<<"$out" || echo 'aucune réponse'))"; return 1; }
        grep -Eq '^;; flags:[a-z ]* ad[ ;]' <<<"$out" \
            || { echo "${name} : réponse non validée par DNSSEC (pas de drapeau ad chez ${PC_RESOLVER})"; return 1; }
    done
    echo "DNSSEC validé par ${PC_RESOLVER} : $*"
}

# api refuse une requête sans jeton : GET $1/api/whoami répond 401 en application/problem+json, sans trace d'appel. Tout autre
# code est un échec, 404 compris. Arguments suivants : options de curl.
pc_check_whoami() {
    local url="$1/api/whoami" body_file result code type trace=1
    shift
    body_file="$(mktemp)"
    result="$(curl -sS --max-time 10 "$@" -o "$body_file" -w '%{http_code} %{content_type}' "$url" 2>/dev/null)" || result="000 "
    grep -Eq 'Exception|	at |\.java:[0-9]+' "$body_file" || trace=0
    rm -f "$body_file"
    code="${result%% *}"
    type="${result#* }"
    if [[ "$code" != "401" ]]; then
        echo "${url} sans jeton répond ${code} au lieu de 401"
        return 1
    fi
    if [[ "$type" != application/problem+json* ]]; then
        echo "${url} : type « ${type} » au lieu de application/problem+json"
        return 1
    fi
    if (( trace )); then
        echo "${url} : la réponse contient une trace d'appel"
        return 1
    fi
    echo "${url} sans jeton → 401 application/problem+json, sans trace"
}

# UUID aléatoire de version 4, forme canonique en minuscules.
pc_random_uuid() {
    local hex
    hex="$(openssl rand -hex 16)"
    printf '%s-%s-4%s-%x%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" $(( (16#${hex:16:1} & 3) | 8 )) \
        "${hex:17:3}" "${hex:20:12}"
}

# Appel public qui lit la base (iam, POST https://<hôte iam>/oauth/authorize), sans rien créer : demande admissible
# (client $2, redirect_uri $3, PKCE S256 et state valides, comme la PWA), tenant inconnu tiré au hasard, identifiant et
# mot de passe factices. iam lit les compteurs de ralentissement et le registre des tenants, puis refuse. Client et
# redirect_uri enregistrés : le refus revient par redirection 303 vers la redirect_uri (RFC 6749 §4.1.2.1) :
#   - error=access_denied attendu ;
#   - error=temporarily_unavailable avec Retry-After accepté (adresse ralentie : la base a répondu aussi) ;
#   - error=temporarily_unavailable sans Retry-After : base injoignable ou mot de passe du pool refusé ;
#   - toute autre réponse (500, redirection hors de la redirect_uri, code émis) : échec.
# Trace laissée : un échec de connexion dans l'audit (LOGIN_FAILURE) et un compteur de ralentissement de l'adresse
# (purgé automatiquement). Aucun tenant ni compte n'est créé. Arguments suivants : options de curl ($4…).
pc_check_database() {
    local issuer="$1" client="$2" redirect="$3" headers code location error retry
    shift 3
    headers="$(curl -sS --max-time 20 "$@" -o /dev/null -D - \
        --data-urlencode "response_type=code" --data-urlencode "client_id=${client}" \
        --data-urlencode "redirect_uri=${redirect}" --data-urlencode "state=smoke-$(openssl rand -hex 12)" \
        --data-urlencode "code_challenge=$(openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')" \
        --data-urlencode "code_challenge_method=S256" --data-urlencode "tenant=$(pc_random_uuid)" \
        --data-urlencode "username=smoke-test" --data-urlencode "password=$(openssl rand -hex 16)" \
        "${issuer}/oauth/authorize" 2>/dev/null | tr -d '\r')" || headers=""
    code="$(sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' <<<"$headers")"
    location="$(grep -i -m1 '^location:' <<<"$headers" | sed 's/^[^:]*: *//' || true)"
    retry="$(grep -i -m1 '^retry-after:' <<<"$headers" || true)"
    error="$(grep -o '[?&]error=[a-z_]*' <<<"$location" | head -n 1 | sed 's/^.error=//' || true)"
    if [[ "$code" != "303" || "$location" != "${redirect}?"* ]] || grep -q '[?&]code=' <<<"$location"; then
        echo "${issuer}/oauth/authorize répond ${code:-000} (Location : ${location:-absente}) au lieu d'une redirection d'erreur vers ${redirect}"
        return 1
    fi
    case "$error" in
        access_denied)
            echo "${issuer}/oauth/authorize (tenant inconnu) → 303 error=access_denied : registre des tenants et compteurs lus en base"
            ;;
        temporarily_unavailable)
            if [[ -n "$retry" ]]; then
                echo "${issuer}/oauth/authorize → 303 error=temporarily_unavailable avec Retry-After (adresse ralentie) : compteurs lus en base"
            else
                echo "${issuer}/oauth/authorize → 303 error=temporarily_unavailable sans Retry-After : base injoignable ou mot de passe refusé"
                return 1
            fi
            ;;
        *)
            echo "${issuer}/oauth/authorize → 303 error=${error:-absent} au lieu de access_denied"
            return 1
            ;;
    esac
}
