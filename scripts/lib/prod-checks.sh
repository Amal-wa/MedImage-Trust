#!/usr/bin/env bash
# Contrôles de prod du certificat et du DNS, communs à deploy.sh prod (sur le serveur) et à
# scripts/prod/smoke-public.sh (depuis le runner, par internet).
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
