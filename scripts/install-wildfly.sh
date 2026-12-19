#!/usr/bin/env bash
# Installe WildFly et applique toute la configuration MedImage-Trust par jboss-cli (Infrastructure as Code).
#
# Usage : scripts/install-wildfly.sh <dev|prod>
#
# Étapes :
#   1. télécharge la version de WildFly fixée dans scripts/wildfly/versions.properties et vérifie sa somme SHA-256
#      (arrêt si elle ne correspond pas) ;
#   2. certificat : en dev, autosigné pour *.medimage.localhost (keytool, rôle de mkcert sur un poste) ; en prod,
#      certificat Let's Encrypt ${MIT_DOMAIN} et *.${MIT_DOMAIN} déjà obtenu par scripts/prod/bootstrap-server.sh
#      (défi DNS-01 chez Cloudflare), converti en PKCS#12 ;
#   3. iam : secrets (mot de passe du magasin de clés, comptes de base) et magasin PKCS#12 de dev ou de prod dans
#      $MIT_BASE/iam (700/600, hors dépôt), créés s'ils n'existent pas ; module du pilote PostgreSQL vérifié ;
#      magasin existant d'un format antérieur complété par wildfly/iam-migrate-keys.sh (idempotent, audité) ;
#   4. démarre WildFly, puis applique dans l'ordre tls.cli, limits.cli, default-host.cli, add-host.cli (admin),
#      hsts.cli, frontend/security/www-headers.<env>.cli (en-têtes de la PWA sur www ; prod : @MIT_DOMAIN@ remplacé),
#      add-api.cli (hôtes api.<domaine> et iam.<domaine>), cors.cli (origine https://www.<domaine> seulement sur api
#      et iam, en-têtes de l'upload et de la PWA), api-properties.cli,
#      iam-datasources.cli (prod : iam-datasources-prod.cli, si le magasin d'identifiants de
#      scripts/prod/bootstrap-postgres.sh existe), iam-keys.cli, iam-properties.cli, avec --properties=<env>.properties ;
#   5. prod : arrête l'instance lancée par nohup et confie WildFly au service systemd medimage-wildfly.
#
# Variables : MIT_BASE (défaut /opt/medimage), MIT_DOMAIN (prod), MIT_BIND (adresse publique ; défaut 127.0.0.1 en
# dev, 0.0.0.0 en prod), MIT_FORCE=1 pour remplacer une installation existante de la même version. En prod, aucun mot
# de passe de base : scripts/prod/bootstrap-postgres.sh les tire sur le serveur (magasin d'identifiants Elytron).
# Les ports 80 et 443 exigent la capacité CAP_NET_BIND_SERVICE pour java (voir scripts/README.md).
set -euo pipefail

MIT_SCRIPT="install-wildfly"
# shellcheck source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

[[ $# -eq 1 ]] || die "usage : $0 <dev|prod>"
ENV_NAME="$1"
check_env "$ENV_NAME"
DOMAIN="$(domain_for "$ENV_NAME")"
if [[ "$ENV_NAME" == "prod" ]]; then
    export MIT_BIND="${MIT_BIND:-0.0.0.0}"
fi

VERSIONS="${MIT_CLI_DIR}/versions.properties"
WILDFLY_VERSION="$(read_prop "$VERSIONS" WILDFLY_VERSION)"
WILDFLY_URL="$(read_prop "$VERSIONS" WILDFLY_URL)"
WILDFLY_SHA256="$(read_prop "$VERSIONS" WILDFLY_SHA256)"

# Prépare le magasin TLS PKCS#12 de l'environnement et son mot de passe (fichier 600, hors dépôt).
prepare_tls() {
    mkdir -p "$MIT_TLS_DIR"
    chmod 700 "$MIT_TLS_DIR"
    local ks="${MIT_TLS_DIR}/medimage.p12" pass_file="${MIT_TLS_DIR}/keystore.pass"
    if [[ ! -s "$pass_file" ]]; then
        # Mot de passe aléatoire hexadécimal : sans caractère spécial qui gênerait jboss-cli.
        ( umask 077 && openssl rand -hex 24 > "$pass_file" )
    fi
    local pass
    pass="$(cat "$pass_file")"

    if [[ "$ENV_NAME" == "dev" ]]; then
        if [[ ! -f "$ks" ]]; then
            log "dev : certificat autosigné pour *.${DOMAIN} (keytool)"
            keytool -genkeypair -alias medimage -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
                -validity 365 -dname "CN=*.${DOMAIN}, O=MedImage-Trust (dev)" \
                -ext "SAN=dns:*.${DOMAIN},dns:${DOMAIN}" \
                -keystore "$ks" -storetype PKCS12 -storepass "$pass" -keypass "$pass" -noprompt
        fi
        # Certificat public (PEM) pour curl --cacert, et magasin de confiance Java pour LoadBench.
        keytool -exportcert -rfc -alias medimage -keystore "$ks" -storetype PKCS12 -storepass "$pass" \
            -file "${MIT_TLS_DIR}/medimage-dev.crt"
        rm -f "${MIT_TLS_DIR}/truststore.p12"
        # Le magasin de confiance ne contient qu'un certificat public : son mot de passe n'est pas un secret.
        keytool -importcert -noprompt -alias medimage-dev -file "${MIT_TLS_DIR}/medimage-dev.crt" \
            -keystore "${MIT_TLS_DIR}/truststore.p12" -storetype PKCS12 -storepass changeit
    else
        local live="${MIT_LETSENCRYPT_DIR:-/etc/letsencrypt/live/${DOMAIN}}"
        if [[ -r "${live}/fullchain.pem" && -r "${live}/privkey.pem" ]]; then
            log "prod : conversion du certificat Let's Encrypt ${DOMAIN} et *.${DOMAIN} en PKCS#12"
            openssl pkcs12 -export -in "${live}/fullchain.pem" -inkey "${live}/privkey.pem" -name medimage \
                -out "$ks" -passout "file:${pass_file}"
        elif [[ -s "$ks" ]]; then
            # Cas normal en prod : /etc/letsencrypt/live est réservé à root ; bootstrap-server.sh (puis le crochet de
            # renouvellement de certbot) a déjà converti le certificat avec ce même mot de passe.
            log "prod : magasin $ks déjà préparé par bootstrap-server.sh (crochet de certbot)"
        else
            die "certificat illisible dans $live et magasin $ks absent (lancer d'abord scripts/prod/bootstrap-server.sh)"
        fi
    fi
    chmod 600 "$ks" "$pass_file"
}

main() {
    if [[ "$ENV_NAME" == "prod" ]] && systemd_unit_present && systemctl is-active --quiet "$MIT_SERVICE"; then
        die "$MIT_SERVICE est actif : l'arrêter d'abord (sudo -n /usr/bin/systemctl stop $MIT_SERVICE) ; pour une nouvelle version de WildFly, utiliser update-wildfly.sh"
    fi
    mkdir -p "$MIT_BASE" "$MIT_LOG_DIR"
    log "installation de WildFly ${WILDFLY_VERSION} pour l'environnement ${ENV_NAME} (domaine ${DOMAIN})"
    local home
    home="$(install_version "$WILDFLY_VERSION" "$WILDFLY_URL" "$WILDFLY_SHA256")"
    prepare_tls
    prepare_iam "$ENV_NAME"
    migrate_iam_keys "$home" "$ENV_NAME"
    prepare_sites
    start_wildfly "$home"
    configure_wildfly "$home" "$ENV_NAME"
    # L'instance active est désignée par un lien symbolique (bascule de update-wildfly.sh).
    ln -sfn "$home" "${MIT_BASE}/wildfly"
    # Prod : le service systemd medimage-wildfly prend le relais (redémarrage après un arrêt de la machine).
    if [[ "$ENV_NAME" == "prod" ]]; then
        handover_to_systemd "$home"
    fi
    log "WildFly ${WILDFLY_VERSION} installé et configuré ($home, lien ${MIT_BASE}/wildfly)"
}

main
