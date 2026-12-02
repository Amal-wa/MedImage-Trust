#!/usr/bin/env bash
# Préparation d'un serveur Ubuntu 24.04 neuf pour la prod de MedImage-Trust. Idempotent : peut être relancé.
#
# Usage (en root, une fois, sur le serveur) :
#   sudo bash scripts/prod/bootstrap-server.sh --domain <domaine> --deploy-key "<clé publique ssh-ed25519>" \
#        [--admin <utilisateur>] [--email <adresse>]
#
#   --domain      domaine public (zone Cloudflare), par exemple medimage-trust.dev ;
#   --deploy-key  clé publique ed25519 dédiée au déploiement (contenu du fichier .pub) : jamais écrite dans le dépôt ;
#   --admin       compte d'administration autorisé en SSH (défaut : l'utilisateur qui lance sudo) ;
#   --email       adresse du compte ACME Let's Encrypt (facultative).
#
# Prérequis créé par l'administratrice, jamais par ce script : /root/.secrets/cloudflare.ini (dossier 700, fichier
# 600, propriétaire root), avec la ligne « dns_cloudflare_api_token = <jeton> » (jeton limité à « Zone DNS Edit » sur
# la zone du domaine). Voir docs/mise-en-production.md.
#
# Étapes : mises à jour et correctifs de sécurité automatiques ; JDK 25 Temurin (dépôt APT Adoptium, empreinte de la
# clé vérifiée) ; setcap cap_net_bind_service sur java ; utilisateur deploy (sans mot de passe, sans sudo général,
# propriétaire de /opt/medimage) ; SSH durci ; fail2ban ; certificat Let's Encrypt (DNS-01 Cloudflare, ECDSA P-256,
# sans must-staple) et crochet de renouvellement ; service systemd medimage-wildfly ; certbot renew --dry-run ; résumé.
# Échec fermé : toute étape qui échoue arrête le script avec un message.
set -euo pipefail

MIT_SCRIPT="bootstrap-server"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"

export DEBIAN_FRONTEND=noninteractive
# Sur une VM neuve, cloud-init ou apt-daily tiennent souvent le verrou d'APT au premier démarrage : on attend.
APT_OPTS=(-y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

DEPLOY_USER="deploy"
BASE="/opt/medimage"
CF_INI="/root/.secrets/cloudflare.ini"
# Empreinte publique (pas un secret) de la clé qui signe le dépôt APT Adoptium, vérifiée avant toute confiance.
ADOPTIUM_KEY_URL="https://packages.adoptium.net/artifactory/api/gpg/key/public"
ADOPTIUM_SIGNER_FPR="3B04D753C9050D9A5D343F39843C48A565F8F04B"
ADOPTIUM_REPO="https://packages.adoptium.net/artifactory/deb"
JDK_PACKAGE="temurin-25-jdk"
SSHD_DROPIN="/etc/ssh/sshd_config.d/00-medimage-hardening.conf"
SUDOERS_FILE="/etc/sudoers.d/medimage-deploy"
UNIT_FILE="/etc/systemd/system/${MIT_SERVICE}"
RENEW_HOOK="/etc/letsencrypt/renewal-hooks/deploy/medimage-wildfly.sh"

DOMAIN=""
DEPLOY_KEY=""
ADMIN_USER="${SUDO_USER:-}"
EMAIL=""

usage() {
    die "usage : $0 --domain <domaine> --deploy-key \"<clé publique ssh-ed25519>\" [--admin <utilisateur>] [--email <adresse>]"
}

parse_args() {
    while (( $# > 0 )); do
        case "$1" in
            --domain) DOMAIN="${2:-}"; shift 2 || usage ;;
            --deploy-key) DEPLOY_KEY="${2:-}"; shift 2 || usage ;;
            --admin) ADMIN_USER="${2:-}"; shift 2 || usage ;;
            --email) EMAIL="${2:-}"; shift 2 || usage ;;
            *) usage ;;
        esac
    done
    [[ -n "$DOMAIN" && -n "$DEPLOY_KEY" ]] || usage
    is_domain_name "$DOMAIN" || die "domaine invalide : « $DOMAIN »"
    [[ -n "$ADMIN_USER" ]] || die "compte d'administration inconnu : lancer par sudo depuis ce compte, ou donner --admin"
    [[ "$ADMIN_USER" != "root" && "$ADMIN_USER" != "$DEPLOY_USER" ]] \
        || die "--admin doit être un compte nominatif, ni root ni ${DEPLOY_USER}"
    [[ -z "$EMAIL" || "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+$ ]] || die "adresse invalide : « $EMAIL »"
}

check_system() {
    [[ "$(id -u)" -eq 0 ]] || die "à lancer en root (sudo)"
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ "${ID:-}" == "ubuntu" && "${VERSION_ID:-}" == "24.04" ]] \
        || die "système attendu : Ubuntu 24.04 (trouvé : ${PRETTY_NAME:-inconnu})"
    id "$ADMIN_USER" >/dev/null 2>&1 || die "le compte d'administration « $ADMIN_USER » n'existe pas"
    local admin_home
    admin_home="$(getent passwd "$ADMIN_USER" | cut -d: -f6)"
    # Garde-fou : sans clé, couper l'authentification par mot de passe enfermerait l'administratrice dehors.
    [[ -s "${admin_home}/.ssh/authorized_keys" ]] \
        || die "${admin_home}/.ssh/authorized_keys est vide : ajouter d'abord une clé à « $ADMIN_USER » (sinon perte d'accès SSH)"
}

# --- 1. Mises à jour et correctifs de sécurité automatiques ---------------------------------------------------------

system_updates() {
    log "mises à jour du système"
    apt-get -o DPkg::Lock::Timeout=600 update
    apt-get "${APT_OPTS[@]}" full-upgrade
    apt-get "${APT_OPTS[@]}" install unattended-upgrades fail2ban python3-systemd openssl dnsutils curl gpg \
        ca-certificates libcap2-bin certbot python3-certbot-dns-cloudflare
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
// MedImage-Trust (scripts/prod/bootstrap-server.sh) : correctifs de sécurité automatiques, chaque jour.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    systemctl enable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer
    grep -q 'APT::Periodic::Unattended-Upgrade "1"' <<<"$(apt-config dump)" \
        || die "unattended-upgrades n'est pas actif (APT::Periodic::Unattended-Upgrade)"
    systemctl is-enabled --quiet apt-daily-upgrade.timer || die "apt-daily-upgrade.timer n'est pas activé"
}

# --- 2. JDK 25 Temurin ----------------------------------------------------------------------------------------------

install_jdk() {
    local tmp fpr codename
    codename="$(awk -F= '$1 == "VERSION_CODENAME" {print $2}' /etc/os-release)"
    [[ -n "$codename" ]] || die "nom de code de la distribution introuvable dans /etc/os-release"
    tmp="$(mktemp -d)"
    log "clé du dépôt Adoptium : téléchargement et vérification de l'empreinte"
    curl -fsSL --retry 3 -o "${tmp}/adoptium.asc" "$ADOPTIUM_KEY_URL"
    fpr="$(gpg --batch --with-colons --show-keys "${tmp}/adoptium.asc" | awk -F: '/^fpr:/ {print $10; exit}')"
    if [[ "$fpr" != "$ADOPTIUM_SIGNER_FPR" ]]; then
        rm -rf "$tmp"
        die "empreinte de la clé Adoptium inattendue : « ${fpr:-aucune} » au lieu de ${ADOPTIUM_SIGNER_FPR}"
    fi
    install -d -m 755 /etc/apt/keyrings
    gpg --batch --yes --dearmor -o /etc/apt/keyrings/adoptium.gpg "${tmp}/adoptium.asc"
    chmod 644 /etc/apt/keyrings/adoptium.gpg
    rm -rf "$tmp"
    cat > /etc/apt/sources.list.d/adoptium.sources <<EOF
Types: deb
URIs: ${ADOPTIUM_REPO}
Suites: ${codename}
Components: main
Signed-By: /etc/apt/keyrings/adoptium.gpg
EOF
    # Les correctifs du JDK viennent de ce dépôt : unattended-upgrades l'accepte aussi.
    cat > /etc/apt/apt.conf.d/52medimage-unattended-upgrades <<'EOF'
// MedImage-Trust : correctifs automatiques du JDK Temurin (dépôt Adoptium).
Unattended-Upgrade::Origins-Pattern:: "site=packages.adoptium.net";
EOF
    apt-get -o DPkg::Lock::Timeout=600 update
    apt-get "${APT_OPTS[@]}" install "$JDK_PACKAGE"
    # awk lit toute la liste (pas d'arrêt anticipé du tube, qui ferait échouer pipefail).
    JAVA_BIN="$(dpkg -L "$JDK_PACKAGE" | awk '/\/bin\/java$/ && !found {print; found = 1}')"
    [[ -x "$JAVA_BIN" ]] || die "binaire java introuvable dans $JDK_PACKAGE"
    JAVA_HOME_DIR="$(dirname "$(dirname "$JAVA_BIN")")"
    [[ "$("$JAVA_BIN" -version 2>&1)" == *'version "25'* ]] || die "$JAVA_BIN n'est pas un JDK 25"
}

# Ports 80 et 443 sans root (comme dans deploy-dev) : capacité sur java, et libjli.so trouvée par ld.so (un binaire
# doté de capacités ignore $ORIGIN). Un crochet APT la repose après chaque mise à jour du JDK.
grant_bind_capability() {
    log "setcap cap_net_bind_service sur $JAVA_BIN"
    setcap 'cap_net_bind_service=+ep' "$JAVA_BIN"
    [[ "$(getcap "$JAVA_BIN")" == *cap_net_bind_service* ]] || die "setcap sans effet sur $JAVA_BIN"
    printf '%s\n' "${JAVA_HOME_DIR}/lib" > /etc/ld.so.conf.d/medimage-java.conf
    ldconfig
    cat > /etc/apt/apt.conf.d/80medimage-java-setcap <<EOF
// MedImage-Trust : une mise à jour du JDK remplace le binaire java et efface sa capacité ; on la repose.
DPkg::Post-Invoke { "if [ -x ${JAVA_BIN} ]; then setcap cap_net_bind_service=+ep ${JAVA_BIN}; fi"; };
EOF
}

# --- 3. Utilisateur de déploiement ----------------------------------------------------------------------------------

setup_deploy_user() {
    local tmp home group
    tmp="$(mktemp)"
    printf '%s\n' "$DEPLOY_KEY" > "$tmp"
    ssh-keygen -lf "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; die "--deploy-key n'est pas une clé publique SSH valide"; }
    [[ "$(awk '{print $1}' "$tmp")" == "ssh-ed25519" ]] || { rm -f "$tmp"; die "--deploy-key doit être une clé ssh-ed25519"; }
    [[ "$(wc -l < "$tmp")" -eq 1 ]] || { rm -f "$tmp"; die "--deploy-key doit tenir sur une seule ligne"; }

    if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
        log "création de l'utilisateur $DEPLOY_USER"
        useradd --create-home --shell /bin/bash --user-group "$DEPLOY_USER"
    fi
    # Aucun mot de passe utilisable (« * » : pas de mot de passe, sans verrouiller le compte pour SSH).
    usermod -p '*' "$DEPLOY_USER"
    for group in sudo admin wheel adm; do
        if [[ " $(id -nG "$DEPLOY_USER") " == *" ${group} "* ]]; then
            gpasswd -d "$DEPLOY_USER" "$group" >/dev/null
        fi
    done
    home="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
    install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "${home}/.ssh"
    # « restrict » : ni redirection de port, d'agent ou X11, ni pseudo-terminal pour cette clé.
    printf 'restrict %s\n' "$(cat "$tmp")" > "${home}/.ssh/authorized_keys"
    chown "$DEPLOY_USER:$DEPLOY_USER" "${home}/.ssh/authorized_keys"
    chmod 600 "${home}/.ssh/authorized_keys"
    rm -f "$tmp"

    install -d -m 750 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$BASE" "${BASE}/releases" "${BASE}/logs"

    # Pas de sudo général : seulement démarrer, arrêter et redémarrer le service WildFly (scripts/lib/common.sh).
    tmp="$(mktemp)"
    cat > "$tmp" <<EOF
# MedImage-Trust (scripts/prod/bootstrap-server.sh) : ${DEPLOY_USER} ne peut que piloter le service WildFly.
${DEPLOY_USER} ALL=(root) NOPASSWD: /usr/bin/systemctl start ${MIT_SERVICE}, /usr/bin/systemctl stop ${MIT_SERVICE}, /usr/bin/systemctl restart ${MIT_SERVICE}
EOF
    visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "règle sudoers invalide"; }
    install -m 440 -o root -g root "$tmp" "$SUDOERS_FILE"
    rm -f "$tmp"
    visudo -c >/dev/null || die "configuration sudoers invalide après l'ajout de $SUDOERS_FILE"
}

# --- 4. SSH durci ---------------------------------------------------------------------------------------------------

harden_ssh() {
    log "SSH : durcissement ($SSHD_DROPIN)"
    # Préfixe 00 : sshd garde la première valeur lue ; ce fichier passe avant ceux de l'image (cloud-init).
    cat > "$SSHD_DROPIN" <<EOF
# MedImage-Trust (scripts/prod/bootstrap-server.sh)
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthenticationMethods publickey
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
PermitTunnel no
MaxAuthTries 3
LoginGraceTime 30
AllowUsers ${ADMIN_USER} ${DEPLOY_USER}
EOF
    chmod 644 "$SSHD_DROPIN"
    grep -Eq '^Include /etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config \
        || die "/etc/ssh/sshd_config n'inclut pas sshd_config.d : durcissement non appliqué"
    # Ubuntu 24.04 : sans service ssh actif (activation par socket), /run/sshd manque et sshd -t échoue.
    install -d -m 755 /run/sshd
    sshd -t || die "sshd -t refuse la configuration : rien n'a été rechargé ($SSHD_DROPIN à corriger)"
    local effective expected users wanted
    effective="$(sshd -T)"
    for expected in "permitrootlogin no" "passwordauthentication no" "kbdinteractiveauthentication no" \
        "x11forwarding no" "allowagentforwarding no" "allowtcpforwarding no" "maxauthtries 3"; do
        grep -Fxq "$expected" <<<"$effective" || die "SSH : valeur effective inattendue, « $expected » absent de sshd -T"
    done
    # sshd -T écrit AllowUsers sur une ou plusieurs lignes : on compare les ensembles triés.
    users="$(awk '$1 == "allowusers" {for (i = 2; i <= NF; i++) print $i}' <<<"$effective" | sort -u | tr '\n' ' ')"
    wanted="$(printf '%s\n%s\n' "$ADMIN_USER" "$DEPLOY_USER" | sort -u | tr '\n' ' ')"
    [[ "$users" == "$wanted" ]] || die "SSH : AllowUsers effectif « ${users} » au lieu de « ${wanted} »"
    # Ubuntu 24.04 : ssh.service peut être activé par socket ; sans service actif, la prochaine connexion lit déjà la
    # nouvelle configuration.
    systemctl try-reload-or-restart ssh.service
}

# --- 5. fail2ban ----------------------------------------------------------------------------------------------------

setup_fail2ban() {
    log "fail2ban : prison sshd"
    cat > /etc/fail2ban/jail.d/medimage-sshd.local <<'EOF'
# MedImage-Trust (scripts/prod/bootstrap-server.sh)
[sshd]
enabled = true
backend = systemd
maxretry = 3
findtime = 10m
bantime = 1h
EOF
    systemctl enable fail2ban.service
    systemctl restart fail2ban.service
    local tries=0
    until fail2ban-client status sshd >/dev/null 2>&1; do
        tries=$(( tries + 1 ))
        (( tries < 10 )) || die "fail2ban : la prison sshd n'est pas active"
        sleep 1
    done
}

# --- 6. Certificat Let's Encrypt (DNS-01 Cloudflare) ----------------------------------------------------------------

check_cloudflare_ini() {
    [[ -f "$CF_INI" ]] || die "$CF_INI absent : le créer à la main (voir docs/mise-en-production.md), jamais par ce script"
    [[ "$(stat -c '%U:%a' "$CF_INI")" == "root:600" ]] || die "$CF_INI doit appartenir à root, mode 600 (actuel : $(stat -c '%U:%a' "$CF_INI"))"
    [[ "$(stat -c '%U:%a' "$(dirname "$CF_INI")")" == "root:700" ]] || die "$(dirname "$CF_INI") doit appartenir à root, mode 700"
    grep -Eq '^dns_cloudflare_api_token *= *[^ ]+' "$CF_INI" \
        || die "$CF_INI : ligne « dns_cloudflare_api_token = <jeton> » absente (jeton d'API limité, pas la clé globale)"
}

obtain_certificate() {
    local live="/etc/letsencrypt/live/${DOMAIN}" account=() text
    check_cloudflare_ini
    if [[ -n "$EMAIL" ]]; then account=(-m "$EMAIL"); else account=(--register-unsafely-without-email); fi
    log "certificat Let's Encrypt pour ${DOMAIN} et *.${DOMAIN} (DNS-01 Cloudflare, ECDSA P-256)"
    certbot certonly --non-interactive --agree-tos "${account[@]}" \
        --cert-name "$DOMAIN" -d "$DOMAIN" -d "*.${DOMAIN}" \
        --authenticator dns-cloudflare --dns-cloudflare-credentials "$CF_INI" \
        --dns-cloudflare-propagation-seconds 30 \
        --key-type ecdsa --elliptic-curve secp256r1 --keep-until-expiring \
        || die "certbot n'a pas obtenu le certificat (jeton Cloudflare, enregistrements DNS, CAA ?)"
    [[ -f "${live}/fullchain.pem" && -f "${live}/privkey.pem" ]] || die "certificat absent dans $live"
    text="$(openssl x509 -in "${live}/cert.pem" -noout -text)"
    if ! grep -Fq "DNS:${DOMAIN}" <<<"$text" || ! grep -Fq "DNS:*.${DOMAIN}" <<<"$text"; then
        die "le certificat ne couvre pas ${DOMAIN} et *.${DOMAIN}"
    fi
    grep -q 'ASN1 OID: prime256v1' <<<"$text" || die "la clé du certificat n'est pas ECDSA P-256"
    if grep -q -E 'TLS Feature|1\.3\.6\.1\.5\.5\.7\.1\.24' <<<"$text"; then
        die "le certificat porte l'extension must-staple : le renouveler sans (certbot renew --force-renewal)"
    fi
    systemctl enable --now certbot.timer
}

# Crochet de renouvellement : reconvertit en PKCS#12 et recharge le magasin et le gestionnaire de clés d'Elytron,
# sans redémarrer WildFly (les nouvelles connexions reçoivent le nouveau certificat).
install_renewal_hook() {
    log "crochet de renouvellement : $RENEW_HOOK"
    install -d -m 755 "$(dirname "$RENEW_HOOK")"
    cat > "$RENEW_HOOK" <<EOF
#!/usr/bin/env bash
# MedImage-Trust (scripts/prod/bootstrap-server.sh) : après chaque renouvellement de ${DOMAIN}, conversion en PKCS#12
# et rechargement du contexte TLS de WildFly sans coupure.
set -euo pipefail
LINEAGE="/etc/letsencrypt/live/${DOMAIN}"
[[ "\${RENEWED_LINEAGE:-}" == "\$LINEAGE" ]] || exit 0
TLS_DIR="${BASE}/tls"
PASS_FILE="\${TLS_DIR}/keystore.pass"
if [[ ! -s "\$PASS_FILE" ]]; then
    logger -t medimage-renew "WildFly pas encore installé : install-wildfly.sh prod fera la conversion"
    exit 0
fi
TMP="\$(mktemp "\${TLS_DIR}/medimage.p12.XXXXXX")"
openssl pkcs12 -export -in "\${LINEAGE}/fullchain.pem" -inkey "\${LINEAGE}/privkey.pem" -name medimage \\
    -out "\$TMP" -passout "file:\${PASS_FILE}"
chown ${DEPLOY_USER}:${DEPLOY_USER} "\$TMP"
chmod 600 "\$TMP"
mv -f "\$TMP" "\${TLS_DIR}/medimage.p12"
if systemctl is-active --quiet ${MIT_SERVICE}; then
    runuser -u ${DEPLOY_USER} -- ${BASE}/wildfly/bin/jboss-cli.sh --connect --controller=127.0.0.1:9990 \\
        --commands="/subsystem=elytron/key-store=medimage-ks:load,/subsystem=elytron/key-manager=medimage-km:init"
    logger -t medimage-renew "certificat ${DOMAIN} renouvelé et rechargé dans WildFly"
else
    logger -t medimage-renew "certificat ${DOMAIN} converti ; ${MIT_SERVICE} inactif, pris au prochain démarrage"
fi
EOF
    chmod 750 "$RENEW_HOOK"
    bash -n "$RENEW_HOOK" || die "crochet de renouvellement invalide"
}

# Magasin TLS de WildFly (PKCS#12) préparé ici, en root : /etc/letsencrypt/live est illisible pour deploy, qui lance
# install-wildfly.sh. Même chemin que les renouvellements : le crochet ci-dessus, avec un mot de passe aléatoire.
prepare_tls_store() {
    local tls="${BASE}/tls"
    install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$tls"
    if [[ ! -s "${tls}/keystore.pass" ]]; then
        ( umask 077 && openssl rand -hex 24 > "${tls}/keystore.pass" )
    fi
    chown "$DEPLOY_USER:$DEPLOY_USER" "${tls}/keystore.pass"
    chmod 600 "${tls}/keystore.pass"
    RENEWED_LINEAGE="/etc/letsencrypt/live/${DOMAIN}" bash "$RENEW_HOOK" || die "conversion du certificat en PKCS#12 impossible"
    [[ -s "${tls}/medimage.p12" ]] || die "magasin TLS ${tls}/medimage.p12 absent après conversion"
}

# --- 7. Service systemd ---------------------------------------------------------------------------------------------

install_service() {
    log "service systemd $MIT_SERVICE"
    cat > "$UNIT_FILE" <<EOF
# MedImage-Trust (scripts/prod/bootstrap-server.sh) : WildFly (www, admin, api, iam) sous l'utilisateur ${DEPLOY_USER}.
[Unit]
Description=MedImage-Trust : WildFly
After=network-online.target
Wants=network-online.target
# Avant le premier install-wildfly.sh prod, le service est sauté sans erreur.
ConditionPathExists=${BASE}/wildfly/bin/standalone.sh

[Service]
Type=simple
User=${DEPLOY_USER}
Group=${DEPLOY_USER}
Environment=JAVA_HOME=${JAVA_HOME_DIR}
Environment=LAUNCH_JBOSS_IN_BACKGROUND=1
Environment=MIT_BASE=${BASE}
ExecStart=${BASE}/wildfly/bin/standalone.sh -b 0.0.0.0
Restart=on-failure
RestartSec=10
TimeoutStopSec=90
SuccessExitStatus=143
# Ports 80 et 443 : capacité ambiante (valable même si une mise à jour du JDK a effacé le setcap), et rien d'autre.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=${BASE}
PrivateTmp=yes
ProtectHome=read-only
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0077
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$UNIT_FILE"
    systemctl daemon-reload
    systemctl enable "$MIT_SERVICE" >/dev/null
    systemctl cat "$MIT_SERVICE" >/dev/null || die "service $MIT_SERVICE introuvable après installation"
}

# --- 8. Résumé ------------------------------------------------------------------------------------------------------

summary() {
    local host_key fpr end pretty
    pretty="$(awk -F= '$1 == "PRETTY_NAME" {gsub(/"/, "", $2); print $2}' /etc/os-release)"
    host_key="$(awk '{print $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub)"
    fpr="$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)"
    end="$(openssl x509 -in "/etc/letsencrypt/live/${DOMAIN}/cert.pem" -noout -enddate | cut -d= -f2)"
    cat <<EOF

=== Résumé ===
Système        : ${pretty}, noyau $(uname -r)
Java           : $("$JAVA_BIN" -version 2>&1 | head -n1) ($JAVA_HOME_DIR)
Capacité java  : $(getcap "$JAVA_BIN")
OpenSSH        : $(ssh -V 2>&1)
OpenSSL        : $(openssl version)
certbot        : $(certbot --version 2>&1)
fail2ban       : $(fail2ban-client --version 2>&1 | head -n1)
dig            : $(dig -v 2>&1 | head -n1)
curl           : $(curl --version | head -n1)

Clé d'hôte SSH ed25519 (à comparer hors bande, voir docs/mise-en-production.md) :
  $fpr
Ligne de PROD_KNOWN_HOSTS (remplacer <PROD_HOST> par la valeur exacte du secret PROD_HOST) :
  <PROD_HOST> $host_key

Certificat ${DOMAIN} et *.${DOMAIN} : expire le $end
Service ${MIT_SERVICE} : $(systemctl is-enabled "$MIT_SERVICE") ($(systemctl is-active "$MIT_SERVICE" || true))
Utilisateur ${DEPLOY_USER} : propriétaire de ${BASE}, sudo limité à ${SUDOERS_FILE}

Suite : install-wildfly.sh prod en tant que ${DEPLOY_USER} (docs/mise-en-production.md, étape 6).
EOF
}

main() {
    parse_args "$@"
    check_system
    system_updates
    install_jdk
    grant_bind_capability
    setup_deploy_user
    harden_ssh
    setup_fail2ban
    obtain_certificate
    install_renewal_hook
    prepare_tls_store
    install_service
    log "certbot renew --dry-run"
    certbot renew --dry-run --cert-name "$DOMAIN" || die "certbot renew --dry-run échoue : le renouvellement automatique ne marcherait pas"
    summary
}

main "$@"
