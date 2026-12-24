#!/usr/bin/env bash
# PostgreSQL 18 de production sur le serveur déjà en service (bootstrap-server.sh, install-wildfly.sh prod faits,
# WildFly actif sous systemd). Idempotent : peut être relancé ; ne casse pas ce qui tourne.
#
# Usage (en root, sur le serveur, depuis une copie du dépôt) :
#   sudo bash scripts/prod/bootstrap-postgres.sh [--renew-password <compte>] [--renew-store]
#
#   --renew-password  tire un nouveau mot de passe pour ce compte (medimage_owner, medimage_api, medimage_iam ou
#                     medimage_admin) ; sans cette option, un mot de passe existant n'est jamais changé.
#   --renew-store     nouveau mot de passe pour le magasin d'identifiants, qui est recréé vide, puis pour les deux comptes
#                     qu'il contient (medimage_api, medimage_iam). Coupe le service une minute environ : demande « oui ».
#                     Interrompu, à n'importe quelle étape : relancer la même commande.
#
# Étapes (échec fermé : toute étape qui échoue arrête le script avec un message) :
#   1. dépôt APT PGDG (empreinte de la clé vérifiée), paquet postgresql-18, grappe 18/main ;
#   2. configuration : écoute locale seulement (contrôlée par ss), SCRAM-SHA-256, journal des connexions, des
#      déconnexions, des échecs d'authentification et du DDL, réglages pour une VM de 8 Go partagée avec WildFly ;
#      pg_hba.conf réécrit en entier (aucun « trust », un compte par base, local seulement) ;
#   3. rôles NOLOGIN des migrations et comptes de connexion (middleware/db/roles.conf), base possédée par le
#      propriétaire des migrations, droits de PUBLIC retirés ; fenêtre de migration (constat 62) : au repos, le
#      propriétaire des migrations est NOLOGIN et n'est membre d'aucun rôle propriétaire ; script root
#      /usr/local/sbin/medimage-db-window (open, close), seule commande que deploy peut lancer par sudo pour la base
#      (/etc/sudoers.d/medimage-db-window), fermeture au démarrage (medimage-db-window-boot.service) ;
#   4. mots de passe (openssl rand, 32 octets), jamais affichés, jamais en argument, jamais régénérés à la relance :
#      propriétaire des migrations dans /etc/medimage/flyway-<base>.conf, outil d'administration dans
#      /etc/medimage/db-admin.pass (deploy, 600, illisibles pour WildFly : InaccessiblePaths), comptes d'api et d'iam
#      dans le magasin d'identifiants Elytron que lisent les sources de données ;
#   5. sources de données de prod (iam-datasources-prod.cli), rechargement, test de connexion de chaque pool ;
#   6. sauvegarde quotidienne (pg_dump -Fc, minuteur systemd) dans /var/backups/medimage, 7 jours gardés ; puis copie des
#      fichiers chiffrés d'api (/opt/medimage/data) dans /var/backups/medimage-files, sans les KEK ;
#   7. résumé (version, base, rôles, écoute, prochaine sauvegarde), sans aucun mot de passe.
#
# Les migrations (schémas d'api et d'iam) ne sont PAS appliquées ici : le déploiement les applique (activate.sh).
set -euo pipefail

MIT_SCRIPT="bootstrap-postgres"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "${MIT_REPO}/scripts/lib/db.sh"

export DEBIAN_FRONTEND=noninteractive
APT_OPTS=(-y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

MIT_VERSIONS="${MIT_CLI_DIR}/versions.properties"
PG_MAJOR="$(read_prop "$MIT_VERSIONS" POSTGRESQL_MAJOR)"
[[ "$PG_MAJOR" =~ ^[0-9]+$ ]] || die "POSTGRESQL_MAJOR invalide dans $MIT_VERSIONS"
CLUSTER="main"
PG_ETC="/etc/postgresql/${PG_MAJOR}/${CLUSTER}"
PG_UNIT="postgresql@${PG_MAJOR}-${CLUSTER}.service"
# Empreinte publique (pas un secret) de la clé qui signe le dépôt APT PGDG (apt.postgresql.org), vérifiée avant toute
# confiance.
PGDG_KEY_URL="https://www.postgresql.org/media/keys/ACCC4CF8.asc"
PGDG_SIGNER_FPR="B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"
PGDG_REPO="https://apt.postgresql.org/pub/repos/apt"

DEPLOY_USER="deploy"
PROPS="${MIT_CLI_DIR}/prod.properties"
SECRETS_DIR="/etc/medimage"
DROPIN="/etc/systemd/system/${MIT_SERVICE}.d/20-medimage-db.conf"
BACKUP_DIR="/var/backups/medimage"
BACKUP_SCRIPT="/usr/local/lib/medimage/pg-backup.sh"
BACKUP_UNIT="medimage-pg-backup"
# Fichiers chiffrés d'api : copie lancée après chaque sauvegarde réussie de la base, en deploy (seul lecteur du dossier).
FILES_BACKUP_DIR="/var/backups/medimage-files"
FILES_BACKUP_SCRIPT="/usr/local/lib/medimage/files-backup.sh"
FILES_BACKUP_UNIT="medimage-files-backup"
OBSOLETE_PASSWORDS=("${MIT_IAM_DIR}/db-api.pass" "${MIT_IAM_DIR}/db-iam.pass")
# Fenêtre de migration (constat 62 de docs/revue-coherence.md) : script root hors de releases/, sa configuration, la
# seule règle sudo de deploy pour la base, la fermeture au démarrage du serveur.
WINDOW_SOURCE="${MIT_REPO}/scripts/prod/db-window.sh"
WINDOW_SCRIPT="/usr/local/sbin/medimage-db-window"
WINDOW_CONF="/usr/local/lib/medimage/db-window.conf"
WINDOW_SUDOERS="/etc/sudoers.d/medimage-db-window"
WINDOW_BOOT_UNIT="medimage-db-window-boot"
# Durée maximale d'une fenêtre ouverte (minuteur systemd de fermeture) ; les migrations durent quelques secondes.
WINDOW_MINUTES=15
# Rôle de lecture de l'historique des migrations (roles.conf), pour la commande info hors fenêtre.
WINDOW_READER="migration_reader"
# Propriétaire du schéma public : un rôle propriétaire NOLOGIN (roles.conf, « oui »), jamais le propriétaire des
# migrations (le propriétaire d'un schéma peut supprimer tous ses objets, chaîne d'audit comprise).
SCHEMA_OWNER="platform_owner"

# Réglages PostgreSQL (0 = réservé : voir max_connections).
MAX_CONNECTIONS=50
# Connexions hors pools : 3 réservées au superutilisateur, Flyway, outils d'administration, sauvegarde, marge.
NON_POOL_CONNECTIONS=20

RENEW=""
RENEW_STORE=""
WORK=""
WINDOW_READY=""

usage() {
    die "usage : $0 [--renew-password <medimage_owner|medimage_api|medimage_iam|medimage_admin>] [--renew-store]"
}

parse_args() {
    while (( $# > 0 )); do
        case "$1" in
            --renew-password) RENEW="${2:-}"; shift 2 || usage ;;
            --renew-store) RENEW_STORE=1; shift ;;
            *) usage ;;
        esac
    done
}

cleanup() {
    [[ -n "$WORK" ]] && rm -rf -- "$WORK"
    # Échec en cours de route : la fenêtre (LOGIN du propriétaire pour le contrôle de son mot de passe) est refermée.
    if [[ -n "$WINDOW_READY" ]]; then
        "$WINDOW_SCRIPT" close >/dev/null 2>&1 || log "ATTENTION : fermeture de la fenêtre en échec : journalctl -t medimage-db-window"
    fi
    return 0
}
trap cleanup EXIT

# --- 0. Contrôles et valeurs de prod.properties ---------------------------------------------------------------------

load_settings() {
    local url
    url="$(read_prop "$PROPS" db.url)"
    [[ "$url" =~ ^jdbc:postgresql://localhost:([0-9]+)/([a-z_][a-z0-9_]{0,62})$ ]] \
        || die "db.url doit désigner localhost : « $url » (prod.properties)"
    DB_PORT="${BASH_REMATCH[1]}"
    DB_NAME="${BASH_REMATCH[2]}"
    DB_URL="$url"
    OWNER="$(read_prop "$PROPS" db.owner.user)"
    API_USER="$(read_prop "$PROPS" db.api.user)"
    IAM_USER="$(read_prop "$PROPS" db.iam.user)"
    ADMIN_USER="$(read_prop "$PROPS" db.admin.user)"
    OWNER_FILE="$(read_prop "$PROPS" db.owner.connection-file)"
    ADMIN_FILE="$(read_prop "$PROPS" db.admin.password-file)"
    STORE="$(read_prop "$PROPS" db.credential.store)"
    STORE_PATH="$(read_prop "$PROPS" db.credential.store.path)"
    API_POOL="$(read_prop "$PROPS" db.api.pool.max)"
    IAM_POOL="$(read_prop "$PROPS" db.iam.pool.max)"
    local name
    for name in "$OWNER" "$API_USER" "$IAM_USER" "$ADMIN_USER"; do
        [[ "$name" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "nom de compte invalide dans prod.properties : « $name »"
    done
    [[ "$OWNER_FILE" == "${SECRETS_DIR}/flyway-${DB_NAME}.conf" ]] \
        || die "db.owner.connection-file doit valoir ${SECRETS_DIR}/flyway-${DB_NAME}.conf"
    [[ "$ADMIN_FILE" == "${SECRETS_DIR}/"* ]] || die "db.admin.password-file doit être dans ${SECRETS_DIR}"
    [[ "$STORE_PATH" == "${MIT_IAM_DIR}/"* ]] || die "db.credential.store.path doit être dans ${MIT_IAM_DIR}"
    [[ "$API_POOL" =~ ^[0-9]+$ && "$IAM_POOL" =~ ^[0-9]+$ ]] || die "db.api.pool.max et db.iam.pool.max : nombres attendus"
    (( API_POOL + IAM_POOL + NON_POOL_CONNECTIONS <= MAX_CONNECTIONS )) \
        || die "pools (${API_POOL} + ${IAM_POOL}) + ${NON_POOL_CONNECTIONS} > max_connections (${MAX_CONNECTIONS})"
    case "$RENEW" in
        ""|"$OWNER"|"$API_USER"|"$IAM_USER"|"$ADMIN_USER") ;;
        *) die "--renew-password : compte inconnu « $RENEW »" ;;
    esac
}

# Renouvellement du magasin : accord demandé avant toute action. Sans réponse (pas de terminal) : refus.
confirm_renew_store() {
    local answer=""
    [[ -n "$RENEW_STORE" ]] || return 0
    cat >&2 <<EOF
Renouvellement du magasin ${STORE} et des mots de passe de ${API_USER} et ${IAM_USER}.
Le service est coupé une minute environ : WildFly recharge deux fois, la connexion et les envois d'images échouent.
EOF
    printf 'Continuer ? Taper « oui » : ' >&2
    IFS= read -r answer || true
    [[ "$answer" == "oui" ]] || die "renouvellement abandonné : rien n'est changé"
}

check_system() {
    [[ "$(id -u)" -eq 0 ]] || die "à lancer en root (sudo)"
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ "${ID:-}" == "ubuntu" && "${VERSION_ID:-}" == "24.04" ]] \
        || die "système attendu : Ubuntu 24.04 (trouvé : ${PRETTY_NAME:-inconnu})"
    id "$DEPLOY_USER" >/dev/null 2>&1 || die "utilisateur ${DEPLOY_USER} absent : lancer d'abord bootstrap-server.sh"
    systemd_unit_present || die "service ${MIT_SERVICE} absent : lancer d'abord bootstrap-server.sh"
    [[ -x "${MIT_BASE}/wildfly/bin/jboss-cli.sh" ]] || die "WildFly absent : lancer d'abord install-wildfly.sh prod"
    systemctl is-active --quiet "$MIT_SERVICE" \
        || die "${MIT_SERVICE} n'est pas actif : le magasin d'identifiants et les sources de données passent par WildFly"
    [[ -f "$MIT_ROLES_CONF" ]] || die "liste des rôles absente : $MIT_ROLES_CONF"
    command -v python3 >/dev/null || die "python3 est requis (lecture des réponses JSON de jboss-cli)"
    # Dossier de travail 700 rendu à deploy : jboss-cli y tourne en deploy (fichiers de propriétés 600). Les fichiers
    # que root y écrit (pgpass temporaires) restent à root, en 600.
    WORK="$(mktemp -d)"
    chmod 700 "$WORK"
    chown "$DEPLOY_USER:$DEPLOY_USER" "$WORK"
}

# --- 1. Paquets PGDG ------------------------------------------------------------------------------------------------

install_postgresql() {
    local fpr codename
    codename="$(awk -F= '$1 == "VERSION_CODENAME" {print $2}' /etc/os-release)"
    [[ -n "$codename" ]] || die "nom de code de la distribution introuvable dans /etc/os-release"
    log "clé du dépôt PGDG : téléchargement et vérification de l'empreinte"
    curl -fsSL --retry 3 -o "${WORK}/pgdg.asc" "$PGDG_KEY_URL"
    fpr="$(gpg --batch --with-colons --show-keys "${WORK}/pgdg.asc" | awk -F: '/^fpr:/ {print $10; exit}')"
    [[ "$fpr" == "$PGDG_SIGNER_FPR" ]] \
        || die "empreinte de la clé PGDG inattendue : « ${fpr:-aucune} » au lieu de ${PGDG_SIGNER_FPR}"
    install -d -m 755 /etc/apt/keyrings
    gpg --batch --yes --dearmor -o /etc/apt/keyrings/postgresql.gpg "${WORK}/pgdg.asc"
    chmod 644 /etc/apt/keyrings/postgresql.gpg
    cat > /etc/apt/sources.list.d/pgdg.sources <<EOF
Types: deb
URIs: ${PGDG_REPO}
Suites: ${codename}-pgdg
Components: main
Signed-By: /etc/apt/keyrings/postgresql.gpg
EOF
    # Les correctifs de PostgreSQL (versions mineures) viennent de ce dépôt : unattended-upgrades l'accepte aussi.
    cat > /etc/apt/apt.conf.d/53medimage-unattended-upgrades-pgdg <<'EOF'
// MedImage-Trust : correctifs automatiques de PostgreSQL (dépôt PGDG, versions mineures).
Unattended-Upgrade::Origins-Pattern:: "site=apt.postgresql.org";
EOF
    apt-get -o DPkg::Lock::Timeout=600 update
    apt-get "${APT_OPTS[@]}" install "postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"
    local clusters
    clusters="$(pg_lsclusters -h | awk '{print $1 "/" $2}')"
    if [[ -z "$clusters" ]]; then
        log "création de la grappe ${PG_MAJOR}/${CLUSTER}"
        pg_createcluster "$PG_MAJOR" "$CLUSTER" --port="$DB_PORT"
        clusters="${PG_MAJOR}/${CLUSTER}"
    fi
    [[ "$clusters" == "${PG_MAJOR}/${CLUSTER}" ]] \
        || die "grappes inattendues : $(tr '\n' ' ' <<<"$clusters")(seule ${PG_MAJOR}/${CLUSTER} est admise)"
    [[ -d "$PG_ETC" ]] || die "configuration de la grappe absente : $PG_ETC"
}

# --- 2. Configuration -----------------------------------------------------------------------------------------------

# Écrit $2 dans le fichier $1 (propriétaire postgres, mode $3) seulement s'il change ; vrai s'il a changé.
write_if_changed() {
    local file="$1" content="$2" mode="$3"
    if [[ -f "$file" ]] && [[ "$(cat "$file")" == "$content" ]]; then
        return 1
    fi
    printf '%s\n' "$content" > "${file}.new"
    chown postgres:postgres "${file}.new"
    chmod "$mode" "${file}.new"
    mv -f "${file}.new" "$file"
    return 0
}

configure_postgresql() {
    local conf hba line role restart=0 reload=0
    install -d -m 755 -o postgres -g postgres "${PG_ETC}/conf.d"
    grep -Eq "^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf\.d'" "${PG_ETC}/postgresql.conf" \
        || die "${PG_ETC}/postgresql.conf n'inclut pas conf.d (include_dir = 'conf.d')"
    conf="$(cat <<EOF
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : réécrit à chaque lancement, ne pas modifier à la main.
# VM de 8 Go partagée avec WildFly (tas Java, imagerie) : PostgreSQL en prend une petite part.

# --- Connexions ---
# Interface locale seulement (127.0.0.1 et ::1) : contrôlé après démarrage par ss -ltn.
listen_addresses = 'localhost'
port = ${DB_PORT}
# Pools WildFly (${API_POOL} + ${IAM_POOL}, prod.properties) + Flyway, outils, sauvegarde, 3 réservées au superutilisateur.
max_connections = ${MAX_CONNECTIONS}
# Session restée ouverte dans une transaction inactive : fermée après 5 min (libère ses verrous).
idle_in_transaction_session_timeout = '5min'

# --- Authentification ---
# Tout nouveau mot de passe est stocké en SCRAM-SHA-256 (jamais MD5).
password_encryption = 'scram-sha-256'

# --- Mémoire ---
# Cache de pages partagé : 1 Go, environ 12 % de la RAM (le reste va à WildFly et au cache du système).
shared_buffers = '1GB'
# Estimation du cache disque disponible pour le planificateur (n'alloue rien).
effective_cache_size = '3GB'
# Mémoire par tri ou hachage, par opération : 50 connexions restent sous 1 Go même dans le pire cas courant.
work_mem = '8MB'
# VACUUM, CREATE INDEX, ALTER TABLE des migrations.
maintenance_work_mem = '256MB'

# --- Disque (SSD géré Azure) ---
# Lecture aléatoire presque aussi rapide que séquentielle sur SSD.
random_page_cost = 1.1
# Lectures simultanées possibles sur SSD (parcours d'index bitmap).
effective_io_concurrency = 200
# Points de contrôle étalés ; journal de transactions entre 256 Mo et 2 Go.
checkpoint_completion_target = 0.9
min_wal_size = '256MB'
max_wal_size = '2GB'

# --- Journal ---
# Horodatage UTC, processus, compte, base, adresse et port du client sur chaque ligne.
log_timezone = 'UTC'
log_line_prefix = '%m [%p] %q%u@%d %r '
# Connexions (réception, authentification, autorisation) et déconnexions avec leur durée.
log_connections = 'receipt,authentication,authorization'
log_disconnections = on
# Échecs d'authentification : journalisés comme erreurs FATAL (niveau par défaut, rappelé ici).
log_min_messages = 'warning'
# Toute instruction DDL (CREATE, ALTER, DROP) : migrations et toute tentative hors migration.
log_statement = 'ddl'
EOF
)"
    if write_if_changed "${PG_ETC}/conf.d/90-medimage.conf" "$conf" 644; then
        log "configuration PostgreSQL écrite (${PG_ETC}/conf.d/90-medimage.conf)"
        restart=1
    fi

    hba="$(cat <<EOF
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : réécrit EN ENTIER à chaque lancement.
# Local seulement (socket Unix, 127.0.0.1, ::1), SCRAM-SHA-256 seulement, un compte par base, aucun « trust ».
# Seule exception : postgres (superutilisateur), par le socket Unix et l'identité du système (peer), sans mot de
# passe : administration par root (runuser -u postgres) et sauvegarde.
# TYPE  DATABASE        USER                ADDRESS         METHOD
local   all             postgres                            peer
EOF
)"
    for role in "$OWNER" "$API_USER" "$IAM_USER" "$ADMIN_USER"; do
        for line in "local   ${DB_NAME}  ${role}  scram-sha-256" \
                    "host    ${DB_NAME}  ${role}  127.0.0.1/32  scram-sha-256" \
                    "host    ${DB_NAME}  ${role}  ::1/128  scram-sha-256"; do
            hba+=$'\n'"$line"
        done
    done
    if write_if_changed "${PG_ETC}/pg_hba.conf" "$hba" 640; then
        log "pg_hba.conf réécrit"
        reload=1
    fi

    systemctl enable "$PG_UNIT" >/dev/null
    if (( restart )) || ! systemctl is-active --quiet "$PG_UNIT"; then
        log "redémarrage de PostgreSQL (${PG_UNIT})"
        systemctl restart "$PG_UNIT"
    elif (( reload )); then
        systemctl reload "$PG_UNIT"
    fi
    systemctl is-active --quiet "$PG_UNIT" || die "${PG_UNIT} n'est pas actif"
    wait_postgres
    check_configuration
}

# Requête SQL $1 en superutilisateur (socket Unix, peer), base $2 (postgres par défaut) ; résultat brut.
psql_su() {
    runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 -d "${2:-postgres}" -c "$1"
}

# Script SQL lu sur l'entrée standard, en superutilisateur, base $1.
psql_su_stdin() {
    runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 -d "$1"
}

wait_postgres() {
    local waited=0
    until runuser -u postgres -- pg_isready -q -p "$DB_PORT"; do
        (( waited < 60 )) || die "PostgreSQL ne répond pas après 60 s"
        sleep 2
        waited=$(( waited + 2 ))
    done
}

check_configuration() {
    local value lines local_addr bad
    [[ "$(psql_su 'SHOW listen_addresses')" == "localhost" ]] || die "listen_addresses n'est pas « localhost »"
    [[ "$(psql_su 'SHOW password_encryption')" == "scram-sha-256" ]] || die "password_encryption n'est pas scram-sha-256"
    [[ "$(psql_su 'SHOW log_statement')" == "ddl" ]] || die "log_statement n'est pas ddl"
    value="$(psql_su "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL
        OR auth_method NOT IN ('scram-sha-256', 'peer') OR (auth_method = 'peer' AND user_name <> ARRAY['postgres'])
        OR (type <> 'local' AND address NOT IN ('127.0.0.1', '::1'))")"
    [[ "$value" == "0" ]] || die "pg_hba.conf : règle en erreur, ou méthode autre que scram-sha-256 (peer pour postgres seul)"
    value="$(psql_su "SELECT count(*) FROM pg_settings WHERE sourcefile IS NOT NULL AND pending_restart")"
    [[ "$value" == "0" ]] || die "réglage en attente de redémarrage : relancer le script"
    # Écoute : interface locale seulement, contrôlée sur les sockets réellement ouverts.
    lines="$(ss -ltnH "sport = :${DB_PORT}")"
    [[ -n "$lines" ]] || die "PostgreSQL n'écoute pas sur le port ${DB_PORT}"
    bad=""
    while read -r _ _ _ local_addr _; do
        case "${local_addr%:*}" in
            127.0.0.1|'[::1]') ;;
            *) bad+="${local_addr} " ;;
        esac
    done <<<"$lines"
    [[ -z "$bad" ]] || die "PostgreSQL écoute hors de l'interface locale : ${bad}(seuls 127.0.0.1 et ::1 sont admis)"
    log "OK : PostgreSQL $(psql_su 'SHOW server_version') écoute sur $(awk '{print $4}' <<<"$lines" | tr '\n' ' ')seulement"
}

# --- 3. Rôles et base -----------------------------------------------------------------------------------------------

# Lignes « groupe » de roles.conf : « nom droit membre ».
roles_groups() {
    awk '$1 == "groupe" {print $2, $3, $4}' "$MIT_ROLES_CONF"
}

# Groupes du compte de connexion $1 (séparés par des virgules), d'après roles.conf.
roles_memberships() {
    awk -v who="$1" '$1 == "connexion" && $2 == who {print $3}' "$MIT_ROLES_CONF"
}

check_roles_conf() {
    local name right member login
    while read -r name right member; do
        [[ "$name" =~ ^[a-z_][a-z0-9_]{0,62}$ && "$right" =~ ^(USAGE|USAGE,CREATE)$ && "$member" =~ ^(oui|non)$ ]] \
            || die "roles.conf : ligne groupe invalide : « $name $right $member »"
    done < <(roles_groups)
    for login in "$API_USER" "$IAM_USER" "$ADMIN_USER"; do
        [[ -n "$(roles_memberships "$login")" ]] || die "roles.conf : aucune ligne « connexion $login »"
    done
}

setup_roles_and_database() {
    local name right member login group groups sql exists owner_now can_login
    check_roles_conf
    # Comptes de connexion : créés sans mot de passe (étape 4), attributs forcés à chaque lancement. Le propriétaire
    # des migrations est NOLOGIN : il ne peut se connecter que pendant la fenêtre de migration (medimage-db-window).
    for login in "$OWNER" "$API_USER" "$IAM_USER" "$ADMIN_USER"; do
        can_login="LOGIN"
        [[ "$login" == "$OWNER" ]] && can_login="NOLOGIN"
        psql_su_stdin postgres <<SQL
SELECT format('CREATE ROLE %I', '${login}') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${login}') \gexec
ALTER ROLE "${login}" ${can_login} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION INHERIT;
SQL
    done
    exists="$(psql_su "SELECT count(*) FROM pg_database WHERE datname = '${DB_NAME}'")"
    if [[ "$exists" == "0" ]]; then
        log "création de la base ${DB_NAME} (propriétaire ${OWNER})"
        psql_su "CREATE DATABASE \"${DB_NAME}\" OWNER \"${OWNER}\" ENCODING 'UTF8' TEMPLATE template0"
    fi
    owner_now="$(psql_su "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '${DB_NAME}'")"
    [[ "$owner_now" == "$OWNER" ]] \
        || die "la base ${DB_NAME} appartient à « ${owner_now} » au lieu de ${OWNER} : vérifier à la main avant de continuer"

    # Droits de PUBLIC retirés, rôles NOLOGIN des migrations (même ordre que PostgresSupport dans les tests).
    sql="REVOKE ALL ON DATABASE \"${DB_NAME}\" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE \"${OWNER}\" IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE \"${OWNER}\" IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;"
    while read -r name right member; do
        sql+="
SELECT format('CREATE ROLE %I NOLOGIN', '${name}') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${name}') \gexec
ALTER ROLE \"${name}\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
GRANT ${right/,/, } ON SCHEMA public TO \"${name}\";"
        # « oui » : rôle propriétaire, dont le propriétaire des migrations n'est membre que pendant la fenêtre
        # (medimage-db-window open). Toute appartenance restante (installation antérieure) est retirée.
        if [[ "$member" == "oui" ]]; then
            sql+="
SELECT format('REVOKE %I FROM %I', '${name}', '${OWNER}') WHERE pg_has_role('${OWNER}', '${name}', 'MEMBER') \gexec"
        fi
    done < <(roles_groups)
    # Schéma public possédé par un rôle propriétaire (NOLOGIN), pas par le propriétaire des migrations : le
    # propriétaire d'un schéma peut supprimer tout objet du schéma. Le propriétaire des migrations y crée ses objets
    # (USAGE, CREATE) ; hors fenêtre, il n'a aucun pouvoir sur les objets des rôles propriétaires.
    roles_groups | awk -v s="$SCHEMA_OWNER" '$1 == s && $3 == "oui" {f = 1} END {exit !f}' \
        || die "roles.conf : ${SCHEMA_OWNER} doit être un rôle propriétaire (« oui »)"
    sql+="
ALTER SCHEMA public OWNER TO \"${SCHEMA_OWNER}\";
GRANT USAGE, CREATE ON SCHEMA public TO \"${OWNER}\";"
    for login in "$OWNER" "$API_USER" "$IAM_USER" "$ADMIN_USER"; do
        sql+="
GRANT CONNECT ON DATABASE \"${DB_NAME}\" TO \"${login}\";"
    done
    # Comptes de connexion : exactement les groupes de roles.conf (toute autre appartenance est retirée).
    for login in "$API_USER" "$IAM_USER" "$ADMIN_USER"; do
        groups="$(roles_memberships "$login")"
        for group in ${groups//,/ }; do
            [[ "$group" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die "roles.conf : groupe invalide « $group »"
            sql+="
GRANT \"${group}\" TO \"${login}\";"
        done
        sql+="
SELECT format('REVOKE %I FROM %I', g.rolname, '${login}') FROM pg_auth_members m
  JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles u ON u.oid = m.member
  WHERE u.rolname = '${login}' AND g.rolname <> ALL (string_to_array('${groups}', ',')) \gexec"
    done
    psql_su_stdin "$DB_NAME" <<<"$sql" >/dev/null
    # Contrôle : aucun compte de la base n'est superutilisateur, ni ne contourne la sécurité au niveau des lignes.
    [[ "$(psql_su "SELECT count(*) FROM pg_roles WHERE rolname IN ('${OWNER}','${API_USER}','${IAM_USER}','${ADMIN_USER}') AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)")" == "0" ]] \
        || die "un compte de la base a un attribut interdit (SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB, REPLICATION)"
    log "OK : rôles de roles.conf, base ${DB_NAME} (propriétaire ${OWNER}), droits de PUBLIC retirés"
}

# --- 3 bis. Fenêtre de migration (constat 62) ------------------------------------------------------------------------

# Rôles propriétaires (« oui » de roles.conf), séparés par des virgules.
owner_groups() {
    roles_groups | awk '$3 == "oui" {printf "%s%s", (n++ ? "," : ""), $1}'
}

# Installe le script root, sa configuration, la règle sudo de deploy et la fermeture au démarrage ; ferme la fenêtre.
install_db_window() {
    local groups tmp
    groups="$(owner_groups)"
    [[ -n "$groups" ]] || die "roles.conf : aucun rôle propriétaire (« oui »)"
    grep -q "^groupe ${WINDOW_READER} " "$MIT_ROLES_CONF" || die "roles.conf : groupe ${WINDOW_READER} absent"
    command -v systemd-run > /dev/null || die "systemd-run absent : minuteur de fermeture impossible"
    command -v logger > /dev/null || die "logger absent : journal des ouvertures impossible"

    # Script : root:root 755, hors de releases/ ; deploy ne peut ni le modifier ni modifier son dossier.
    install -m 755 -o root -g root "$WINDOW_SOURCE" "$WINDOW_SCRIPT"
    install -d -m 755 -o root -g root "$(dirname "$WINDOW_CONF")"
    tmp="$(mktemp "${WORK}/db-window.XXXXXX")"
    cat > "$tmp" <<CONF
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : configuration de ${WINDOW_SCRIPT}. Aucun secret.
OWNER=${OWNER}
DB=${DB_NAME}
PORT=${DB_PORT}
OWNER_GROUPS=${groups}
READER=${WINDOW_READER}
WINDOW_MINUTES=${WINDOW_MINUTES}
RELEASES=${MIT_BASE}/releases
CONF
    install -m 644 -o root -g root "$tmp" "$WINDOW_CONF"
    rm -f "$tmp"

    # sudo : deploy lance ce script avec exactement « open » ou « close », rien d'autre (aucun autre argument,
    # environnement remis à zéro).
    tmp="$(mktemp "${WORK}/sudoers.XXXXXX")"
    cat > "$tmp" <<SUDOERS
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : fenêtre de migration de la base, rien d'autre.
Defaults!${WINDOW_SCRIPT} env_reset
${DEPLOY_USER} ALL=(root) NOPASSWD: ${WINDOW_SCRIPT} open, ${WINDOW_SCRIPT} close
SUDOERS
    visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "règle sudoers de la fenêtre invalide"; }
    install -m 440 -o root -g root "$tmp" "$WINDOW_SUDOERS"
    rm -f "$tmp"
    visudo -c >/dev/null || die "configuration sudoers invalide après l'ajout de $WINDOW_SUDOERS"

    # Démarrage du serveur : fenêtre fermée (minuteur transitoire perdu par un redémarrage pendant une migration).
    cat > "/etc/systemd/system/${WINDOW_BOOT_UNIT}.service" <<UNIT
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : fenêtre de migration fermée à chaque démarrage.
[Unit]
Description=MedImage-Trust : fermeture de la fenêtre de migration au démarrage
After=${PG_UNIT}
Wants=${PG_UNIT}

[Service]
Type=oneshot
ExecStart=${WINDOW_SCRIPT} close
Restart=on-failure
RestartSec=10s

[Install]
WantedBy=multi-user.target
UNIT
    chmod 644 "/etc/systemd/system/${WINDOW_BOOT_UNIT}.service"
    systemctl daemon-reload
    systemctl enable "${WINDOW_BOOT_UNIT}.service" >/dev/null
    WINDOW_READY=1
    close_db_window
    log "OK : fenêtre de migration installée (${WINDOW_SCRIPT}, ${WINDOW_SUDOERS}, ${WINDOW_MINUTES} min au plus)"
}

# Ferme la fenêtre et contrôle l'état de repos : propriétaire NOLOGIN, membre d'aucun rôle.
close_db_window() {
    "$WINDOW_SCRIPT" close >/dev/null 2>&1 || die "fermeture de la fenêtre en échec : journalctl -t medimage-db-window"
    [[ "$(psql_su "SELECT rolcanlogin FROM pg_roles WHERE rolname = '${OWNER}'")" == "f" ]] \
        || die "${OWNER} peut encore se connecter après la fermeture de la fenêtre"
    [[ "$(psql_su "SELECT count(*) FROM pg_auth_members m JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = '${OWNER}'")" == "0" ]] \
        || die "${OWNER} est encore membre d'un rôle après la fermeture de la fenêtre"
}

# --- 4. Mots de passe -----------------------------------------------------------------------------------------------

# Nouveau mot de passe : 32 octets aléatoires en hexadécimal (jamais affiché, jamais en argument).
new_password() {
    openssl rand -hex 32
}

# Pose le mot de passe (entrée standard, une ligne) du compte $1. L'instruction n'est pas journalisée
# (log_statement = ddl l'écrirait en clair) ; le serveur la stocke en SCRAM-SHA-256.
set_password() {
    local role="$1" password
    IFS= read -r password
    [[ "$password" =~ ^[0-9a-f]{64}$ ]] || die "mot de passe généré invalide"
    printf "SET log_statement = 'none';\nSET log_min_error_statement = 'panic';\nALTER ROLE \"%s\" PASSWORD '%s';\n" \
        "$role" "$password" | psql_su_stdin postgres >/dev/null
    [[ "$(psql_su "SELECT rolpassword LIKE 'SCRAM-SHA-256\$%' FROM pg_authid WHERE rolname = '${role}'")" == "t" ]] \
        || die "mot de passe de ${role} non stocké en SCRAM-SHA-256"
}

# Vrai si le compte $1 se connecte à la base avec le mot de passe lu sur l'entrée standard (fichier pgpass
# temporaire, 600 : le mot de passe n'apparaît ni en argument ni dans l'environnement).
login_works() {
    local role="$1" password pass rc=0
    IFS= read -r password || true
    [[ -n "$password" ]] || return 1
    pass="$(mktemp "${WORK}/pgpass.XXXXXX")"
    printf 'localhost:%s:%s:%s:%s\n' "$DB_PORT" "$DB_NAME" "$role" "$password" > "$pass"
    PGPASSFILE="$pass" psql -X -q -w -h localhost -p "$DB_PORT" -U "$role" -d "$DB_NAME" -At -c 'SELECT 1' \
        >/dev/null 2>&1 || rc=1
    rm -f "$pass"
    return "$rc"
}

# Fichier secret $1 (deploy, 600) : contenu lu sur l'entrée standard, écrit par renommage atomique.
write_secret_file() {
    local file="$1" tmp
    tmp="$(mktemp "${SECRETS_DIR}/.tmp.XXXXXX")"
    cat > "$tmp"
    chown "${DEPLOY_USER}:${DEPLOY_USER}" "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$file"
}

# Propriétaire des migrations : connexion de Flyway dans /etc/medimage/flyway-<base>.conf. Contrôle du mot de passe
# par une connexion : LOGIN le temps de ce contrôle, fenêtre refermée ensuite (et par cleanup en cas d'échec).
ensure_owner_password() {
    psql_su "ALTER ROLE \"${OWNER}\" LOGIN" >/dev/null
    ensure_owner_password_now
    close_db_window
}

ensure_owner_password_now() {
    local password
    if [[ "$RENEW" != "$OWNER" && -f "$OWNER_FILE" ]] \
        && grep -m1 '^flyway.password=' "$OWNER_FILE" | cut -d= -f2- | login_works "$OWNER"; then
        log "mot de passe de ${OWNER} : inchangé (${OWNER_FILE})"
        return 0
    fi
    password="$(new_password)"
    set_password "$OWNER" <<<"$password"
    write_secret_file "$OWNER_FILE" <<EOF
# Connexion de Flyway (propriétaire des migrations), créée par scripts/prod/bootstrap-postgres.sh.
# deploy, 600. Ne jamais copier hors du serveur.
flyway.url=${DB_URL}
flyway.user=${OWNER}
flyway.password=${password}
EOF
    password=""
    log "mot de passe de ${OWNER} : nouveau (${OWNER_FILE})"
}

# Outil d'administration (create-first-admin.sh, migration du magasin de clés) : /etc/medimage/db-admin.pass.
ensure_admin_password() {
    local password
    if [[ "$RENEW" != "$ADMIN_USER" && -f "$ADMIN_FILE" ]] && head -n1 "$ADMIN_FILE" | login_works "$ADMIN_USER"; then
        log "mot de passe de ${ADMIN_USER} : inchangé (${ADMIN_FILE})"
        return 0
    fi
    password="$(new_password)"
    set_password "$ADMIN_USER" <<<"$password"
    write_secret_file "$ADMIN_FILE" <<<"$password"
    password=""
    log "mot de passe de ${ADMIN_USER} : nouveau (${ADMIN_FILE})"
}

# /etc/medimage : root et le groupe deploy ; WildFly (utilisateur deploy aussi) n'y a pas accès (InaccessiblePaths).
prepare_secrets_dir() {
    install -d -m 750 -o root -g "$DEPLOY_USER" "$SECRETS_DIR"
    local content
    content="$(cat <<EOF
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : WildFly ne lit jamais les secrets des outils
# (propriétaire des migrations, compte d'administration). Ses propres mots de passe sont dans le magasin Elytron.
[Service]
InaccessiblePaths=${SECRETS_DIR}
EOF
)"
    install -d -m 755 "$(dirname "$DROPIN")"
    if [[ -f "$DROPIN" ]] && [[ "$(cat "$DROPIN")" == "$content" ]]; then
        return 0
    fi
    printf '%s\n' "$content" > "$DROPIN"
    chmod 644 "$DROPIN"
    systemctl daemon-reload
    log "redémarrage de ${MIT_SERVICE} : ${SECRETS_DIR} devient inaccessible à WildFly"
    systemctl restart "$MIT_SERVICE"
    wait_wildfly
    systemctl is-active --quiet "$MIT_SERVICE" || die "${MIT_SERVICE} n'est pas actif après le redémarrage"
}

# --- jboss-cli, toujours en deploy (propriétaire de WildFly) ------------------------------------------------------

# JAVA_HOME du service WildFly (unité systemd de bootstrap-server.sh).
wildfly_java_home() {
    systemctl show -p Environment --value "$MIT_SERVICE" | tr ' ' '\n' | awk -F= '$1 == "JAVA_HOME" {print $2; exit}'
}

# jboss-cli connecté au contrôleur local, en deploy ; arguments passés tels quels.
cli() {
    local java_home
    java_home="$(wildfly_java_home)"
    (cd "$WORK" && runuser -u "$DEPLOY_USER" -- env ${java_home:+JAVA_HOME="$java_home"} \
        "${MIT_BASE}/wildfly/bin/jboss-cli.sh" --connect --controller="$MIT_CONTROLLER" "$@")
}

# Résultat JSON (champ result) de l'opération $1. Codes : 0 réussite ; 1 opération refusée par WildFly ; 2 aucune
# réponse (console fermée, connexion refusée, sortie vide) : rien n'est alors lu comme du JSON.
cli_result() {
    local out
    # jboss-cli sort en code 1 pour une opération refusée, avec sa réponse JSON : seule la réponse compte.
    out="$(cli --output-json --command="$1" 2>/dev/null)" || true
    [[ -n "$out" ]] || return 2
    python3 -c '
import json, sys
try:
    r = json.loads(sys.stdin.read())
except ValueError:
    sys.exit(2)
if r.get("outcome") != "success":
    sys.exit(1)
print(json.dumps(r.get("result")))
' <<<"$out"
}

# Après tout redémarrage ou rechargement de WildFly : attente partagée (lib/common.sh), 180 s au plus.
wait_wildfly() {
    wildfly_wait_ready 180 cli
}

# Rechargement de WildFly (tous les services redémarrent), puis attente.
reload_server() {
    cli --command=":reload" >/dev/null || die "rechargement de WildFly en échec"
    sleep 3
    wait_wildfly
}

# Fichier de travail lisible par deploy seulement (dossier de travail 700, rendu à deploy).
deploy_file() {
    local file="${WORK}/$1"
    : > "$file"
    chmod 600 "$file"
    chown "$DEPLOY_USER:$DEPLOY_USER" "$file"
    printf '%s\n' "$file"
}

# Lance le script jboss-cli $1 avec les propriétés lues sur l'entrée standard (fichier 600 de deploy, effacé ensuite).
cli_file() {
    local script="$1" props
    props="$(deploy_file "cli-$$.properties")"
    cat > "$props"
    cli --file="$script" --properties="$props" >&2 || { rm -f "$props"; return 1; }
    rm -f "$props"
}

# --- 4 bis. Magasin d'identifiants Elytron des comptes d'api et d'iam -----------------------------------------------

ensure_credential_store() {
    local script rc=0
    # Passage précédent interrompu avant son rechargement : WildFly l'attend encore et ne serait jamais « prêt ».
    if [[ "$(cli_result ':read-attribute(name=server-state)')" == '"reload-required"' ]]; then
        log "rechargement de WildFly, en attente depuis un passage interrompu"
        reload_server
    fi
    # Le magasin s'écrit par la console : WildFly doit être prêt (il peut redémarrer juste avant, prepare_secrets_dir).
    wait_wildfly
    cli_result "/subsystem=elytron/credential-store=${STORE}:read-resource" >/dev/null || rc=$?
    case "$rc" in
        0) log "magasin d'identifiants ${STORE} : présent"; return 0 ;;
        2) die "console de WildFly sans réponse en lisant le magasin ${STORE} : rien n'est créé (relancer le script)" ;;
    esac
    log "magasin d'identifiants ${STORE} : création (${STORE_PATH})"
    script="$(deploy_file store-add.cli)"
    cat > "$script" <<'EOF'
set storePass=`:resolve-expression(expression="${db.store.password}")`
set storeName=`:resolve-expression(expression="${db.credential.store}")`
set storePath=`:resolve-expression(expression="${db.credential.store.path}")`
/subsystem=elytron/credential-store=$storeName:add(location=$storePath,create=true,credential-reference={clear-text=$storePass})
EOF
    printf 'db.credential.store=%s\ndb.credential.store.path=%s\ndb.store.password=%s\n' \
        "$STORE" "$STORE_PATH" "$(new_password)" | cli_file "$script" \
        || die "création du magasin d'identifiants ${STORE} en échec"
}

# Nouveau mot de passe du magasin (--renew-store). Le mot de passe d'un magasin ne se change pas : la configuration reçoit
# le nouveau, le fichier est supprimé, et WildFly en recrée un vide au rechargement (create=true). ensure_app_password n'y
# trouve alors plus aucun compte et renouvelle les deux. Chaque étape peut être refaite : relancer la commande suffit.
renew_store() {
    local script
    [[ -n "$RENEW_STORE" ]] || return 0
    log "magasin d'identifiants ${STORE} : nouveau mot de passe"
    script="$(deploy_file store-renew.cli)"
    cat > "$script" <<'EOF'
set storePass=`:resolve-expression(expression="${db.store.password}")`
set storeName=`:resolve-expression(expression="${db.credential.store}")`
/subsystem=elytron/credential-store=$storeName:write-attribute(name=credential-reference,value={clear-text=$storePass})
EOF
    printf 'db.credential.store=%s\ndb.store.password=%s\n' "$STORE" "$(new_password)" | cli_file "$script" \
        || die "nouveau mot de passe du magasin ${STORE} refusé par WildFly (relancer avec --renew-store)"
    rm -f -- "$STORE_PATH"
    reload_server
}

# Vrai si l'alias $1 est dans le magasin. Console sans réponse : arrêt (jamais lu comme « alias absent », ce qui
# changerait le mot de passe dans PostgreSQL sans pouvoir l'écrire dans le magasin).
store_has_alias() {
    local aliases rc=0
    aliases="$(cli_result "/subsystem=elytron/credential-store=${STORE}:read-aliases")" || rc=$?
    case "$rc" in
        0) ;;
        2) die "console de WildFly sans réponse en lisant le magasin ${STORE} : rien n'est changé (relancer le script)" ;;
        *) die "lecture des alias du magasin ${STORE} refusée par WildFly (renouvellement interrompu ? relancer avec --renew-store)" ;;
    esac
    python3 -c 'import json, sys; sys.exit(0 if sys.argv[1] in json.loads(sys.stdin.read()) else 1)' "$1" <<<"$aliases"
}

# Compte $1 des sources de données : mot de passe dans le magasin (alias = nom du compte). Existant (alias présent et
# mot de passe posé) : inchangé. Sinon : l'alias est d'abord retiré (un échec laisse « alias absent », réparé à la
# relance), puis le mot de passe est posé dans PostgreSQL, puis dans le magasin.
ensure_app_password() {
    local role="$1" has_password script password
    has_password="$(psql_su "SELECT rolpassword IS NOT NULL FROM pg_authid WHERE rolname = '${role}'")"
    if [[ "$RENEW" != "$role" && "$has_password" == "t" ]] && store_has_alias "$role"; then
        log "mot de passe de ${role} : inchangé (magasin ${STORE})"
        return 0
    fi
    if store_has_alias "$role"; then
        cli --command="/subsystem=elytron/credential-store=${STORE}:remove-alias(alias=${role})" >/dev/null \
            || die "retrait de l'alias ${role} en échec"
    fi
    password="$(new_password)"
    set_password "$role" <<<"$password"
    script="$(deploy_file alias-add.cli)"
    cat > "$script" <<'EOF'
set storeName=`:resolve-expression(expression="${db.credential.store}")`
set alias=`:resolve-expression(expression="${db.alias}")`
set secret=`:resolve-expression(expression="${db.secret}")`
/subsystem=elytron/credential-store=$storeName:add-alias(alias=$alias,secret-value=$secret)
EOF
    printf 'db.credential.store=%s\ndb.alias=%s\ndb.secret=%s\n' "$STORE" "$role" "$password" | cli_file "$script" \
        || die "écriture de ${role} dans le magasin ${STORE} en échec (relancer le script : le mot de passe sera retiré)"
    password=""
    log "mot de passe de ${role} : nouveau (magasin ${STORE})"
}

# --- 5. Sources de données ------------------------------------------------------------------------------------------

configure_datasources() {
    local script props state ds
    script="$(deploy_file iam-datasources-prod.cli)"
    cp "${MIT_CLI_DIR}/iam-datasources-prod.cli" "$script"
    props="$(deploy_file prod-db.properties)"
    grep -E '^db\.' "$PROPS" > "$props"
    cli --file="$script" --properties="$props" >&2 || die "iam-datasources-prod.cli en échec"
    state="$(cli_result ':read-attribute(name=server-state)')" \
        || die "console de WildFly sans réponse après iam-datasources-prod.cli"
    if [[ "$state" != '"running"' ]]; then
        log "rechargement de WildFly (sources de données modifiées : ${state})"
        reload_server
    fi
    for ds in MedImageDS MedImageIamDS; do
        cli_result "/subsystem=datasources/data-source=${ds}:flush-all-connection-in-pool" >/dev/null || true
        cli_result "/subsystem=datasources/data-source=${ds}:test-connection-in-pool" >/dev/null \
            || die "${ds} : connexion à PostgreSQL refusée (mot de passe du magasin ${STORE}, pg_hba.conf ?) ; voir --renew-password"
        log "OK : ${ds} se connecte à ${DB_NAME} (mot de passe lu dans le magasin ${STORE})"
    done
    # Anciens mots de passe en clair des sources de données (install-wildfly.sh prod, avant la base) : remplacés par le
    # magasin, ils ne servent plus.
    local old
    for old in "${OBSOLETE_PASSWORDS[@]}"; do
        if [[ -e "$old" ]]; then
            rm -f -- "$old"
            log "ancien fichier de mot de passe supprimé : $old"
        fi
    done
}

# --- 6. Sauvegarde --------------------------------------------------------------------------------------------------

setup_backup() {
    install -d -m 700 -o postgres -g postgres "$BACKUP_DIR"
    install -d -m 755 "$(dirname "$BACKUP_SCRIPT")"
    cat > "$BACKUP_SCRIPT" <<EOF
#!/usr/bin/env bash
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : sauvegarde quotidienne de la base ${DB_NAME}, lancée par
# ${BACKUP_UNIT}.timer en postgres. Format personnalisé (pg_dump -Fc), contrôlé par pg_restore --list avant d'être
# gardé ; rôles sans mot de passe (pg_dumpall --globals-only --no-role-passwords) ; 7 jours gardés.
# Aucune copie hors du serveur (voir docs/mise-en-production.md, « Base de données »).
set -euo pipefail
umask 077
dir="${BACKUP_DIR}"
stamp="\$(date -u '+%Y%m%dT%H%M%SZ')"
pg_dump -Fc -p ${DB_PORT} -d "${DB_NAME}" -f "\${dir}/${DB_NAME}-\${stamp}.dump.part"
pg_restore --list "\${dir}/${DB_NAME}-\${stamp}.dump.part" > /dev/null
mv -f "\${dir}/${DB_NAME}-\${stamp}.dump.part" "\${dir}/${DB_NAME}-\${stamp}.dump"
pg_dumpall -p ${DB_PORT} --globals-only --no-role-passwords -f "\${dir}/globals-\${stamp}.sql"
find "\$dir" -maxdepth 1 -type f \\( -name '*.dump' -o -name 'globals-*.sql' -o -name '*.part' \\) -mtime +6 -delete
EOF
    chmod 755 "$BACKUP_SCRIPT"
    cat > "/etc/systemd/system/${BACKUP_UNIT}.service" <<EOF
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : sauvegarde de la base ${DB_NAME}.
[Unit]
Description=MedImage-Trust : sauvegarde PostgreSQL (pg_dump -Fc)
After=${PG_UNIT}
Requires=${PG_UNIT}
OnSuccess=${FILES_BACKUP_UNIT}.service

[Service]
Type=oneshot
User=postgres
Group=postgres
ExecStart=${BACKUP_SCRIPT}
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=${BACKUP_DIR}
PrivateTmp=yes
ProtectHome=yes
UMask=0077
EOF
    cat > "/etc/systemd/system/${BACKUP_UNIT}.timer" <<EOF
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : sauvegarde chaque nuit ; rattrapée au démarrage si manquée.
[Unit]
Description=MedImage-Trust : sauvegarde PostgreSQL quotidienne

[Timer]
OnCalendar=*-*-* 02:30:00 UTC
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF
    chmod 644 "/etc/systemd/system/${BACKUP_UNIT}.service" "/etc/systemd/system/${BACKUP_UNIT}.timer"
    setup_files_backup
    systemctl daemon-reload
    systemctl enable --now "${BACKUP_UNIT}.timer" >/dev/null
    systemctl is-active --quiet "${BACKUP_UNIT}.timer" || die "${BACKUP_UNIT}.timer n'est pas actif"
    log "sauvegarde de contrôle (${BACKUP_UNIT}.service)"
    systemctl start "${BACKUP_UNIT}.service" || die "sauvegarde de contrôle en échec : journalctl -u ${BACKUP_UNIT}.service"
    compgen -G "${BACKUP_DIR}/${DB_NAME}-*.dump" > /dev/null || die "aucune sauvegarde dans ${BACKUP_DIR}"
}

# Copie des fichiers chiffrés et des ancrages du journal, lancée par la réussite de la sauvegarde de la base (OnSuccess) : tout fichier cité par la
# base sauvegardée est donc copié après elle. Un fichier ne change jamais et n'est jamais supprimé : seuls les nouveaux
# sont copiés. Les KEK ne sont pas copiées ici (export chiffré, gardé hors du serveur : api-admin.sh key-export).
setup_files_backup() {
    install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$FILES_BACKUP_DIR"
    cat > "$FILES_BACKUP_SCRIPT" <<EOF
#!/usr/bin/env bash
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : copie des nouveaux fichiers chiffrés et ancrages, lancée par
# ${FILES_BACKUP_UNIT}.service en ${DEPLOY_USER}. Copie dans un fichier temporaire, comparée puis renommée.
set -euo pipefail
umask 077
copy_new() {
    local src="\$1" dst="\$2" label="\$3" f count=0
    [[ -d "\$src" ]] || { echo "\${label} : rien à copier"; return 0; }
    cd "\$src"
    while IFS= read -r -d '' f; do
        [[ -e "\${dst}/\${f}" ]] && continue
        mkdir -p "\${dst}/\$(dirname "\$f")"
        cp -p -- "\$f" "\${dst}/\${f}.part"
        cmp -s -- "\$f" "\${dst}/\${f}.part"
        mv -f -- "\${dst}/\${f}.part" "\${dst}/\${f}"
        count=\$(( count + 1 ))
    done < <(find . -type f ! -name '*.part' -print0)
    echo "\${label} : \${count} copiés"
}
copy_new "${MIT_DATA_DIR}/files" "${FILES_BACKUP_DIR}" "fichiers chiffrés"
copy_new "${MIT_DATA_DIR}/anchors" "${FILES_BACKUP_DIR}/anchors" "ancrages du journal"
copy_new "${MIT_DATA_DIR}/anchors-copy" "${FILES_BACKUP_DIR}/anchors-copy" "copie des ancrages"
EOF
    chmod 755 "$FILES_BACKUP_SCRIPT"
    cat > "/etc/systemd/system/${FILES_BACKUP_UNIT}.service" <<EOF
# MedImage-Trust (scripts/prod/bootstrap-postgres.sh) : copie des fichiers chiffrés d'api.
[Unit]
Description=MedImage-Trust : copie des fichiers chiffrés

[Service]
Type=oneshot
User=${DEPLOY_USER}
Group=${DEPLOY_USER}
ExecStart=${FILES_BACKUP_SCRIPT}
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=${FILES_BACKUP_DIR}
InaccessiblePaths=${SECRETS_DIR} -${MIT_API_DIR} -${MIT_IAM_DIR}
PrivateTmp=yes
ProtectHome=yes
UMask=0077
EOF
    chmod 644 "/etc/systemd/system/${FILES_BACKUP_UNIT}.service"
}

# --- 7. Résumé ------------------------------------------------------------------------------------------------------

summary() {
    local groups
    groups="$(roles_groups | awk -v q="'" '{printf "%s%s%s%s", (NR > 1 ? ", " : ""), q, $1, q}')"
    cat <<EOF

=== Résumé (aucun mot de passe affiché) ===
PostgreSQL     : $(psql_su 'SELECT version()')
Grappe         : $(pg_lsclusters -h | awk '{print $1 "/" $2 ", port " $3 ", " $4}')
Écoute         : $(ss -ltnH "sport = :${DB_PORT}" | awk '{print $4}' | tr '\n' ' ')
Base           : $(psql_su "SELECT datname || ' (propriétaire ' || pg_get_userbyid(datdba) || ', ' || pg_encoding_to_char(encoding) || ')' FROM pg_database WHERE datname = '${DB_NAME}'")
Migrations     : appliquées par le déploiement (scripts/prod/activate.sh), pas par ce script
Fenêtre        : ${WINDOW_SCRIPT} (open, close), ${WINDOW_MINUTES} min au plus ; au repos : ${OWNER} $(psql_su "SELECT CASE WHEN rolcanlogin THEN 'LOGIN (ANORMAL)' ELSE 'NOLOGIN' END FROM pg_roles WHERE rolname = '${OWNER}'")
Sudo de deploy : $(grep "^${DEPLOY_USER} " "$WINDOW_SUDOERS")
Journal        : journalctl -t medimage-db-window (ouvertures, fermetures) ; DDL : log_statement = $(psql_su 'SHOW log_statement')
Rôles :
EOF
    runuser -u postgres -- psql -X -q -d postgres -P pager=off -c "
SELECT r.rolname AS role,
       CASE WHEN r.rolcanlogin THEN 'connexion' ELSE 'groupe' END AS type,
       concat_ws(' ', CASE WHEN r.rolsuper THEN 'SUPERUSER' END, CASE WHEN r.rolcreaterole THEN 'CREATEROLE' END,
                 CASE WHEN r.rolcreatedb THEN 'CREATEDB' END, CASE WHEN r.rolbypassrls THEN 'BYPASSRLS' END,
                 CASE WHEN r.rolreplication THEN 'REPLICATION' END) AS attributs_interdits,
       coalesce((SELECT string_agg(g.rolname, ',' ORDER BY g.rolname) FROM pg_auth_members m
                 JOIN pg_roles g ON g.oid = m.roleid WHERE m.member = r.oid), '') AS membre_de
FROM pg_roles r
WHERE r.rolname IN ('${OWNER}', '${API_USER}', '${IAM_USER}', '${ADMIN_USER}', ${groups})
ORDER BY 2, 1"
    cat <<EOF
Magasin        : ${STORE} (${STORE_PATH}) : alias $(cli_result "/subsystem=elytron/credential-store=${STORE}:read-aliases" | tr -d '[]"')
Secrets outils : ${OWNER_FILE}, ${ADMIN_FILE} ($(stat -c '%U %a' "$OWNER_FILE"), illisibles pour WildFly)
Sauvegardes    : ${BACKUP_DIR} ($(stat -c '%U %a' "$BACKUP_DIR")), 7 jours, aucune copie hors du serveur
Fichiers       : ${FILES_BACKUP_DIR} ($(stat -c '%U %a' "$FILES_BACKUP_DIR")), copie après chaque sauvegarde de la base, sans les KEK
Dernière       : $(find "$BACKUP_DIR" -maxdepth 1 -name "${DB_NAME}-*.dump" -printf '%f (%s octets)\n' | sort | tail -n 1)
Prochaine      : $(systemctl show -p NextElapseUSecRealtime --value "${BACKUP_UNIT}.timer")
EOF
}

main() {
    parse_args "$@"
    check_system
    load_settings
    confirm_renew_store
    install_postgresql
    configure_postgresql
    setup_roles_and_database
    install_db_window
    prepare_secrets_dir
    ensure_owner_password
    ensure_admin_password
    ensure_credential_store
    renew_store
    ensure_app_password "$API_USER"
    ensure_app_password "$IAM_USER"
    chmod 600 "$STORE_PATH" # Elytron le crée lisible par tous, dans un dossier en 700
    configure_datasources
    setup_backup
    summary
}

# Chargé sans être lancé par scripts/ci/renew-store-test.sh.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
