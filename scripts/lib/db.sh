#!/usr/bin/env bash
# Fonctions de migration des bases, communes au déploiement (scripts/prod/activate.sh, deploy.sh,
# create-first-admin.sh), aux tests SQL (middleware/*/db/test/run.sh) et à la CI (scripts/ci/flyway-empty-db.sh).
# Chargé par « source » après lib/common.sh : il ne s'exécute pas seul.
# shellcheck shell=bash
#
# Un seul chemin de migration partout : l'outil db-migrate (module Maven middleware/db, classe
# tn.medimagetrust.db.DbMigrate), construit par « mvn -f middleware/pom.xml package » et livré avec chaque version dans
# releases/<sha>/middleware/db/target/ (db-migrate.jar et lib/ : flyway-core, flyway-database-postgresql, pilote
# PostgreSQL, aux versions épinglées du POM, les mêmes que les tests). Il est lancé par le java du serveur ou du runner
# (JAVA_HOME s'il est posé, sinon le java du PATH ; Java 25, celui du build).
#   - commandes : validate, migrate, info ; aucune commande clean (refusée par l'outil) ;
#   - configuration : middleware/db/flyway.conf de la même racine (dépôt ou version livrée) ;
#   - migrations : middleware/api/db/migration puis middleware/iam/db/migration (une base, numéros uniques) ;
#   - connexion : un fichier flyway.url, flyway.user, flyway.password lisible par son seul propriétaire (prod :
#     /etc/medimage/flyway-medimage.conf ; CI et tests SQL : fichier temporaire de db_temp_connection). Jamais
#     d'adresse, de compte ni de mot de passe en argument ou dans l'environnement de l'outil.

MIT_DB_DIR="${MIT_REPO}/middleware/db"
# Lu par scripts/prod/bootstrap-postgres.sh (liste des rôles).
# shellcheck disable=SC2034
MIT_ROLES_CONF="${MIT_DB_DIR}/roles.conf"
# Dossiers des migrations, relatifs à la racine : les mêmes que DbMigrate.MIGRATION_DIRS (comptage, contrôles).
MIT_MIGRATION_DIRS=(middleware/api/db/migration middleware/iam/db/migration)

# Aucune télémétrie de Flyway (Redgate) : rien ne sort du serveur ni de la CI.
export REDGATE_DISABLE_TELEMETRY=true

# Chemin de l'outil de migration de la racine $1 (dépôt ou version livrée).
db_tool_jar() {
    printf '%s/middleware/db/target/db-migrate.jar\n' "$1"
}

# Vérifie que la racine $1 a l'outil, sa configuration et ses dossiers de migrations. Échec : arrêt.
db_check_tool() {
    local root="$1" dir
    if [[ ! -f "$(db_tool_jar "$root")" ]] || ! compgen -G "${root}/middleware/db/target/lib/flyway-core-*.jar" > /dev/null; then
        die "outil de migration absent dans ${root}/middleware/db/target (construire : mvn -B -f middleware/pom.xml -pl db package)"
    fi
    [[ -f "${root}/middleware/db/flyway.conf" ]] || die "configuration Flyway absente : ${root}/middleware/db/flyway.conf"
    for dir in "${MIT_MIGRATION_DIRS[@]}"; do
        [[ -d "${root}/${dir}" ]] || die "dossier de migrations absent : ${root}/${dir}"
    done
}

# Fichier de connexion du propriétaire des migrations (prod : /etc/medimage/flyway-medimage.conf, 600, créé par
# bootstrap-postgres.sh) : contrôlé, puis retenu dans MIT_DB_CONNECTION pour db_tool. Rien n'est lu ni affiché ici.
db_use_connection_file() {
    local file="$1" mode
    [[ -f "$file" && -r "$file" ]] || die "fichier de connexion de Flyway illisible : $file (lancer scripts/prod/bootstrap-postgres.sh)"
    mode="$(stat -c '%a' "$file")"
    [[ "$mode" == "600" || "$mode" == "400" ]] || die "$file doit être en mode 600 (actuellement $mode)"
    MIT_DB_CONNECTION="$file"
}

# CI et tests SQL (base jetable) : écrit un fichier de connexion temporaire (600) pour la base $1, avec PGHOST, PGPORT,
# PGUSER et PGPASSWORD (vide admis : grappe de test sans mot de passe), et le retient dans MIT_DB_CONNECTION.
# L'appelant le supprime : trap 'rm -f "$MIT_DB_CONNECTION"' EXIT.
db_temp_connection() {
    local db="$1" file
    file="$(umask 077 && mktemp "${TMPDIR:-/tmp}/medimage-flyway.XXXXXX")" || die "fichier de connexion temporaire impossible"
    printf 'flyway.url=jdbc:postgresql://%s:%s/%s\nflyway.user=%s\nflyway.password=%s\n' \
        "${PGHOST:-localhost}" "${PGPORT:-5432}" "$db" "${PGUSER:?PGUSER requis}" "${PGPASSWORD:-}" > "$file"
    MIT_DB_CONNECTION="$file"
}

# Lance l'outil de migration de la racine $1 : commande $2 (validate, migrate, info), options suivantes en plus.
# Connexion : MIT_DB_CONNECTION (db_use_connection_file ou db_temp_connection). Résultat sur la sortie standard,
# journal de Flyway et erreurs sur la sortie d'erreur ; code de sortie de l'outil.
db_tool() {
    local root="$1" command="$2" java
    shift 2
    : "${MIT_DB_CONNECTION:?MIT_DB_CONNECTION requis (db_use_connection_file ou db_temp_connection)}"
    db_check_tool "$root"
    java="${JAVA_HOME:+${JAVA_HOME}/bin/}java"
    command -v "$java" > /dev/null || die "java introuvable : l'outil de migration utilise le JDK du serveur ou du runner"
    "$java" -Xmx512m -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -jar "$(db_tool_jar "$root")" --root "$root" --connection "$MIT_DB_CONNECTION" "$command" "$@"
}

# Contrôle avant migration : sommes et noms des migrations déjà appliquées (une migration en attente est normale).
db_validate() {
    log "validate (migrations appliquées inchangées)"
    db_tool "$1" validate --pending-ok >&2 \
        || die "validate en échec : une migration appliquée a changé, manque ou est mal nommée (rien n'est migré)"
}

# Applique les migrations en attente, toutes dans une transaction (group=true) : échec = base inchangée.
db_migrate() {
    log "migrate (une transaction pour toutes les migrations en attente)"
    db_tool "$1" migrate >&2 || die "migrate en échec : transaction annulée, base inchangée"
}

# Vérifie (commande info) qu'aucune migration n'est en attente ni en échec : chacune est appliquée (ou, après un retour
# arrière du code, appliquée par une version plus récente). Écrit le résumé « N migrations appliquées, dernière
# version V » (ou la raison de l'échec) sur la sortie standard.
db_check_info() {
    db_tool "$1" info
}

# --- Fenêtre de migration (constat 62) ---------------------------------------------------------------------------------
# Au repos, le propriétaire des migrations ne peut ni se connecter ni prendre les rôles propriétaires. Le déploiement
# ouvre la fenêtre juste avant les migrations et la referme juste après, par le seul script root
# /usr/local/sbin/medimage-db-window (sudo limité à « open » et « close », installé par bootstrap-postgres.sh).
# MIT_DB_WINDOW_CMD : commande de remplacement pour les tests (scripts/ci/db-window-test.sh).

# Ouvre (open) ou ferme (close) la fenêtre de migration.
db_window() {
    local cmd
    # Découpage voulu : la commande de test peut avoir des arguments (« bash scripts/prod/db-window.sh »).
    read -r -a cmd <<<"${MIT_DB_WINDOW_CMD:-sudo -n /usr/local/sbin/medimage-db-window}"
    "${cmd[@]}" "$1"
}

# Migrations de la racine $1 dans la fenêtre : open, validate, migrate, info, close. La fenêtre est refermée dans
# tous les cas : à la fin (réussite ou échec), par un piège si le script est interrompu (EXIT, HUP, INT, TERM), et au
# pire par le minuteur du script root. Résumé d'info dans MIT_DB_INFO. Échec : arrêt (die). À appeler directement,
# pas dans « $(...) » : les pièges doivent être ceux du script lancé par le déploiement.
db_migrate_in_window() {
    local root="$1" status=0 info prev_exit
    # Piège EXIT de l'appelant, rétabli après la fermeture (il ne tourne pas si le script s'arrête dans la fenêtre).
    prev_exit="$(trap -p EXIT)"
    # Pièges posés AVANT l'ouverture : un signal reçu pendant « open » referme aussi la fenêtre.
    trap 'db_window close || true' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    db_window open || die "ouverture de la fenêtre de migration en échec : rien n'est migré"
    info="$(db_validate "$root"; db_migrate "$root"; db_check_info "$root")" || status=$?
    db_window close || die "fermeture de la fenêtre de migration en échec (le minuteur la fermera) : journalctl -t medimage-db-window"
    trap - EXIT HUP INT TERM
    eval "${prev_exit:-}"
    (( status == 0 )) || die "migrations en échec (fenêtre refermée, base inchangée) : ${info:-voir le journal ci-dessus}"
    # Lu par l'appelant (activate.sh, db-window-test.sh).
    # shellcheck disable=SC2034
    MIT_DB_INFO="$info"
}

# Contrôles hors fenêtre (deploy.sh, create-first-admin.sh) : commande info avec le compte d'administration
# (membre de migration_reader : lecture de flyway_schema_history seulement), jamais avec le propriétaire. Fichier de
# connexion temporaire (600) construit à partir des propriétés $1 (db.url, db.admin.user, db.admin.password-file),
# retenu dans MIT_DB_CONNECTION ; l'appelant le supprime.
db_reader_connection() {
    local props="$1" password_file file
    password_file="$(read_prop "$props" db.admin.password-file)"
    [[ -r "$password_file" ]] || die "mot de passe du compte d'administration illisible : $password_file"
    file="$(umask 077 && mktemp "${TMPDIR:-/tmp}/medimage-flyway.XXXXXX")" || die "fichier de connexion temporaire impossible"
    {
        printf 'flyway.url=%s\nflyway.user=%s\nflyway.password=' "$(read_prop "$props" db.url)" "$(read_prop "$props" db.admin.user)"
        head -n 1 "$password_file"
    } > "$file"
    MIT_DB_CONNECTION="$file"
}
