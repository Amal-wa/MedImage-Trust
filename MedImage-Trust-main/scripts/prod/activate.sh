#!/usr/bin/env bash
# Active une version livrée par le job deploy-prod, puis lance deploy.sh prod (déploiement et test de fumée).
#
# Usage (sur le serveur, utilisateur de déploiement) :
#   MIT_DOMAIN=<domaine> bash /opt/medimage/releases/<sha>/scripts/prod/activate.sh <sha>
#
# Disposition :
#   /opt/medimage/releases/<sha>/   scripts/, middleware/{api,iam}/target/*.war, middleware/iam/target/cli-lib/
#                                   (outils d'iam), outil de migration (middleware/db/target/db-migrate.jar et lib/),
#                                   migrations (middleware/{api,iam}/db/migration/) et configuration Flyway
#                                   (middleware/db/) de la version <sha>
#   /opt/medimage/current           lien vers la version active
#   /opt/medimage/previous          lien vers la version active avant la dernière bascule (retour arrière)
#
# 1. vérifie que la version est complète et que le script est lancé depuis cette version ;
# 2. base, AVANT la bascule, par l'outil de migration livré avec la version (java du serveur) : validate puis migrate
#    avec le propriétaire des migrations (/etc/medimage/flyway-<base>.conf), toutes les migrations en attente dans une
#    transaction, puis info, dans la fenêtre de migration (sudo medimage-db-window open, puis close dans tous les
#    cas : le propriétaire ne peut se connecter que pendant ce temps) ; puis migration du
#    magasin de clés d'iam (iam-migrate-keys.sh). Échec : arrêt, rien n'est basculé, la version active reste en
#    service et la base est inchangée (transaction annulée) ;
# 3. « previous » ← ancienne version active (si elle diffère), « current » ← <sha> (bascule atomique) ;
# 4. deploy.sh prod de cette version (test de fumée inclus). Échec : la version est marquée FAILED, le script
#    s'arrête en erreur ; le job lance alors rollback.sh <sha> : retour arrière du CODE seulement, la base garde
#    les migrations appliquées (règle « étendre, utiliser, retirer » de docs/mise-en-production.md) ;
# 5. réussite : seules les 3 versions les plus récentes sont gardées (jamais current ni previous).
set -euo pipefail

MIT_SCRIPT="activate"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/db.sh"

[[ $# -eq 1 ]] || die "usage : $0 <sha>"
SHA="$1"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || die "identifiant de version invalide : « $SHA » (40 caractères hexadécimaux attendus)"
check_env prod

RELEASES="${MIT_BASE}/releases"
TARGET="${RELEASES}/${SHA}"
CURRENT="${MIT_BASE}/current"
PREVIOUS="${MIT_BASE}/previous"
KEEP=3

# Remplace le lien $1 par un lien vers $2, de façon atomique (rename).
switch_link() {
    ln -sfn "$2" "$1.new"
    mv -Tf "$1.new" "$1"
}

# Garde les KEEP versions les plus récentes, plus current et previous ; supprime les autres.
prune() {
    local keep_current keep_previous count=0 dir name
    keep_current="$(readlink -f "$CURRENT" 2>/dev/null || true)"
    keep_previous="$(readlink -f "$PREVIOUS" 2>/dev/null || true)"
    while read -r dir; do
        name="$(basename "$dir")"
        [[ "$name" =~ ^[0-9a-f]{40}$ ]] || continue
        count=$(( count + 1 ))
        if (( count <= KEEP )) || [[ "$dir" == "$keep_current" || "$dir" == "$keep_previous" ]]; then
            continue
        fi
        log "suppression de l'ancienne version $name"
        rm -rf -- "$dir"
    done < <(find "$RELEASES" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -rn | cut -d' ' -f2-)
}

# Migrations de la version, avant la bascule, par son outil de migration : validate, migrate, info, dans la fenêtre
# de migration (constat 62) : le propriétaire des migrations ne peut se connecter et prendre les rôles propriétaires
# que pendant ces trois commandes. Fenêtre refermée dans tous les cas (db_migrate_in_window : fin, piège, minuteur).
migrate_database() {
    logger -t medimage-activate -p auth.notice -- "migrations de la version ${SHA} : ouverture de la fenêtre" || true
    db_use_connection_file "$(read_prop "${MIT_CLI_DIR}/prod.properties" db.owner.connection-file)"
    db_migrate_in_window "$TARGET"
    unset MIT_DB_CONNECTION
    logger -t medimage-activate -p auth.notice -- "migrations de la version ${SHA} : réussies, fenêtre refermée (${MIT_DB_INFO})" || true
    log "OK : base à jour, fenêtre de migration refermée : ${MIT_DB_INFO}"
}

main() {
    local here old api_war iam_war
    here="$(cd "$MIT_REPO" && pwd -P)"
    [[ "$here" == "$(cd "$TARGET" 2>/dev/null && pwd -P)" ]] \
        || die "activate.sh doit être lancé depuis ${TARGET}/scripts/prod (lancé depuis ${here})"
    api_war="${TARGET}/middleware/api/target/api-1.0.war"
    iam_war="${TARGET}/middleware/iam/target/iam-1.0.war"
    [[ -f "$api_war" && -f "$iam_war" ]] || die "version incomplète : WAR absent dans $TARGET"
    compgen -G "${TARGET}/middleware/iam/target/cli-lib/hibernate-core-*.jar" > /dev/null \
        || die "version incomplète : bibliothèques de l'outil d'iam (cli-lib) absentes dans $TARGET"
    [[ -x "${MIT_BASE}/wildfly/bin/jboss-cli.sh" ]] || die "WildFly absent : lancer d'abord install-wildfly.sh prod"
    [[ -f "${TARGET}/middleware/db/flyway.conf" ]] || die "version incomplète : middleware/db/flyway.conf absent dans $TARGET"
    # Outil de migration (db-migrate.jar, lib/), configuration Flyway et dossiers de migrations de la version.
    db_check_tool "$TARGET"

    # Magasin des KEK, répertoire de données et tas mémoire préparés avant les migrations (docs/mise-en-production.md) :
    # sinon, arrêt ici, base et version active inchangées.
    api_prepared "${MIT_BASE}/wildfly" \
        || die "serveur non préparé pour api : lancer d'abord ${TARGET}/scripts/prod/prepare-api.sh"

    # Base d'abord : un échec ici arrête tout avant la bascule (version active inchangée, base inchangée).
    migrate_database
    MIT_IAM_WAR="$iam_war" MIT_IAM_CLI_LIB="${TARGET}/middleware/iam/target/cli-lib" \
        migrate_iam_keys "${MIT_BASE}/wildfly" prod

    old="$(readlink -f "$CURRENT" 2>/dev/null || true)"
    if [[ -n "$old" && "$old" != "$TARGET" ]]; then
        switch_link "$PREVIOUS" "$old"
        log "version précédente : $(basename "$old")"
    fi
    rm -f "${TARGET}/FAILED"
    printf 'sha=%s\nactivation=%s\n' "$SHA" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" > "${TARGET}/RELEASE"
    touch "$TARGET"
    switch_link "$CURRENT" "$TARGET"
    log "version active : $SHA ($CURRENT → $TARGET)"

    if ! MIT_API_WAR="$api_war" MIT_IAM_WAR="$iam_war" bash "${TARGET}/scripts/deploy.sh" prod; then
        printf 'échec=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" > "${TARGET}/FAILED"
        die "déploiement de $SHA en échec (test de fumée) : version marquée FAILED ; retour arrière : rollback.sh $SHA"
    fi
    prune
    log "version $SHA déployée ; versions gardées : $(find "$RELEASES" -mindepth 1 -maxdepth 1 -type d -printf '%f ' )"
}

main
