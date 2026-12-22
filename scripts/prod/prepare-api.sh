#!/usr/bin/env bash
# Prépare un serveur de prod déjà installé pour les fonctions métier d'api, AVANT le premier déploiement qui apporte les
# migrations V7 et V8. Idempotent : peut être relancé ; ne remplace aucun secret ni aucune KEK.
#
# Ordre (docs/mise-en-production.md) :
#   1. scripts/prod/bootstrap-postgres.sh, en root : nouveaux rôles SQL, sauvegarde des fichiers chiffrés ;
#   2. ce script, en deploy ;
#   3. déploiement (migrations, puis bascule) ;
#   4. scripts/prod/api-admin.sh, en deploy : issuer, key-new, key-export.
#
# Usage (sur le serveur, en deploy) : MIT_DOMAIN=<domaine> bash scripts/prod/prepare-api.sh
#
# Étapes : dossier du magasin des KEK et son mot de passe (700, 600), répertoire de données (700), tas mémoire explicite
# et mot de passe du magasin dans bin/standalone.conf, magasin Elytron et propriétés système (api-keys.cli), puis
# redémarrage de WildFly si quelque chose a changé (coupure de quelques secondes).
set -euo pipefail

MIT_SCRIPT="prepare-api"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"

(( $# == 0 )) || die "usage : MIT_DOMAIN=<domaine> $0"
[[ "$(id -un)" == "deploy" ]] || die "à lancer en deploy (sudo -iu deploy)"
check_env prod
HOME_WF="${MIT_BASE}/wildfly"
[[ -x "${HOME_WF}/bin/jboss-cli.sh" ]] || die "WildFly absent : lancer d'abord install-wildfly.sh prod"
systemctl is-active --quiet "$MIT_SERVICE" || die "$MIT_SERVICE n'est pas actif"

# Vrai si le magasin Elytron est déjà déclaré.
store_present() {
    jboss_cli "$HOME_WF" --command="/subsystem=elytron/key-store=medimage-api-keys:read-resource" > /dev/null 2>&1
}

main() {
    local real_home conf_state tmpdir restart=0
    real_home="$(readlink -f "$HOME_WF")"
    wait_running "$HOME_WF"
    prepare_api
    conf_state="$(tune_api_conf "$real_home")"
    log "bin/standalone.conf : ${conf_state} (tas ${MIT_HEAP_MIN} à ${MIT_HEAP_MAX})"
    [[ "$conf_state" == "inchangé" ]] || restart=1
    if ! store_present; then
        tmpdir="$(mktemp -d)"
        # Fichier temporaire (dossier 700) : il contient le mot de passe du magasin, effacé aussitôt.
        effective_properties prod "${tmpdir}/prod.properties"
        printf 'api.keystore.password=%s\n' "$(cat "${MIT_API_DIR}/keystore.pass")" >> "${tmpdir}/prod.properties"
        jboss_cli "$HOME_WF" --file="${MIT_CLI_DIR}/api-keys.cli" --properties="${tmpdir}/prod.properties" > /dev/null \
            || { rm -rf "$tmpdir"; die "échec de api-keys.cli"; }
        rm -rf "$tmpdir"
        store_present || die "magasin Elytron medimage-api-keys absent après api-keys.cli"
        log "magasin Elytron medimage-api-keys déclaré"
        restart=1
    fi
    if (( restart )); then
        log "redémarrage de ${MIT_SERVICE}"
        sudo -n /usr/bin/systemctl restart "$MIT_SERVICE" || die "redémarrage de ${MIT_SERVICE} en échec"
        wait_running "$HOME_WF"
    fi
    api_prepared "$real_home" || die "préparation incomplète"
    log "OK : serveur prêt pour api. Étape suivante : le déploiement, puis scripts/prod/api-admin.sh."
}

main
