#!/usr/bin/env bash
# Retour arrière automatique après l'échec du déploiement de la version <sha> (appelé par le job deploy-prod).
#
# Usage (sur le serveur, utilisateur de déploiement) :
#   MIT_DOMAIN=<domaine> bash /opt/medimage/releases/<sha>/scripts/prod/rollback.sh <sha>
#
# 1. si « current » ne désigne pas <sha>, la bascule n'a pas eu lieu : rien à annuler (sortie 0, la version active
#    n'a pas changé) ;
# 2. sinon, <sha> reste dans releases/ et est marquée FAILED (le déploiement raté reste visible). WildFly doit répondre :
#    s'il n'est pas prêt en 60 s (rechargement raté, processus mort ou figé), son service est redémarré, puis attendu ;
# 3. « current » ← « previous » (version active avant la bascule) ;
# 4. deploy.sh prod de la version précédente, avec ses propres scripts et WAR : redéploiement et test de fumée.
# Échec fermé : sans version précédente, si WildFly ne revient pas (relancer alors la même commande une fois le service
# réparé), ou si le test de fumée échoue aussi, arrêt en erreur (intervention manuelle).
# La dernière ligne de la sortie standard est l'identifiant de la version active.
set -euo pipefail

MIT_SCRIPT="rollback"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"

[[ $# -eq 1 ]] || die "usage : $0 <sha de la version en échec>"
FAILED_SHA="$1"
[[ "$FAILED_SHA" =~ ^[0-9a-f]{40}$ ]] || die "identifiant de version invalide : « $FAILED_SHA »"
check_env prod

RELEASES="${MIT_BASE}/releases"
CURRENT="${MIT_BASE}/current"
PREVIOUS="${MIT_BASE}/previous"

# WildFly en service avant le redéploiement : la version en échec a pu le laisser arrêté, figé ou en cours de rechargement.
ensure_wildfly() {
    local home="${MIT_BASE}/wildfly"
    if ( wait_running "$home" 60 ); then
        return 0
    fi
    log "WildFly ne répond pas : redémarrage de ${MIT_SERVICE}"
    sudo -n /usr/bin/systemctl restart "$MIT_SERVICE" \
        || die "retour arrière : redémarrage de ${MIT_SERVICE} en échec ; intervention manuelle"
    ( wait_running "$home" ) || die "retour arrière : WildFly ne revient pas après son redémarrage ; intervention manuelle"
}

main() {
    local active prev prev_sha
    active="$(readlink -f "$CURRENT" 2>/dev/null || true)"
    if [[ "$active" != "${RELEASES}/${FAILED_SHA}" ]]; then
        log "la version active n'est pas ${FAILED_SHA} (bascule non faite) : rien à annuler"
        basename "${active:-aucune}"
        return 0
    fi
    [[ -L "$PREVIOUS" ]] || die "aucune version précédente ($PREVIOUS absent) : retour arrière impossible, intervention manuelle"
    prev="$(readlink -f "$PREVIOUS")"
    prev_sha="$(basename "$prev")"
    [[ "$prev_sha" =~ ^[0-9a-f]{40}$ && -f "${prev}/scripts/deploy.sh" ]] \
        || die "version précédente inutilisable : $prev"
    [[ "$prev" != "$active" ]] || die "la version précédente est la version en échec : retour arrière impossible"

    [[ -f "${active}/FAILED" ]] || printf 'échec=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" > "${active}/FAILED"
    ensure_wildfly
    ln -sfn "$prev" "${CURRENT}.new"
    mv -Tf "${CURRENT}.new" "$CURRENT"
    log "retour arrière : version active ${prev_sha} (au lieu de ${FAILED_SHA}, marquée FAILED)"

    if ! MIT_API_WAR="${prev}/middleware/api/target/api-1.0.war" MIT_IAM_WAR="${prev}/middleware/iam/target/iam-1.0.war" \
        bash "${prev}/scripts/deploy.sh" prod; then
        die "retour arrière : le test de fumée de ${prev_sha} échoue aussi ; intervention manuelle"
    fi
    # La version précédente redevient active : « previous » n'a plus de sens jusqu'à la prochaine bascule.
    rm -f "$PREVIOUS"
    log "retour arrière réussi : ${prev_sha} active, test de fumée au vert"
    printf '%s\n' "$prev_sha"
}

main
