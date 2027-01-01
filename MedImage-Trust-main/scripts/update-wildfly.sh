#!/usr/bin/env bash
# Mise à jour automatique de WildFly, sans perte de configuration (Infrastructure as Code).
#
# Usage : scripts/update-wildfly.sh <dev|prod>
#
# 1. interroge l'API des releases GitHub de wildfly/wildfly (dernière version publiée, hors préversions) ;
# 2. si elle est plus récente que l'instance active : installation à côté de l'ancienne, réapplication de toute la
#    configuration par les .cli, deploy.sh (qui lance le test de fumée) ;
# 3. si tout passe : bascule du lien symbolique $MIT_BASE/wildfly ; sinon : arrêt de la nouvelle instance et
#    redémarrage de l'ancienne.
# Réglages propres au serveur, absents du dépôt : relevés sur l'ancienne instance avant son arrêt, remis sur la nouvelle
# (propriétés système comme medimage.anchors.copy.path, magasins d'identifiants dont celui des sources de données, tas, ports,
# lignes ajoutées à bin/standalone.conf). Puis tout est comparé, avant la bascule et après le dernier démarrage : un réglage
# présent avant et absent après annule la mise à jour, avec son nom. Les valeurs gérées par le dépôt (CORS, en-têtes, HSTS, TLS,
# limites) viennent du dépôt ; une différence avec l'ancienne instance est écrite dans le journal.
# Tout est journalisé dans $MIT_BASE/logs/update-wildfly.log.
# En prod, lancer depuis la version active (/opt/medimage/current/scripts) : l'instance active, servie par le service
# systemd medimage-wildfly, est arrêtée par jboss-cli (:shutdown, sortie propre : systemd ne la relance pas), puis la
# nouvelle instance (ou l'ancienne en cas d'échec) repasse sous systemd.
#
# Somme de contrôle : le projet WildFly ne publie qu'une somme SHA-1 (.sha1) à côté de l'archive ; elle est vérifiée,
# puis la somme SHA-256 est calculée et journalisée pour être reportée dans scripts/wildfly/versions.properties.
set -euo pipefail

MIT_SCRIPT="update-wildfly"
# Valeurs données par l'appelant : elles l'emportent sur celles de l'instance active (lib/common.sh pose ensuite les défauts).
GIVEN_HEAP="${MIT_HEAP_MIN:-}${MIT_HEAP_MAX:-}"
GIVEN_PORTS="${MIT_HTTP_PORT:-}${MIT_HTTPS_PORT:-}"
# shellcheck source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

[[ $# -eq 1 ]] || die "usage : $0 <dev|prod>"
ENV_NAME="$1"
check_env "$ENV_NAME"
if [[ "$ENV_NAME" == "prod" ]]; then
    export MIT_BIND="${MIT_BIND:-0.0.0.0}"
fi

mkdir -p "$MIT_LOG_DIR"
# Toute la sortie d'erreur (journal) est aussi écrite dans le fichier de suivi.
exec 2> >(tee -a "${MIT_LOG_DIR}/update-wildfly.log" >&2)

CURRENT_LINK="${MIT_BASE}/wildfly"
[[ -L "$CURRENT_LINK" ]] || die "$CURRENT_LINK n'est pas un lien symbolique (lancer d'abord install-wildfly.sh)"
OLD_HOME="$(readlink -f "$CURRENT_LINK")"
OLD_VERSION="$(basename "$OLD_HOME")"
OLD_VERSION="${OLD_VERSION#wildfly-}"

# Relevés des réglages : dossier 700, effacé à la fin (ils contiennent des mots de passe).
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Outil WildflySettings.java, avec le client d'administration de l'instance $1.
wildfly_settings() {
    local home="$1"
    shift
    "${JAVA_HOME:+${JAVA_HOME}/bin/}java" -cp "${home}/bin/client/jboss-cli-client.jar" "${MIT_CLI_DIR}/WildflySettings.java" "$@" >&2
}

# Dernière valeur de l'option $2 dans bin/standalone.conf de l'instance $1, commentaires exclus (la dernière l'emporte).
conf_option() {
    { grep -v '^[[:space:]]*#' "$1/bin/standalone.conf" | grep -oE -- "$2[0-9]+[kKmMgG]?" || true; } | tail -n 1
}

# Lignes ajoutées à la main à bin/standalone.conf de l'instance $1 : après le premier bloc du projet, hors des blocs.
conf_server_lines() {
    awk '/^# >>> /{inside=1; seen=1; next} /^# <<< /{inside=0; next} seen && !inside && NF && !/^[[:space:]]*#/' \
        "$1/bin/standalone.conf"
}

# Tas et ports de l'ancienne instance, repris par install_version. Une instance sans bloc medimage-api n'a que le tas
# par défaut de WildFly : celui du dépôt s'applique.
keep_jvm_settings() {
    local min max
    if [[ -z "$GIVEN_HEAP" ]] && grep -q '^# >>> medimage-api' "${OLD_HOME}/bin/standalone.conf"; then
        min="$(conf_option "$OLD_HOME" -Xms)"
        max="$(conf_option "$OLD_HOME" -Xmx)"
        MIT_HEAP_MIN="$(tr 'MG' 'mg' <<<"${min#-Xms}")"
        MIT_HEAP_MAX="$(tr 'MG' 'mg' <<<"${max#-Xmx}")"
        log "tas de l'instance active : ${MIT_HEAP_MIN} à ${MIT_HEAP_MAX}"
    fi
    if [[ -z "$GIVEN_PORTS" ]]; then
        min="$(conf_option "$OLD_HOME" -Djboss.http.port=)"
        max="$(conf_option "$OLD_HOME" -Djboss.https.port=)"
        MIT_HTTP_PORT="${min#*=}"
        MIT_HTTPS_PORT="${max#*=}"
    fi
}

# Lignes ajoutées à la main : recopiées telles quelles dans la nouvelle instance $1.
keep_server_lines() {
    local lines
    lines="$(conf_server_lines "$OLD_HOME")"
    [[ -n "$lines" ]] || return 0
    printf '\n# Lignes propres au serveur, reprises par scripts/update-wildfly.sh.\n%s\n' "$lines" >> "$1/bin/standalone.conf"
    log "bin/standalone.conf : $(wc -l <<<"$lines") ligne(s) propre(s) au serveur reprise(s)"
}

# Vrai si aucun réglage de l'ancienne instance ne manque à la nouvelle, $1, en service ; sinon, chacun est nommé.
settings_kept() {
    local new_home="$1" ok=0 option
    if ! wildfly_settings "$new_home" save "$MIT_CONTROLLER" "${WORK}/after"; then
        log "réglages de la nouvelle instance illisibles"
        return 1
    fi
    wildfly_settings "$new_home" compare "${WORK}/before" "${WORK}/after" || ok=1
    if [[ -z "$GIVEN_HEAP" ]] && grep -q '^# >>> medimage-api' "${OLD_HOME}/bin/standalone.conf"; then
        for option in -Xms -Xmx; do
            if [[ "$(conf_option "$OLD_HOME" "$option" | tr 'MG' 'mg')" != "$(conf_option "$new_home" "$option" | tr 'MG' 'mg')" ]]; then
                log "réglage perdu : bin/standalone.conf, ${option}"
                ok=1
            fi
        done
    fi
    if [[ "$(conf_server_lines "$OLD_HOME")" != "$(conf_server_lines "$new_home")" ]]; then
        log "réglage perdu : bin/standalone.conf, lignes propres au serveur"
        ok=1
    fi
    # Posé par install_version ; contrôlé dans la JVM de la nouvelle instance, pas dans son fichier.
    if ! serial_filter_active "$new_home"; then
        log "réglage perdu : jdk.serialFilter"
        ok=1
    fi
    return "$ok"
}

# Dernière version publiée (hors préversions) d'après l'API GitHub.
latest_version() {
    local json
    json="$(curl -fsSL -H 'Accept: application/vnd.github+json' \
        https://api.github.com/repos/wildfly/wildfly/releases/latest)" || return 1
    # Première ligne « tag_name » seulement (sans grep -m dans un tube : SC2337 sous pipefail).
    sed -n -E '/"tag_name"/{s/.*"tag_name": *"([^"]+)".*/\1/p;q;}' <<<"$json"
}

# Vrai si la version $1 est strictement plus récente que $2 (ordre des versions de sort -V).
is_newer() {
    [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n1)" == "$1" ]]
}

# Retour à l'ancienne version : arrêt de la nouvelle instance, redémarrage de l'ancienne, lien remis sur elle.
rollback() {
    local new_home="$1"
    log "échec : retour à WildFly ${OLD_VERSION}"
    ( stop_wildfly "$new_home" ) \
        || die "retour à WildFly ${OLD_VERSION} impossible : la nouvelle instance ne s'arrête pas ; intervention manuelle"
    ln -sfn "$OLD_HOME" "$CURRENT_LINK"
    start_wildfly "$OLD_HOME"
    # Prod : l'ancienne instance repasse sous systemd.
    if [[ "$ENV_NAME" == "prod" ]]; then
        handover_to_systemd "$OLD_HOME"
    fi
    die "mise à jour annulée ; WildFly ${OLD_VERSION} est de nouveau actif ($OLD_HOME)"
}

main() {
    local new_version base_url sha1_expected archive sha1_actual sha256 new_home db_store
    new_version="$(latest_version)"
    [[ -n "$new_version" ]] || die "impossible de lire la dernière version sur l'API GitHub"
    log "version active : ${OLD_VERSION} ; dernière version publiée : ${new_version}"
    if ! is_newer "$new_version" "$OLD_VERSION"; then
        log "WildFly est à jour : rien à faire"
        return 0
    fi

    # Avant tout téléchargement et tout arrêt : sans relevé, rien ne garantirait que les réglages sont gardés.
    wildfly_settings "$OLD_HOME" save "$MIT_CONTROLLER" "${WORK}/before" \
        || die "réglages de l'instance active illisibles (WildFly doit être démarré) : rien n'est changé"
    keep_jvm_settings

    base_url="https://github.com/wildfly/wildfly/releases/download/${new_version}"
    # Archive de vérification, distincte de celle qu'install_version recopie (pas d'écriture sur la source).
    archive="${MIT_BASE}/downloads/update-wildfly-${new_version}.tar.gz"
    mkdir -p "${MIT_BASE}/downloads"
    log "téléchargement de WildFly ${new_version}"
    curl -fsSL --retry 3 -o "$archive" "${base_url}/wildfly-${new_version}.tar.gz"
    sha1_expected="$(curl -fsSL "${base_url}/wildfly-${new_version}.tar.gz.sha1" | cut -c1-40)"
    sha1_actual="$(sha1sum "$archive" | cut -c1-40)"
    if [[ "$sha1_expected" != "$sha1_actual" ]]; then
        rm -f "$archive"
        die "somme SHA-1 incorrecte pour WildFly ${new_version} : mise à jour arrêtée"
    fi
    sha256="$(sha256sum "$archive" | cut -c1-64)"
    log "somme SHA-1 vérifiée ; SHA-256 = ${sha256} (à reporter dans scripts/wildfly/versions.properties)"

    # Installation à côté de l'ancienne (même archive, déjà vérifiée : download_verified la revérifie en SHA-256).
    new_home="$(install_version "$new_version" "file://${archive}" "$sha256")"
    keep_server_lines "$new_home"
    if [[ "$ENV_NAME" == "dev" ]]; then
        tune_dev_trust "$new_home" > /dev/null
    fi

    # Les deux instances écoutent les mêmes ports : l'ancienne est arrêtée pendant la bascule.
    # Démarrage et configuration dans des sous-shells : un « die » n'y arrête que le sous-shell, et le retour à
    # l'ancienne version a bien lieu.
    stop_wildfly "$OLD_HOME"
    ( start_wildfly "$new_home" ) || rollback "$new_home"
    if [[ "$ENV_NAME" == "prod" ]]; then
        # Avant les .cli : sans ce magasin, configure_wildfly ne crée pas les sources de données.
        db_store="$(read_prop "${MIT_CLI_DIR}/prod.properties" db.credential.store)"
        wildfly_settings "$new_home" restore "$MIT_CONTROLLER" "${WORK}/before" "$db_store" || rollback "$new_home"
    fi
    ( configure_wildfly "$new_home" "$ENV_NAME" ) || rollback "$new_home"
    # Après les .cli : seul ce que le dépôt ne pose pas est repris.
    wildfly_settings "$new_home" restore "$MIT_CONTROLLER" "${WORK}/before" || rollback "$new_home"
    if ! MIT_WILDFLY_HOME="$new_home" bash "${MIT_REPO}/scripts/deploy.sh" "$ENV_NAME"; then
        rollback "$new_home"
    fi
    settings_kept "$new_home" || rollback "$new_home"
    rm -f "$archive"

    ln -sfn "$new_home" "$CURRENT_LINK"
    # Prod : la nouvelle instance, lancée par nohup, passe sous systemd (le service suit le lien).
    if [[ "$ENV_NAME" == "prod" ]]; then
        ( handover_to_systemd "$new_home" ) || rollback "$new_home"
        # Relu dans l'instance qui restera en service.
        settings_kept "$new_home" || rollback "$new_home"
    fi
    log "OK : aucun réglage du serveur perdu"
    log "bascule réussie : ${CURRENT_LINK} → ${new_home} (WildFly ${new_version})"
    log "l'ancienne installation reste disponible pour un retour manuel : $OLD_HOME"
}

main
