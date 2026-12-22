#!/usr/bin/env bash
# Banc de bout en bout (scripts/ci/e2e-iam) : WildFly dans le conteneur « wildfly », par les fonctions réelles de
# scripts/lib/common.sh (mêmes réglages qu'install-wildfly.sh dev et deploy.sh dev, environnement dev).
#
# Usage (dans le conteneur, lancé par run.sh) : wildfly.sh <prepare|keys|start|check-api|publish>
#   prepare : distribution de l'image (version vérifiée), standalone.conf, module PostgreSQL (Maven Central, somme
#             SHA-256 vérifiée), magasin TLS de dev, secrets et magasin de clés d'iam, magasin des
#             KEK et répertoire de données d'api, sites ;
#   keys    : clés symétrique et HMAC du magasin d'iam (migrate_iam_keys, base déjà migrée) ;
#   start   : démarrage, puis toute la configuration jboss-cli (configure_wildfly dev) ;
#   check-api : KEK vues par Elytron, tas explicite, répertoire de données (après tools.sh keys) ;
#   publish : WAR d'api et d'iam, PWA (frontend/dist), liste des établissements (entrée standard), réglages web,
#             rechargement.
set -euo pipefail

export MIT_BASE=/opt/medimage
export MIT_BIND=0.0.0.0
# L'image fixe JBOSS_HOME sur sa propre distribution : sans cela, standalone.sh démarrerait celle-ci et non la copie
# configurée sous /opt/medimage (module PostgreSQL, standalone.conf).
unset JBOSS_HOME
MIT_SCRIPT="e2e-iam"
# shellcheck source=../../lib/common.sh
source /repo/scripts/lib/common.sh

VERSION="$(read_prop "${MIT_CLI_DIR}/versions.properties" WILDFLY_VERSION)"
HOME_WF="${MIT_BASE}/wildfly-${VERSION}"

case "${1:-}" in
    prepare)
        if [[ ! -d "$HOME_WF" ]]; then
            image_version="$("/opt/jboss/wildfly/bin/standalone.sh" --version 2>/dev/null || true)"
            grep -q "$VERSION" <<<"$image_version" || die "l'image ne contient pas WildFly ${VERSION} (versions.properties)"
            cp -a /opt/jboss/wildfly "$HOME_WF"
        fi
        tune_standalone_conf "$HOME_WF"
        install_jdbc_module "$HOME_WF"
        prepare_tls dev
        prepare_iam dev
        prepare_api
        prepare_sites
        ln -sfn "$HOME_WF" "${MIT_BASE}/wildfly"
        ;;
    keys)
        migrate_iam_keys "$HOME_WF" dev
        ;;
    start)
        start_wildfly "$HOME_WF"
        configure_wildfly "$HOME_WF" dev
        ;;
    check-api)
        # Magasin des KEK lu par Elytron, propriétés, tas explicite, droits du répertoire de données.
        jboss_cli "$HOME_WF" --command="/subsystem=elytron/key-store=medimage-api-keys:load" > /dev/null \
            || die "magasin des KEK refusé par Elytron"
        aliases="$(jboss_cli "$HOME_WF" --command="/subsystem=elytron/key-store=medimage-api-keys:read-aliases")"
        grep -q 'mit-kek-' <<<"$aliases" || die "aucune KEK vue par Elytron"
        heap="$(jboss_cli "$HOME_WF" --command="/core-service=platform-mbean/type=memory:read-attribute(name=heap-memory-usage)")"
        grep -Eq '"max" => 2[0-9]{9}L' <<<"$heap" || die "tas maximal inattendu : ${heap}"
        [[ "$(stat -c %a "$MIT_DATA_DIR")" == "700" ]] || die "répertoire de données : 700 attendu"
        [[ "$(tune_api_conf "$HOME_WF")" == "inchangé" ]] || die "bloc d'api de standalone.conf non idempotent"
        log "OK : KEK, tas et répertoire de données d'api"
        ;;
    publish)
        for war in /repo/middleware/api/target/api-1.0.war /repo/middleware/iam/target/iam-1.0.war; do
            [[ -f "$war" ]] || die "WAR absent : $war (mvn -B -f middleware/pom.xml -DskipTests package)"
            log "déploiement de $(basename "$war")"
            jboss_cli "$HOME_WF" --command="deploy --force ${war}" >/dev/null
        done
        [[ -f /repo/frontend/dist/index.html ]] || die "PWA absente : /repo/frontend/dist (npm run build)"
        site="${MIT_SITES_DIR}/www"
        find "$site" -mindepth 1 -delete
        cp -R /repo/frontend/dist/. "$site/"
        # Liste des établissements du banc (tenants créés par CreateAccount), reçue sur l'entrée standard.
        cat > "${site}/etablissements.json"
        chmod 644 "${site}/etablissements.json"
        apply_web_config "$HOME_WF" dev
        reload_wildfly "$HOME_WF"
        ;;
    *)
        die "usage : $0 <prepare|keys|start|check-api|publish>"
        ;;
esac
