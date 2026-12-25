#!/usr/bin/env bash
# Banc de bout en bout (scripts/ci/e2e-iam) : WildFly dans le conteneur « wildfly », par les fonctions réelles de
# scripts/lib/common.sh (mêmes réglages qu'install-wildfly.sh dev et deploy.sh dev, environnement dev).
#
# Usage (dans le conteneur, lancé par run.sh) : wildfly.sh <prepare|keys|start|check-api|publish|check-load>
#   prepare : distribution de l'image (version vérifiée), standalone.conf, module PostgreSQL (jar du build, somme
#             SHA-256 vérifiée), magasin TLS de dev, secrets et magasin de clés d'iam, magasin des
#             KEK et répertoire de données d'api, sites ;
#   keys    : clés symétrique et HMAC du magasin d'iam (migrate_iam_keys, base déjà migrée) ;
#   start   : démarrage, puis toute la configuration jboss-cli (configure_wildfly dev) ;
#   check-load : après les scénarios (envois de taille maximale) : pic du tas sous 75 % du maximum, mémoire de
#             WildFly, aucune mémoire épuisée ; objet hors liste refusé dans la JVM de WildFly ; ancrages quotidiens du
#             journal présents sur les deux volumes ;
#   check-api : KEK vues par Elytron, tas explicite, répertoire de données, filtre de désérialisation (après tools.sh keys) ;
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
        tune_dev_trust "$HOME_WF" > /dev/null
        prepare_iam dev
        prepare_api "$HOME_WF"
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
        jboss_cli "$HOME_WF" --command="/subsystem=elytron/credential-store=medimage-api-keks:reload" > /dev/null \
            || die "magasin des KEK refusé par Elytron"
        aliases="$(jboss_cli "$HOME_WF" --command="/subsystem=elytron/credential-store=medimage-api-keks:read-aliases")"
        grep -q 'mit-kek-' <<<"$aliases" || die "aucune KEK vue par Elytron"
        # Lecture seule pour jboss-cli ; mot de passe présent sous sa seule forme masquée dans la configuration.
        ! jboss_cli "$HOME_WF" --command="/subsystem=elytron/credential-store=medimage-api-keks:generate-secret-key(alias=intrus,key-size=256)" \
            > /dev/null 2>&1 || die "magasin des KEK modifiable par jboss-cli"
        store_xml="$(grep -A6 'name="medimage-api-keks"' "${HOME_WF}/standalone/configuration/standalone.xml")"
        grep -q 'clear-text="MASK-' <<<"$store_xml" || die "mot de passe du magasin des KEK non masqué dans standalone.xml"
        heap="$(jboss_cli "$HOME_WF" --command="/core-service=platform-mbean/type=memory:read-attribute(name=heap-memory-usage)")"
        grep -Eq '"max" => 2[0-9]{9}L' <<<"$heap" || die "tas maximal inattendu : ${heap}"
        [[ "$(stat -c %a "$MIT_DATA_DIR")" == "700" ]] || die "répertoire de données : 700 attendu"
        http2="$(jboss_cli "$HOME_WF" --command="/subsystem=undertow/server=default-server/https-listener=https:read-attribute(name=enable-http2)")"
        grep -q '"result" => false' <<<"$http2" || die "HTTP/2 actif sur l'écouteur HTTPS (limits.cli)"
        # Le document OpenAPI n'est servi que par le banc (publish) : la configuration du projet ne l'active nulle part.
        ! jboss_cli "$HOME_WF" --command="/subsystem=microprofile-openapi-smallrye:read-resource" > /dev/null 2>&1 \
            || die "sous-système OpenAPI présent dans la configuration du projet"
        [[ "$(tune_api_conf "$HOME_WF")" == "inchangé" ]] || die "bloc d'api de standalone.conf non idempotent"
        [[ "$(tune_serial_filter "$HOME_WF")" == "inchangé" ]] || die "bloc du filtre de désérialisation non idempotent"
        serial_filter_active "$HOME_WF" || die "filtre de désérialisation absent de la JVM de WildFly"
        log "OK : KEK, tas, répertoire de données d'api et filtre de désérialisation"
        ;;
    publish)
        # Banc seulement : WildFly déduit le document OpenAPI des classes déployées ; la suite le compare au contrat de la PWA.
        openapi="microprofile-openapi-smallrye"
        jboss_cli "$HOME_WF" --command="/extension=org.wildfly.extension.microprofile.openapi-smallrye:add" > /dev/null
        jboss_cli "$HOME_WF" --command="/subsystem=${openapi}:add" > /dev/null
        reload_wildfly "$HOME_WF"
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
        # Contrôles quotidiens d'api dès le début des scénarios, au lieu de 10 min après le démarrage.
        daily="/system-property=medimage.daily-checks.delay-seconds"
        jboss_cli "$HOME_WF" --command="${daily}:read-resource" > /dev/null 2>&1 \
            || jboss_cli "$HOME_WF" --command="${daily}:add(value=5)" > /dev/null
        reload_wildfly "$HOME_WF"
        ;;
    check-load)
        # « exec » d'un outil d'administration en lecture seule ; le pic couvre tout le lancement.
        peak="$(jboss_cli "$HOME_WF" --command="/core-service=platform-mbean/type=memory-pool/name=G1_Old_Gen:read-attribute(name=peak-usage)")"
        used="$(sed -n 's/.*"used" => \([0-9]*\)L.*/\1/p' <<<"$peak")"
        [[ "$used" =~ ^[0-9]+$ ]] || die "pic du tas illisible"
        heap="$(jboss_cli "$HOME_WF" --command="/core-service=platform-mbean/type=memory:read-attribute(name=heap-memory-usage)")"
        max="$(sed -n 's/.*"max" => \([0-9]*\)L.*/\1/p' <<<"$heap")"
        [[ "$max" =~ ^[1-9][0-9]+$ ]] || die "taille maximale du tas illisible"
        log "pic du tas (ancienne génération) : $((used / 1048576)) Mio sur $((max / 1048576)) ($((used * 100 / max)) %)"
        # Mémoire résidente maximale du serveur : tas, métaespace, piles, tampons directs.
        for status in /proc/[0-9]*/status; do
            if grep -qa 'jboss-modules.jar' "${status%status}cmdline" 2> /dev/null \
                && grep -qa 'org.jboss.as.standalone' "${status%status}cmdline" 2> /dev/null; then
                log "mémoire résidente maximale de WildFly : $(($(sed -n 's/^VmHWM:[^0-9]*\([0-9]*\) kB/\1/p' "$status") / 1024)) Mio"
            fi
        done
        # Marge pour un pic plus haut qu'au banc : au-delà, une place de plus dans une file épuiserait le tas.
        ((used * 100 < max * 75)) || die "pic du tas au-delà de 75 % du maximum"
        ! grep -Eq 'java\.lang\.OutOfMemoryError|Terminating due to' "${MIT_BASE}/logs/console.log" || die "mémoire épuisée pendant la charge"
        # Un fichier chiffré par image enregistrée, aucun fichier temporaire restant.
        [[ -z "$(find "$MIT_DATA_DIR" -type f -name '*.part' -print -quit)" ]] || die "fichier temporaire restant"
        log "OK : charge d'images sans mémoire épuisée"
        # Filtre éprouvé dans la JVM qui vient de servir tous les scénarios, puis aucun refus relevé pendant ceux-ci.
        ! grep -aqE 'filter status: REJECTED' "${MIT_BASE}/logs/console.log" || die "le filtre a refusé une classe dont WildFly a eu besoin"
        java /repo/scripts/ci/SerialFilterProbe.java "$(wildfly_pids "$HOME_WF")" || die "filtre de désérialisation sans effet dans WildFly"
        log "OK : objet hors liste refusé dans la JVM de WildFly"
        # Ancrages du journal écrits par la tâche de WildFly : un par chaîne, celle de la plateforme et celle de l'établissement
        # sans clé comprises, identiques sur les deux volumes.
        anchors="$(find "${MIT_DATA_DIR}/anchors" -type f -name 'anchor-*.bin' -printf '%h\n' | sort -u | wc -l)"
        ((anchors >= 4)) || die "ancrages du journal : ${anchors} chaînes ancrées, 4 attendues au moins"
        [[ -d "${MIT_DATA_DIR}/anchors/00000000-0000-0000-0000-000000000000" ]] || die "chaîne de la plateforme non ancrée"
        diff -r "${MIT_DATA_DIR}/anchors" "${MIT_DATA_DIR}/anchors-copy" > /dev/null || die "ancrages différents entre les deux volumes"
        log "OK : ${anchors} chaînes du journal ancrées, identiques sur les deux volumes"
        ;;
    *)
        die "usage : $0 <prepare|keys|start|check-api|publish|check-load>"
        ;;
esac
