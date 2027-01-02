#!/usr/bin/env bash
# CI (job « update-wildfly ») et poste : rechargement et arrêt de WildFly (scripts/lib/common.sh), déploiement de prod et retour
# arrière. Vrai WildFly (image épinglée du banc), configuré par configure_wildfly prod ; vrais activate.sh, deploy.sh et
# rollback.sh, dans l'ordre du job deploy-prod. Chaque scénario a son conteneur, sans réseau. Version A en service, puis :
#   perdue : la réponse de chaque rechargement est perdue (jboss-cli sort en erreur, WildFly recharge) : la version B est
#            déployée, WildFly a bien rechargé ;
#   mort   : WildFly meurt pendant le rechargement de B ; fige : il ne répond plus. Dans les deux cas, deploy.sh échoue dans le
#            délai, B est marquée FAILED, rollback.sh redémarre le service et remet A. Avant cela, un service qui ne redémarre
#            pas fait échouer rollback.sh, et la même commande relancée aboutit ;
#   arret  : stop_wildfly rend la main une fois le processus terminé ; console sourde : SIGTERM ; processus figé : échec dans le
#            délai ; rechargement refusé par le serveur : échec ;
#   cles   : magasin de clés d'iam absent, illisible, puis incomplet : activate.sh s'arrête avant les migrations et la bascule,
#            A reste en service, le magasin n'est pas modifié. Magasin remis : B est déployée.
# Chaque version est privée, comme à la livraison, des dossiers de scripts/ qui ne servent pas sur le serveur.
# Simulés : migrations (lib/db.sh), test de fumée de deploy.sh, systemd (sudo, systemctl), WAR vides.
#
# Usage : scripts/ci/deploy-rollback-test.sh
# Prérequis : Docker ; pilote PostgreSQL construit (mvn -B -f middleware/pom.xml -pl db -DskipTests package).
set -euo pipefail

MIT_SCRIPT="deploy-rollback-test"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=scenarios.sh
source "$(dirname "${BASH_SOURCE[0]}")/scenarios.sh"

readonly SCENARIOS=(perdue mort fige arret cles)
readonly SHA_A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
readonly SHA_B="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
readonly LIMIT=40 # MIT_WILDFLY_TIMEOUT des passages qui doivent échouer

# --- Dans le conteneur ----------------------------------------------------------------------------------------------

ok() {
    log "OK : $*"
}

# Commandes simulées, en tête du PATH. systemctl restart : arrêt forcé (TimeoutStopSec), puis démarrage, sauf panne simulée.
fake_commands() {
    mkdir -p "$WORK/bin"
    printf '#!/usr/bin/env bash\nexit 0\n' | tee "$WORK/bin/systemctl" "$WORK/bin/logger" > "$WORK/bin/python3"
    cat > "$WORK/bin/sudo" <<EOS
#!/usr/bin/env bash
[[ "\$*" == "-n /usr/bin/systemctl restart medimage-wildfly.service" ]] || exit 1
echo restart >> "$WORK/restarts"
kill -KILL \$(cat "$WORK/pid") 2> /dev/null
[[ ! -e "$WORK/panne" ]] || exit 0
nohup "${MIT_BASE}/wildfly/bin/standalone.sh" -b 127.0.0.1 > "$WORK/systemd.log" 2>&1 &
EOS
    chmod +x "$WORK"/bin/*
    export PATH="$WORK/bin:$PATH"
}

# jboss-cli de l'instance $1 : le vrai, sauf pour l'opération visée par $WORK/mode (perdue, mort, fige, sourde, refus).
wrap_console() {
    local bin="$1/bin"
    mv "$bin/jboss-cli.sh" "$bin/jboss-cli-real.sh"
    cat > "$bin/jboss-cli.sh" <<EOS
#!/usr/bin/env bash
case "\$(cat "$WORK/mode"):\$*" in
    perdue:*--command=:reload) "$bin/jboss-cli-real.sh" "\$@" > /dev/null 2>&1; echo perdue >> "$WORK/lost"; exit 1 ;;
    mort:*--command=:reload) echo normal > "$WORK/mode"; kill -KILL \$(cat "$WORK/pid"); exit 1 ;;
    fige:*--command=:reload) echo normal > "$WORK/mode"; kill -STOP \$(cat "$WORK/pid"); exit 1 ;;
    sourde:*--command=:shutdown) exit 0 ;;
    refus:*run-batch*) exit 1 ;;
esac
exec "$bin/jboss-cli-real.sh" "\$@"
EOS
    chmod +x "$bin/jboss-cli.sh"
}

remember_pid() {
    wildfly_pids "$HOME_WF" > "$WORK/pid"
    [[ "$(wc -l < "$WORK/pid")" == 1 ]] || die "un processus WildFly attendu"
}

# Serveur de prod en service, comme après install-wildfly.sh et prepare-api.sh.
start_server() {
    local home="${MIT_BASE}/wildfly-essai"
    export MIT_LETSENCRYPT_DIR="$WORK/tls"
    mkdir -p "$MIT_LETSENCRYPT_DIR" "$MIT_BASE" "$MIT_LOG_DIR"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=*.${MIT_DOMAIN}" \
        -keyout "$MIT_LETSENCRYPT_DIR/privkey.pem" -out "$MIT_LETSENCRYPT_DIR/fullchain.pem" 2> /dev/null
    cp -a /opt/jboss/wildfly "$home"
    MIT_HEAP_MIN=300m MIT_HEAP_MAX=700m tune_standalone_conf "$home"
    install_jdbc_module "$home"
    prepare_tls prod
    prepare_iam prod
    prepare_api "$home"
    prepare_sites
    ln -sfn "$home" "$HOME_WF"
    wrap_console "$home"
    start_wildfly "$home"
    configure_wildfly "$home" prod > /dev/null
}

# Version $1, comme livrée par le job deploy-prod, avec ses propres scripts et des WAR vides qui lui sont propres.
make_release() {
    local dir="${MIT_BASE}/releases/$1" module
    mkdir -p "$dir/middleware/db" "$dir/middleware/iam/target/cli-lib" "$dir/middleware/api/target" "$dir/frontend/dist" "$WORK/war"
    cp -R /repo/scripts "$dir/"
    rm -rf "$dir/scripts/ci" "$dir/scripts/dev" "$dir/scripts/corpus" "$dir/scripts/wildfly/fournis"
    cp -R /repo/frontend/security "$dir/frontend/"
    touch "$dir/middleware/db/flyway.conf" "$dir/middleware/iam/target/cli-lib/hibernate-core-essai.jar" "$dir/frontend/dist/sw.js"
    echo "$1" | tee "$WORK/war/version.txt" > "$dir/frontend/dist/index.html"
    echo '[]' > "$dir/frontend/etablissements.json"
    for module in api iam; do
        jar -cf "$dir/middleware/${module}/target/${module}-1.0.war" -C "$WORK/war" version.txt
    done
    cat > "$dir/scripts/lib/db.sh" <<'EOS'
db_check_tool() { :; }
db_use_connection_file() { MIT_DB_CONNECTION=essai; }
db_migrate_in_window() { MIT_DB_INFO="migrations simulées"; echo migrations >> "$(dirname "$MIT_BASE")/migrations-essai"; }
EOS
    # Test de fumée : chaque contrôle devient vide, juste avant le lancement de deploy.sh.
    [[ "$(tail -n 1 "$dir/scripts/deploy.sh")" == "main" ]] || die "fin de deploy.sh inattendue"
    sed -i '$d' "$dir/scripts/deploy.sh"
    cat >> "$dir/scripts/deploy.sh" <<'EOS'
for check in $(compgen -A function check_); do
    [[ "$check" == check_frontend_inputs || "$check" == check_env ]] || eval "${check}() { :; }"
done
main
EOS
}

activate() {
    bash "${MIT_BASE}/releases/$1/scripts/prod/activate.sh" "$1" > "$WORK/activate.log" 2>&1
}

rollback() {
    bash "${MIT_BASE}/releases/$1/scripts/prod/rollback.sh" "$1" > "$WORK/rollback.out" 2> "$WORK/rollback.log"
}

# La version $1 est active, ses deux WAR sont ceux de la configuration de WildFly, sa PWA est servie.
version_in_service() {
    local module deployed
    [[ "$(readlink -f "${MIT_BASE}/current")" == "${MIT_BASE}/releases/$1" ]] || die "version active inattendue"
    [[ "$(wildfly_state jboss_cli "$HOME_WF")" == "running" ]] || die "WildFly n'est pas en service"
    for module in api iam; do
        deployed="$(grep -A1 "<deployment name=\"${module}-1.0.war\"" "$HOME_WF/standalone/configuration/standalone.xml" \
            | sed -n 's/.*content sha1="\([0-9a-f]*\)".*/\1/p')"
        [[ "$deployed" == "$(sha1sum "${MIT_BASE}/releases/$1/middleware/${module}/target/${module}-1.0.war" | cut -d' ' -f1)" ]] \
            || die "WAR de ${module} : ce n'est pas celui de la version $1"
    done
    [[ "$(cat "${MIT_SITES_DIR}/www/index.html")" == "$1" ]] || die "PWA d'une autre version"
}

# Rechargements de WildFly depuis son lancement.
reloads() {
    grep -c 'WFLYSRV0050' "${MIT_LOG_DIR}/console.log" || true
}

scenario_perdue() {
    local before
    before="$(reloads)"
    echo perdue > "$WORK/mode"
    activate "$SHA_B" || { cat "$WORK/activate.log" >&2; die "déploiement en échec malgré un serveur sain"; }
    [[ -s "$WORK/lost" ]] || die "réponse perdue : non simulée"
    (( $(reloads) > before )) || die "WildFly n'a pas rechargé"
    version_in_service "$SHA_B"
    [[ ! -e "${MIT_BASE}/releases/${SHA_B}/FAILED" ]] || die "version marquée FAILED à tort"
    ok "réponse perdue, serveur sain : version B déployée, WildFly rechargé"
}

# Heure (secondes) de la dernière ligne du journal $1 qui contient $2.
logged_at() {
    date -d "$(grep -F "$2" "$1" | tail -n 1 | cut -d' ' -f1)" +%s
}

# Rechargement de B qui ne revient jamais ($1 : mort ou fige), puis retour arrière.
never_back() {
    local took failure="ERREUR : WildFly n'est pas prêt après ${LIMIT} s"
    echo "$1" > "$WORK/mode"
    ! MIT_WILDFLY_TIMEOUT="$LIMIT" activate "$SHA_B" || die "déploiement réussi sans WildFly"
    grep -qF "$failure" "$WORK/activate.log" \
        || { cat "$WORK/activate.log" >&2; die "échec sans le message attendu"; }
    # De la demande à l'échec : le délai, plus la dernière lecture d'état (25 s au plus).
    took=$(( $(logged_at "$WORK/activate.log" "$failure") - $(logged_at "$WORK/activate.log" "[deploy] rechargement de WildFly") ))
    (( took >= LIMIT - 10 && took <= LIMIT + 30 )) || die "échec hors délai : ${took} s après la demande de rechargement"
    [[ -s "${MIT_BASE}/releases/${SHA_B}/FAILED" ]] || die "version B non marquée FAILED"
    ! grep -q "test de fumée$" "$WORK/activate.log" || die "test de fumée lancé après l'échec"
    ok "WildFly ne revient pas : échec clair en ${took} s, version B marquée FAILED"

    touch "$WORK/panne"
    ! MIT_WILDFLY_TIMEOUT="$LIMIT" rollback "$SHA_B" || die "retour arrière réussi sans WildFly"
    grep -q "ERREUR : retour arrière : WildFly ne revient pas après son redémarrage" "$WORK/rollback.log" \
        || { cat "$WORK/rollback.log" >&2; die "échec du retour arrière sans le message attendu"; }
    ok "service en panne : le retour arrière échoue aussi, avec un message clair"

    rm "$WORK/panne"
    rollback "$SHA_B" || { cat "$WORK/rollback.log" >&2; die "retour arrière en échec"; }
    [[ "$(tail -n 1 "$WORK/rollback.out")" == "$SHA_A" ]] || die "version active non annoncée"
    [[ "$(wc -l < "$WORK/restarts")" == 2 ]] || die "deux redémarrages du service attendus"
    version_in_service "$SHA_A"
    ok "même commande relancée : service redémarré, version A de nouveau en service"
}

scenario_mort() {
    never_back mort
}

scenario_fige() {
    never_back fige
}

scenario_arret() {
    local start
    echo refus > "$WORK/mode"
    ! ( reload_wildfly "$HOME_WF" ) 2> "$WORK/refus.log" || die "rechargement refusé pris pour une réussite"
    grep -q "ERREUR : WildFly refuse la demande de rechargement" "$WORK/refus.log" || { cat "$WORK/refus.log" >&2; die "message absent"; }
    ok "rechargement refusé par le serveur : échec"
    echo normal > "$WORK/mode"
    stop_wildfly "$HOME_WF"
    [[ -z "$(wildfly_pids "$HOME_WF")" ]] || die "processus encore présent"
    stop_wildfly "$HOME_WF"
    ok "arrêt : processus terminé ; déjà arrêté : sans effet"
    start_wildfly "$HOME_WF"
    echo sourde > "$WORK/mode"
    stop_wildfly "$HOME_WF" 2> "$WORK/sourde.log"
    grep -q "SIGTERM" "$WORK/sourde.log" || die "console sourde : SIGTERM attendu"
    [[ -z "$(wildfly_pids "$HOME_WF")" ]] || die "processus encore présent après SIGTERM"
    ok "console sourde : arrêt par SIGTERM"
    start_wildfly "$HOME_WF"
    remember_pid
    kill -STOP "$(cat "$WORK/pid")"
    start="$SECONDS"
    ! ( MIT_WILDFLY_TIMEOUT="$LIMIT" && stop_wildfly "$HOME_WF" ) 2> "$WORK/fige.log" || die "arrêt annoncé d'un processus figé"
    grep -q "n'est pas arrêté après ${LIMIT} s" "$WORK/fige.log" || { cat "$WORK/fige.log" >&2; die "message absent"; }
    ok "processus figé : échec clair en $((SECONDS - start)) s"
}

# Activation de B refusée à cause du magasin de clés d'iam : message $2 attendu, rien n'a changé.
refused_by_keys() {
    local label="$1" message="$2" before migrations links
    before="$(sha256sum "${MIT_IAM_DIR}"/* 2> /dev/null)"
    migrations="$(wc -l < "$MIGRATIONS")"
    links="$(readlink "${MIT_BASE}/current" "${MIT_BASE}/previous" || true)"
    ! activate "$SHA_B" || die "magasin ${label} : version B activée"
    grep -qF "$message" "$WORK/activate.log" || { cat "$WORK/activate.log" >&2; die "magasin ${label} : message absent"; }
    [[ "$(wc -l < "$MIGRATIONS")" == "$migrations" ]] || die "magasin ${label} : migrations lancées"
    [[ "$(readlink "${MIT_BASE}/current" "${MIT_BASE}/previous" || true)" == "$links" ]] || die "magasin ${label} : bascule faite"
    [[ "$(sha256sum "${MIT_IAM_DIR}"/* 2> /dev/null)" == "$before" ]] || die "magasin ${label} : fichiers modifiés"
    version_in_service "$SHA_A"
    ok "magasin ${label} : arrêt avant les migrations et la bascule, version A en service"
}

scenario_cles() {
    local ks="${MIT_IAM_DIR}/iam-keys.p12"
    cp -p "$ks" "$WORK/iam-keys.p12"
    rm "$ks"
    refused_by_keys absent "magasin de clés d'iam absent"
    head -c 200 "$WORK/iam-keys.p12" > "$ks"
    refused_by_keys illisible "magasin de clés d'iam illisible"
    cp -p "$WORK/iam-keys.p12" "$ks"
    MEDIMAGE_IAM_KEYSTORE_PASSWORD="$(cat "${MIT_IAM_DIR}/keystore.pass")" keytool -delete -alias mit-throttle-hmac \
        -storetype PKCS12 -keystore "$ks" -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD 2> /dev/null
    refused_by_keys incomplet "magasin de clés d'iam incomplet (${ks}) : mit-throttle-hmac absente(s)"
    cp -p "$WORK/iam-keys.p12" "$ks"
    activate "$SHA_B" || { cat "$WORK/activate.log" >&2; die "magasin complet : déploiement en échec"; }
    version_in_service "$SHA_B"
    ok "magasin remis : version B déployée"
}

inside() {
    unset JBOSS_HOME
    export MIT_DOMAIN="medimage.test"
    MIT_SCRIPT="deploy-rollback-test/$1"
    HOME_WF="${MIT_BASE}/wildfly"
    MIGRATIONS="$(dirname "$MIT_BASE")/migrations-essai"
    WORK="$(mktemp -d)"
    echo normal > "$WORK/mode"
    fake_commands
    start_server
    remember_pid
    if [[ "$1" != "arret" ]]; then
        make_release "$SHA_A"
        make_release "$SHA_B"
        activate "$SHA_A" || { cat "$WORK/activate.log" >&2; die "préparation : version A non déployée"; }
        version_in_service "$SHA_A"
    fi
    "scenario_$1"
    log "SCENARIO $1 : REUSSI"
}

# --- Point d'entrée -------------------------------------------------------------------------------------------------

# Conteneur du scénario $1 (run_scenarios).
start_scenario() {
    MSYS_NO_PATHCONV=1 docker run --rm --network none --user 0 --entrypoint bash -v "${dir}:/repo:ro" "$image" \
        /repo/scripts/ci/deploy-rollback-test.sh "$1"
}

main() {
    local image dir="$MIT_REPO" logs
    image="$(grep -oE 'quay\.io/wildfly/wildfly@sha256:[0-9a-f]{64}' "${MIT_REPO}/scripts/ci/e2e-iam/compose.yml")"
    jdbc_driver > /dev/null
    if command -v cygpath > /dev/null 2>&1; then
        dir="$(cygpath -m "$dir")"
    fi
    docker image inspect "$image" > /dev/null 2>&1 || docker pull --quiet "$image"
    logs="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf -- '${logs}'" EXIT
    run_scenarios "$logs" "${SCENARIOS[@]}"
    log "RECHARGEMENT, DEPLOIEMENT ET RETOUR ARRIERE : TOUS LES SCENARIOS SONT PASSES"
}

case "${1:-}" in
    "") main ;;
    perdue | mort | fige | arret | cles) inside "$1" ;;
    *) die "usage : $0" ;;
esac
