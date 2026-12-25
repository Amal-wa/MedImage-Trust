#!/usr/bin/env bash
# CI (job « update-wildfly ») et poste : aucun réglage propre au serveur n'est perdu par scripts/update-wildfly.sh prod.
# Vrai WildFly (image épinglée du banc de bout en bout), vraies fonctions de lib/common.sh, vrais .cli de prod. Chaque
# scénario a son conteneur, sans réseau ; les scénarios tournent ensemble.
#   reussite : mise à jour réussie ; ancrages hors du serveur, propriété avec caractères spéciaux, magasin des sources de données
#              et son contenu, sources de données, tas, HTTP/2, CORS, en-têtes et ligne de standalone.conf retrouvés ; aucun secret
#              dans le journal. Puis chaque sorte de réglage est retirée : la comparaison la nomme ;
#   perte    : medimage.anchors.copy.path disparaît pendant le déploiement : échec, message clair, ancienne instance remise ;
#   filtre   : ancienne instance sans filtre de désérialisation (serveur installé avant lui) ; la nouvelle démarre avec un autre
#              filtre que celui du dépôt : échec, réglage nommé, ancienne instance remise.
# Simulés : GitHub (curl), systemd (sudo, systemctl), deploy.sh (déploiement et test de fumée, joués par le job deploy-dev).
#
# Usage : scripts/ci/update-wildfly-test.sh
# Prérequis : Docker ; pilote PostgreSQL construit (mvn -B -f middleware/pom.xml -pl db -DskipTests package).
set -euo pipefail

MIT_SCRIPT="update-wildfly-test"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"

ANCHORS="/mnt/ancrages hors serveur/anchors-copy"
# Guillemets, dollar, virgule, accolades : tout ce que jboss-cli interprète. Rien ne doit être évalué ici non plus.
# shellcheck disable=SC2016
SPECIAL='a "b" $c ${d:e}, {f=g} \h; é'

# --- Dans le conteneur ----------------------------------------------------------------------------------------------

ok() {
    log "OK : $*"
}

expect() {
    local what="$1" want="$2" got="$3"
    [[ "$got" == "$want" ]] || die "${what} : « ${want} » attendu, « ${got} » trouvé"
    ok "$what"
}

cli() {
    jboss_cli "${MIT_BASE}/wildfly" --command="$1"
}

# Première ligne « result » de l'opération $1.
result() {
    cli "$1" | sed -n 's/^ *"result" => //p' | head -n 1
}

# SPECIAL, avec une barre oblique inverse devant chaque caractère de $1.
escape() {
    local out="" char i
    for (( i = 0; i < ${#SPECIAL}; i++ )); do
        char="${SPECIAL:i:1}"
        [[ "$1" != *"$char"* ]] || out+="\\"
        out+="$char"
    done
    printf '%s' "$out"
}

anchors_kept() {
    [[ "$(result "/system-property=medimage.anchors.copy.path:read-attribute(name=value)")" == "\"${ANCHORS}\"" ]]
}

# Commandes simulées, en tête du PATH ; WildFly « nouveau » : la même distribution, sous un numéro plus grand.
fake_commands() {
    mkdir -p "$WORK/bin" "$WORK/github" "$WORK/archive"
    cp -a /opt/jboss/wildfly "$WORK/archive/wildfly-${NEW}"
    tar -czf "$WORK/github/wildfly.tar.gz" -C "$WORK/archive" "wildfly-${NEW}"
    rm -rf "$WORK/archive"
    sha1sum "$WORK/github/wildfly.tar.gz" | cut -c1-40 > "$WORK/github/wildfly.sha1"
    printf '{\n  "tag_name": "%s"\n}\n' "$NEW" > "$WORK/github/latest"
    cat > "$WORK/bin/curl" <<EOS
#!/usr/bin/env bash
case "\$*" in
    *file://*) exec /usr/bin/curl "\$@" ;;
    *api.github.com*) exec cat "$WORK/github/latest" ;;
    *.sha1) exec cat "$WORK/github/wildfly.sha1" ;;
    *.tar.gz) while [[ "\$1" != "-o" ]]; do shift; done; exec cp "$WORK/github/wildfly.tar.gz" "\$2" ;;
esac
exit 1
EOS
    printf '#!/usr/bin/env bash\nexit 0\n' > "$WORK/bin/systemctl"
    # « sudo -n /usr/bin/systemctl start medimage-wildfly.service » : l'instance désignée par le lien.
    cat > "$WORK/bin/sudo" <<EOS
#!/usr/bin/env bash
[[ "\$*" == "-n /usr/bin/systemctl start medimage-wildfly.service" ]] || exit 1
nohup "${MIT_BASE}/wildfly/bin/standalone.sh" -b 127.0.0.1 > "$WORK/systemd.log" 2>&1 &
EOS
    chmod +x "$WORK"/bin/*
    export PATH="$WORK/bin:$PATH"
}

# Serveur de prod en service, comme après install-wildfly.sh, bootstrap-postgres.sh et prepare-api.sh, sous l'ancienne version.
old_server() {
    local old="${MIT_BASE}/wildfly-${OLD}" props="$WORK/prod.properties" secret
    export MIT_LETSENCRYPT_DIR="$WORK/tls"
    mkdir -p "$MIT_LETSENCRYPT_DIR" "$MIT_BASE" "$MIT_LOG_DIR"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=*.${MIT_DOMAIN}" \
        -keyout "$MIT_LETSENCRYPT_DIR/privkey.pem" -out "$MIT_LETSENCRYPT_DIR/fullchain.pem" 2> /dev/null
    cp -a /opt/jboss/wildfly "$old"
    MIT_HEAP_MIN=300m MIT_HEAP_MAX=700m tune_standalone_conf "$old"
    # shellcheck disable=SC2016
    echo 'JAVA_OPTS="$JAVA_OPTS -Dmedimage.essai.ligne=serveur"' >> "$old/bin/standalone.conf"
    install_jdbc_module "$old"
    prepare_tls prod
    prepare_iam prod
    prepare_api "$old"
    prepare_sites
    ln -sfn "$old" "${MIT_BASE}/wildfly"
    start_wildfly "$old"
    MIT_HEAP_MIN=300m MIT_HEAP_MAX=700m configure_wildfly "$old" prod > /dev/null
    # Magasin des sources de données : mêmes opérations que bootstrap-postgres.sh ; mots de passe tirés ici.
    openssl rand -hex 24 > "$WORK/store.pass"
    secret="$(cat "$WORK/store.pass")"
    effective_properties prod "$props"
    cat > "$WORK/store.cli" <<EOS
/subsystem=elytron/credential-store=medimage-db:add(location=${MIT_IAM_DIR}/db-credentials.cs,create=true,credential-reference={clear-text=${secret}})
/subsystem=elytron/credential-store=medimage-db:add-alias(alias=medimage_api,secret-value=$(openssl rand -hex 24))
/subsystem=elytron/credential-store=medimage-db:add-alias(alias=medimage_iam,secret-value=$(openssl rand -hex 24))
/system-property=medimage.anchors.copy.path:add(value="${ANCHORS}")
/system-property=medimage.essai.special:add(value="$(escape '\"$')")
EOS
    jboss_cli "$old" --file="$WORK/store.cli" > /dev/null
    jboss_cli "$old" --file="${MIT_CLI_DIR}/iam-datasources-prod.cli" --properties="$props" > /dev/null
    reload_wildfly "$old"
    anchors_kept || die "préparation : medimage.anchors.copy.path absent"
}

# update-wildfly.sh du dépôt, avec un deploy.sh qui applique les réglages web, puis la commande jboss-cli $1, puis la ligne bash $2.
update() {
    mkdir -p "$WORK/depot"
    cp -R /repo/scripts "$WORK/depot/"
    ln -s /repo/middleware "$WORK/depot/middleware"
    ln -s /repo/frontend "$WORK/depot/frontend"
    cat > "$WORK/depot/scripts/deploy.sh" <<EOS
#!/usr/bin/env bash
set -euo pipefail
source "$WORK/depot/scripts/lib/common.sh"
apply_web_config "\$MIT_WILDFLY_HOME" prod
[[ -z '$1' ]] || jboss_cli "\$MIT_WILDFLY_HOME" --command='$1' > /dev/null
${2:-}
reload_wildfly "\$MIT_WILDFLY_HOME"
EOS
    MIT_BIND=127.0.0.1 bash "$WORK/depot/scripts/update-wildfly.sh" prod > "$WORK/update.log" 2>&1
}

no_secret_in_log() {
    local file
    for file in "$WORK/store.pass" "${MIT_IAM_DIR}/keystore.pass" "${MIT_TLS_DIR}/keystore.pass" "${MIT_API_DIR}/kek-store.cs.mask"; do
        ! grep -qF -f "$file" "$WORK/update.log" "${MIT_LOG_DIR}/update-wildfly.log" || die "secret dans le journal (${file})"
    done
    # Une valeur de réglage n'est jamais écrite.
    ! grep -qF -- "$ANCHORS" "$WORK/update.log" || die "valeur de réglage dans le journal"
    ok "aucun secret ni valeur de réglage dans le journal"
}

scenario_reussite() {
    local home aliases attr
    update "" || { cat "$WORK/update.log" >&2; die "mise à jour en échec"; }
    home="$(readlink -f "${MIT_BASE}/wildfly")"
    expect "lien sur la nouvelle version" "${MIT_BASE}/wildfly-${NEW}" "$home"
    anchors_kept || die "medimage.anchors.copy.path perdu"
    ok "medimage.anchors.copy.path gardé"
    cat > "$WORK/special.cli" <<'EOS'
/system-property=medimage.essai.special:read-attribute(name=value)
EOS
    jboss_cli "$home" --output-json --file="$WORK/special.cli" > "$WORK/special.json"
    grep -qF -- "$(escape '\"')" "$WORK/special.json" || die "valeur avec caractères spéciaux changée : $(cat "$WORK/special.json")"
    ok "valeur avec caractères spéciaux gardée à l'identique"
    aliases="$(cli "/subsystem=elytron/credential-store=medimage-db:read-aliases")"
    [[ "$aliases" == *medimage_api* && "$aliases" == *medimage_iam* ]] || die "magasin medimage-db illisible"
    ok "magasin medimage-db ouvert, deux alias lus"
    for attr in MedImageDS:medimage_api MedImageIamDS:medimage_iam; do
        cli "/subsystem=datasources/data-source=${attr%%:*}:read-attribute(name=credential-reference)" > "$WORK/ds"
        if ! grep -q '"store" => "medimage-db"' "$WORK/ds" || ! grep -q "\"alias\" => \"${attr#*:}\"" "$WORK/ds"; then
            die "source ${attr%%:*} : mot de passe hors du magasin"
        fi
    done
    ok "sources de données reliées au magasin"
    expect "HTTP/2 désactivé" false \
        "$(result "/subsystem=undertow/server=default-server/https-listener=https:read-attribute(name=enable-http2)")"
    expect "tas maximal en service" "$((700 * 1024 * 1024))L" \
        "$(cli "/core-service=platform-mbean/type=memory:read-attribute(name=heap-memory-usage)" | sed -n 's/.*"max" => \([0-9]*L\).*/\1/p')"
    grep -q '^JAVA_OPTS=.*-Dmedimage.essai.ligne=serveur' "$home/bin/standalone.conf" || die "ligne de standalone.conf perdue"
    ok "ligne propre au serveur gardée dans standalone.conf"
    [[ "$(result "/subsystem=undertow/server=default-server/host=api-host/filter-ref=\"Access-Control-Allow-Origin\":read-attribute(name=predicate)")" \
        == *"https://www.${MIT_DOMAIN}"* ]] || die "CORS : origine de la PWA absente"
    [[ "$(result "/subsystem=undertow/configuration=filter/response-header=hsts-header:read-attribute(name=header-value)")" \
        == *max-age=* ]] || die "en-tête HSTS absent"
    ok "CORS et en-têtes en place"
    serial_filter_active "$home" || die "filtre de désérialisation absent de la nouvelle instance"
    ok "filtre de désérialisation actif dans la nouvelle instance"
    grep -q "aucun réglage du serveur perdu" "$WORK/update.log" || die "contrôle final absent du journal"
    ! grep -q "valeur du dépôt appliquée" "$WORK/update.log" || die "différence inattendue : $(grep "valeur du dépôt" "$WORK/update.log")"
    no_secret_in_log
    each_loss_detected "$home"
}

settings() {
    java -cp "${MIT_BASE}/wildfly/bin/client/jboss-cli-client.jar" "${MIT_CLI_DIR}/WildflySettings.java" "$@"
}

# Retire ou change chaque sorte de réglage sur l'instance en service $1 : la comparaison doit nommer chacun.
each_loss_detected() {
    local undertow="/subsystem=undertow" lost status=0 path
    settings save "$MIT_CONTROLLER" "$WORK/avant"
    expect "relevé en 600" 600 "$(stat -c %a "$WORK/avant")"
    settings compare "$WORK/avant" "$WORK/avant" || die "relevé différent de lui-même"
    cat > "$WORK/pertes.cli" <<EOS
/system-property=medimage.anchors.copy.path:remove
/subsystem=datasources/data-source=MedImageDS:remove
/subsystem=datasources/data-source=MedImageIamDS:remove
/subsystem=elytron/credential-store=medimage-db:remove
/subsystem=elytron/credential-store=medimage-api-keks:remove
${undertow}/server=default-server/https-listener=https:write-attribute(name=enable-http2,value=true)
${undertow}/server=default-server/host=api-host/filter-ref="Access-Control-Allow-Origin":remove
${undertow}/server=default-server/host=iam-host/filter-ref=content-type-options:remove
${undertow}/configuration=filter/response-header=hsts-header:write-attribute(name=header-value,value="max-age=1")
EOS
    jboss_cli "$1" --file="$WORK/pertes.cli" > "$WORK/pertes.log" || { cat "$WORK/pertes.log" >&2; die "retraits en échec"; }
    settings save "$MIT_CONTROLLER" "$WORK/apres"
    settings compare "$WORK/avant" "$WORK/apres" 2> "$WORK/compare" || status=$?
    expect "code de la comparaison" 3 "$status"
    for path in /system-property=medimage.anchors.copy.path /subsystem=datasources/data-source=MedImageDS \
        /subsystem=datasources/data-source=MedImageIamDS /subsystem=elytron/credential-store=medimage-db \
        /subsystem=elytron/credential-store=medimage-api-keks \
        "${undertow}/server=default-server/https-listener=https, enable-http2" \
        "${undertow}/server=default-server/host=api-host/filter-ref=Access-Control-Allow-Origin" \
        "${undertow}/server=default-server/host=iam-host/filter-ref=content-type-options"; do
        grep -qxF "réglage perdu : ${path}" "$WORK/compare" || { cat "$WORK/compare" >&2; die "perte non signalée : ${path}"; }
    done
    lost="$(grep -c '^réglage perdu' "$WORK/compare")"
    expect "pertes signalées, et elles seules" 8 "$lost"
    grep -q "valeur du dépôt appliquée.*hsts-header, header-value" "$WORK/compare" || die "en-tête changé non signalé"
    ok "en-tête changé : signalé"
}

scenario_perte() {
    if update "/system-property=medimage.anchors.copy.path:remove"; then
        die "mise à jour réussie alors qu'un réglage est perdu"
    fi
    grep -q "réglage perdu : /system-property=medimage.anchors.copy.path" "$WORK/update.log" \
        || { cat "$WORK/update.log" >&2; die "message du réglage perdu absent"; }
    grep -q "ERREUR : mise à jour annulée ; WildFly ${OLD} est de nouveau actif" "$WORK/update.log" || die "retour non annoncé"
    ok "réglage perdu : échec, réglage nommé"
    expect "lien sur l'ancienne version" "${MIT_BASE}/wildfly-${OLD}" "$(readlink -f "${MIT_BASE}/wildfly")"
    anchors_kept || die "ancienne instance : medimage.anchors.copy.path absent"
    ok "ancienne instance en service, avec son réglage"
    no_secret_in_log
}

scenario_filtre() {
    # Ancien serveur : le bloc n'existe pas encore, WildFly garde sa liste de refus.
    sed -i '/^# >>> medimage-serial/,/^# <<< medimage-serial/d' "${MIT_BASE}/wildfly-${OLD}/bin/standalone.conf"
    # La liste du dépôt change après le démarrage de la nouvelle instance : sa JVM n'a donc plus le filtre attendu.
    if update "" "sed -i 's/^maxdepth=.*/maxdepth=99/' '$WORK/depot/scripts/wildfly/serial-filter.txt'"; then
        die "mise à jour réussie avec un autre filtre de désérialisation"
    fi
    grep -qx "maxdepth=99" "$WORK/depot/scripts/wildfly/serial-filter.txt" || die "liste du dépôt non modifiée par le test"
    grep -q "réglage perdu : jdk.serialFilter" "$WORK/update.log" || { cat "$WORK/update.log" >&2; die "message du filtre absent"; }
    grep -q "ERREUR : mise à jour annulée ; WildFly ${OLD} est de nouveau actif" "$WORK/update.log" || die "retour non annoncé"
    ok "autre filtre : échec, réglage nommé, ancienne instance remise"
}

# --- Point d'entrée -------------------------------------------------------------------------------------------------

inside() {
    unset JBOSS_HOME
    export MIT_DOMAIN="medimage.test"
    MIT_SCRIPT="update-wildfly-test/$1"
    WORK="$(mktemp -d)"
    OLD="$(read_prop "${MIT_CLI_DIR}/versions.properties" WILDFLY_VERSION)"
    NEW="$(awk -F. '{print $1 "." $2 "." $3 + 1 "." $4}' <<<"$OLD")"
    fake_commands
    old_server
    "scenario_$1"
    log "SCENARIO $1 : REUSSI"
}

main() {
    local image scenario failed=0 dir pids=()
    image="$(grep -oE 'quay\.io/wildfly/wildfly@sha256:[0-9a-f]{64}' "${MIT_REPO}/scripts/ci/e2e-iam/compose.yml")"
    jdbc_driver > /dev/null
    dir="$MIT_REPO"
    if command -v cygpath > /dev/null 2>&1; then
        dir="$(cygpath -m "$dir")"
    fi
    for scenario in reussite perte filtre; do
        MSYS_NO_PATHCONV=1 docker run --rm --network none --user 0 --entrypoint bash -v "${dir}:/repo:ro" "$image" \
            /repo/scripts/ci/update-wildfly-test.sh "$scenario" &
        pids+=("$!")
    done
    for scenario in "${pids[@]}"; do
        wait "$scenario" || failed=1
    done
    (( failed == 0 )) || die "au moins un scénario en échec"
    log "MISE A JOUR DE WILDFLY : TOUS LES SCENARIOS SONT PASSES"
}

case "${1:-}" in
    "") main ;;
    reussite | perte | filtre) inside "$1" ;;
    *) die "usage : $0" ;;
esac
