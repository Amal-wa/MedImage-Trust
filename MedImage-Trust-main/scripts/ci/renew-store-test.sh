#!/usr/bin/env bash
# CI (job « renew-store ») et poste : scripts/prod/bootstrap-postgres.sh --renew-store, avec un vrai PostgreSQL 18 et un vrai
# WildFly (images épinglées du banc de bout en bout). Chaque scénario a son conteneur, sans réseau ni volume partagé en
# écriture ; un scénario à la fois pour deux processeurs.
#   complet : sans « oui », rien ne change ; avec « oui », les trois mots de passe changent, les anciens sont refusés, les deux
#             sources de données se connectent ; une relance simple ne change plus rien ;
#   ecrit   : arrêt (SIGTERM) après l'écriture du nouveau mot de passe, avant la suppression de l'ancien fichier, puis
#             redémarrage de WildFly : il ne peut plus ouvrir le magasin ;
#   efface  : arrêt après la suppression du fichier, avant le rechargement ;
#   recharge : arrêt pendant le rechargement de WildFly ;
#   compte  : arrêt après le changement d'un compte dans PostgreSQL, avant son écriture dans le magasin ;
#   sources : arrêt après l'écriture des sources de données, avant le rechargement ;
#   perdue  : sans arrêt ; la première demande de rechargement n'arrive pas, la réponse des suivantes est perdue (jboss-cli
#             sort en erreur alors que WildFly recharge : cas réel sur une machine chargée).
# Après chaque arrêt, la même commande est relancée et doit aboutir. Partout : aucun mot de passe affiché, passé en argument
# ou journalisé (WildFly, PostgreSQL) ; aucun fichier temporaire restant.
# Non couvert : apt, systemd, fenêtre de migration, sauvegarde (étapes du script remplacées par des fonctions vides).
#
# Usage : scripts/ci/renew-store-test.sh
# Prérequis : Docker ; pilote PostgreSQL construit (mvn -B -f middleware/pom.xml -pl db -DskipTests package).
set -euo pipefail

readonly SCENARIOS=(complet ecrit efface recharge compte sources perdue)
readonly TEST_DIR="/tmp/essai"
readonly ISSUED="${TEST_DIR}/mots-de-passe" # tous les mots de passe tirés, dans l'ordre
readonly OUTPUT="${TEST_DIR}/sortie"        # sortie des passages du script
readonly ARGS_SEEN="${TEST_DIR}/arguments"  # suites de 64 chiffres hexadécimaux vues dans une ligne de commande
readonly WILDFLY_LOG="${TEST_DIR}/wildfly.log"
readonly POSTGRES_LOG="/tmp/postgresql.log"

# --- Dans le conteneur ----------------------------------------------------------------------------------------------

# Le vrai script, sans son lancement ; étapes système remplacées, points d'arrêt ajoutés.
load_script() {
    # shellcheck source=../prod/bootstrap-postgres.sh
    source /repo/scripts/prod/bootstrap-postgres.sh
    systemctl() { echo "JAVA_HOME=${JAVA_HOME}"; }
    # python3 absent de l'image : les deux lectures de JSON du script, en Perl.
    python3() {
        # shellcheck disable=SC2016
        perl -MJSON::PP -e '
            my $json = JSON::PP->new->allow_nonref;
            local $/;
            my $in = eval { $json->decode(scalar <STDIN>) };
            exit 2 if $@;
            exit((grep { $_ eq $ARGV[2] } @$in) ? 0 : 1) if @ARGV > 2;
            exit 1 if $in->{outcome} ne "success";
            print $json->encode($in->{result}), "\n";' -- "$@"
    }
    check_system() {
        WORK="$(mktemp -d)"
        chown "$DEPLOY_USER:$DEPLOY_USER" "$WORK"
    }
    install_postgresql() { :; }
    configure_postgresql() { :; }
    setup_roles_and_database() { :; }
    install_db_window() { :; }
    prepare_secrets_dir() { :; }
    ensure_owner_password() { :; }
    ensure_admin_password() { :; }
    setup_backup() { :; }
    summary() { :; }
    new_password() { openssl rand -hex 32 | tee -a "$ISSUED"; }
    # Points d'arrêt : STOP_AT vaut ecrit, efface, recharge, compte ou sources ; perdue n'arrête rien.
    stop() {
        echo "arrêt simulé : $1" >> "$OUTPUT"
        kill -TERM "$$"
        while :; do sleep 0.1; done
    }
    eval "$(declare -f cli | sed '1s/cli/real_cli/')"
    eval "$(declare -f set_password | sed '1s/set_password/real_set_password/')"
    rm() {
        [[ "${STOP_AT:-}" != "ecrit" || "$*" != *"$STORE_PATH" ]] || stop ecrit
        command rm "$@"
        [[ "${STOP_AT:-}" != "efface" || "$*" != *"$STORE_PATH" ]] || stop efface
    }
    cli() {
        local stops
        case "${STOP_AT:-}:$*" in
            recharge:*--command=:reload)
                stops="$(server_stops)"
                real_cli "$@" &
                until (( $(server_stops) > stops )); do sleep 0.05; done
                stop recharge
                ;;
            sources:*iam-datasources-prod.cli*)
                real_cli "$@"
                stop sources
                ;;
            perdue:*--command=:reload)
                if [[ -z "${RELOAD_LOST:-}" ]]; then
                    RELOAD_LOST=1
                    echo "demande perdue" >> "$OUTPUT"
                else
                    real_cli "$@"
                    echo "réponse perdue" >> "$OUTPUT"
                fi
                return 1
                ;;
            *) real_cli "$@" ;;
        esac
    }
    set_password() {
        real_set_password "$@"
        [[ "${STOP_AT:-}" != "compte" ]] || stop compte
    }
}

ok() {
    log "OK : $*"
}

# Nombre d'arrêts des services de WildFly depuis son lancement (un par rechargement).
server_stops() {
    grep -c 'WFLYSRV0050' "$WILDFLY_LOG" || true
}

# Un passage du script, dans son propre processus. $1 : réponse à la confirmation ; $2... : options du script.
run_script() {
    local answer="$1"
    shift
    bash "${BASH_SOURCE[0]}" passage "$@" <<<"$answer" >> "$OUTPUT" 2>&1
}

# En cas d'échec, toute la sortie de ce passage est affichée : sa première erreur est la cause.
must_run() {
    local before
    before="$(wc -l < "$OUTPUT")"
    run_script "$@" || { tail -n "+$((before + 1))" "$OUTPUT" >&2; die "passage en échec : ${*:2}"; }
}

# Empreintes des mots de passe des comptes et du fichier du magasin.
state() {
    psql_su "SELECT rolname, md5(rolpassword) FROM pg_authid WHERE rolname IN ('${API_USER}', '${IAM_USER}') ORDER BY 1"
    sha256sum "$STORE_PATH"
}

start_server() {
    local role
    docker-ensure-initdb.sh > /dev/null 2>&1
    printf 'local all postgres peer\nhost all all 127.0.0.1/32 scram-sha-256\nhost all all ::1/128 scram-sha-256\n' \
        > "${PGDATA}/pg_hba.conf"
    runuser -u postgres -- pg_ctl -D "$PGDATA" -o "-c listen_addresses=localhost -c log_statement=ddl" \
        -l "$POSTGRES_LOG" -w start > /dev/null
    for role in "$API_USER" "$IAM_USER"; do
        psql_su "CREATE ROLE ${role} LOGIN"
    done
    psql_su "CREATE DATABASE ${DB_NAME}"
    mkdir -p "$MIT_IAM_DIR" "$MIT_LOG_DIR"
    cp -a /opt/jboss/wildfly "${MIT_BASE}/wildfly"
    install_jdbc_module "${MIT_BASE}/wildfly" 2> /dev/null
    chown -R "$DEPLOY_USER:$DEPLOY_USER" "$MIT_BASE"
    chmod 700 "$MIT_IAM_DIR"
    (cd / && exec runuser -u "$DEPLOY_USER" -- env JAVA_HOME="$JAVA_HOME" "${MIT_BASE}/wildfly/bin/standalone.sh") \
        > "$WILDFLY_LOG" 2>&1 &
    settle_wildfly
}

# Mot de passe du magasin dans la configuration de WildFly : le seul de 64 chiffres hexadécimaux.
store_password() {
    grep -oE 'clear-text="[0-9a-f]{64}"' "${MIT_BASE}/wildfly/standalone/configuration/standalone.xml" | cut -d'"' -f2
}

store_opens() {
    local aliases
    aliases="$("${MIT_BASE}/wildfly/bin/elytron-tool.sh" credential-store --location "$STORE_PATH" --password "$1" --aliases 2>&1)" \
        || return 1
    [[ "$aliases" == *"$API_USER"* && "$aliases" == *"$IAM_USER"* ]]
}

# Les trois mots de passe valides ont été tirés après les $1 premiers ; aucun autre n'est accepté.
all_renewed() {
    local before="$1" role password line valid
    for role in "$API_USER" "$IAM_USER"; do
        valid=""
        line=0
        while IFS= read -r password; do
            line=$((line + 1))
            if login_works "$role" <<<"$password"; then
                [[ -z "$valid" ]] || die "${role} : deux mots de passe acceptés"
                valid="$line"
            fi
        done < "$ISSUED"
        (( ${valid:-0} > before )) || die "${role} : mot de passe non renouvelé"
        ok "${role} : nouveau mot de passe accepté, les autres refusés"
    done
    password="$(store_password)"
    line="$(grep -nxF "$password" "$ISSUED" | cut -d: -f1)"
    (( line > before )) || die "magasin : mot de passe non renouvelé"
    store_opens "$password" || die "magasin : le nouveau mot de passe ne l'ouvre pas"
    ! store_opens "$(head -n 1 "$ISSUED")" || die "magasin : l'ancien mot de passe l'ouvre encore"
    ok "magasin : ouvert par le nouveau mot de passe, refusé à l'ancien"
    [[ "$(stat -c '%a %U' "$STORE_PATH")" == "600 ${DEPLOY_USER}" ]] || die "droits du magasin : $(stat -c '%a %U' "$STORE_PATH")"
}

datasources_connected() {
    [[ "$(tail -n 2 "$OUTPUT" | grep -c 'OK : MedImage.* se connecte')" == 2 ]] || die "sources de données non connectées"
    ok "les deux sources de données se connectent"
}

# À appeler avant all_renewed, qui passe des mots de passe en argument à l'outil d'Elytron.
nothing_leaked() {
    local file
    [[ -s "$ISSUED" ]] || die "aucun mot de passe tiré"
    for file in "$OUTPUT" "$WILDFLY_LOG" "$POSTGRES_LOG" "${MIT_BASE}/wildfly/standalone/log/server.log"; do
        [[ -s "$file" ]] || die "journal vide : ${file}"
        ! grep -qF -f "$ISSUED" "$file" || die "mot de passe dans ${file}"
    done
    [[ ! -s "$ARGS_SEEN" ]] || die "mot de passe passé en argument"
    [[ -z "$(grep -rlF -f "$ISSUED" /tmp --exclude-dir="$(basename "$TEST_DIR")" || true)" ]] || die "fichier temporaire restant"
    ok "aucun mot de passe affiché, en argument ou journalisé ; aucun fichier temporaire"
}

scenario_complet() {
    local before
    before="$(state)"
    ! run_script non --renew-store || die "réponse « non » acceptée"
    ! run_script "" --renew-store || die "absence de réponse acceptée"
    [[ "$(state)" == "$before" && "$(wc -l < "$ISSUED")" == 3 ]] || die "changement sans accord"
    ok "sans « oui » : refus, rien n'est changé"
    must_run oui --renew-store
    datasources_connected
    nothing_leaked
    all_renewed 3
    before="$(state)"
    must_run ""
    [[ "$(state | head -n 2)" == "$(head -n 2 <<<"$before")" ]] || die "relance simple : mot de passe changé"
    ok "relance simple : rien n'est changé"
}

scenario_arret() {
    local point="$1" rc=0
    STOP_AT="$point" run_script oui --renew-store || rc=$?
    [[ "$rc" == 143 ]] || die "arrêt simulé : code 143 attendu, ${rc} trouvé"
    grep -q "arrêt simulé : ${point}" "$OUTPUT" || die "point d'arrêt non atteint"
    nothing_leaked
    if [[ "$point" == "ecrit" ]]; then
        settle_wildfly
        ! (store_has_alias "$API_USER") 2> /dev/null || die "magasin encore lisible : l'arrêt n'a rien cassé"
        ok "magasin illisible après l'arrêt"
    fi
    must_run oui --renew-store
    ok "même commande relancée : réussie"
    datasources_connected
    nothing_leaked
    all_renewed 3
}

scenario_perdue() {
    STOP_AT=perdue must_run oui --renew-store
    [[ "$(grep -c '^demande perdue' "$OUTPUT")" == 1 ]] || die "demande de rechargement perdue : non simulée"
    (( $(grep -c '^réponse perdue' "$OUTPUT") >= 2 )) || die "réponses au rechargement perdues : non simulées"
    ok "rechargements réussis malgré une demande et des réponses perdues"
    datasources_connected
    nothing_leaked
    all_renewed 3
}

inside() {
    mkdir -m 700 "$TEST_DIR"
    : > "$OUTPUT"
    load_script
    MIT_SCRIPT="renew-store-test/$1"
    useradd -m "$DEPLOY_USER"
    load_settings
    check_system
    start_server
    while :; do
        grep -aohE '[0-9a-f]{64}' /proc/[0-9]*/cmdline >> "$ARGS_SEEN" 2> /dev/null || true
        sleep 0.05
    done &
    must_run ""
    [[ "$(wc -l < "$ISSUED")" == 3 ]] || die "préparation : trois mots de passe attendus"
    case "$1" in
        complet | perdue) "scenario_$1" ;;
        *) scenario_arret "$1" ;;
    esac
    log "SCENARIO $1 : REUSSI"
}

# --- Point d'entrée -------------------------------------------------------------------------------------------------

# shellcheck source=scenarios.sh
source "$(dirname "${BASH_SOURCE[0]}")/scenarios.sh"

# Conteneur du scénario $1 (run_scenarios).
start_scenario() {
    docker run --rm --network none --volumes-from "${source}:ro" -v "${dir}:/repo:ro" -e PGDATA=/var/lib/postgresql/data \
        -e POSTGRES_HOST_AUTH_METHOD=trust -e JAVA_HOME=/opt/java/openjdk -e MIT_DOMAIN=medimage.test --entrypoint bash \
        "$postgres" /repo/scripts/ci/renew-store-test.sh "$1"
}

main_test() {
    local dir compose postgres wildfly source logs
    dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
    compose="${dir}/scripts/ci/e2e-iam/compose.yml"
    postgres="$(grep -oE 'postgres@sha256:[0-9a-f]{64}' "$compose")"
    wildfly="$(grep -oE 'quay\.io/wildfly/wildfly@sha256:[0-9a-f]{64}' "$compose")"
    compgen -G "${dir}/middleware/db/target/lib/postgresql-*.jar" > /dev/null \
        || { echo "ERREUR : pilote PostgreSQL absent (mvn -B -f middleware/pom.xml -pl db -DskipTests package)" >&2; exit 1; }
    if command -v cygpath > /dev/null 2>&1; then
        dir="$(cygpath -m "$dir")"
    fi
    export MSYS_NO_PATHCONV=1
    # WildFly et le JDK de son image, prêtés en lecture seule aux conteneurs PostgreSQL.
    source="medimage-renew-store-$$"
    logs="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "docker rm -fv '${source}' > /dev/null 2>&1 || true; rm -rf -- '${logs}'" EXIT
    docker image inspect "$postgres" > /dev/null 2>&1 || docker pull --quiet "$postgres"
    docker run --name "$source" --network none -v /opt/jboss/wildfly -v /opt/java/openjdk --entrypoint true "$wildfly"
    run_scenarios "$logs" "${SCENARIOS[@]}"
    echo "RENOUVELLEMENT DU MAGASIN : TOUS LES SCENARIOS SONT PASSES"
}

case "${1:-}" in
    "") main_test ;;
    complet | ecrit | efface | recharge | compte | sources | perdue) inside "$1" ;;
    passage)
        shift
        load_script
        main "$@"
        ;;
    *) echo "usage : $0" >&2; exit 2 ;;
esac
