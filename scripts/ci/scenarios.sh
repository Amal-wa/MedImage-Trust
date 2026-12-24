#!/usr/bin/env bash
# Scénarios d'un test en conteneur : lancement et bilan. Chargé par « source » (renew-store-test.sh, deploy-rollback-test.sh),
# qui définit start_scenario <nom> : elle lance le conteneur du scénario, dont la sortie finit par « SCENARIO <nom> : REUSSI ».
# shellcheck shell=bash

# Lance les scénarios $2... (un à la fois pour deux processeurs) ; sorties gardées dans le dossier $1. À la fin, nomme chaque
# scénario en échec avec sa première erreur, même s'il s'est arrêté sans message. Code 1 si l'un échoue.
run_scenarios() {
    local logs="$1" slots=$(( ($(nproc) + 1) / 2 )) scenario code error failed=0
    shift
    for scenario in "$@"; do
        while (( $(jobs -rp | wc -l) >= slots )); do
            wait -n || true
        done
        {
            code=0
            start_scenario "$scenario" 2>&1 | tee "${logs}/${scenario}.log" || code="${PIPESTATUS[0]}"
            echo "$code" > "${logs}/${scenario}.code"
        } &
    done
    wait
    for scenario in "$@"; do
        code="$(cat "${logs}/${scenario}.code" 2> /dev/null || echo "inconnu")"
        if [[ "$code" != 0 ]] || ! grep -q "SCENARIO ${scenario} : REUSSI" "${logs}/${scenario}.log"; then
            failed=$((failed + 1))
            error="$(grep -m 1 'ERREUR' "${logs}/${scenario}.log" || tail -n 1 "${logs}/${scenario}.log")"
            echo "SCENARIO ${scenario} : EN ECHEC (code ${code}) ; première erreur : ${error:-aucune sortie}" >&2
        fi
    done
    (( failed == 0 )) || { echo "ERREUR : ${failed} scénario(s) en échec sur $#" >&2; return 1; }
}
