#!/usr/bin/env bash
# Banc de bout en bout (scripts/ci/e2e-iam) : outils lancés dans le conteneur « tools » (ubuntu, JDK de l'image
# WildFly), par run.sh.
#
# Usage :
#   tools.sh migrate
#       migrations Flyway (outil db-migrate de middleware/db, comme deploy) avec le propriétaire medimage_owner ;
#   tools.sh account <fichier> <options de CreateAccount…>
#       compte de test créé par l'outil réel CreateAccount, dans un terminal (« script ») : mot de passe tiré ici,
#       saisi deux fois sans écho ; sortie gardée dans /opt/medimage/e2e/<fichier>.out (600), jamais affichée ;
#   tools.sh platform
#       KEK de la plateforme (ancrage de sa chaîne et de celles des établissements sans clé), par ApiAdmin ;
#   tools.sh keys <tenant> <libellé>
#       établissement émetteur, KEK, export et contrôle par l'outil réel ApiAdmin (api), dans un terminal ; la phrase de
#       passe de l'export est tirée ici ; aucune sortie secrète ;
#   tools.sh exchange <tenant émetteur> <tenant destinataire> <identifiant du destinataire>
#       par ApiAdmin : relation d'échange clinique, destinataire de l'annuaire, mode dégradé autorisé, validation de la
#       RONI par une deuxième personne exigée chez le destinataire ;
#   tools.sh unkeyed <tenant> <libellé>
#       par ApiAdmin : établissement enregistré, sans clé ; sa chaîne a un événement, que la clé de la plateforme doit ancrer ;
#   tools.sh research <tenant émetteur> <tenant du laboratoire> <identifiant du chercheur> <identifiant du clinicien>
#       par ApiAdmin : relation d'échange de recherche, laboratoire de l'annuaire, protocole qui autorise le jeton,
#       habilitations du clinicien (export de recherche, extraction du lien) ;
#   tools.sh journal
#       par ApiAdmin, après les scénarios : toutes les chaînes d'audit et tous les ancrages sont vérifiés ;
#   tools.sh secrets
#       JSON des comptes (tenant, identifiant, mot de passe, secret TOTP, codes de secours) sur la sortie standard,
#       pour run.sh, qui l'écrit hors du dépôt (600). Rien de tout cela n'est commité ni journalisé.
set -euo pipefail

MIT_SCRIPT="e2e-iam"
export MIT_BASE=/opt/medimage
# shellcheck source=../../lib/common.sh
source /repo/scripts/lib/common.sh
# shellcheck source=../../lib/db.sh
source /repo/scripts/lib/db.sh

E2E_DIR="${MIT_BASE}/e2e"
URL="$(read_prop "${MIT_CLI_DIR}/dev.properties" db.url)"
mkdir -p "$E2E_DIR"
chmod 700 "$E2E_DIR"

# Classes du module $1 (WAR extrait une fois), bibliothèques des outils et pilote PostgreSQL du module WildFly.
classpath() {
    local module="$1" version jdbc
    version="$(read_prop "${MIT_CLI_DIR}/versions.properties" POSTGRESQL_JDBC_VERSION)"
    jdbc="$(ls "${MIT_BASE}"/wildfly-*/modules/org/postgresql/main/postgresql-"${version}".jar)"
    if [[ ! -d "${E2E_DIR}/${module}/WEB-INF/classes" ]]; then
        mkdir -p "${E2E_DIR}/${module}"
        (cd "${E2E_DIR}/${module}" \
            && "${JAVA_HOME}/bin/jar" xf "/repo/middleware/${module}/target/${module}-1.0.war" WEB-INF/classes WEB-INF/lib)
    fi
    printf '%s' "${E2E_DIR}/${module}/WEB-INF/classes:${E2E_DIR}/${module}/WEB-INF/lib/*:/repo/middleware/iam/target/cli-lib/*:${jdbc}"
}

# Lance ApiAdmin dans un terminal ; $1 : lignes saisies au clavier (phrase de passe), puis les arguments de l'outil.
api_admin() {
    local typed="$1" cp_ elytron command arg status=0 out="${E2E_DIR}/api-admin.log"
    shift
    cp_="$(classpath api)"
    elytron="$(elytron_classpath "${MIT_BASE}/wildfly")"
    command="stty -echo; ${JAVA_HOME}/bin/java"
    command+=" -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -Dmedimage.api.credential-store.path=${MIT_API_DIR}/kek-store.cs -Dmedimage.data.path=${MIT_DATA_DIR} -cp '${cp_}:${elytron}' tn.medimagetrust.api.cli.ApiAdmin"
    for arg in "$@"; do
        [[ "$arg" =~ ^[A-Za-z0-9._:,/\ -]+$ ]] || die "argument refusé : $arg"
        command+=" '${arg}'"
    done
    command+=" --jdbc-url ${URL} --db-user medimage_admin --db-password-file ${MIT_IAM_DIR}/db-admin.pass"
    # Saisie différée, seulement s'il y en a une : l'écho du terminal est coupé avant.
    { if [[ -n "$typed" ]]; then sleep 4; cat "$typed"; sleep 1; cat "$typed"; fi; } \
        | (umask 077 && script -qefc "$command" /dev/null > "$out") || status=$?
    (( status == 0 )) || { tail -n 5 "$out" >&2; die "ApiAdmin $1 : code ${status}"; }
}

case "${1:-}" in
    migrate)
        conn="$(umask 077 && mktemp)"
        printf 'flyway.url=%s\nflyway.user=medimage_owner\nflyway.password=%s\n' \
            "$URL" "$(cat "${MIT_IAM_DIR}/db-owner.pass")" > "$conn"
        MIT_DB_CONNECTION="$conn"
        export JAVA_HOME
        db_validate /repo
        db_migrate /repo
        info="$(db_check_info /repo)" || { rm -f "$conn"; die "info : $info"; }
        rm -f "$conn"
        log "OK : migrations appliquées ($info)"
        ;;
    account)
        name="${2:?fichier}"
        shift 2
        [[ "$name" =~ ^[a-z0-9-]{1,32}$ ]] || die "nom de fichier refusé : $name"
        pass="${E2E_DIR}/${name}.pass"
        # Mot de passe de test tiré à chaque lancement (24 caractères hexadécimaux, préfixe pour la règle de longueur).
        (umask 077 && printf 'E2e-%s\n' "$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$pass")
        cp_="$(classpath iam)"
        command="stty -echo; MEDIMAGE_IAM_KEYSTORE_PASSWORD=\$(cat ${MIT_IAM_DIR}/keystore.pass) ${JAVA_HOME}/bin/java"
        command+=" -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8 -Dmedimage.iam.keystore.path=${MIT_IAM_DIR}/iam-keys.p12 -cp '${cp_}' tn.medimagetrust.iam.cli.CreateAccount"
        command+=" --jdbc-url ${URL} --db-user medimage_admin --db-password-file ${MIT_IAM_DIR}/db-admin.pass"
        for arg in "$@"; do
            [[ "$arg" =~ ^[A-Za-z0-9._:,\ -]+$ ]] || die "argument refusé : $arg"
            command+=" '${arg}'"
        done
        status=0
        # Saisie différée : l'écho du terminal est coupé avant que le mot de passe n'arrive.
        { sleep 4; cat "$pass"; sleep 1; cat "$pass"; } \
            | (umask 077 && script -qefc "$command" /dev/null > "${E2E_DIR}/${name}.out") || status=$?
        (( status == 0 )) || { sed -n '/Compte créé\|Tenant\|refus\|Usage\|Erreur\|Exception/p' "${E2E_DIR}/${name}.out" | head -5 >&2; die "CreateAccount : code ${status}"; }
        grep -q '^otpauth://\|  otpauth://' "${E2E_DIR}/${name}.out" || die "CreateAccount : aucune URI otpauth"
        log "OK : compte de test « ${name} » créé par CreateAccount"
        ;;
    platform)
        api_admin "" platform-key-new
        api_admin "" platform-keys
        log "OK : KEK de la plateforme créée et contrôlée (ApiAdmin)"
        ;;
    keys)
        tenant="${2:?tenant}"
        [[ "$tenant" =~ ^[0-9a-f-]{36}$ ]] || die "tenant refusé"
        label="${3:?libellé}"
        phrase="${E2E_DIR}/export.phrase"
        (umask 077 && printf '%s\n' "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$phrase")
        api_admin "" issuer --tenant "$tenant" --label "$label"
        api_admin "" key-new --tenant "$tenant"
        api_admin "$phrase" key-export --file "${E2E_DIR}/export.kek"
        # Restauration dans un magasin vide : même contrôle que sur un serveur neuf.
        mv "${MIT_API_DIR}/kek-store.cs" "${E2E_DIR}/kek-store.avant"
        api_admin "$phrase" key-restore --file "${E2E_DIR}/export.kek"
        api_admin "" keys --tenant "$tenant"
        [[ "$(stat -c %a "${MIT_API_DIR}/kek-store.cs")" == "600" ]] || die "magasin des KEK : 600 attendu"
        rm -f "$phrase" "${E2E_DIR}/export.kek" "${E2E_DIR}/kek-store.avant"
        log "OK : KEK créée, exportée, restaurée dans un magasin vide et contrôlée (ApiAdmin)"
        ;;
    exchange)
        from="${2:?tenant émetteur}" to="${3:?tenant destinataire}" login="${4:?identifiant}"
        api_admin "" exchange --tenant "$from" --to "$to" --flow clinique --active on
        api_admin "" recipient-add --tenant "$from" --to "$to" --login "$login" --flow clinique \
            --label "Specialiste E2E" --institution "Hopital E2E 2"
        api_admin "" policy --tenant "$from" --degraded on
        api_admin "" second-person --tenant "$to" --active on
        log "OK : relation d'échange, destinataire et politiques (ApiAdmin)"
        ;;
    unkeyed)
        api_admin "" issuer --tenant "${2:?tenant}" --label "${3:?libellé}"
        log "OK : établissement sans clé enregistré (ApiAdmin)"
        ;;
    research)
        from="${2:?tenant émetteur}" to="${3:?tenant du laboratoire}" login="${4:?identifiant}" clinician="${5:?identifiant}"
        api_admin "" exchange --tenant "$from" --to "$to" --flow recherche --active on
        api_admin "" recipient-add --tenant "$from" --to "$to" --login "$login" --flow recherche \
            --label "Laboratoire E2E" --institution "Hopital E2E 2"
        laboratory="$(tr -d '\r' < "${E2E_DIR}/api-admin.log" | sed -n 's/^Destinataire ajouté : \([0-9a-f-]\{36\}\)$/\1/p')"
        [[ -n "$laboratory" ]] || die "recipient-add : identifiant du laboratoire introuvable"
        api_admin "" protocol-add --tenant "$from" --laboratory "$laboratory" --label "Protocole E2E" --token on
        for capability in export_recherche extraction_lien; do
            api_admin "" capability --tenant "$from" --login "$clinician" --capability "$capability" --active on
        done
        log "OK : laboratoire, protocole et habilitations (ApiAdmin)"
        ;;
    journal)
        api_admin "" journal-verify
        log "OK : chaînes d'audit et ancrages vérifiés par l'outil du serveur (ApiAdmin)"
        ;;
    secrets)
        first=1
        printf '{'
        for out in "${E2E_DIR}"/*.out; do
            name="$(basename "$out" .out)"
            clean="$(tr -d '\r' < "$out")"
            tenant="$(sed -n 's/^Compte créé dans le tenant \([0-9a-f-]\{36\}\)\..*/\1/p' <<<"$clean")"
            secret="$(sed -n 's/.*otpauth:\/\/[^ ]*[?&]secret=\([A-Z2-7]*\).*/\1/p' <<<"$clean")"
            codes="$(sed -n '/^Codes de secours/,/^La première connexion/{/^  /p}' <<<"$clean" | tr -d ' ' | paste -sd, -)"
            [[ -n "$tenant" && -n "$secret" && -n "$codes" ]] || die "sortie de CreateAccount illisible pour ${name}"
            (( first )) || printf ','
            first=0
            printf '"%s":{"tenant":"%s","password":"%s","totpSecret":"%s","recoveryCodes":["%s"]}' \
                "$name" "$tenant" "$(cat "${E2E_DIR}/${name}.pass")" "$secret" "${codes//,/\",\"}"
        done
        printf '}\n'
        ;;
    *)
        die "usage : $0 <migrate|account|platform|keys|exchange|research|journal|secrets>"
        ;;
esac
