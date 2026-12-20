#!/usr/bin/env bash
# Lancement des outils d'administration d'iam (CreateAccount, AccountAdmin) sur le serveur de prod, par les scripts de
# scripts/prod/ : create-first-admin.sh, add-account.sh, disable-account.sh, reset-mfa.sh.
# Ce fichier est chargé par « source » : il ne s'exécute pas seul. Il suppose common.sh et db.sh déjà chargés.
# shellcheck shell=bash

# Contrôles communs, puis outil $1 (classe Java de tn.medimagetrust.iam.cli) avec les arguments suivants :
#   - en deploy, dans un terminal interactif (mot de passe saisi au clavier, secrets affichés une seule fois) ;
#   - version active (${MIT_BASE}/current : WAR et bibliothèques d'iam), magasin de clés d'iam, pilote PostgreSQL ;
#   - base à jour : aucune migration en attente ni en échec (commande info, compte d'administration) ;
#   - compte de base : db.admin.user de prod.properties (medimage_admin, membre de iam_admin et app_role), mot de passe
#     dans db.admin.password-file (600), jamais affiché ni passé en argument.
# Le code de sortie de l'outil est rendu tel quel (0 fait, 2 usage, 3 refus : rien n'est écrit).
iam_tool_run() {
    local class="$1" release props war cli_lib keystore jdbc_version pg_jdbc_jar url db_user password_file info status
    shift
    [[ "$(id -un)" == "deploy" ]] || die "à lancer en deploy (sudo -iu deploy)"
    [[ -t 0 && -t 1 ]] || die "terminal interactif requis : saisie au clavier, secrets affichés une seule fois"
    release="$(readlink -f "${MIT_BASE}/current" 2>/dev/null || true)"
    [[ -n "$release" && -d "$release" ]] || die "aucune version active (${MIT_BASE}/current) : lancer d'abord le déploiement"
    props="${release}/scripts/wildfly/prod.properties"
    war="${release}/middleware/iam/target/iam-1.0.war"
    cli_lib="${release}/middleware/iam/target/cli-lib"
    keystore="${MIT_IAM_DIR}/iam-keys.p12"
    [[ -f "$war" ]] || die "WAR d'iam absent de la version active : $war"
    compgen -G "${cli_lib}/hibernate-core-*.jar" > /dev/null || die "bibliothèques de l'outil d'iam absentes : $cli_lib"
    [[ -f "$keystore" && -s "${MIT_IAM_DIR}/keystore.pass" ]] || die "magasin de clés d'iam absent (${keystore})"
    jdbc_version="$(read_prop "${release}/scripts/wildfly/versions.properties" POSTGRESQL_JDBC_VERSION)"
    pg_jdbc_jar="${MIT_BASE}/wildfly/modules/org/postgresql/main/postgresql-${jdbc_version}.jar"
    [[ -f "$pg_jdbc_jar" ]] || die "pilote PostgreSQL absent : $pg_jdbc_jar"
    url="$(read_prop "$props" db.url)"
    db_user="$(read_prop "$props" db.admin.user)"
    password_file="$(read_prop "$props" db.admin.password-file)"
    [[ -r "$password_file" ]] || die "mot de passe du compte ${db_user} illisible ($password_file) : lancer scripts/prod/bootstrap-postgres.sh"

    # La base doit être à jour. Outil de migration de la version active (commande info seulement), avec le compte
    # d'administration en lecture de l'historique : hors fenêtre de migration, le propriétaire ne se connecte pas.
    db_reader_connection "$props"
    status=0
    info="$(db_check_info "$release")" || status=$?
    rm -f "$MIT_DB_CONNECTION"
    unset MIT_DB_CONNECTION
    (( status == 0 )) || die "base non prête : $info (lancer d'abord le déploiement)"

    IAM_TOOL_WORK="$(mktemp -d)"
    trap 'rm -rf "$IAM_TOOL_WORK"' EXIT
    (cd "$IAM_TOOL_WORK" && jar xf "$war" WEB-INF/classes WEB-INF/lib) || die "lecture du WAR d'iam en échec"

    # Le mot de passe du magasin de clés d'iam (clé AES du TOTP) passe par l'environnement de l'outil, comme pour
    # WildFly (iam.env) ; le mot de passe d'un compte, lui, est saisi au clavier par l'outil.
    status=0
    MEDIMAGE_IAM_KEYSTORE_PASSWORD="$(cat "${MIT_IAM_DIR}/keystore.pass")" \
        java -Dmedimage.iam.keystore.path="$keystore" \
        -cp "${IAM_TOOL_WORK}/WEB-INF/classes:${IAM_TOOL_WORK}/WEB-INF/lib/*:${cli_lib}/*:${pg_jdbc_jar}" \
        "tn.medimagetrust.iam.cli.${class}" "$@" --jdbc-url "$url" --db-user "$db_user" \
        --db-password-file "$password_file" || status=$?
    return "$status"
}

# UUID canonique en minuscules (tenant), vérifié avant tout lancement ; l'outil revérifie.
iam_tool_require_uuid() {
    [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
        || die "tenant refusé : UUID canonique en minuscules attendu (reçu « $1 »)"
}
