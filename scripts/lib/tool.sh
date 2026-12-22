#!/usr/bin/env bash
# Lancement d'un outil d'administration d'iam ou d'api sur le serveur de prod. Chargé par « source » par iam-tool.sh et
# api-tool.sh : il ne s'exécute pas seul. Il suppose common.sh et db.sh déjà chargés.
# shellcheck shell=bash

# Module $1 (iam ou api), classe Java $2 de tn.medimagetrust.<module>.cli, puis ses arguments. Contrôles :
#   - en deploy, dans un terminal interactif (secrets saisis sans écho ou affichés une seule fois) ;
#   - version active (${MIT_BASE}/current : WAR du module, bibliothèques cli-lib), pilote PostgreSQL ;
#   - base à jour : aucune migration en attente ni en échec (commande info, compte d'administration) ;
#   - compte de base : db.admin.user de prod.properties (medimage_admin), mot de passe dans db.admin.password-file
#     (600), jamais affiché ni passé en argument.
# Magasin de clés du module : dossier ${MIT_BASE}/<module> (<module>-keys.p12, keystore.pass) ; son mot de passe passe par
# l'environnement de l'outil, comme pour WildFly.
# Le code de sortie de l'outil est rendu tel quel (0 fait, 2 usage, 3 refus : rien n'est changé).
module_tool_run() {
    local module="$1" class="$2" release props war cli_lib dir keystore jdbc_version pg_jdbc_jar url db_user
    local password_file info status password_env
    shift 2
    case "$module" in
        iam) password_env="MEDIMAGE_IAM_KEYSTORE_PASSWORD" ;;
        api) password_env="MEDIMAGE_API_KEYSTORE_PASSWORD" ;;
        *) die "module inconnu : $module" ;;
    esac
    [[ "$(id -un)" == "deploy" ]] || die "à lancer en deploy (sudo -iu deploy)"
    [[ -t 0 && -t 1 ]] || die "terminal interactif requis : saisie au clavier, secrets affichés une seule fois"
    release="$(readlink -f "${MIT_BASE}/current" 2>/dev/null || true)"
    [[ -n "$release" && -d "$release" ]] || die "aucune version active (${MIT_BASE}/current) : lancer d'abord le déploiement"
    props="${release}/scripts/wildfly/prod.properties"
    war="${release}/middleware/${module}/target/${module}-1.0.war"
    # Hibernate et API Jakarta : une seule copie livrée, celle d'iam (mêmes versions pour les deux modules).
    cli_lib="${release}/middleware/iam/target/cli-lib"
    dir="${MIT_BASE}/${module}"
    keystore="${dir}/${module}-keys.p12"
    [[ -f "$war" ]] || die "WAR absent de la version active : $war"
    compgen -G "${cli_lib}/hibernate-core-*.jar" > /dev/null || die "bibliothèques des outils absentes : $cli_lib"
    [[ -s "${dir}/keystore.pass" ]] || die "mot de passe du magasin de clés absent (${dir}/keystore.pass)"
    # Magasin d'iam : créé à l'installation. Magasin d'api : créé par la première commande key-new.
    [[ "$module" == "api" || -f "$keystore" ]] || die "magasin de clés absent (${keystore})"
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

    MODULE_TOOL_WORK="$(mktemp -d)"
    trap 'rm -rf "$MODULE_TOOL_WORK"' EXIT
    (cd "$MODULE_TOOL_WORK" && jar xf "$war" WEB-INF/classes WEB-INF/lib) || die "lecture du WAR en échec : $war"

    # export est interne au shell : le mot de passe n'apparaît dans la ligne de commande d'aucun processus.
    status=0
    (
        export "${password_env}=$(cat "${dir}/keystore.pass")"
        exec java "-Dmedimage.${module}.keystore.path=${keystore}" \
            -cp "${MODULE_TOOL_WORK}/WEB-INF/classes:${MODULE_TOOL_WORK}/WEB-INF/lib/*:${cli_lib}/*:${pg_jdbc_jar}" \
            "tn.medimagetrust.${module}.cli.${class}" "$@" --jdbc-url "$url" --db-user "$db_user" \
            --db-password-file "$password_file"
    ) || status=$?
    return "$status"
}
