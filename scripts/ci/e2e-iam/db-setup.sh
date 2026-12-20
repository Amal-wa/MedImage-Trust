#!/usr/bin/env bash
# Banc de bout en bout (scripts/ci/e2e-iam) : base « medimage » préparée comme en prod, dans le conteneur « db ».
# Rôles de middleware/db/roles.conf (groupes NOLOGIN, propriétaires, comptes de connexion), propriétaire des migrations
# medimage_owner membre des rôles propriétaires (pas de fenêtre de migration sur une base jetable), schéma public à
# platform_owner. Mots de passe : medimage_api et medimage_iam ceux de prepare_iam (db-*.pass) ; medimage_admin et
# medimage_owner tirés ici ; tous dans /opt/medimage/iam (600), jamais affichés.
set -euo pipefail

ROLES=/repo/middleware/db/roles.conf
DIR=/opt/medimage/iam
[[ -s "${DIR}/db-api.pass" && -s "${DIR}/db-iam.pass" ]] || { echo "secrets d'iam absents (wildfly.sh prepare)" >&2; exit 1; }
for name in admin owner; do
    [[ -s "${DIR}/db-${name}.pass" ]] || (umask 077 && head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "${DIR}/db-${name}.pass")
done

sql() {
    psql -X -q -v ON_ERROR_STOP=1 -U postgres -d "${2:-postgres}" -c "$1" > /dev/null
}

# Mot de passe passé par une variable de session, jamais dans la ligne de commande ni le journal.
login_role() {
    local name="$1" file="$2"
    psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres -v "role=${name}" -v "secret=$(cat "$file")" > /dev/null <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT PASSWORD %L', :'role', :'secret')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role') \gexec
SQL
}

login_role medimage_owner "${DIR}/db-owner.pass"
exists="$(psql -X -q -At -U postgres -d postgres -c "SELECT 1 FROM pg_database WHERE datname = 'medimage'")"
[[ "$exists" == "1" ]] || sql "CREATE DATABASE medimage OWNER medimage_owner ENCODING 'UTF8' TEMPLATE template0"
sql "REVOKE ALL ON DATABASE medimage FROM PUBLIC" medimage
sql "REVOKE ALL ON SCHEMA public FROM PUBLIC" medimage
while read -r _ name right owner_member; do
    sql "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${name}') THEN CREATE ROLE ${name} NOLOGIN; END IF; END \$\$"
    sql "GRANT ${right/,/, } ON SCHEMA public TO ${name}" medimage
    if [[ "$owner_member" == "oui" ]]; then
        sql "GRANT ${name} TO medimage_owner"
    fi
done < <(awk '$1 == "groupe"' "$ROLES")
sql "ALTER SCHEMA public OWNER TO platform_owner" medimage
sql "GRANT USAGE, CREATE ON SCHEMA public TO medimage_owner" medimage
while read -r _ login groups; do
    case "$login" in
        medimage_api) file="${DIR}/db-api.pass" ;;
        medimage_iam) file="${DIR}/db-iam.pass" ;;
        medimage_admin) file="${DIR}/db-admin.pass" ;;
        *) echo "compte inattendu dans roles.conf : ${login}" >&2; exit 1 ;;
    esac
    login_role "$login" "$file"
    sql "GRANT ${groups} TO ${login}"
    sql "GRANT CONNECT ON DATABASE medimage TO ${login}"
done < <(awk '$1 == "connexion"' "$ROLES")
chmod 600 "${DIR}"/db-*.pass
echo "base medimage prête (rôles de roles.conf)"
