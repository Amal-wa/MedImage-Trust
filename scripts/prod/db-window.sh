#!/usr/bin/env bash
# Fenêtre de migration de la base (constat 62 de docs/revue-coherence.md). Installé par scripts/prod/bootstrap-postgres.sh
# dans /usr/local/sbin/medimage-db-window (root:root, 755, hors de releases/, non modifiable par deploy), avec sa
# configuration /usr/local/lib/medimage/db-window.conf (root:root, 644). deploy ne peut le lancer que par sudo, avec
# exactement « open » ou « close » (/etc/sudoers.d/medimage-db-window) : aucun autre droit de superutilisateur.
#
# Au repos, le propriétaire des migrations (medimage_owner) est NOLOGIN et n'est membre d'aucun rôle propriétaire
# (audit_owner, platform_owner, iam_owner) : il ne peut ni se connecter, ni prendre ces rôles, ni modifier la chaîne
# d'audit. Pendant une migration seulement :
#
#   open  : LOGIN, et appartenance aux rôles propriétaires (INHERIT, SET), pour au plus WINDOW_MINUTES minutes : un
#           minuteur systemd transitoire (medimage-db-window-close.timer) lance « close » à l'échéance, même si le job
#           de déploiement est tué ou si la connexion SSH coupe ;
#   close : NOLOGIN, appartenances retirées, sessions du propriétaire coupées, droit de lecture de l'historique des
#           migrations donné au rôle de lecture ; état contrôlé ; minuteur arrêté. Aussi lancé au démarrage du serveur
#           (medimage-db-window-boot.service) et par bootstrap-postgres.sh.
#
# Chaque ouverture et chaque fermeture est écrite dans le journal système (journalctl -t medimage-db-window) : heure,
# demandeur, version (dernier dossier de releases/), résultat. Le DDL est journalisé par PostgreSQL
# (log_statement = 'ddl', contrôlé par bootstrap-postgres.sh).
#
# Mode test (CI, poste) : lancé SANS être root, il lit MIT_DB_WINDOW_CONF et passe par psql avec PGHOST, PGPORT et
# PGUSER (superutilisateur d'une grappe jetable), sans minuteur. En root, ces variables sont ignorées.
set -euo pipefail
umask 077

readonly NAME="medimage-db-window"
readonly ROOT_CONF="/usr/local/lib/medimage/db-window.conf"
readonly TIMER_UNIT="medimage-db-window-close"

if [[ "$(id -u)" -eq 0 ]]; then
    MODE="serveur"
    CONF="$ROOT_CONF"
else
    MODE="test"
    CONF="${MIT_DB_WINDOW_CONF:?mode test : MIT_DB_WINDOW_CONF requis}"
fi

# Journal système (et sortie d'erreur). Priorité auth.notice : conservé avec les journaux d'accès.
journal() {
    printf '%s\n' "$*" >&2
    if command -v logger > /dev/null; then
        logger -t "$NAME" -p auth.notice -- "$*" || true
    fi
}

fail() {
    journal "$ACTION : ÉCHEC : $*"
    exit 1
}

# Valeur de la clé $1 de la configuration (clé=valeur, aucune expansion).
conf() {
    local value
    value="$(sed -n "s/^$1=//p" "$CONF" | tail -n 1)"
    [[ -n "$value" ]] || fail "clé $1 absente de $CONF"
    printf '%s\n' "$value"
}

# SQL lu sur l'entrée standard, en superutilisateur (serveur : postgres par le socket Unix, peer).
psql_su() {
    if [[ "$MODE" == "serveur" ]]; then
        runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 -p "$PORT" -d "$DB"
    else
        psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB"
    fi
}

[[ $# -eq 1 && ( "$1" == "open" || "$1" == "close" ) ]] || { echo "usage : $NAME open|close" >&2; exit 2; }
ACTION="$1"
[[ -f "$CONF" ]] || { echo "configuration absente : $CONF" >&2; exit 1; }

OWNER="$(conf OWNER)"
DB="$(conf DB)"
PORT="$(conf PORT)"
GROUPS_CSV="$(conf OWNER_GROUPS)"
READER="$(conf READER)"
MINUTES="$(conf WINDOW_MINUTES)"
RELEASES="$(conf RELEASES)"
for value in "$OWNER" "$DB" "$READER" ${GROUPS_CSV//,/ }; do
    [[ "$value" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || fail "nom invalide dans $CONF : « $value »"
done
if ! [[ "$PORT" =~ ^[0-9]{1,5}$ && "$MINUTES" =~ ^[0-9]{1,2}$ ]] || (( MINUTES < 1 || MINUTES > 30 )); then
    fail "PORT ou WINDOW_MINUTES invalide dans $CONF (fenêtre de 1 à 30 minutes)"
fi

# Version : dossier de releases/ le plus récent (le déploiement en cours l'a créé), à titre d'information.
version="inconnue"
if [[ -d "$RELEASES" ]]; then
    newest="$(find "$RELEASES" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\n' 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2)"
    [[ "$newest" =~ ^[0-9a-f]{40}$ ]] && version="$newest"
fi
caller="${SUDO_USER:-$(id -un)}"
[[ -n "${INVOCATION_ID:-}" ]] && caller="systemd"

# État du propriétaire : « connexion=<t|f> appartenances=<n> » (toutes ses appartenances, quel que soit le rôle :
# ouverte, exactement les rôles propriétaires ; fermée, aucune).
state() {
    psql_su <<SQL
SELECT 'connexion=' || CASE WHEN r.rolcanlogin THEN 't' ELSE 'f' END || ' appartenances=' ||
       (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid)
  FROM pg_roles r WHERE r.rolname = '${OWNER}';
SQL
}

window_open() {
    local grants="" group expected
    for group in ${GROUPS_CSV//,/ }; do
        grants+="GRANT \"${group}\" TO \"${OWNER}\" WITH INHERIT TRUE, SET TRUE;"$'\n'
    done
    if [[ "$MODE" == "serveur" ]]; then
        # Minuteur d'abord : la fenêtre ne s'ouvre jamais sans sa fermeture programmée.
        systemctl stop "${TIMER_UNIT}.timer" > /dev/null 2>&1 || true
        systemctl reset-failed "${TIMER_UNIT}.service" "${TIMER_UNIT}.timer" > /dev/null 2>&1 || true
        systemd-run --quiet --unit="$TIMER_UNIT" --on-active="${MINUTES}min" --timer-property=AccuracySec=5s \
            --description="MedImage-Trust : fermeture automatique de la fenêtre de migration" \
            /usr/local/sbin/medimage-db-window close \
            || fail "minuteur de fermeture impossible : fenêtre non ouverte"
    fi
    psql_su <<SQL > /dev/null || fail "ouverture refusée par PostgreSQL"
${grants}ALTER ROLE "${OWNER}" LOGIN;
SQL
    expected="connexion=t appartenances=$(tr ',' '\n' <<<"$GROUPS_CSV" | grep -c .)"
    [[ "$(state)" == "$expected" ]] || fail "état après ouverture inattendu : $(state)"
    journal "open : réussie : ${OWNER} peut se connecter et prendre ${GROUPS_CSV} ; fermeture automatique dans ${MINUTES} min ; version ${version} ; demandeur ${caller}"
}

window_close() {
    local cut
    # Toute appartenance du propriétaire est retirée (rôles propriétaires et tout autre rôle) : au repos, aucune.
    cut="$(psql_su <<SQL
ALTER ROLE "${OWNER}" NOLOGIN;
SELECT format('REVOKE %I FROM %I', g.rolname, u.rolname) FROM pg_auth_members m
  JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = '${OWNER}' \gexec
SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = '${OWNER}';
SELECT format('GRANT SELECT ON public.flyway_schema_history TO %I', '${READER}')
 WHERE to_regclass('public.flyway_schema_history') IS NOT NULL \gexec
SQL
)" || fail "fermeture refusée par PostgreSQL"
    [[ "$(state)" == "connexion=f appartenances=0" ]] || fail "état après fermeture inattendu : $(state)"
    if [[ "$MODE" == "serveur" && -z "${INVOCATION_ID:-}" ]]; then
        systemctl stop "${TIMER_UNIT}.timer" > /dev/null 2>&1 || true
    fi
    journal "close : réussie : ${OWNER} NOLOGIN, aucune appartenance à ${GROUPS_CSV}, ${cut:-0} session(s) coupée(s) ; version ${version} ; demandeur ${caller}"
}

case "$ACTION" in
    open) window_open ;;
    close) window_close ;;
esac
