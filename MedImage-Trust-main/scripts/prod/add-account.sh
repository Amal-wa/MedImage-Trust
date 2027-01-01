#!/usr/bin/env bash
# Ajoute un compte à un tenant existant d'iam, sur le serveur de prod, une fois la base migrée par le déploiement.
#
# Usage (sur le serveur, en deploy, dans un terminal interactif) :
#   sudo -iu deploy
#   bash /opt/medimage/current/scripts/prod/add-account.sh --tenant <uuid> --login <identifiant> --etab <code> --roles <rôle[,rôle]>
#
# Mêmes règles que create-first-admin.sh (outil CreateAccount de la version active) :
#   - mot de passe du compte saisi au clavier par l'outil, sans écho, deux fois ; jamais en argument ;
#   - secret TOTP (URI otpauth://) et 10 codes de secours affichés une seule fois : à enregistrer dans l'application
#     d'authentification et un gestionnaire de mots de passe, nulle part ailleurs ;
#   - la première connexion exige un code TOTP juste (pas un code de secours).
# Formats (contraintes de la base) : --login ^[a-z0-9][a-z0-9._-]{2,63}$, --etab ^[A-Za-z0-9._:-]{1,32}$, --roles parmi
# clinicien, specialiste, chercheur, responsable_securite, administrateur. Refus : raison précise, rien n'est créé.
# Code de sortie : 0 créé, 2 usage, 3 refus.
set -euo pipefail

MIT_SCRIPT="add-account"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/db.sh"
# shellcheck source=../lib/iam-tool.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/iam-tool.sh"

TENANT=""
LOGIN=""
ETAB=""
ROLES=""

usage() {
    die "usage : $0 --tenant <uuid> --login <identifiant> --etab <code> --roles <rôle[,rôle]>"
}

while (( $# > 0 )); do
    case "$1" in
        --tenant) TENANT="${2:-}"; shift 2 || usage ;;
        --login) LOGIN="${2:-}"; shift 2 || usage ;;
        --etab) ETAB="${2:-}"; shift 2 || usage ;;
        --roles) ROLES="${2:-}"; shift 2 || usage ;;
        *) usage ;;
    esac
done
[[ -n "$TENANT" && -n "$LOGIN" && -n "$ETAB" && -n "$ROLES" ]] || usage
iam_tool_require_uuid "$TENANT"

status=0
iam_tool_run CreateAccount --tenant "$TENANT" --login "$LOGIN" --etab "$ETAB" --roles "$ROLES" || status=$?
exit "$status"
