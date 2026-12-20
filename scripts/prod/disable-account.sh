#!/usr/bin/env bash
# Désactive (ou réactive avec --enable) un compte d'iam, sur le serveur de prod.
#
# Usage (sur le serveur, en deploy, dans un terminal interactif) :
#   sudo -iu deploy
#   bash /opt/medimage/current/scripts/prod/disable-account.sh --tenant <uuid> --login <identifiant> [--enable]
#
# Outil AccountAdmin de la version active :
#   - désactivation : plus aucune connexion ni ré-authentification ; tout échange de code et tout rafraîchissement
#     sont refusés et la famille de jetons présentée est révoquée ; un jeton d'accès déjà émis expire en 5 minutes au
#     plus ;
#   - --enable : annule la désactivation (les familles révoquées ne reviennent pas : nouvelle connexion) ;
#   - un événement d'audit ACCOUNT_ADMIN est écrit d'abord dans la chaîne du tenant ; audit impossible : rien n'est
#     changé.
# Code de sortie : 0 fait, 2 usage, 3 refus (tenant ou compte introuvable, base indisponible).
set -euo pipefail

MIT_SCRIPT="disable-account"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/db.sh"
# shellcheck source=../lib/iam-tool.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/iam-tool.sh"

TENANT=""
LOGIN=""
COMMAND="disable"

usage() {
    die "usage : $0 --tenant <uuid> --login <identifiant> [--enable]"
}

while (( $# > 0 )); do
    case "$1" in
        --tenant) TENANT="${2:-}"; shift 2 || usage ;;
        --login) LOGIN="${2:-}"; shift 2 || usage ;;
        --enable) COMMAND="enable"; shift ;;
        *) usage ;;
    esac
done
[[ -n "$TENANT" && -n "$LOGIN" ]] || usage
iam_tool_require_uuid "$TENANT"

status=0
iam_tool_run AccountAdmin "$COMMAND" --tenant "$TENANT" --login "$LOGIN" || status=$?
exit "$status"
