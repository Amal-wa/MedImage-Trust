#!/usr/bin/env bash
# Renouvelle le second facteur d'un compte d'iam, sur le serveur de prod (téléphone perdu, codes de secours épuisés
# ou divulgués).
#
# Usage (sur le serveur, en deploy, dans un terminal interactif) :
#   sudo -iu deploy
#   bash /opt/medimage/current/scripts/prod/reset-mfa.sh --tenant <uuid> --login <identifiant>
#
# Outil AccountAdmin de la version active :
#   - nouveau secret TOTP, en attente : la prochaine connexion exige un code TOTP juste (pas un code de secours) ;
#   - 10 nouveaux codes de secours ; l'ancien secret et les anciens codes ne servent plus ;
#   - secret (URI otpauth://) et codes affichés une seule fois : à remettre à la personne pour son application
#     d'authentification et son gestionnaire de mots de passe, jamais copiés ailleurs (message, ticket, fichier) ;
#   - un événement d'audit ACCOUNT_ADMIN (motif mfa_reset) est écrit d'abord ; audit impossible : rien n'est changé.
# Code de sortie : 0 fait, 2 usage, 3 refus.
set -euo pipefail

MIT_SCRIPT="reset-mfa"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/db.sh"
# shellcheck source=../lib/iam-tool.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/iam-tool.sh"

TENANT=""
LOGIN=""

usage() {
    die "usage : $0 --tenant <uuid> --login <identifiant>"
}

while (( $# > 0 )); do
    case "$1" in
        --tenant) TENANT="${2:-}"; shift 2 || usage ;;
        --login) LOGIN="${2:-}"; shift 2 || usage ;;
        *) usage ;;
    esac
done
[[ -n "$TENANT" && -n "$LOGIN" ]] || usage
iam_tool_require_uuid "$TENANT"

status=0
iam_tool_run AccountAdmin reset-mfa --tenant "$TENANT" --login "$LOGIN" || status=$?
exit "$status"
