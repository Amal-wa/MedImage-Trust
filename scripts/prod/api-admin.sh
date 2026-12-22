#!/usr/bin/env bash
# Administration d'api sur le serveur de prod : établissements émetteurs, KEK (création, export, restauration),
# émission dégradée, relations d'échange, annuaire, protocoles, habilitations.
#
# Usage (sur le serveur, en deploy, dans un terminal interactif) :
#   sudo -iu deploy
#   bash /opt/medimage/current/scripts/prod/api-admin.sh <commande> <options>
#   bash /opt/medimage/current/scripts/prod/api-admin.sh --help
#
# Outil ApiAdmin de la version active : chaque changement est inscrit d'abord dans la chaîne d'audit ; audit impossible :
# rien n'est changé. La phrase de passe d'un export est saisie au clavier, jamais en argument.
# Code de sortie : 0 fait, 2 usage, 3 refus.
set -euo pipefail

MIT_SCRIPT="api-admin"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/db.sh"
# shellcheck source=../lib/api-tool.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/api-tool.sh"

(( $# > 0 )) || die "usage : $0 <commande> <options> (--help pour l'aide)"

status=0
api_tool_run ApiAdmin "$@" || status=$?
exit "$status"
