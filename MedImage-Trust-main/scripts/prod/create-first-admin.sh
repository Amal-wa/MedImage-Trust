#!/usr/bin/env bash
# Premier tenant et premier administrateur d'iam, sur le serveur de prod, une fois la base migrée par le déploiement.
#
# Usage (sur le serveur, en deploy, dans un terminal interactif) :
#   sudo -iu deploy
#   bash /opt/medimage/current/scripts/prod/create-first-admin.sh --tenant-name <nom> --login <identifiant> --etab <établissement>
#
# Lance l'outil CreateAccount de la version active (/opt/medimage/current : WAR et bibliothèques d'iam) avec
# --create-tenant : le tenant est créé (identifiant aléatoire), puis le compte administrateur dedans.
#   - Mot de passe du compte : saisi par CreateAccount sur le terminal, sans écho, deux fois. Jamais en argument ni en
#     variable d'environnement ; sans terminal interactif, refus.
#   - Mot de passe de la base : fichier du compte d'administration (db.admin.password-file de prod.properties, 600),
#     jamais affiché.
#   - Affichage : identifiant du tenant et du compte ; puis, une seule fois, l'URI otpauth:// à enregistrer dans
#     l'application TOTP et les 10 codes de secours (la première connexion exige un code TOTP juste).
#   - Tenant déjà existant (même nom) : refus propre, rien n'est créé, code de sortie 3.
# Échec fermé : base non migrée, version incomplète ou fichier absent : arrêt avec un message, rien n'est créé.
set -euo pipefail

MIT_SCRIPT="create-first-admin"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
# shellcheck source=../lib/db.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/db.sh"
# shellcheck source=../lib/iam-tool.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/iam-tool.sh"

TENANT_NAME=""
LOGIN=""
ETAB=""

usage() {
    die "usage : $0 --tenant-name <nom> --login <identifiant> --etab <établissement>"
}

while (( $# > 0 )); do
    case "$1" in
        --tenant-name) TENANT_NAME="${2:-}"; shift 2 || usage ;;
        --login) LOGIN="${2:-}"; shift 2 || usage ;;
        --etab) ETAB="${2:-}"; shift 2 || usage ;;
        *) usage ;;
    esac
done
[[ -n "$TENANT_NAME" && -n "$LOGIN" && -n "$ETAB" ]] || usage

# Contrôles (deploy, terminal, version active, base à jour) et lancement : scripts/lib/iam-tool.sh.
status=0
iam_tool_run CreateAccount --create-tenant "$TENANT_NAME" --login "$LOGIN" --etab "$ETAB" --roles administrateur \
    || status=$?
exit "$status"
