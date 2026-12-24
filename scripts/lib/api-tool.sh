#!/usr/bin/env bash
# Lancement de l'outil d'administration d'api (ApiAdmin) sur le serveur de prod, par scripts/prod/api-admin.sh.
# Ce fichier est chargé par « source » : il ne s'exécute pas seul. Il suppose common.sh et db.sh déjà chargés.
# shellcheck shell=bash

# shellcheck source=tool.sh
source "$(dirname "${BASH_SOURCE[0]}")/tool.sh"

# Outil $1 (classe Java de tn.medimagetrust.api.cli) avec les arguments suivants : contrôles et code de sortie de
# module_tool_run.
api_tool_run() {
    module_tool_run api "$@"
}
