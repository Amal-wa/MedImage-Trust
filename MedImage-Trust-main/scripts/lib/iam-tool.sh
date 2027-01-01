#!/usr/bin/env bash
# Lancement des outils d'administration d'iam (CreateAccount, AccountAdmin) sur le serveur de prod, par les scripts de
# scripts/prod/ : create-first-admin.sh, add-account.sh, disable-account.sh, reset-mfa.sh.
# Ce fichier est chargé par « source » : il ne s'exécute pas seul. Il suppose common.sh et db.sh déjà chargés.
# shellcheck shell=bash

# shellcheck source=tool.sh
source "$(dirname "${BASH_SOURCE[0]}")/tool.sh"

# Outil $1 (classe Java de tn.medimagetrust.iam.cli) avec les arguments suivants : contrôles et code de sortie de
# module_tool_run. Le mot de passe du magasin de clés d'iam donne accès à la clé AES du TOTP ; le mot de passe d'un
# compte, lui, est saisi au clavier par l'outil.
iam_tool_run() {
    module_tool_run iam "$@"
}

# UUID canonique en minuscules (tenant), vérifié avant tout lancement ; l'outil revérifie.
iam_tool_require_uuid() {
    [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
        || die "tenant refusé : UUID canonique en minuscules attendu (reçu « $1 »)"
}
