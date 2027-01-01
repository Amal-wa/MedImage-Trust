#!/usr/bin/env bash
# Migrations immuables : une migration publiée sur main ne change plus jamais (Flyway refuserait sa somme au
# déploiement, et la base de prod l'a déjà appliquée). Lancé par la CI (job « migrations immuables ») sur chaque pull
# request et chaque push sur main.
#
# Usage : scripts/ci/check-migrations-immutable.sh <révision de référence>
#   pull request : la branche cible (origin/main) ; push sur main : le commit d'avant le push.
#
# Contrôles, échec au premier écart (code 1) :
#   1. chaque fichier V*.sql des dossiers de migrations à la référence existe encore, au même chemin, avec exactement
#      le même contenu (même objet git) ;
#   2. chaque fichier des dossiers de migrations s'appelle V<n>__<description>.sql (minuscules, chiffres, « _ ») ;
#   3. numéros de version uniques sur les deux dossiers (une seule base) ;
#   4. une migration nouvelle a un numéro plus grand que toutes celles de la référence (outOfOrder=false).
set -euo pipefail

DIRS=(middleware/api/db/migration middleware/iam/db/migration)
NAME='^V([1-9][0-9]*)__[a-z0-9_]+\.sql$'

[[ $# -eq 1 ]] || { echo "usage : $0 <révision de référence>" >&2; exit 2; }
BASE="$1"
cd "$(dirname "$0")/../.."
git rev-parse --verify --quiet "${BASE}^{commit}" > /dev/null \
    || { echo "ERREUR : révision de référence introuvable : $BASE (historique récupéré ?)" >&2; exit 1; }

failed=0
error() {
    echo "ERREUR : $*" >&2
    failed=1
}

# 1. Migrations de la référence : présentes et identiques.
base_max=0
while IFS= read -r path; do
    file="${path##*/}"
    [[ "$file" =~ $NAME ]] || continue
    (( BASH_REMATCH[1] > base_max )) && base_max="${BASH_REMATCH[1]}"
    if ! head_blob="$(git rev-parse --verify --quiet "HEAD:${path}")"; then
        error "migration publiée supprimée ou déplacée : ${path} (une migration publiée ne change jamais ; corriger par une nouvelle migration)"
        continue
    fi
    [[ "$head_blob" == "$(git rev-parse "${BASE}:${path}")" ]] \
        || error "migration publiée modifiée : ${path} (une migration publiée ne change jamais ; corriger par une nouvelle migration)"
done < <(git ls-tree -r --name-only "$BASE" -- "${DIRS[@]}")

# 2 à 4. Migrations de la révision contrôlée : noms, unicité, ordre.
declare -A seen=()
count=0
while IFS= read -r path; do
    file="${path##*/}"
    if [[ ! "$file" =~ $NAME ]]; then
        error "nom de migration invalide : ${path} (attendu : V<n>__<description>.sql)"
        continue
    fi
    version="${BASH_REMATCH[1]}"
    count=$(( count + 1 ))
    if [[ -n "${seen[$version]:-}" ]]; then
        error "version ${version} en double : ${seen[$version]} et ${path}"
    fi
    seen[$version]="$path"
    if ! git cat-file -e "${BASE}:${path}" 2>/dev/null && (( version <= base_max )); then
        error "nouvelle migration ${path} : version ${version} ≤ ${base_max}, dernière version publiée (outOfOrder=false)"
    fi
done < <(git ls-tree -r --name-only HEAD -- "${DIRS[@]}")

(( failed == 0 )) || exit 1
echo "Migrations immuables : ${count} migrations, aucune migration publiée modifiée ni supprimée (référence ${BASE}, dernière version publiée V${base_max})."
