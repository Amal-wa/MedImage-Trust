#!/usr/bin/env bash
# CI (job « corpus ») et poste : scripts/corpus/fetch-corpus.sh, sans réseau et sans image. Le vrai script est copié à côté
# d'un manifeste d'essai ; les « images » sont des octets aléatoires ; TCIA est simulé (commande curl en tête du PATH).
#   1. TCIA s'arrête en cours de route : échec, mais les fichiers déjà vérifiés restent et sont comptés pour le cache ;
#   2. passage suivant : seuls les fichiers manquants sont demandés ;
#   3. corpus complet, TCIA injoignable : réussite, aucune requête (cas du 24/12/2026) ;
#   4. fichier du cache altéré, TCIA injoignable : échec, fichier supprimé, les autres restent ;
#   5. fichier du cache altéré, TCIA disponible : téléchargé de nouveau ;
#   6. TCIA renvoie un autre contenu : échec, fichier jamais gardé ;
#   7. série absente de la collection déclarée : échec, rien n'est gardé.
#
# Usage : scripts/ci/fetch-corpus-test.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/medimage-corpus-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
readonly FILES=(ct-a ct-b mr-a mr-b)
export FAKE_TCIA="${WORK}/tcia"
export MEDIMAGE_CORPUS_DIR="${WORK}/corpus"
export GITHUB_OUTPUT="${WORK}/github-output"
export PATH="${WORK}/bin:${PATH}"

die() {
    echo "ERREUR : $*" >&2
    [[ ! -f "${WORK}/log" ]] || cat "${WORK}/log" >&2
    exit 1
}

prepare() {
    local i sha
    mkdir -p "${WORK}/bin" "${WORK}/repo/docs" "${WORK}/repo/scripts/corpus" "$FAKE_TCIA"
    cp "${REPO_ROOT}/scripts/corpus/fetch-corpus.sh" "${WORK}/repo/scripts/corpus/"
    for i in "${!FILES[@]}"; do
        head -c 2000 /dev/urandom > "${FAKE_TCIA}/1.2.${i}"
        sha="$(sha256sum "${FAKE_TCIA}/1.2.${i}" | cut -d' ' -f1)"
        echo "| ${FILES[i]}.dcm | Essai | X | 1.1 | 1.2.${i} | X | ${sha} | X |"
    done > "${WORK}/repo/docs/CORPUS.md"
    echo '[{"SeriesInstanceUID":"1.1"}]' > "${FAKE_TCIA}/series"
    # Requête notée ; images servies tant que « budget » n'est pas épuisé, puis code 28 (délai dépassé) comme curl.
    cat > "${WORK}/bin/curl" <<'EOF'
#!/usr/bin/env bash
url="${*: -1}"
while [[ "$1" != "--output" ]]; do shift; done
echo "$url" >> "$FAKE_TCIA/requests"
budget="$(cat "$FAKE_TCIA/budget")"
[[ "$budget" -gt 0 ]] || exit 28
case "$url" in
    *getSeries\?*) exec cp "$FAKE_TCIA/series" "$2" ;;
    *) echo $((budget - 1)) > "$FAKE_TCIA/budget"; exec cp "$FAKE_TCIA/${url##*SOPInstanceUID=}" "$2" ;;
esac
EOF
    chmod +x "${WORK}/bin/curl"
}

# Passage $1, TCIA servant $2 images ; attendus : code $3, fichiers gardés $4, ajoutés $5, requêtes $6.
passage() {
    local name="$1" budget="$2" code=0 kept added requests
    echo "$budget" > "${FAKE_TCIA}/budget"
    : > "${FAKE_TCIA}/requests"
    : > "$GITHUB_OUTPUT"
    bash "${WORK}/repo/scripts/corpus/fetch-corpus.sh" > "${WORK}/log" 2>&1 || code=$?
    kept="$(find "$MEDIMAGE_CORPUS_DIR" -type f | wc -l)"
    added="$(sed -n 's/^added=//p' "$GITHUB_OUTPUT" | tail -n 1)"
    requests="$(wc -l < "${FAKE_TCIA}/requests")"
    [[ "$code ${kept// /} ${added:-0} ${requests// /}" == "$3 $4 $5 $6" ]] \
        || die "${name} : attendu « $3 $4 $5 $6 », trouvé « ${code} ${kept} ${added:-0} ${requests} » (code, gardés, ajoutés, requêtes)"
    [[ -z "$(find "$WORK" -maxdepth 1 -name '.corpus.*')" ]] || die "${name} : dossier temporaire restant"
    # Tout ce qui reste, donc tout ce qui irait dans le cache, est conforme au manifeste.
    local file
    for file in "$MEDIMAGE_CORPUS_DIR"/*; do
        [[ ! -f "$file" ]] || grep -q "^| $(basename "$file") .*| $(sha256sum "$file" | cut -d' ' -f1) |" "${WORK}/repo/docs/CORPUS.md" \
            || die "${name} : fichier non conforme gardé"
    done
    echo "OK : ${name}"
}

main() {
    prepare
    passage "TCIA s'arrête après deux images : les deux sont gardées" 2 1 2 2 4
    passage "passage suivant : deux images demandées, pas quatre" 9 0 4 2 3
    passage "corpus complet, TCIA injoignable : réussite sans aucune requête" 0 0 4 0 0
    echo altéré >> "${MEDIMAGE_CORPUS_DIR}/ct-b.dcm"
    passage "fichier du cache altéré, TCIA injoignable : supprimé, échec" 0 1 3 0 1
    echo altéré >> "${MEDIMAGE_CORPUS_DIR}/mr-a.dcm"
    passage "fichier du cache altéré, TCIA disponible : téléchargé de nouveau" 9 0 4 2 3
    rm "${MEDIMAGE_CORPUS_DIR}/mr-b.dcm"
    cp "${FAKE_TCIA}/1.2.0" "${FAKE_TCIA}/1.2.3"
    passage "contenu inattendu de TCIA : jamais gardé" 9 1 3 0 2
    echo '[{"SeriesInstanceUID":"1.9"}]' > "${FAKE_TCIA}/series"
    passage "série absente de la collection : échec" 9 1 3 0 1
    echo "TÉLÉCHARGEMENT DU CORPUS : TOUS LES CAS SONT PASSÉS"
}

main
