#!/usr/bin/env bash
# Hibernate ORM aligné sur WildFly : la version du POM (propriété hibernate.version de middleware/pom.xml, celle de
# hibernate-core « provided » et de hibernate-processor) doit être celle que WildFly charge à l'exécution, c'est-à-dire
# celle du module org.hibernate de la distribution épinglée dans scripts/wildfly/versions.properties (installée par
# scripts/install-wildfly.sh). Dependabot ignore org.hibernate.orm (.github/dependabot.yml) : ce contrôle fait échouer
# tout changement de l'une sans l'autre.
#
# Usage : scripts/ci/check-hibernate-wildfly.sh [<dossier WildFly installé>]
#   - avec un dossier (par exemple $MIT_BASE/wildfly après install-wildfly.sh, job deploy-dev de cd.yml) : lit le
#     module de cette installation, qui doit être celle de la version épinglée (dossier wildfly-<version>) ;
#   - sans argument (job CI) : prend l'archive épinglée dans $MIT_BASE/downloads (celle de install-wildfly.sh), la
#     télécharge si elle est absente, vérifie sa somme SHA-256 dans tous les cas, et n'en extrait que le module
#     org.hibernate, dans un dossier temporaire.
#
# Source de la version côté WildFly : modules/system/layers/base/org/hibernate/main/module.xml, le fichier que lit
# WildFly pour charger le module ; sa ressource hibernate-core-<version>.jar doit exister à côté. Aucune version n'est
# recopiée ici : celle du POM et celle de la distribution sont lues chacune à sa source.
set -euo pipefail

MIT_SCRIPT="check-hibernate-wildfly"
# shellcheck source=../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"

[[ $# -le 1 ]] || die "usage : $0 [<dossier WildFly installé>]"

VERSIONS="${MIT_CLI_DIR}/versions.properties"
WILDFLY_VERSION="$(read_prop "$VERSIONS" WILDFLY_VERSION)"
MODULE_DIR="modules/system/layers/base/org/hibernate/main"
ELYTRON_DIR="modules/system/layers/base/org/wildfly/security/elytron-base/main"

# Version d'Hibernate du POM parent : la propriété, une seule fois, et toute version explicite de hibernate-core ou
# de hibernate-processor dans les POM du middleware égale à ${hibernate.version} (aucune version écrite en dur).
pom_hibernate_version() {
    local pom="${MIT_REPO}/middleware/pom.xml" values bad
    values="$(sed -n 's:.*<hibernate\.version>\([^<]*\)</hibernate\.version>.*:\1:p' "$pom" | tr -d '\r')"
    [[ -n "$values" && "$(wc -l <<<"$values")" -eq 1 ]] \
        || die "propriété hibernate.version absente ou déclarée plusieurs fois dans $pom"
    # $0 et $(…) sont du code awk, pas du shell (ShellCheck ne voit pas awk derrière xargs).
    # shellcheck disable=SC2016
    bad="$(find "${MIT_REPO}/middleware" -name pom.xml -not -path '*/target/*' -print0 | xargs -0 awk -v expected="\${hibernate.version}" '
        /<artifactId>hibernate-(core|processor)<\/artifactId>/ { pending = FILENAME ":" FNR; next }
        pending != "" && /<version>/ {
            v = $0; sub(/.*<version>/, "", v); sub(/<\/version>.*/, "", v)
            if (v != expected) print pending " : " v
            pending = ""; next
        }
        pending != "" && /<\/(dependency|path|plugin)>/ { pending = "" }
    ')"
    [[ -z "$bad" ]] || die "version d'Hibernate écrite en dur (attendu \${hibernate.version}) : ${bad}"
    printf '%s\n' "$values"
}

# Version de hibernate-core chargée par l'installation WildFly $1 (dossier wildfly-<version épinglée>).
wildfly_hibernate_version() {
    local home="$1" real module jars version
    real="$(cd -P "$home" 2>/dev/null && pwd)" || die "dossier WildFly introuvable : $home"
    [[ "$(basename "$real")" == "wildfly-${WILDFLY_VERSION}" ]] \
        || die "$real n'est pas WildFly ${WILDFLY_VERSION}, la version épinglée dans $VERSIONS"
    module="${real}/${MODULE_DIR}/module.xml"
    [[ -f "$module" ]] || die "module Hibernate absent : $module"
    jars="$(sed -n 's:.*<resource-root[^>]*path="hibernate-core-\([^"]*\)\.jar".*:\1:p' "$module" | tr -d '\r')"
    [[ -n "$jars" && "$(wc -l <<<"$jars")" -eq 1 ]] \
        || die "une seule ressource hibernate-core-<version>.jar attendue dans $module, trouvé : ${jars:-aucune}"
    version="$jars"
    [[ -f "${real}/${MODULE_DIR}/hibernate-core-${version}.jar" ]] \
        || die "jar hibernate-core-${version}.jar nommé par $module mais absent"
    printf '%s\n' "$version"
}

main() {
    local pom_version wf_version home archive url sha256
    pom_version="$(pom_hibernate_version)"
    if [[ $# -eq 1 ]]; then
        home="$1"
        log "WildFly installé : $home"
    else
        url="$(read_prop "$VERSIONS" WILDFLY_URL)"
        sha256="$(read_prop "$VERSIONS" WILDFLY_SHA256)"
        mkdir -p "${MIT_BASE}/downloads"
        archive="${MIT_BASE}/downloads/wildfly-${WILDFLY_VERSION}.tar.gz"
        if [[ -f "$archive" ]] && printf '%s  %s\n' "$sha256" "$archive" | sha256sum -c --status; then
            log "archive épinglée déjà présente, somme SHA-256 vérifiée : $archive"
        else
            download_verified "$url" "$archive" "$sha256"
        fi
        TMP_DIR="$(mktemp -d)"
        trap 'rm -rf "$TMP_DIR"' EXIT
        tar -xzf "$archive" -C "$TMP_DIR" "wildfly-${WILDFLY_VERSION}/${MODULE_DIR}/" "wildfly-${WILDFLY_VERSION}/${ELYTRON_DIR}/" \
            || die "modules ${MODULE_DIR} et ${ELYTRON_DIR} absents de l'archive $(basename "$archive")"
        home="${TMP_DIR}/wildfly-${WILDFLY_VERSION}"
    fi
    wf_version="$(wildfly_hibernate_version "$home")"
    if [[ "$pom_version" != "$wf_version" ]]; then
        die "Hibernate du POM (${pom_version}) différent de celui de WildFly ${WILDFLY_VERSION} (${wf_version}) : aligner hibernate.version de middleware/pom.xml sur WildFly, ou changer de WildFly dans scripts/wildfly/versions.properties"
    fi
    log "Hibernate ${pom_version} : POM aligné sur WildFly ${WILDFLY_VERSION}"
    # Elytron (magasin d'identifiants des KEK) : même règle, propriété elytron.version.
    pom_version="$(sed -n 's:.*<elytron\.version>\(.*\)</elytron\.version>.*:\1:p' "${MIT_REPO}/middleware/pom.xml" | tr -d '\r')"
    [[ -n "$pom_version" && -f "${home}/${ELYTRON_DIR}/wildfly-elytron-credential-store-${pom_version}.jar" ]] \
        || die "Elytron du POM (${pom_version:-absent}) différent de celui de WildFly ${WILDFLY_VERSION} : aligner elytron.version de middleware/pom.xml"
    log "Elytron ${pom_version} : POM aligné sur WildFly ${WILDFLY_VERSION}"
}

main "$@"
