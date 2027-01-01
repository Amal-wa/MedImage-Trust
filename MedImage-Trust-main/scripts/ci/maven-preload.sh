#!/usr/bin/env bash
# Préchargement du dépôt Maven local, pour le cache partagé par les jobs Maven de la CI et du CD
# (.github/actions/maven-cache). Après ce script, chaque commande Maven des workflows tourne hors ligne (-o) : aucun
# téléchargement depuis Maven Central pendant les jobs, donc aucun échec « 429 Too Many Requests ».
#
# Étapes :
#  1. dependency:go-offline : dépendances de tous les modules (toutes portées) et plugins du build, déclarés ou liés
#     au cycle de vie (clean, resources, compiler, surefire, jar, war, install, deploy, site), avec leurs dépendances.
#  2. clean verify, sans exécuter de test (groupe JUnit qui n'existe pas) : ce que les plugins ne résolvent qu'à
#     l'exécution, en particulier le fournisseur JUnit Platform de surefire. Les profils des modules ne s'activent
#     qu'avec -Dgroups : ils sont donc chargés ici, comme dans les jobs de tests ciblés.
#  3. Plugins appelés par leur préfixe, hors du cycle de vie : cyclonedx (job sbom) et exec (bancs).
#
# Les réessais sur 429 et 503 (middleware/.mvn/maven.config) s'appliquent à chaque téléchargement de ce script.
# MAVEN_ARGS (variable lue par mvn) permet d'ajouter des options, par exemple un dépôt local d'essai.
set -euo pipefail

pom="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../middleware" && pwd)/pom.xml"
[[ -f "$pom" ]] || { echo "ERREUR : POM parent introuvable : $pom" >&2; exit 1; }

echo "== 1/3 dépendances et plugins du build (dependency:go-offline)"
mvn -B -f "$pom" dependency:go-offline

echo "== 2/3 cycle de vie complet sans test (résolutions faites à l'exécution)"
mvn -B -f "$pom" clean verify -Dgroups=prechargement-aucun-test

echo "== 3/3 plugins appelés par préfixe (cyclonedx, exec)"
mvn -B -f "$pom" cyclonedx:makeAggregateBom
mvn -B -N -f "$pom" exec:help

echo "préchargement terminé"
