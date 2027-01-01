#!/usr/bin/env bash
# Création d'un compte iam en ligne de commande (le premier administrateur, puis les autres comptes).
#
# Usage :
#   scripts/iam/create-account.sh --jdbc-url jdbc:postgresql://localhost:5432/medimage --db-user medimage_admin \
#                                 --create-tenant hopital-h1 --login admin-h1 --etab H1 --roles administrateur
#   scripts/iam/create-account.sh ... --tenant <uuid du tenant> --login clinicien-h1 --etab H1 --roles clinicien
#
# Tenant (un tenant = un établissement) : --create-tenant <nom> crée un tenant actif et le compte dedans (le premier
# administrateur) ; --tenant <uuid> crée le compte dans un tenant existant et actif. Le même identifiant de connexion
# peut exister dans deux tenants.
#
# Le mot de passe du compte est SAISI AU CLAVIER par l'outil, deux fois, sans écho (jamais en argument ni en variable
# d'environnement) ; sans terminal interactif, l'outil refuse de démarrer. Celui de la base aussi, sauf avec
# --db-password-file <fichier> (lisible par son seul propriétaire : en prod, celui de scripts/prod/create-first-admin.sh).
# Le compte est créé avec un secret TOTP : l'URI otpauth:// et les 10 codes de secours sont affichés une seule fois,
# et la première connexion exige un code TOTP juste. Code de sortie : 0 créé, 2 usage, 3 refus (rien n'est écrit).
# Le compte de base doit être membre de iam_admin (middleware/iam/db/migration/V3__iam.sql).
#
# L'outil passe par le dépôt Jakarta Data du WAR (Hibernate, transactions locales) : Hibernate et les API Jakarta,
# fournis par WildFly au WAR, sont pris dans IAM_CLI_LIB (copiés par mvn package, mêmes versions que WildFly).
#
# Variables : IAM_WAR (défaut middleware/iam/target/iam-1.0.war), IAM_CLI_LIB (défaut middleware/iam/target/cli-lib),
# PG_JDBC_JAR (pilote PostgreSQL, par exemple celui du module WildFly org.postgresql), IAM_KEYSTORE (magasin PKCS#12
# d'iam) et MEDIMAGE_IAM_KEYSTORE_PASSWORD (clé AES du TOTP), JAVA_HOME.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WAR="${IAM_WAR:-$ROOT/middleware/iam/target/iam-1.0.war}"
CLI_LIB="${IAM_CLI_LIB:-$ROOT/middleware/iam/target/cli-lib}"
: "${PG_JDBC_JAR:?PG_JDBC_JAR requis (pilote JDBC PostgreSQL)}"
: "${IAM_KEYSTORE:?IAM_KEYSTORE requis (magasin PKCS#12 du module iam)}"
: "${MEDIMAGE_IAM_KEYSTORE_PASSWORD:?MEDIMAGE_IAM_KEYSTORE_PASSWORD requis}"
JAVA="java"
JAR="jar"
if [[ -n "${JAVA_HOME:-}" ]]; then
    JAVA="$JAVA_HOME/bin/java"
    JAR="$JAVA_HOME/bin/jar"
fi
if [[ ! -f "$WAR" ]]; then
    echo "ERREUR : WAR absent ($WAR) ; construire avec : mvn -B -f middleware/pom.xml -DskipTests package" >&2
    exit 1
fi
if ! compgen -G "$CLI_LIB/hibernate-core-*.jar" > /dev/null; then
    echo "ERREUR : Hibernate absent de $CLI_LIB ; construire avec : mvn -B -f middleware/pom.xml -DskipTests package" >&2
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(cd "$work" && "$JAR" xf "$WAR" WEB-INF/classes WEB-INF/lib)

"$JAVA" -Dmedimage.iam.keystore.path="$IAM_KEYSTORE" \
    -cp "$work/WEB-INF/classes:$work/WEB-INF/lib/*:$CLI_LIB/*:$PG_JDBC_JAR" \
    tn.medimagetrust.iam.cli.CreateAccount "$@"
