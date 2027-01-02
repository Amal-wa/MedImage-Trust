#!/usr/bin/env bash
# Banc de bout en bout PWA ↔ vrai iam : job CI « iam de bout en bout » (.github/workflows/ci.yml), et en local.
#
# Usage : scripts/ci/e2e-iam/run.sh <up|test|down|all>
#   up   : PostgreSQL 18, WildFly 42 configuré par les fonctions réelles de scripts/lib/common.sh (dev), migrations
#          Flyway (db-migrate), comptes de test créés par l'outil réel CreateAccount, api, iam et PWA déployés ;
#   test : scénarios Playwright du projet « iam réel » (frontend/playwright.iam.config.ts : comptes, connexion, images, émission), puis
#          contrôle du tas après la charge d'images, des ancrages et des chaînes d'audit ;
#   down : arrêt et suppression des conteneurs et des volumes (secrets compris) ;
#   all  : up, test, down (down même en cas d'échec).
# Prérequis : Docker (compose), JDK et Maven déjà passés (middleware/*/target : WAR d'api et d'iam, cli-lib d'iam,
# db-migrate.jar), PWA construite (frontend/dist), dépendances du frontend installées, port 443 libre.
# Secrets : mot de passe du superutilisateur de la base tiré ici ; tous les autres tirés dans les conteneurs. Le JSON
# des comptes de test (mots de passe, secrets TOTP, codes de secours) est écrit hors du dépôt, dans E2E_IAM_SECRETS
# (par défaut ${RUNNER_TEMP:-${TMPDIR:-/tmp}}/medimage-e2e-iam.json, mode 600), lu par Playwright, effacé par down.
# TLS : la validation reste active. Le certificat public de dev est copié à côté de ce JSON et donné à Playwright par
# NODE_EXTRA_CA_CERTS (frontend/e2e-iam/tls.ts) ; rien n'est installé sur le poste.
set -euo pipefail

MIT_SCRIPT="e2e-iam"
# shellcheck source=../../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

HERE="${MIT_REPO}/scripts/ci/e2e-iam"
PROJECT="medimage-e2e-iam"
SECRETS="${E2E_IAM_SECRETS:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/medimage-e2e-iam.json}"
CERTIFICATE="${SECRETS%.json}.crt"
export E2E_IAM_SECRETS="$SECRETS" E2E_DB_CONTAINER="${PROJECT}-db-1"
# Compose exige la variable même pour exec et down ; seul « up » la tire réellement.
export E2E_PG_PASSWORD="${E2E_PG_PASSWORD:-inutilise-hors-up}"

# Sous Git Bash (poste Windows) : chemins des conteneurs (/repo, /opt) laissés tels quels (MSYS_NO_PATHCONV), chemin
# du fichier compose converti par cygpath.
compose() {
    local file="${HERE}/compose.yml"
    if command -v cygpath > /dev/null 2>&1; then
        file="$(cygpath -m "$file")"
    fi
    MSYS_NO_PATHCONV=1 docker compose -f "$file" -p "$PROJECT" "$@"
}

in_wildfly() {
    compose exec -T wildfly bash /repo/scripts/ci/e2e-iam/wildfly.sh "$@"
}

in_tools() {
    compose exec -T tools bash /repo/scripts/ci/e2e-iam/tools.sh "$@"
}

tenant_of() {
    compose exec -T tools sh -c "tr -d '\r' < /opt/medimage/e2e/$1.out" \
        | sed -n 's/^Compte créé dans le tenant \([0-9a-f-]\{36\}\)\..*/\1/p'
}

# Pics d'usage du banc : plus grand nombre de requêtes dans une fenêtre, par compte et par famille, hors du compte qui éprouve les
# limites (e2e-generique). Déclencheur du banc seulement, dans son propre schéma.
watch_usage() {
    compose exec -T db psql -X -q -v ON_ERROR_STOP=1 -U postgres -d medimage << 'SQL'
CREATE SCHEMA banc;
CREATE TABLE banc.pic (login TEXT, family TEXT, used INTEGER NOT NULL, refused INTEGER NOT NULL, PRIMARY KEY (login, family));
CREATE FUNCTION banc.releve() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO banc.pic AS p SELECT a.login, NEW.family, NEW.used, NEW.refused FROM public.account a
     WHERE a.id = NEW.subject AND a.login <> 'e2e-generique'
    ON CONFLICT (login, family) DO UPDATE SET used = greatest(p.used, NEW.used), refused = greatest(p.refused, NEW.refused);
  RETURN NULL;
END $$;
CREATE TRIGGER releve AFTER UPDATE ON public.usage_counter FOR EACH ROW EXECUTE FUNCTION banc.releve();
SQL
}

# Un usage ordinaire, joué par une machine et donc plus rapide qu'une personne, ne rencontre aucune limite.
check_usage() {
    local peaks
    peaks="$(compose exec -T db psql -X -At -F ' ' -U postgres -d medimage \
        -c "SELECT login, family, used, refused FROM banc.pic ORDER BY login, family" | tr -d '\r')"
    [[ -n "$peaks" ]] || die "aucun pic d'usage relevé"
    log "pics d'usage par compte et par minute : $(awk '{printf "%s%s %s %s", sep, $1, $2, $3; sep = ", "}' <<<"$peaks")"
    ! awk '$4 > 0 {found = 1} END {exit !found}' <<<"$peaks" || die "un usage ordinaire a rencontré une limite : ${peaks}"
}

up() {
    local war t1 t2 t3
    for war in middleware/api/target/api-1.0.war middleware/iam/target/iam-1.0.war middleware/db/target/db-migrate.jar; do
        [[ -f "${MIT_REPO}/${war}" ]] || die "absent : ${war} (mvn -B -f middleware/pom.xml -DskipTests package)"
    done
    compgen -G "${MIT_REPO}/middleware/iam/target/cli-lib/hibernate-core-*.jar" > /dev/null \
        || die "bibliothèques de l'outil d'iam absentes (mvn -B -f middleware/pom.xml -DskipTests package)"
    [[ -f "${MIT_REPO}/frontend/dist/index.html" ]] || die "PWA absente : frontend/dist (npm --prefix frontend run build)"
    E2E_PG_PASSWORD="$(openssl rand -hex 24)"
    export E2E_PG_PASSWORD
    log "conteneurs (images épinglées)"
    compose up -d --wait db
    compose up -d wildfly tools
    log "WildFly : distribution, module PostgreSQL, TLS de dev, secrets et magasin de clés d'iam"
    in_wildfly prepare
    compose exec -T wildfly cat /opt/medimage/tls/medimage-dev.crt > "$CERTIFICATE"
    log "base : rôles de roles.conf"
    compose exec -T db bash /repo/scripts/ci/e2e-iam/db-setup.sh
    log "migrations Flyway"
    in_tools migrate
    watch_usage
    log "WildFly : démarrage et configuration (configure_wildfly dev)"
    in_wildfly start
    log "comptes de test (CreateAccount)"
    in_tools account e2e-premier --create-tenant "Hopital E2E 1" --login e2e-premier --etab E2E-1 --roles clinicien
    t1="$(tenant_of e2e-premier)"
    [[ -n "$t1" ]] || die "tenant du premier compte introuvable"
    in_tools account e2e-autre --create-tenant "Hopital E2E 2" --login e2e-autre --etab E2E-2 --roles clinicien
    t2="$(tenant_of e2e-autre)"
    [[ -n "$t2" ]] || die "tenant du second compte introuvable"
    # Comptes indépendants, créés ensemble ; un seul échec arrête le banc.
    pids=()
    in_tools account e2e-attente --tenant "$t1" --login e2e-attente --etab E2E-1 --roles clinicien & pids+=("$!")
    # Scénarios de charge seulement : ses opérations ne prennent pas la limite par minute de e2e-premier.
    in_tools account e2e-charge --tenant "$t1" --login e2e-charge --etab E2E-1 --roles clinicien & pids+=("$!")
    in_tools account e2e-generique --tenant "$t1" --login e2e-generique --etab E2E-1 --roles clinicien & pids+=("$!")
    in_tools account e2e-specialiste --tenant "$t2" --login e2e-specialiste --etab E2E-2 --roles specialiste & pids+=("$!")
    in_tools account e2e-chercheur --tenant "$t2" --login e2e-chercheur --etab E2E-2 --roles chercheur & pids+=("$!")
    in_tools account e2e-securite --tenant "$t1" --login e2e-securite --etab E2E-1 --roles responsable_securite & pids+=("$!")
    in_tools account e2e-admin --tenant "$t1" --login e2e-admin --etab E2E-1 --roles administrateur & pids+=("$!")
    for pid in "${pids[@]}"; do wait "$pid" || die "création d'un compte de test en échec"; done
    in_tools account e2e-sans-cle --create-tenant "Hopital E2E 3" --login e2e-sans-cle --etab E2E-3 --roles clinicien
    t3="$(tenant_of e2e-sans-cle)"
    [[ -n "$t3" ]] || die "tenant du troisième compte introuvable"
    log "KEK de la plateforme et des établissements 1 et 2 (ApiAdmin) ; l'établissement 3 reste sans clé"
    in_tools platform
    in_tools unkeyed "$t3" "Hopital E2E 3"
    in_tools keys "$t1" "Hopital E2E 1"
    in_tools keys "$t2" "Hopital E2E 2"
    in_tools exchange "$t1" "$t2" e2e-specialiste
    in_tools research "$t1" "$t2" e2e-chercheur e2e-premier
    in_wildfly check-api
    log "déploiement d'api, d'iam et de la PWA"
    printf '[{"id":"%s","libelle":"Hopital E2E 1"},{"id":"%s","libelle":"Hopital E2E 2"},{"id":"%s","libelle":"Hopital E2E 3"}]\n' \
        "$t1" "$t2" "$t3" \
        | in_wildfly publish
    (umask 077 && in_tools secrets > "$SECRETS")
    log "banc prêt : https://www.medimage.localhost (comptes de test dans ${SECRETS})"
}

run_tests() {
    local certificate="$CERTIFICATE"
    [[ -s "$SECRETS" ]] || die "comptes de test absents (${SECRETS}) : lancer d'abord « $0 up »"
    openssl x509 -in "$CERTIFICATE" -noout 2> /dev/null || die "certificat de dev absent : lancer d'abord « $0 up »"
    if command -v cygpath > /dev/null 2>&1; then
        certificate="$(cygpath -m "$certificate")"
    fi
    (cd "${MIT_REPO}/frontend" && NODE_EXTRA_CA_CERTS="$certificate" npx playwright test -c playwright.iam.config.ts)
    check_usage
    in_wildfly check-load
    in_tools journal
}

down() {
    if [[ -n "${CI:-}" ]]; then
        compose exec -T wildfly sh -c 'tail -n 200 /opt/medimage/logs/console.log' 2>/dev/null \
            | grep -E 'Refus |ERROR|WFLY' | grep -v -i -E 'password|secret' || true
    fi
    compose down -v --remove-orphans || true
    rm -f "$SECRETS" "$CERTIFICATE"
}

case "${1:-}" in
    up) up ;;
    test) run_tests ;;
    down) down ;;
    all)
        trap down EXIT
        up
        run_tests
        ;;
    *) die "usage : $0 <up|test|down|all>" ;;
esac
