#!/usr/bin/env bash
# Fonctions communes à install-wildfly.sh, deploy.sh, update-wildfly.sh et aux scripts de scripts/prod.
# Ce fichier est chargé par « source » : il ne s'exécute pas seul.
# shellcheck shell=bash

# Racine du dépôt et dossier des scripts jboss-cli.
MIT_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MIT_CLI_DIR="${MIT_REPO}/scripts/wildfly"

# Racine d'installation sur la machine (dev : runner ou poste ; prod : serveur). Les chemins des .properties
# (sites, magasin TLS) supposent /opt/medimage.
MIT_BASE="${MIT_BASE:-/opt/medimage}"
MIT_LOG_DIR="${MIT_BASE}/logs"
MIT_TLS_DIR="${MIT_BASE}/tls"
MIT_SITES_DIR="${MIT_BASE}/sites"
# Secrets et magasin de clés d'iam (prompt 13) : dossier 700, fichiers 600, hors dépôt.
MIT_IAM_DIR="${MIT_BASE}/iam"
# Magasin des KEK d'api (dossier 700, fichiers 600) et fichiers DICOM chiffrés (700), hors de releases/ et des sites.
MIT_API_DIR="${MIT_BASE}/api"
MIT_DATA_DIR="${MIT_BASE}/data"
# Tas de WildFly, explicite : VM de 8 Go partagée avec PostgreSQL (shared_buffers 1 Go, cache du système).
MIT_HEAP_MIN="${MIT_HEAP_MIN:-1g}"
MIT_HEAP_MAX="${MIT_HEAP_MAX:-2560m}"

# Contrôleur de gestion : toujours l'interface « management » locale (127.0.0.1:9990), jamais l'interface publique.
MIT_CONTROLLER="${MIT_CONTROLLER:-127.0.0.1:9990}"

# Journalisation horodatée sur la sortie d'erreur (la sortie standard reste libre pour les résultats).
log() {
    printf '%s [%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "${MIT_SCRIPT:-medimage}" "$*" >&2
}

# Arrêt immédiat avec un message d'erreur.
die() {
    log "ERREUR : $*"
    exit 1
}

# Nom de domaine valide : étiquettes en minuscules, chiffres et tirets, au moins deux étiquettes.
is_domain_name() {
    [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]
}

# Vérifie l'environnement demandé (dev ou prod) ; en prod, MIT_DOMAIN est le domaine public (zone gérée par
# Cloudflare, par exemple medimage-trust.dev ; voir docs/mise-en-production.md).
check_env() {
    local env="$1"
    case "$env" in
        dev) ;;
        prod)
            [[ -n "${MIT_DOMAIN:-}" ]] || die "MIT_DOMAIN est obligatoire en prod (domaine public, par exemple medimage-trust.dev)"
            is_domain_name "$MIT_DOMAIN" || die "MIT_DOMAIN n'est pas un nom de domaine valide : « $MIT_DOMAIN »"
            ;;
        *) die "environnement inconnu : « $env » (attendu : dev ou prod)" ;;
    esac
}

# Domaine public de l'environnement.
domain_for() {
    if [[ "$1" == "dev" ]]; then
        printf 'medimage.localhost\n'
    else
        printf '%s\n' "$MIT_DOMAIN"
    fi
}

# Lit la valeur d'une clé dans un fichier clé=valeur (sans évaluer son contenu).
read_prop() {
    local file="$1" key="$2" line
    line="$(grep -m1 -E "^${key//./\\.}=" "$file" || true)"
    [[ -n "$line" ]] || die "clé « $key » absente de $file"
    printf '%s\n' "${line#*=}"
}

# En-têtes de sécurité de la PWA (hôte www), générés par frontend/scripts-dev/generate-headers-cli.ts.
MIT_WWW_HEADERS_DIR="${MIT_REPO}/frontend/security"

# Écrit dans $2 le fichier jboss-cli des en-têtes de la PWA pour l'environnement $1 : www-headers.dev.cli tel quel (domaine
# lu dans dev.properties à la génération), www-headers.prod.cli avec @MIT_DOMAIN@ remplacé par MIT_DOMAIN, comme
# prod.properties (un seul endroit pour le domaine). Échec si le fichier manque ou si un @MIT_DOMAIN@ reste.
www_headers_cli() {
    local env="$1" out="$2" src="${MIT_WWW_HEADERS_DIR}/www-headers.${1}.cli"
    [[ -f "$src" ]] || die "en-têtes de la PWA introuvables : $src"
    if [[ "$env" == "prod" ]]; then
        sed "s/@MIT_DOMAIN@/${MIT_DOMAIN}/g" "$src" > "$out"
    else
        cp "$src" "$out"
    fi
    if grep -q '@MIT_DOMAIN@' "$out"; then
        die "@MIT_DOMAIN@ non remplacé dans les en-têtes de la PWA ($src)"
    fi
}

# Réapplique sur l'instance $1 la configuration idempotente de l'environnement $2 : en-têtes de la PWA (www), CORS de
# la PWA (cors.cli) et origines permises par iam (iam-properties.cli : medimage.iam.allowed-origins remplacée). Appelée
# par deploy.sh avant le rechargement : un serveur installé avant ces réglages les reçoit aussi. Aucun secret : les
# propriétés effectives suffisent (fichier temporaire effacé).
apply_web_config() {
    local home="$1" env="$2" tmpdir
    tmpdir="$(mktemp -d)"
    effective_properties "$env" "${tmpdir}/${env}.properties"
    ( www_headers_cli "$env" "${tmpdir}/www-headers.cli" ) || { rm -rf "$tmpdir"; die "en-têtes de la PWA non préparés"; }
    log "jboss-cli : www-headers.${env}.cli, cors.cli et iam-properties.cli (réglages idempotents)"
    jboss_cli "$home" --file="${tmpdir}/www-headers.cli" >/dev/null \
        || { rm -rf "$tmpdir"; die "échec de www-headers.${env}.cli"; }
    jboss_cli "$home" --file="${MIT_CLI_DIR}/cors.cli" --properties="${tmpdir}/${env}.properties" >/dev/null \
        || { rm -rf "$tmpdir"; die "échec de cors.cli"; }
    jboss_cli "$home" --file="${MIT_CLI_DIR}/iam-properties.cli" --properties="${tmpdir}/${env}.properties" >/dev/null \
        || { rm -rf "$tmpdir"; die "échec de iam-properties.cli"; }
    rm -rf "$tmpdir"
}

# Liste des établissements (F-L8) : mêmes règles que la PWA (frontend/src/config/etablissements.ts) : tableau de 1 à
# 500 entrées, id UUID canonique en minuscules et unique, libellé de 1 à 120 caractères sans caractère de contrôle,
# aucun autre champ. Code de sortie 0 si valide ; sinon le motif sur la sortie standard. Utilisée par deploy.sh et par
# le job deploy-prod (variable MIT_ETABLISSEMENTS).
validate_etablissements() {
    python3 - "$1" <<'PY'
import json, re, sys
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
except (OSError, ValueError) as e:
    print(f"illisible ou JSON invalide ({type(e).__name__})")
    sys.exit(1)
if not isinstance(data, list) or not 1 <= len(data) <= 500:
    print("un tableau de 1 à 500 établissements est attendu")
    sys.exit(1)
seen = set()
for i, e in enumerate(data):
    if not isinstance(e, dict) or set(e) != {"id", "libelle"}:
        print(f"entrée {i} : exactement les champs id et libelle sont attendus")
        sys.exit(1)
    if not isinstance(e["id"], str) or not UUID.fullmatch(e["id"]) or e["id"] in seen:
        print(f"entrée {i} : id absent, mal formé ou en double")
        sys.exit(1)
    lib = e["libelle"].strip() if isinstance(e["libelle"], str) else ""
    if not 1 <= len(lib) <= 120 or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in lib):
        print(f"entrée {i} : libellé vide, trop long ou avec un caractère de contrôle")
        sys.exit(1)
    seen.add(e["id"])
PY
}

# Écrit dans $2 les propriétés effectives de l'environnement $1 (@MIT_DOMAIN@ remplacé en prod).
effective_properties() {
    local env="$1" out="$2" src="${MIT_CLI_DIR}/${1}.properties"
    [[ -f "$src" ]] || die "fichier de propriétés introuvable : $src"
    if [[ "$env" == "prod" ]]; then
        sed "s/@MIT_DOMAIN@/${MIT_DOMAIN}/g" "$src" > "$out"
    else
        cp "$src" "$out"
    fi
}

# Appelle jboss-cli sur l'instance $1, connecté au contrôleur de gestion local.
jboss_cli() {
    local home="$1"
    shift
    "${home}/bin/jboss-cli.sh" --connect --controller="${MIT_CONTROLLER}" "$@"
}

# --- Démarrage, rechargement et arrêt : seul l'état réel du serveur fait foi ------------------------------------------
#
# WildFly ferme sa console en rechargeant ou en s'arrêtant : jboss-cli perd parfois la réponse et sort en erreur alors que
# l'opération a lieu (constats 241 et 242). Aucun script ne lit donc la réponse d'un rechargement ou d'un arrêt, et aucun
# n'envoie « :reload » ou « :shutdown » lui-même : tous passent par les fonctions ci-dessous.

# Délai maximal, en secondes, d'un démarrage, d'un rechargement ou d'un arrêt.
MIT_WILDFLY_TIMEOUT="${MIT_WILDFLY_TIMEOUT:-300}"
[[ "$MIT_WILDFLY_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || die "MIT_WILDFLY_TIMEOUT invalide : « $MIT_WILDFLY_TIMEOUT » (secondes)"

# État du serveur (server-state) : running, reload-required, restart-required, starting, stopping. Vide : pas de réponse
# (démarrage, rechargement en cours, serveur arrêté ou figé). $@ : commande jboss-cli connectée de l'appelant (jboss_cli
# <home>, ou cli de bootstrap-postgres.sh). Sortie lue en texte, délais courts : un serveur figé ne bloque pas l'attente.
wildfly_state() {
    local out
    out="$("$@" --timeout=5000 --command-timeout=20 --command=":read-attribute(name=server-state)" 2>/dev/null)" || true
    sed -n 's/.*"result" => "\([^"]*\)".*/\1/p' <<<"$out" | head -n 1
}

# Amène WildFly à l'état « running » en $1 secondes au plus ($2... : commande jboss-cli). Attend un démarrage ou un
# rechargement en cours ; recharge si le serveur l'attend (reload-required), et refait la demande s'il l'attend encore 30 s
# plus tard. reload-required ne disparaît qu'après un vrai rechargement : une réponse perdue ne change rien. Dépassement, ou
# redémarrage complet exigé : arrêt en erreur, avec le dernier état vu.
wildfly_settle() {
    local timeout="$1" state asked="" start="$SECONDS"
    shift
    [[ "$timeout" =~ ^[0-9]+$ ]] || die "wildfly_settle : délai invalide « $timeout »"
    while :; do
        state="$(wildfly_state "$@")"
        case "$state" in
            running)
                log "WildFly prêt (server-state running) après $((SECONDS - start)) s"
                return 0
                ;;
            reload-required)
                if [[ -z "$asked" ]] || (( SECONDS - asked >= 30 )); then
                    log "rechargement de WildFly"
                    asked="$SECONDS"
                    "$@" --command-timeout=30 --command=":reload" >/dev/null 2>&1 \
                        || log "réponse au rechargement perdue : l'état de WildFly est relu"
                fi
                ;;
            restart-required)
                die "WildFly demande un redémarrage complet (server-state restart-required) : redémarrer ${MIT_SERVICE}"
                ;;
        esac
        (( SECONDS - start < timeout )) \
            || die "WildFly n'est pas prêt après ${timeout} s (dernier état : ${state:-aucune réponse de la console ${MIT_CONTROLLER}}) ; voir journalctl -u ${MIT_SERVICE} ou ${MIT_LOG_DIR}/console.log"
        sleep 1
    done
}

# Recharge WildFly même s'il ne l'attend pas (WAR ou propriétés système changés), en $1 secondes au plus. La demande est
# d'abord confiée au serveur : un objet Elytron sans effet, ajouté puis retiré dans le même lot, le met en reload-required
# sans changer sa configuration. Script interrompu ici : le prochain wildfly_settle finit le travail.
wildfly_reload() {
    local timeout="$1" state tries=0 start="$SECONDS" mark="/subsystem=elytron/constant-permission-mapper=medimage-reload"
    shift
    while state="$(wildfly_state "$@")"; [[ "$state" != "reload-required" && "$state" != "restart-required" ]]; do
        if [[ "$state" == "running" ]]; then
            (( tries < 3 )) || die "WildFly refuse la demande de rechargement (server-state running après ${tries} essais)"
            tries=$((tries + 1))
            "$@" --command-timeout=30 --commands="batch,${mark}:add,${mark}:remove,run-batch" >/dev/null 2>&1 || true
        else
            (( SECONDS - start < timeout )) \
                || die "rechargement impossible : WildFly ne répond pas après ${timeout} s (dernier état : ${state:-aucune réponse de la console ${MIT_CONTROLLER}})"
            sleep 1
        fi
    done
    wildfly_settle "$timeout" "$@"
}

# Attend que l'instance $1 soit prête (délai $2 secondes, MIT_WILDFLY_TIMEOUT par défaut).
wait_running() {
    wildfly_settle "${2:-$MIT_WILDFLY_TIMEOUT}" jboss_cli "$1"
}

# Recharge l'instance $1 et attend qu'elle soit de nouveau prête.
reload_wildfly() {
    wildfly_reload "$MIT_WILDFLY_TIMEOUT" jboss_cli "$1"
}

# Processus java de l'instance $1 (jboss.home.dir, liens résolus), un par ligne ; rien : elle est arrêtée.
wildfly_pids() {
    local home proc arg dir
    home="$(readlink -f "$1")"
    for proc in /proc/[0-9]*; do
        dir=""
        while IFS= read -r -d '' arg; do
            [[ "$arg" != -Djboss.home.dir=* ]] || dir="${arg#*=}"
        done 2>/dev/null < "${proc}/cmdline" || true
        [[ -z "$dir" || "$(readlink -f "$dir")" != "$home" ]] || printf '%s\n' "${proc##*/}"
    done
}

# Démarre l'instance $1 en arrière-plan ; l'adresse publique vient de MIT_BIND (127.0.0.1 en dev, 0.0.0.0 en prod).
# Les ports 80 et 443 (jboss.http.port, jboss.https.port) sont posés dans bin/standalone.conf par install-wildfly.sh.
start_wildfly() {
    local home="$1" bind="${MIT_BIND:-127.0.0.1}"
    mkdir -p "$MIT_LOG_DIR"
    log "démarrage de WildFly ($home), adresse publique $bind, gestion sur l'interface locale"
    nohup "${home}/bin/standalone.sh" -b "$bind" > "${MIT_LOG_DIR}/console.log" 2>&1 &
    printf '%s\n' "$!" > "${MIT_BASE}/wildfly.pid"
    wait_running "$home"
}

# Arrête l'instance $1 et attend la fin de son processus ; sans effet si elle est déjà arrêtée. L'arrêt est demandé à la
# console ; sans effet au bout de 30 s (console muette, instance jamais prête), par SIGTERM, que WildFly traite comme un arrêt
# propre. Toujours là après MIT_WILDFLY_TIMEOUT secondes : arrêt en erreur (deux instances se disputeraient les ports).
stop_wildfly() {
    local home="$1" pids start="$SECONDS" signaled=""
    pids="$(wildfly_pids "$home")"
    [[ -n "$pids" ]] || return 0
    log "arrêt de WildFly ($home)"
    jboss_cli "$home" --timeout=5000 --command-timeout=30 --command=":shutdown" >/dev/null 2>&1 || true
    while pids="$(wildfly_pids "$home")"; [[ -n "$pids" ]]; do
        if [[ -z "$signaled" ]] && (( SECONDS - start >= 30 )); then
            log "WildFly ne s'arrête pas par sa console : SIGTERM"
            # shellcheck disable=SC2086
            kill -TERM $pids 2>/dev/null || true
            signaled=1
        fi
        (( SECONDS - start < MIT_WILDFLY_TIMEOUT )) \
            || die "WildFly ($home) n'est pas arrêté après ${MIT_WILDFLY_TIMEOUT} s (processus ${pids//$'\n'/ })"
        sleep 1
    done
    log "WildFly arrêté après $((SECONDS - start)) s"
}

# Service systemd de prod (créé par scripts/prod/bootstrap-server.sh). L'utilisateur de déploiement n'a pas de sudo
# général : la règle /etc/sudoers.d/medimage-deploy ne lui permet que ces trois commandes exactes.
MIT_SERVICE="medimage-wildfly.service"

# Vrai si le service systemd de prod est installé sur cette machine.
systemd_unit_present() {
    command -v systemctl >/dev/null 2>&1 && systemctl cat "$MIT_SERVICE" >/dev/null 2>&1
}

# Prod : confie l'instance active ($MIT_BASE/wildfly) au service systemd, pour qu'elle redémarre seule après un
# redémarrage de la machine. L'instance $1, lancée par nohup pendant l'installation, est d'abord arrêtée proprement.
# Échec fermé : sans service, ou s'il ne démarre pas, arrêt avec un message.
handover_to_systemd() {
    local home="$1"
    systemd_unit_present || die "service $MIT_SERVICE absent : lancer d'abord scripts/prod/bootstrap-server.sh (en root)"
    stop_wildfly "$home"
    log "démarrage de WildFly par systemd ($MIT_SERVICE)"
    sudo -n /usr/bin/systemctl start "$MIT_SERVICE" \
        || die "impossible de démarrer $MIT_SERVICE (règle sudoers de bootstrap-server.sh absente ?)"
    wait_running "${MIT_BASE}/wildfly"
    systemctl is-active --quiet "$MIT_SERVICE" || die "$MIT_SERVICE n'est pas actif après le démarrage"
    log "WildFly tourne sous systemd ($MIT_SERVICE)"
}

# Télécharge l'archive $1 dans $2 et vérifie sa somme SHA-256 $3 ; arrêt si elle ne correspond pas.
download_verified() {
    local url="$1" dest="$2" sha256="$3"
    log "téléchargement de $url"
    curl -fsSL --retry 3 -o "$dest" "$url"
    log "vérification de la somme SHA-256"
    if ! printf '%s  %s\n' "$sha256" "$dest" | sha256sum -c --status; then
        rm -f "$dest"
        die "somme SHA-256 incorrecte pour $(basename "$dest") : archive supprimée, installation arrêtée"
    fi
}

# Installe la version $1 (archive $2, somme SHA-256 $3) dans $MIT_BASE/wildfly-<version> et écrit son chemin sur la
# sortie standard. Utilisée par install-wildfly.sh et update-wildfly.sh.
install_version() {
    local version="$1" url="$2" sha256="$3" home="${MIT_BASE}/wildfly-$1" archive
    jdbc_driver > /dev/null # absent : arrêt avant tout téléchargement et toute suppression
    if [[ -d "$home" ]]; then
        [[ "${MIT_FORCE:-0}" == "1" ]] || die "$home existe déjà (MIT_FORCE=1 pour le remplacer)"
        log "suppression de l'installation existante $home (MIT_FORCE=1)"
        rm -rf "$home"
    fi
    mkdir -p "${MIT_BASE}/downloads"
    archive="${MIT_BASE}/downloads/wildfly-${version}.tar.gz"
    download_verified "$url" "$archive" "$sha256"
    log "extraction dans $MIT_BASE"
    tar -xzf "$archive" -C "$MIT_BASE"
    [[ -x "${home}/bin/standalone.sh" ]] || die "archive inattendue : ${home}/bin/standalone.sh absent"
    tune_standalone_conf "$home"
    install_jdbc_module "$home"
    printf '%s\n' "$home"
}

# Écrit dans $2 les propriétés de $1 pour l'hôte d'iam : lignes api.* retirées, iam.api.* renommées en api.*.
# Échec si une des clés lues par add-api.cli manque, ou si un alias contient une virgule (refusée par jboss-cli).
iam_host_properties() {
    local src="$1" out="$2" key value
    grep -v -E '^api\.' "$src" | sed -E 's/^iam\.api\./api./' > "$out" || return 1
    for key in name version aliases context domains; do
        value="$(grep -m1 -E "^api\.${key}=" "$out" | cut -d= -f2-)" || return 1
        [[ -n "$value" && "$value" != *,* ]] || return 1
    done
}

# Applique toute la configuration jboss-cli (Infrastructure as Code) à l'instance démarrée $1, pour l'environnement $2.
# Ordre : tls.cli, limits.cli, default-host.cli, add-host.cli (admin), hsts.cli (valeur HSTS de l'environnement),
# en-têtes de la PWA sur www (frontend/security/www-headers.<env>.cli : CSP, Referrer-Policy, Permissions-Policy, COOP,
# CORP ; filtre existant mis à jour), add-api.cli deux fois (api-host pour api.<domaine>, puis iam-host pour iam.<domaine> : deux hôtes distincts),
# cors.cli (valeurs CORS de la PWA sur api et iam), api-properties.cli, sources de données (dev : iam-datasources.cli ; prod : iam-datasources-prod.cli, mots de passe
# dans le magasin d'identifiants Elytron de bootstrap-postgres.sh), api-keys.cli, iam-keys.cli, iam-properties.cli, rechargement.
configure_wildfly() {
    local home="$1" env="$2" props iam_props tmpdir secret secrets=(keystore.pass) datasources=iam-datasources.cli
    prepare_api "$home"
    if [[ "$env" == "dev" ]]; then
        secrets+=(db-api.pass db-iam.pass)
    else
        datasources=iam-datasources-prod.cli
    fi
    tmpdir="$(mktemp -d)"
    # Fichier temporaire : il contient les mots de passe (TLS, clés d'iam ; bases en dev), effacé à la fin.
    props="${tmpdir}/${env}.properties"
    effective_properties "$env" "$props"
    [[ -s "${MIT_TLS_DIR}/keystore.pass" ]] || die "mot de passe du magasin TLS absent (${MIT_TLS_DIR}/keystore.pass)"
    printf 'tls.keystore.password=%s\n' "$(cat "${MIT_TLS_DIR}/keystore.pass")" >> "$props"
    for secret in "${secrets[@]}"; do
        [[ -s "${MIT_IAM_DIR}/${secret}" ]] || { rm -rf "$tmpdir"; die "secret d'iam absent (${MIT_IAM_DIR}/${secret})"; }
    done
    printf 'iam.keystore.password=%s\n' "$(cat "${MIT_IAM_DIR}/keystore.pass")" >> "$props"
    printf 'api.credential-store.mask=%s\n' "$(cat "${MIT_API_DIR}/kek-store.cs.mask")" >> "$props"
    if [[ "$env" == "dev" ]]; then
        {
            printf 'db.api.password=%s\n' "$(cat "${MIT_IAM_DIR}/db-api.pass")"
            printf 'db.iam.password=%s\n' "$(cat "${MIT_IAM_DIR}/db-iam.pass")"
        } >> "$props"
    elif ! jboss_cli "$home" --command="/subsystem=elytron/credential-store=$(read_prop "$props" db.credential.store):read-resource" \
        >/dev/null 2>&1; then
        # Premier serveur : la base n'existe pas encore. bootstrap-postgres.sh crée le magasin, puis applique
        # iam-datasources-prod.cli. D'ici là, iam refuse ce qui touche la base (503, échec fermé).
        log "AVERTISSEMENT : magasin d'identifiants absent ; sources de données configurées par scripts/prod/bootstrap-postgres.sh"
        datasources=""
    fi

    local step
    for step in tls.cli limits.cli default-host.cli add-host.cli hsts.cli; do
        log "jboss-cli : $step"
        jboss_cli "$home" --file="${MIT_CLI_DIR}/${step}" --properties="$props" \
            || { rm -rf "$tmpdir"; die "échec de $step"; }
        # Le « reload » qui terminait default-host.cli : fait ici, sur l'état réel du serveur.
        [[ "$step" != "default-host.cli" ]] || ( reload_wildfly "$home" ) || { rm -rf "$tmpdir"; exit 1; }
    done
    # En-têtes de sécurité de la PWA (SEC-W01) sur l'hôte par défaut (www), domaine de l'environnement.
    local www_cli="${tmpdir}/www-headers.cli"
    ( www_headers_cli "$env" "$www_cli" ) || { rm -rf "$tmpdir"; die "en-têtes de la PWA non préparés"; }
    log "jboss-cli : www-headers.${env}.cli (en-têtes de la PWA sur www.$(domain_for "$env"))"
    jboss_cli "$home" --file="$www_cli" || { rm -rf "$tmpdir"; die "échec de www-headers.${env}.cli"; }
    # Deux hôtes distincts (dossier v2.6, §7.1) : add-api.cli crée api-host (propriétés api.*), puis iam-host avec les
    # propriétés iam.api.* renommées en api.* (les autres propriétés sont gardées : même fichier, même dossier 700).
    log "jboss-cli : add-api.cli (hôte api-host, api.$(domain_for "$env"))"
    jboss_cli "$home" --file="${MIT_CLI_DIR}/add-api.cli" --properties="$props" \
        || { rm -rf "$tmpdir"; die "échec de add-api.cli (api)"; }
    iam_props="${tmpdir}/${env}-iam.properties"
    iam_host_properties "$props" "$iam_props" || { rm -rf "$tmpdir"; die "propriétés iam.api.* absentes ou incomplètes"; }
    log "jboss-cli : add-api.cli (hôte iam-host, iam.$(domain_for "$env"))"
    jboss_cli "$home" --file="${MIT_CLI_DIR}/add-api.cli" --properties="$iam_props" \
        || { rm -rf "$tmpdir"; die "échec de add-api.cli (iam)"; }
    log "jboss-cli : cors.cli (origine https://www.$(domain_for "$env") seulement sur api et iam)"
    jboss_cli "$home" --file="${MIT_CLI_DIR}/cors.cli" --properties="$props" \
        || { rm -rf "$tmpdir"; die "échec de cors.cli"; }
    for step in api-properties.cli api-keys.cli ${datasources} iam-keys.cli iam-properties.cli; do
        log "jboss-cli : $step"
        jboss_cli "$home" --file="${MIT_CLI_DIR}/${step}" --properties="$props" \
            || { rm -rf "$tmpdir"; die "échec de $step"; }
    done
    rm -rf "$tmpdir"
    reload_wildfly "$home"
}

# Ajoute à bin/standalone.conf de l'instance $1 les options JVM du projet (une seule fois).
# - jboss.http.port=80, jboss.https.port=443 : les prédicats des .cli testent %p = 80 ou 443.
#   (Plus d'agrafage OCSP : Let's Encrypt a arrêté son service OCSP en 2025, voir docs/ci-cd.md.)
#   MIT_HTTP_PORT et MIT_HTTPS_PORT ne servent qu'aux essais sur un poste où 80 ou 443 est déjà pris : sur un autre
#   port, les prédicats %p ne s'appliquent plus (pas de redirection HTTP → HTTPS, ou pas de HSTS).
tune_standalone_conf() {
    local conf="$1/bin/standalone.conf" http_port="${MIT_HTTP_PORT:-80}" https_port="${MIT_HTTPS_PORT:-443}"
    [[ -f "$conf" ]] || die "fichier introuvable : $conf"
    [[ "$http_port" =~ ^[0-9]+$ && "$https_port" =~ ^[0-9]+$ ]] || die "MIT_HTTP_PORT et MIT_HTTPS_PORT doivent être des nombres"
    if ! grep -q '# >>> MedImage-Trust' "$conf"; then
        # $JAVA_OPTS est écrit tel quel : standalone.sh le développe au démarrage.
        # shellcheck disable=SC2016
        {
            echo
            echo '# >>> MedImage-Trust (scripts/install-wildfly.sh)'
            printf 'JAVA_OPTS="$JAVA_OPTS -Djboss.http.port=%s -Djboss.https.port=%s"\n' "$http_port" "$https_port"
            # Mot de passe du magasin de clés d'iam (variable MEDIMAGE_IAM_KEYSTORE_PASSWORD), fichier 600 hors dépôt.
            printf 'if [ -r "%s" ]; then . "%s"; fi\n' "${MIT_IAM_DIR}/iam.env" "${MIT_IAM_DIR}/iam.env"
            echo '# <<< MedImage-Trust'
        } >> "$conf"
        if [[ "$http_port" != "80" || "$https_port" != "443" ]]; then
            log "attention : ports ${http_port}/${https_port} au lieu de 80/443 (essai local) ; redirection ou HSTS inactifs"
        fi
    fi
    tune_api_conf "$1" > /dev/null
    tune_serial_filter "$1" > /dev/null
}

# Filtre de désérialisation Java (jdk.serialFilter) : motifs de wildfly/serial-filter.txt, sur une ligne, dans l'ordre du fichier.
serial_filter() {
    local filter
    filter="$(sed -E 's/[[:space:]]*#.*$//; /^[[:space:]]*$/d' "${MIT_CLI_DIR}/serial-filter.txt" | tr -d '\r' | paste -sd ';' -)"
    # Jamais de filtre ouvert : la liste finit par le refus de tout le reste. Caractères d'un motif seulement (la ligne est lue
    # par le shell au démarrage de WildFly).
    [[ "$filter" =~ ^[]A-Za-z0-9_.\$\;=/\[-]+\;!\*$ ]] || die "wildfly/serial-filter.txt : liste invalide, ou sans refus final (!*)"
    printf '%s\n' "$filter"
}

# Bloc du filtre dans bin/standalone.conf de l'instance $1, pour toute la JVM de WildFly. « modifié » ou « inchangé » sur la sortie
# standard ; effet au redémarrage. Entre apostrophes : standalone.sh relit JAVA_OPTS avec eval.
tune_serial_filter() {
    local filter
    filter="$(serial_filter)" || exit 1
    # shellcheck disable=SC2016
    conf_block "$1" medimage-serial tune_serial_filter \
        "$(printf 'JAVA_OPTS="$JAVA_OPTS '\''-Djdk.serialFilter=%s'\''"' "${filter//\$/\\\$}")"
}

# Vrai si la JVM en service de l'instance $1 a exactement le filtre du dépôt : lu dans le processus, pas dans le fichier. La JVM le
# lit une fois, à la première désérialisation, et ne le change plus.
serial_filter_active() {
    local expected props
    expected="$(serial_filter)" || return 1
    props="$(jboss_cli "$1" --output-json --command="/core-service=platform-mbean/type=runtime:read-attribute(name=system-properties)" 2> /dev/null)" || return 1
    # jboss-cli écrit « / » ou « \/ » selon sa version ; aucun motif ne contient de barre oblique inverse.
    grep -qF "\"jdk.serialFilter\" : \"${expected}\"" <<<"${props//\\/}"
}

# Bloc d'api dans bin/standalone.conf de l'instance $1 : tas explicite. Bloc à part, réécrit s'il diffère : une instance
# installée avant lui le reçoit aussi. Écrit « modifié » ou « inchangé » sur la sortie standard ; une modification ne prend effet
# qu'au redémarrage.
tune_api_conf() {
    [[ "$MIT_HEAP_MIN" =~ ^[1-9][0-9]*[mg]$ && "$MIT_HEAP_MAX" =~ ^[1-9][0-9]*[mg]$ ]] \
        || die "MIT_HEAP_MIN et MIT_HEAP_MAX : nombre suivi de m ou g attendu"
    # $JAVA_OPTS est écrit tel quel ; les dernières options -Xms et -Xmx l'emportent sur celles de WildFly.
    # shellcheck disable=SC2016
    conf_block "$1" medimage-api tune_api_conf \
        "$(printf 'JAVA_OPTS="$JAVA_OPTS -Xms%s -Xmx%s -XX:+ExitOnOutOfMemoryError"' "$MIT_HEAP_MIN" "$MIT_HEAP_MAX")"
}

# Dev seulement, après prepare_tls dev : la JVM de l'instance $1 fait confiance au certificat autosigné de dev, et à lui
# seul. Sans cela, api ne peut pas lire les clés publiques d'iam en https et refuse tous les jetons (échec fermé). En
# prod, le certificat Let's Encrypt est déjà reconnu : cette fonction n'est jamais appelée.
tune_dev_trust() {
    local store="${MIT_TLS_DIR}/truststore.p12"
    [[ -s "$store" ]] || die "magasin de confiance de dev absent : $store"
    # Mot de passe public : le magasin ne contient qu'un certificat public (prepare_tls).
    # shellcheck disable=SC2016
    conf_block "$1" medimage-dev-trust tune_dev_trust \
        "$(printf 'JAVA_OPTS="$JAVA_OPTS -Djavax.net.ssl.trustStore=%s -Djavax.net.ssl.trustStorePassword=changeit"' "$store")"
}

# Écrit la ligne $4 dans le bloc $2 de bin/standalone.conf de l'instance $1 ($3 : fonction appelante) ; bloc réécrit s'il
# diffère. « modifié » ou « inchangé » sur la sortie standard.
conf_block() {
    local conf="$1/bin/standalone.conf" begin="# >>> $2" end="# <<< $2" block current tmp
    [[ -f "$conf" ]] || die "fichier introuvable : $conf"
    block="$(printf '%s (scripts/lib/common.sh, %s)\n%s\n%s\n' "$begin" "$3" "$4" "$end")"
    current="$(sed -n "/^${begin}/,/^${end}/p" "$conf")"
    if [[ "$current" == "$block" ]]; then
        echo "inchangé"
        return 0
    fi
    tmp="$(mktemp "${conf}.XXXXXX")"
    { sed "/^${begin}/,/^${end}/d" "$conf"; printf '%s\n' "$block"; } > "$tmp"
    chmod --reference="$conf" "$tmp"
    mv -f "$tmp" "$conf"
    echo "modifié"
}

# Bibliothèques Elytron de l'instance WildFly $1 (chemin de classes de java), à la version du serveur.
elytron_classpath() {
    local base="$1/modules/system/layers/base/org"
    compgen -G "${base}/wildfly/security/elytron-base/main/wildfly-elytron-credential-store-*.jar" > /dev/null \
        || die "bibliothèques Elytron absentes de $1"
    printf '%s' "${base}/wildfly/security/elytron-base/main/*:${base}/wildfly/common/main/*:${base}/jboss/logging/main/*"
}

# Prépare le magasin des KEK d'api (vide, avec son mot de passe masqué, tiré par KekStoreInit.java) et le répertoire de
# données, avant le démarrage et avant les migrations ; $1 : instance WildFly installée. Idempotent : rien d'existant
# n'est remplacé. Aucune KEK ici : elle appartient à un établissement et porte un numéro (kid) tiré par
# la base, donc créée après les migrations (scripts/prod/api-admin.sh key-new).
prepare_api() {
    local home="$1" store="${MIT_API_DIR}/kek-store.cs" old_umask
    old_umask="$(umask)"
    umask 077
    mkdir -p "$MIT_API_DIR" "$MIT_DATA_DIR"
    chmod 700 "$MIT_API_DIR" "$MIT_DATA_DIR"
    if [[ ! -e "$store" && ! -e "${store}.mask" ]]; then
        "${JAVA_HOME:+${JAVA_HOME}/bin/}java" -cp "$(elytron_classpath "$home")" "${MIT_CLI_DIR}/KekStoreInit.java" "$store" \
            || die "création du magasin des KEK en échec"
        log "magasin des KEK créé, vide (${store})"
    fi
    [[ -s "$store" && -s "${store}.mask" ]] \
        || die "magasin des KEK incomplet (${store} et ${store}.mask) : ne rien recréer, voir docs/mise-en-production.md"
    chmod 600 "$store" "${store}.mask"
    umask "$old_umask"
}

# Vrai si l'instance $1 est prête pour api : magasin des KEK, répertoire de données, blocs de standalone.conf (tas, filtre de
# désérialisation).
api_prepared() {
    [[ -s "${MIT_API_DIR}/kek-store.cs" && -s "${MIT_API_DIR}/kek-store.cs.mask" && -d "$MIT_DATA_DIR" ]] \
        && grep -q '^# >>> medimage-api' "$1/bin/standalone.conf" && grep -q '^# >>> medimage-serial' "$1/bin/standalone.conf"
}

# Écrit le chemin du pilote PostgreSQL de versions.properties : build ou version livrée, sinon cache Maven. Absent : arrêt.
jdbc_driver() {
    local version name jar
    version="$(read_prop "${MIT_CLI_DIR}/versions.properties" POSTGRESQL_JDBC_VERSION)"
    name="postgresql-${version}.jar"
    for jar in "${MIT_REPO}/middleware/db/target/lib/${name}" \
        "${HOME:-/nonexistent}/.m2/repository/org/postgresql/postgresql/${version}/${name}"; do
        if [[ -f "$jar" ]]; then
            printf '%s\n' "$jar"
            return
        fi
    done
    die "pilote PostgreSQL ${version} absent : middleware/db/target/lib/${name} (version livrée, ou mvn -B -f middleware/pom.xml -pl db package)"
}

# Installe dans l'instance $1 le module org.postgresql (pilote JDBC des sources MedImageDS et MedImageIamDS). Aucun
# téléchargement : le jar vient du build (middleware/db/target/lib, livré avec chaque version) ou, à défaut, du cache Maven
# du poste. Sa somme SHA-256 est comparée à celle de versions.properties avant l'installation (arrêt sinon).
install_jdbc_module() {
    local home="$1" versions="${MIT_CLI_DIR}/versions.properties" version sha256 dir name jar
    version="$(read_prop "$versions" POSTGRESQL_JDBC_VERSION)"
    sha256="$(read_prop "$versions" POSTGRESQL_JDBC_SHA256)"
    jar="$(jdbc_driver)"
    name="$(basename "$jar")"
    dir="${home}/modules/org/postgresql/main"
    mkdir -p "$dir"
    # La copie est vérifiée, pas la source : c'est elle que WildFly chargera.
    cp -f "$jar" "${dir}/${name}.part"
    if ! printf '%s  %s\n' "$sha256" "${dir}/${name}.part" | sha256sum -c --status; then
        rm -f "${dir}/${name}.part"
        die "somme SHA-256 incorrecte pour ${name} : pilote non installé"
    fi
    mv -f "${dir}/${name}.part" "${dir}/${name}"
    log "pilote PostgreSQL ${version} : somme SHA-256 vérifiée"
    cat > "${dir}/module.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<module xmlns="urn:jboss:module:1.9" name="org.postgresql">
    <resources>
        <resource-root path="postgresql-${version}.jar"/>
    </resources>
    <dependencies>
        <module name="java.se"/>
        <module name="jakarta.transaction.api"/>
    </dependencies>
</module>
EOF
}

# Prépare les secrets et le magasin de clés d'iam (dossier $MIT_IAM_DIR, 700 ; fichiers 600), avant le démarrage :
# mot de passe du magasin (aléatoire) ; en dev seulement, mots de passe des comptes de base (aléatoires, sans base dans
# le job CD) ; en prod, aucun : scripts/prod/bootstrap-postgres.sh les tire sur le serveur et les met dans le magasin
# d'identifiants Elytron des sources de données ; iam.env, lu par bin/standalone.conf ; puis le magasin PKCS#12
# (première clé Ed25519 active, clé AES du TOTP) s'il n'existe pas (magasin existant : complété ensuite par
# migrate_iam_keys). Rien de tout cela n'est écrit dans le dépôt.
prepare_iam() {
    local env="$1" ks="${MIT_IAM_DIR}/iam-keys.p12" name old_umask
    old_umask="$(umask)"
    mkdir -p "$MIT_IAM_DIR"
    chmod 700 "$MIT_IAM_DIR"
    umask 077
    [[ -s "${MIT_IAM_DIR}/keystore.pass" ]] || openssl rand -hex 24 > "${MIT_IAM_DIR}/keystore.pass"
    if [[ "$env" == "dev" ]]; then
        for name in api iam; do
            [[ -s "${MIT_IAM_DIR}/db-${name}.pass" ]] || openssl rand -hex 24 > "${MIT_IAM_DIR}/db-${name}.pass"
        done
    fi
    printf 'MEDIMAGE_IAM_KEYSTORE_PASSWORD=%s\nexport MEDIMAGE_IAM_KEYSTORE_PASSWORD\n' \
        "$(cat "${MIT_IAM_DIR}/keystore.pass")" > "${MIT_IAM_DIR}/iam.env"
    if [[ ! -f "$ks" ]]; then
        log "iam : magasin de clés ${ks} (première clé de signature, clé AES du TOTP)"
        MEDIMAGE_IAM_KEYSTORE_PASSWORD="$(cat "${MIT_IAM_DIR}/keystore.pass")" \
            bash "${MIT_CLI_DIR}/iam-rotate-key.sh" "$ks" --init >&2
    fi
    chmod 600 "${MIT_IAM_DIR}"/*
    umask "$old_umask"
}

# Migration idempotente du magasin de clés d'iam (iam sans état, wildfly/iam-migrate-keys.sh) pour l'instance $1 et
# l'environnement $2 : clé symétrique mit-local-… et clé HMAC des compteurs ajoutées si elles manquent, avec un
# événement d'audit ; magasin complet : rien n'est fait, la base n'est pas contactée. Appelée par activate.sh (avant
# la bascule), install-wildfly.sh et deploy.sh. Échec (base injoignable, WAR ou bibliothèques absents) : arrêt, magasin
# inchangé. Compte de base : dev, celui d'iam ; prod, celui de l'outil d'administration (db.admin.user, mot de passe
# dans db.admin.password-file : les mots de passe d'iam ne sont que dans le magasin Elytron de WildFly).
migrate_iam_keys() {
    local home="$1" env="$2" ks="${MIT_IAM_DIR}/iam-keys.p12" version url user password_file
    [[ -f "$ks" ]] || die "magasin de clés d'iam absent (${ks}) : lancer d'abord install-wildfly.sh"
    [[ -s "${MIT_IAM_DIR}/keystore.pass" ]] || die "mot de passe du magasin de clés d'iam absent"
    version="$(read_prop "${MIT_CLI_DIR}/versions.properties" POSTGRESQL_JDBC_VERSION)"
    url="$(read_prop "${MIT_CLI_DIR}/${env}.properties" db.url)"
    if [[ "$env" == "dev" ]]; then
        user="$(read_prop "${MIT_CLI_DIR}/${env}.properties" db.iam.user)"
        password_file="${MIT_IAM_DIR}/db-iam.pass"
    else
        user="$(read_prop "${MIT_CLI_DIR}/${env}.properties" db.admin.user)"
        password_file="$(read_prop "${MIT_CLI_DIR}/${env}.properties" db.admin.password-file)"
    fi
    MEDIMAGE_IAM_KEYSTORE_PASSWORD="$(cat "${MIT_IAM_DIR}/keystore.pass")" \
        IAM_JDBC_URL="$url" IAM_DB_USER="$user" IAM_DB_PASSWORD_FILE="$password_file" \
        PG_JDBC_JAR="${home}/modules/org/postgresql/main/postgresql-${version}.jar" \
        IAM_WAR="${MIT_IAM_WAR:-${MIT_REPO}/middleware/iam/target/iam-1.0.war}" \
        IAM_CLI_LIB="${MIT_IAM_CLI_LIB:-${MIT_REPO}/middleware/iam/target/cli-lib}" \
        bash "${MIT_CLI_DIR}/iam-migrate-keys.sh" "$ks" >&2 \
        || die "migration du magasin de clés d'iam en échec (magasin inchangé)"
}

# Prépare le magasin TLS PKCS#12 de l'environnement $1 et son mot de passe (fichier 600, hors dépôt) : install-wildfly.sh,
# et le banc de bout en bout (scripts/ci/e2e-iam).
prepare_tls() {
    local env="$1" domain
    domain="$(domain_for "$env")"
    mkdir -p "$MIT_TLS_DIR"
    chmod 700 "$MIT_TLS_DIR"
    local ks="${MIT_TLS_DIR}/medimage.p12" pass_file="${MIT_TLS_DIR}/keystore.pass"
    if [[ ! -s "$pass_file" ]]; then
        # Mot de passe aléatoire hexadécimal : sans caractère spécial qui gênerait jboss-cli.
        ( umask 077 && openssl rand -hex 24 > "$pass_file" )
    fi
    local pass
    pass="$(cat "$pass_file")"

    if [[ "$env" == "dev" ]]; then
        if [[ ! -f "$ks" ]]; then
            log "dev : certificat autosigné pour *.${domain} (keytool)"
            keytool -genkeypair -alias medimage -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
                -validity 365 -dname "CN=*.${domain}, O=MedImage-Trust (dev)" \
                -ext "SAN=dns:*.${domain},dns:${domain}" \
                -keystore "$ks" -storetype PKCS12 -storepass "$pass" -keypass "$pass" -noprompt
        fi
        # Certificat public (PEM) pour curl --cacert, et magasin de confiance Java pour LoadBench.
        keytool -exportcert -rfc -alias medimage -keystore "$ks" -storetype PKCS12 -storepass "$pass" \
            -file "${MIT_TLS_DIR}/medimage-dev.crt"
        rm -f "${MIT_TLS_DIR}/truststore.p12"
        # Le magasin de confiance ne contient qu'un certificat public : son mot de passe n'est pas un secret.
        keytool -importcert -noprompt -alias medimage-dev -file "${MIT_TLS_DIR}/medimage-dev.crt" \
            -keystore "${MIT_TLS_DIR}/truststore.p12" -storetype PKCS12 -storepass changeit
    else
        local live="${MIT_LETSENCRYPT_DIR:-/etc/letsencrypt/live/${domain}}"
        if [[ -r "${live}/fullchain.pem" && -r "${live}/privkey.pem" ]]; then
            log "prod : conversion du certificat Let's Encrypt ${domain} et *.${domain} en PKCS#12"
            openssl pkcs12 -export -in "${live}/fullchain.pem" -inkey "${live}/privkey.pem" -name medimage \
                -out "$ks" -passout "file:${pass_file}"
        elif [[ -s "$ks" ]]; then
            # Cas normal en prod : /etc/letsencrypt/live est réservé à root ; bootstrap-server.sh (puis le crochet de
            # renouvellement de certbot) a déjà converti le certificat avec ce même mot de passe.
            log "prod : magasin $ks déjà préparé par bootstrap-server.sh (crochet de certbot)"
        else
            die "certificat illisible dans $live et magasin $ks absent (lancer d'abord scripts/prod/bootstrap-server.sh)"
        fi
    fi
    chmod 600 "$ks" "$pass_file"
}

# Crée les dossiers des sites (www, admin) avec une page de remplacement si besoin : les gestionnaires de fichiers et
# le routeur SPA des .cli exigent que <dossier>/index.html existe.
prepare_sites() {
    local site
    for site in www admin; do
        mkdir -p "${MIT_SITES_DIR}/${site}"
        if [[ ! -f "${MIT_SITES_DIR}/${site}/index.html" ]]; then
            placeholder_page "${MIT_SITES_DIR}/${site}/index.html" "$site"
        fi
    done
}

# Écrit une page de remplacement, signalée comme telle (le build de la PWA n'est pas encore disponible).
placeholder_page() {
    local file="$1" site="$2"
    cat > "$file" <<EOF
<!doctype html>
<html lang="fr">
<head><meta charset="utf-8"><title>MedImage-Trust (${site}) : page de remplacement</title></head>
<body><p>Page de remplacement : le build de la PWA (frontend/dist/) n'était pas disponible au déploiement.</p></body>
</html>
EOF
}
