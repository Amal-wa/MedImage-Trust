# Mise en production

Procédure complète, dans l'ordre, pour une VM Azure Ubuntu 24.04 neuve et le domaine `medimage-trust.dev` (zone
gérée par Cloudflare). Commandes PowerShell côté poste, bash côté serveur. Aucun secret n'est écrit dans le dépôt :
jeton Cloudflare, clés SSH, mots de passe et adresse IP du serveur restent sur le serveur, dans GitHub ou sur le poste.

Ordre d'un déploiement, une fois le serveur prêt :

```mermaid
flowchart TD
    a["Approbation du job prod"] --> b["Livraison des fichiers testés<br/>releases/&lt;sha&gt;, sommes vérifiées"]
    b --> c["Fenêtre de migration ouverte"]
    c --> d["validate, migrate, info"]
    d --> e["Fenêtre refermée, dans tous les cas"]
    e -- "migration en échec" --> x["Arrêt : ancienne version active,<br/>base inchangée"]
    e -- "réussie" --> f["Clés d'iam complétées si besoin"]
    f --> g["Bascule vers la nouvelle version"]
    g --> h["Test de fumée : serveur, puis internet"]
    h -- "réussi" --> i["En service"]
    h -- "échec" --> j["Retour au code précédent<br/>la base garde ses migrations"]
```

**Commandes qui demandent une saisie.** Elles sont seules dans leur bloc. Collées avec d'autres lignes, la suite serait prise pour la réponse,
parfois pour le mot de passe. Lancer la commande, répondre, puis continuer.

Hôtes servis par WildFly :

| Nom | Rôle |
|---|---|
| `api.medimage-trust.dev` | api (santé : `https://api.medimage-trust.dev/api/health`) |
| `iam.medimage-trust.dev` | iam, hôte distinct (dossier v2.6, §7.1) ; émetteur des jetons `https://iam.medimage-trust.dev` |
| `www.medimage-trust.dev` | PWA |
| `admin.medimage-trust.dev` | page de remplacement ; l'administration est un écran de la PWA |
| `medimage-trust.dev` | domaine nu : hôte par défaut (PWA) ; ni api ni iam n'y répondent |

Dans les commandes, remplacer `<IP>` par l'adresse publique de la VM, `<rg>` par son groupe de ressources, `<vm>` par
son nom, `<admin>` par le compte d'administration de la VM, `<règle admin>` par le nom choisi pour la règle SSH temporaire, `<dépôt>` par `<propriétaire>/MedImage-Trust` (sortie
de `gh repo view --json nameWithOwner -q .nameWithOwner`).

## 1. DNS chez Cloudflare

1. Dans la zone `medimage-trust.dev` (DNS › Records), créer cinq enregistrements **A** vers `<IP>`, en **nuage
   gris** (« DNS only ») : `@`, `www`, `api`, `iam`, `admin`. Le nuage orange (mandataire) est exclu : TLS doit se terminer
   sur WildFly (TLS 1.3 seul, HSTS, certificat Let's Encrypt), et le test de fumée vérifie ce certificat.
2. SSL/TLS › Edge Certificates : **désactiver Universal SSL** (inutile en nuage gris). Cloudflare ajoute sinon ses
   propres autorités aux enregistrements CAA de la zone ; le contrôle CAA du test de fumée échoue alors, et c'est voulu.
3. Créer les enregistrements **CAA** sur `@` :

   | Type | Nom | Drapeau | Étiquette | Valeur |
   |---|---|---|---|---|
   | CAA | `@` | 0 | `issue` | `letsencrypt.org` |
   | CAA | `@` | 0 | `issuewild` | `letsencrypt.org` |
   | CAA | `@` | 0 | `iodef` | `mailto:<adresse de l'équipe>` |

4. DNS › Settings › **DNSSEC** : activer. Si le domaine n'est pas enregistré chez Cloudflare Registrar, copier
   l'enregistrement DS affiché chez le bureau d'enregistrement. Attendre que le statut passe à « Active ».
5. Jeton d'API pour certbot : My Profile › API Tokens › Create Token › modèle « Edit zone DNS » ; permission
   **Zone › DNS › Edit**, ressource **Specific zone › medimage-trust.dev**, rien d'autre ; facultatif : « Client IP
   Address Filtering » limité à `<IP>`, et une date d'expiration. Copier le jeton une seule fois, directement dans le
   fichier du serveur (étape 3) ; ne jamais le coller dans le dépôt, un ticket ou une conversation.

Vérification (PowerShell) :

```powershell
foreach ($n in "medimage-trust.dev","www.medimage-trust.dev","api.medimage-trust.dev","iam.medimage-trust.dev","admin.medimage-trust.dev") {
  Resolve-DnsName $n -Type A -Server 1.1.1.1 | Select-Object Name, IPAddress
}
Resolve-DnsName medimage-trust.dev -Type CAA -Server 1.1.1.1
Resolve-DnsName medimage-trust.dev -Type A -Server 1.1.1.1 -DnssecOk | Select-Object Name, Type
```

Attendu : les cinq noms donnent `<IP>` ; les CAA ne citent que `letsencrypt.org` (et `iodef`) ; la troisième
commande renvoie aussi un enregistrement `RRSIG` (zone signée). Le drapeau de validation (`ad`) est vérifié par le
test de fumée (`dig +dnssec`).

## 2. Clé SSH de déploiement

Une clé **dédiée** au job `deploy-prod` : ed25519, sans phrase de passe (le job ne peut pas en saisir), jamais
réutilisée ailleurs, jamais copiée hors du poste et de GitHub.

```powershell
ssh-keygen -t ed25519 -N '""' -C "medimage-trust deploy-prod" -f "$env:USERPROFILE\.ssh\medimage_deploy_prod"
Get-Content "$env:USERPROFILE\.ssh\medimage_deploy_prod.pub"
```

La clé publique (`.pub`) sert à l'étape 3. La clé privée ira dans le secret `PROD_SSH_KEY` (étape 5), puis pourra
être supprimée du poste.

## 3. Préparation du serveur : `bootstrap-server.sh`

Avant tout, côté Azure, dans le NSG de la VM : **aucune règle SSH permanente**. Le port 22 n'est ouvert que le temps
d'une session d'administration, par la règle juste-à-temps `<règle admin>` limitée à l'adresse du poste,
puis refermé ; le job `deploy-prod` ouvre et referme sa
propre règle. Seuls TCP 80 et 443 restent ouverts depuis `Internet`.

Une fois, à la préparation : supprimer toute règle SSH permanente, dont celle créée avec la VM, et ouvrir 80 et 443 :

```powershell
$rg = "<rg>"; $nsg = "<nom du NSG>"
az network nsg rule list -g $rg --nsg-name $nsg -o table      # repérer les règles SSH (port 22)
az network nsg rule delete -g $rg --nsg-name $nsg -n "<règle SSH trouvée>" --only-show-errors   # à répéter pour chacune
az network nsg rule create -g $rg --nsg-name $nsg -n "<règle web>" --priority 320 --direction Inbound --access Allow `
  --protocol Tcp --source-address-prefixes Internet --destination-port-ranges 80 443
az network nsg rule list -g $rg --nsg-name $nsg `
  --query "[?destinationPortRange=='22' || contains(destinationPortRanges, '22')].name" -o tsv   # attendu : vide
```

(`az network nsg rule delete` sur une règle absente ne fait rien.) Puis, pour cette session et chacune des suivantes,
ouvrir l'accès juste-à-temps depuis le poste :

```powershell
$myIp = (Invoke-RestMethod https://api.ipify.org)
az network nsg rule create -g $rg --nsg-name $nsg -n "<règle admin>" --priority 305 --direction Inbound --access Allow `
  --protocol Tcp --source-address-prefixes "$myIp/32" --destination-port-ranges 22 --only-show-errors
```

À la fin de la session (même en cas d'erreur), refermer et vérifier :

```powershell
az network nsg rule delete -g $rg --nsg-name $nsg -n "<règle admin>" --only-show-errors
az network nsg rule list -g $rg --nsg-name $nsg `
  --query "[?destinationPortRange=='22' || contains(destinationPortRanges, '22')].name" -o tsv   # attendu : vide
```

Le compte `<admin>` doit déjà se connecter par clé (le script refuse de continuer sinon, pour éviter de perdre
l'accès). Sur le serveur, en `<admin>` :

```bash
sudo install -d -m 700 -o root -g root /root/.secrets
```

Jeton Cloudflare : fichier créé à la main, jamais par le script, jamais dans le dépôt. Commande à lancer **seule** : elle attend le jeton,
sans l'afficher.

```bash
sudo bash -c 'umask 077; read -rsp "Jeton Cloudflare : " t; echo; printf "dns_cloudflare_api_token = %s\n" "$t" > /root/.secrets/cloudflare.ini'
```

Ensuite :

```bash
sudo stat -c '%U %a %n' /root/.secrets /root/.secrets/cloudflare.ini   # attendu : root 700, root 600

# Scripts du dépôt (public), puis préparation.
git clone --depth 1 https://github.com/<dépôt>.git ~/medimage-bootstrap
cd ~/medimage-bootstrap
sudo bash scripts/prod/bootstrap-server.sh --domain medimage-trust.dev \
     --deploy-key "<contenu de medimage_deploy_prod.pub>" --email "<adresse de l'équipe>"
```

Ce que fait le script (idempotent : il peut être relancé ; toute étape en échec l'arrête avec un message) :

- mises à jour, `unattended-upgrades` actif (correctifs de sécurité chaque jour, JDK Temurin compris) ;
- JDK 25 Temurin depuis le dépôt APT Adoptium, après vérification de l'empreinte de sa clé
  (`3B04D753C9050D9A5D343F39843C48A565F8F04B`) ; `openssl`, `dnsutils`, `curl` ;
- `setcap cap_net_bind_service` sur java (comme `deploy-dev`), reposé par un crochet APT après chaque mise à jour ;
- utilisateur `deploy` : sans mot de passe, sans sudo général (seulement `systemctl start|stop|restart
  medimage-wildfly.service`), propriétaire de `/opt/medimage`, clé de déploiement avec l'option `restrict` ;
- SSH durci (`/etc/ssh/sshd_config.d/00-medimage-hardening.conf`) : ni root, ni mot de passe, ni transfert X11,
  d'agent ou de port, `AllowUsers <admin> deploy`, `MaxAuthTries 3` ; `sshd -t` puis contrôle des valeurs effectives
  (`sshd -T`) avant rechargement ;
- `fail2ban` sur SSH (3 échecs en 10 min : bannissement d'une heure) ;
- certificat Let's Encrypt `medimage-trust.dev` et `*.medimage-trust.dev`, défi DNS-01 Cloudflare, clé ECDSA P-256,
  sans `--must-staple` ; crochet `/etc/letsencrypt/renewal-hooks/deploy/medimage-wildfly.sh` : conversion en PKCS#12
  puis rechargement du magasin et du gestionnaire de clés d'Elytron, sans coupure ; première conversion dans
  `/opt/medimage/tls/` (`/etc/letsencrypt/live` est illisible pour `deploy`) ; `certbot renew --dry-run` ;
- service systemd `medimage-wildfly` (utilisateur `deploy`, `Restart=on-failure`, `NoNewPrivileges`,
  `ProtectSystem=strict` avec `ReadWritePaths=/opt/medimage`, `PrivateTmp`, capacité ambiante limitée à
  `CAP_NET_BIND_SERVICE`), activé au démarrage ;
- résumé : versions, empreinte de la clé d'hôte SSH ed25519, ligne pour `PROD_KNOWN_HOSTS`, expiration du certificat.

## 4. Vérification hors bande de la clé d'hôte

Ne jamais remplir `PROD_KNOWN_HOSTS` avec un `ssh-keyscan` non vérifié : une interception au premier contact passerait
inaperçue. Lire l'empreinte par le plan de contrôle Azure (canal authentifié, sans SSH) :

```powershell
az vm run-command invoke -g <rg> -n <vm> --command-id RunShellScript `
  --scripts "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" --query "value[0].message" -o tsv
```

Comparer avec l'empreinte du résumé de `bootstrap-server.sh` et avec celle vue à la connexion :

```powershell
ssh-keyscan -t ed25519 <IP> 2>$null | Out-File -Encoding ascii "$env:TEMP\prod_host.txt"
ssh-keygen -lf "$env:TEMP\prod_host.txt"
```

Les trois empreintes `SHA256:…` doivent être identiques. Le contenu de `prod_host.txt` (une ligne
`<IP> ssh-ed25519 AAAA…`) devient le secret `PROD_KNOWN_HOSTS`.

## 5. Environnement GitHub `prod`

Settings › Environments › `prod` : **Required reviewers** (au moins une personne), **Deployment branches : main**.

Accès Azure juste-à-temps (application, identité fédérée, rôle limité) : exécuter une fois les commandes de
[`docs/ci-cd.md`](ci-cd.md), « Accès SSH du runner ». Puis, avec `gh` (ou Settings › Environments › prod) :

```powershell
gh secret set PROD_HOST        --env prod --body "<IP>"
Get-Content "$env:USERPROFILE\.ssh\medimage_deploy_prod" -Raw | gh secret set PROD_SSH_KEY --env prod
Get-Content "$env:TEMP\prod_host.txt" -Raw | gh secret set PROD_KNOWN_HOSTS --env prod
gh variable set PROD_USER             --env prod --body "deploy"
gh variable set MIT_DOMAIN            --env prod --body "medimage-trust.dev"
gh variable set AZURE_CLIENT_ID       --env prod --body "<appId>"
gh variable set AZURE_TENANT_ID       --env prod --body "<tenant>"
gh variable set AZURE_SUBSCRIPTION_ID --env prod --body "<abonnement>"
gh variable set AZURE_RESOURCE_GROUP  --env prod --body "<rg>"
gh variable set AZURE_NSG_NAME        --env prod --body "<nom du NSG>"
gh variable set MIT_ETABLISSEMENTS    --env prod --body '[{"id":"<uuid du tenant>","libelle":"<nom affiché>"}]'
```

`MIT_ETABLISSEMENTS` : établissements proposés à l'écran de connexion de la PWA (un par tenant actif). `id` est
l'identifiant du tenant affiché par `create-first-admin.sh` ou `create-account.sh --create-tenant` ; `libelle` est le
nom montré (1 à 120 caractères). JSON d'un tableau de 1 à 500 entrées, chaque `id` unique, en UUID canonique en
minuscules. `deploy-prod` le valide puis le livre ; `deploy.sh` le publie en `https://www.<domaine>/etablissements.json`
et le test de fumée vérifie qu'il est servi tel quel. Tant que la variable manque, `deploy-prod` s'arrête avec
« prod non configurée » (aucun déploiement). Après la création d'un nouveau tenant, mettre la variable à jour puis
relancer `deploy-prod`.

`PROD_HOST` doit être écrit exactement comme le premier champ de `PROD_KNOWN_HOSTS`. `PROD_USER` est une
**variable** (un secret `deploy` serait masqué partout dans les journaux) : si un ancien secret du même nom existe,
le supprimer (`gh secret delete PROD_USER --env prod`). Ensuite :

- vérifier qu'aucun secret GitHub ne contient le jeton Cloudflare : il ne sert que sur le serveur ;
- supprimer la clé privée de déploiement du poste si elle n'y sert plus :
  `Remove-Item "$env:USERPROFILE\.ssh\medimage_deploy_prod"`.

## 6. Premier `install-wildfly.sh prod`, puis premier `deploy-prod`

Sur le serveur, en `<admin>`, une fois. Aucun mot de passe de base ici : la base et ses comptes sont créés ensuite
(« Base de données », étape 1), et les sources de données reçoivent alors leurs mots de passe par le magasin Elytron.

```bash
sudo -iu deploy
git clone --depth 1 https://github.com/<dépôt>.git /opt/medimage/install-src
cd /opt/medimage/install-src
mkdir -p middleware/db/target/lib && mv /tmp/postgresql-*.jar middleware/db/target/lib/   # pilote PostgreSQL, ci-dessous
export MIT_DOMAIN=medimage-trust.dev
bash scripts/install-wildfly.sh prod
systemctl status medimage-wildfly --no-pager
exit
```

Le pilote PostgreSQL n'est jamais téléchargé par les scripts : il vient du build, et sa somme SHA-256 est comparée à celle de
`scripts/wildfly/versions.properties`. Avant l'installation, depuis le poste, le prendre dans l'artefact `wars` d'un passage du CD :

```powershell
gh run download <numéro du passage> -n wars -D wars
scp (Get-ChildItem wars -Recurse -Filter "postgresql-*.jar").FullName <admin>@<IP>:/tmp/
```

Serveur déjà en service : rien à faire, chaque version livrée contient ce jar (`middleware/db/target/lib/`). Lancer alors
`update-wildfly.sh` depuis `/opt/medimage/current`, pas depuis un clone, WildFly démarré. Les réglages propres au serveur sont gardés
(ancrages hors du serveur, magasin des sources de données, tas) : voir `scripts/README.md`. Un réglage perdu annule la mise à jour. Avant
de relancer après un échec : `MIT_FORCE=1`, pour remplacer la nouvelle version déjà extraite.

`install-wildfly.sh prod` vérifie la somme de WildFly, reprend le magasin TLS préparé par `bootstrap-server.sh`, prépare iam, applique les `.cli`
(dont `hsts.cli`), puis confie WildFly au service systemd. Sans base de données, iam refuse les connexions, mais santé
et jeu de clés répondent.

Puis préparer la base (« Base de données », étape 1), et seulement ensuite, depuis le poste, le premier déploiement
(étape 2 ; ou attendre le prochain push sur `main`) : sans base, le contrôle « base de données » du test de fumée
échoue et la version n'est pas activée.

```powershell
gh workflow run cd.yml --ref main -f environment=prod
gh run watch
```

Approuver le job `prod` dans l'onglet Actions. Au premier déploiement, il n'y a pas de version précédente : un échec
ne peut pas être annulé automatiquement (le job le dit). Ensuite, supprimer la copie d'installation :
`sudo rm -rf /opt/medimage/install-src ~/medimage-bootstrap`.

## Base de données

PostgreSQL 18 sur le serveur lui-même, à l'écoute de l'interface locale seulement. Une base, `medimage` (journal
d'audit, registre des tenants, iam) ; schémas appliqués par **Flyway** au déploiement, jamais à la main.

| Élément | Où | Qui le crée |
|---|---|---|
| Paquets, configuration, `pg_hba.conf`, rôles, base, sauvegarde | serveur | `scripts/prod/bootstrap-postgres.sh` (root) |
| Rôles NOLOGIN des migrations et appartenances des comptes | `middleware/db/roles.conf` (une seule liste, tests compris) | idem |
| Mot de passe du propriétaire des migrations (`medimage_owner`, NOLOGIN hors fenêtre de migration) | `/etc/medimage/flyway-medimage.conf` (deploy, 600) | idem |
| Fenêtre de migration : script root, configuration, règle sudo, fermeture au démarrage | `/usr/local/sbin/medimage-db-window` (root, 755), `/usr/local/lib/medimage/db-window.conf` (root, 644), `/etc/sudoers.d/medimage-db-window` (440), `medimage-db-window-boot.service` | idem |
| Mot de passe de l'outil d'administration (`medimage_admin`) | `/etc/medimage/db-admin.pass` (deploy, 600) | idem |
| Mots de passe d'api et d'iam (`medimage_api`, `medimage_iam`) | magasin d'identifiants Elytron `medimage-db` (`/opt/medimage/iam/db-credentials.cs`), lu par les sources de données | idem |
| Magasin des KEK (credential store Elytron), son mot de passe masqué, répertoire de données | `/opt/medimage/api` (deploy, 700), `/opt/medimage/data` (deploy, 700) | `scripts/prod/prepare-api.sh` (deploy) |
| Copie des fichiers chiffrés et des ancrages du journal, sans les KEK | `/var/backups/medimage-files` (deploy, 700), `medimage-files-backup.service` | `bootstrap-postgres.sh` |
| Schémas (migrations `V1` à `V17`) | `middleware/api/db/migration/`, `middleware/iam/db/migration/` ; configuration `middleware/db/flyway.conf` | déploiement (`activate.sh`, outil `db-migrate.jar` livré avec la version) |

Les mots de passe sont tirés sur le serveur (`openssl rand`, 32 octets), jamais affichés, jamais passés en argument,
et **ne sortent jamais du serveur**. WildFly ne peut pas lire `/etc/medimage` (`InaccessiblePaths` dans le service
systemd) ; il lit ses deux mots de passe dans le magasin Elytron. Une relance de `bootstrap-postgres.sh` ne change
aucun mot de passe ; pour en changer un : `sudo bash scripts/prod/bootstrap-postgres.sh --renew-password <compte>`.
Pour changer celui du magasin `medimage-db`, et avec lui ceux des deux comptes : `--renew-store` (« Renouveler le magasin des
mots de passe de la base », plus bas).

### Accès SSH d'administration

Avant chaque session, ouvrir la règle temporaire de la section 3, puis `ssh <admin>@<IP>`. À la fin, même en cas d'erreur, la refermer et
vérifier. Aucune règle SSH permanente.

### Étape 1 : `bootstrap-postgres.sh` (serveur, root)

Prérequis : sections 3 et 6 faites, `medimage-wildfly` actif. Sur le serveur, en `<admin>` :

```bash
rm -rf ~/medimage-bootstrap
git clone --depth 1 https://github.com/<dépôt>.git ~/medimage-bootstrap
cd ~/medimage-bootstrap
sudo bash scripts/prod/bootstrap-postgres.sh
```

Ce que fait le script (idempotent ; toute étape en échec l'arrête avec un message ; rien de ce qui tourne n'est
cassé) :

- dépôt APT PGDG après vérification de l'empreinte de sa clé (`B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8`), paquet
  `postgresql-18`, grappe `18/main` (sommes de contrôle des pages actives par défaut en 18) ; correctifs mineurs par
  `unattended-upgrades` ;
- `conf.d/90-medimage.conf` : `listen_addresses = 'localhost'` (contrôlé ensuite par `ss -ltn` : seuls `127.0.0.1` et
  `[::1]` sont admis), `password_encryption = 'scram-sha-256'`, journal des connexions, déconnexions, échecs
  d'authentification et du DDL (`log_statement = 'ddl'`) avec heure, compte, base et adresse ; mémoire réglée pour
  une VM de 8 Go partagée avec WildFly (chaque valeur commentée dans le fichier) ; `max_connections = 50`, contrôlé
  contre les pools de `prod.properties` ;
- `pg_hba.conf` réécrit en entier : SCRAM-SHA-256 seulement, local seulement, une ligne par compte et par base, aucun
  `trust` ; seule exception, `postgres` par le socket Unix en `peer` (administration et sauvegarde) ;
- rôles NOLOGIN de `roles.conf`, comptes de connexion `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION`,
  base `medimage` possédée par `medimage_owner`, droits de `PUBLIC` retirés sur la base et le schéma `public`,
  privilèges par défaut des objets du propriétaire retirés à `PUBLIC` ; schéma `public` possédé par
  `platform_owner` (NOLOGIN) : `medimage_owner` n'y a que `USAGE, CREATE` ;
- fenêtre de migration : au repos, `medimage_owner` est `NOLOGIN` et
  membre d'aucun rôle propriétaire. Installés : le script root `/usr/local/sbin/medimage-db-window` (`open`,
  `close`, rien d'autre), sa configuration (aucun secret), la seule règle sudo de `deploy` pour la base :

  ```
  deploy ALL=(root) NOPASSWD: /usr/local/sbin/medimage-db-window open, /usr/local/sbin/medimage-db-window close
  ```

  et `medimage-db-window-boot.service` (fenêtre fermée à chaque démarrage). Le mot de passe de `medimage_owner` est
  contrôlé par une connexion, `LOGIN` le temps de ce contrôle, puis la fenêtre est refermée et l'état vérifié ;
- mots de passe (voir le tableau), puis sources de données `MedImageDS` et `MedImageIamDS` passées au magasin
  Elytron (`scripts/wildfly/iam-datasources-prod.cli` : pools de 10 et 20, validation de chaque connexion), WildFly
  rechargé, test de connexion de chaque pool ; les anciens fichiers `/opt/medimage/iam/db-*.pass` sont supprimés ;
- WildFly redémarré **une fois** (première exécution seulement) pour rendre `/etc/medimage` inaccessible ;
- sauvegarde quotidienne (voir plus bas) et une sauvegarde de contrôle tout de suite ;
- résumé : version, grappe, écoute, base, rôles (attributs interdits : colonne vide attendue), alias du magasin,
  dernière et prochaine sauvegarde. **Aucun mot de passe.**

Les migrations ne sont pas appliquées à cette étape : la base est vide.

### Étape 2 : déploiement de prod (migrations, puis clés d'iam)

Depuis le poste :

```powershell
gh workflow run cd.yml --ref main -f environment=prod
gh run watch
```

Approuver le job `prod`. Sur le serveur, rien n'est téléchargé pour la base : l'outil de migration
(`middleware/db/target/db-migrate.jar` et `lib/`, construit par Maven avec les WAR, sommes SHA-256 vérifiées à la
livraison) arrive avec la version et tourne avec le java du serveur. `activate.sh` lance, **avant la bascule** :

1. `sudo -n /usr/local/sbin/medimage-db-window open` : `medimage_owner` peut se connecter et prendre les rôles
   propriétaires ; un minuteur systemd (`medimage-db-window-close.timer`) refermera la fenêtre dans 15 min au plus,
   même si le job est tué ou si la connexion SSH coupe ;
2. `validate` : les migrations déjà appliquées n'ont pas changé (sommes, noms) ;
3. `migrate` avec `medimage_owner` : toutes les migrations en attente dans **une** transaction (`group=true`) ;
4. `info` : aucune migration en attente ni en échec ;
5. `sudo -n /usr/local/sbin/medimage-db-window close`, que les migrations aient réussi ou non (et par le piège de
   `activate.sh` sur `EXIT`, `HUP`, `INT`, `TERM`) : `NOLOGIN`, appartenances retirées, sessions coupées, état
   contrôlé ;

Avant tout cela, `activate.sh` lit le magasin de clés d'iam, sans rien y écrire. Absent, illisible ou incomplet : arrêt, ni
migration ni bascule.

Une migration en échec arrête tout avant la bascule : la fenêtre est refermée, la version active reste en service,
la base est inchangée (transaction annulée). Ensuite seulement : bascule, redéploiement, test de fumée (serveur et
internet), avec les contrôles de base décrits plus bas. Journal attendu : `OK : base à jour, fenêtre de migration
refermée : 17 migrations appliquées, dernière version V17`. Journal système :

```bash
journalctl -t medimage-db-window -t medimage-activate --since today   # ouvertures, fermetures, version, résultat
systemctl list-timers 'medimage-db-window-close*'                     # vide hors migration
sudo -u postgres psql -d medimage -Atc "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'medimage_owner'"   # f
```

Fenêtre restée ouverte (minuteur et piège en échec, cas non attendu) : en root,
`/usr/local/sbin/medimage-db-window close`, puis lire `journalctl -t medimage-db-window`.

### Étape 3 : premier tenant et premier administrateur

Sur le serveur, une fois l'étape 2 réussie :

```bash
sudo -iu deploy
```

Puis, **seule** (elle demande le mot de passe deux fois) :

```bash
bash /opt/medimage/current/scripts/prod/create-first-admin.sh --tenant-name <nom du tenant> --login <identifiant> --etab <établissement>
```

Le script vérifie que la base est à jour, puis lance `CreateAccount` de la version active avec `--create-tenant` :
tenant créé (identifiant aléatoire), puis compte `administrateur` dedans. Le mot de passe du compte est saisi sur le
terminal, **deux fois, sans écho** (12 à 128 caractères, hors liste des mots de passe courants) ; il n'est jamais
passé en argument ni en variable d'environnement, et l'outil refuse de démarrer sans terminal interactif. Un nom de
tenant déjà pris est refusé proprement : rien n'est créé (code de sortie 3).

Affichage : l'identifiant du tenant et celui du compte ; puis, **une seule fois**, l'URI `otpauth://` du TOTP et les
10 codes de secours. **Activation du TOTP, obligatoire** :

1. enregistrer l'URI dans l'application TOTP de la personne, sur son téléphone (saisie de l'URI ou du secret),
   sans capture d'écran ni copie dans un fichier ;
2. ranger les codes de secours dans un gestionnaire de mots de passe ; ils ne servent qu'une fois le TOTP confirmé ;
3. ajouter le tenant à la variable `MIT_ETABLISSEMENTS` de l'environnement `prod` (identifiant affiché par le script,
   libellé choisi), puis relancer `deploy-prod` : l'écran de connexion ne propose que les établissements de cette
   liste ;
4. première connexion sur `https://www.<domaine>/connexion` (toujours avec `www` : iam n'accepte que cette origine ;
   la PWA ouverte sur le domaine nu redirige vers `www`) : établissement, identifiant, mot de passe **et** code TOTP du
   moment. Elle est refusée sans code juste, et un code de secours y est refusé ; un code juste confirme le secret.

Ne jamais copier un secret TOTP (URI `otpauth://`) ou un code de secours ailleurs que dans l'application
d'authentification et un gestionnaire de mots de passe : ni message, ni ticket, ni capture, ni fichier.

### Comptes : ajouter, désactiver, renouveler le second facteur

**Voie normale** : écran Administration de la PWA. L'administrateur crée le compte et remet un code d'activation (24 heures, une seule
fois). La personne active son compte sur `https://www.<domaine>/activation`. Remise du code, à suivre
pas à pas : [Remettre un code d'activation](../middleware/iam/docs/iam.md#remettre-un-code-dactivation). Les outils ci-dessous servent au premier administrateur, à un administrateur bloqué et au secours.

Sur le serveur, en `deploy`, dans un terminal interactif (les outils refusent de démarrer sans terminal). Chaque
script vérifie que la base est à jour, puis lance l'outil Java de la version active (`/opt/medimage/current`). Codes
de sortie : 0 fait, 2 usage (option ou format refusé, message précis), 3 refus (rien n'est écrit). Formats :
identifiant `^[a-z0-9][a-z0-9._-]{2,63}$` (minuscules), établissement `^[A-Za-z0-9._:-]{1,32}$`, rôles parmi
`clinicien`, `specialiste`, `chercheur`, `responsable_securite`, `administrateur`, tenant en UUID canonique en
minuscules. Une option inconnue ou absente affiche l'usage.

Ajouter un compte à un tenant existant. Commande **seule** : le mot de passe est demandé deux fois, sans écho ; le secret TOTP et les codes
de secours s'affichent une fois.

```bash
bash /opt/medimage/current/scripts/prod/add-account.sh --tenant <uuid> --login <identifiant> --etab <code> --roles clinicien
```

Commandes sans saisie :

```bash
# Désactiver un compte (plus de connexion, de rafraîchissement ni de ré-authentification), puis le réactiver
bash /opt/medimage/current/scripts/prod/disable-account.sh --tenant <uuid> --login <identifiant>
bash /opt/medimage/current/scripts/prod/disable-account.sh --tenant <uuid> --login <identifiant> --enable
```

Renouveler le second facteur (téléphone perdu, codes épuisés ou divulgués). Commande seule : elle affiche des secrets une seule fois.

```bash
bash /opt/medimage/current/scripts/prod/reset-mfa.sh --tenant <uuid> --login <identifiant>
```

- **Ajout** : mêmes règles que `create-first-admin.sh`. Le compte est créé « en attente » : sa première connexion
  exige un code TOTP juste, jamais un code de secours. Un identifiant déjà pris dans le tenant, un tenant inconnu ou
  suspendu, un rôle inconnu : message précis, rien n'est créé.
- **Désactivation** : un événement d'audit `ACCOUNT_ADMIN` (motif `account_disabled`) est écrit d'abord dans la
  chaîne du tenant. Ensuite : connexion, échange de code, rafraîchissement et ré-authentification refusés ; un
  rafraîchissement présenté révoque sa famille de jetons. Un jeton d'accès déjà émis est refusé dès la requête suivante :
  l'état du compte est relu à chaque requête. `--enable` réactive (motif `account_enabled`) ; les anciennes sessions ne
  reviennent pas.
- **Second facteur** : nouveau secret TOTP en attente et 10 nouveaux codes de secours (audit `mfa_reset`) ; l'ancien
  secret et les anciens codes ne servent plus. Remettre le secret et les codes à la personne, de vive voix ou à
  l'écran, pour son application d'authentification et son gestionnaire de mots de passe ; sa prochaine connexion
  exige un code TOTP juste.
- **Remplacer un ancien administrateur** : créer le nouveau compte (`add-account.sh … --roles administrateur`),
  vérifier sa première connexion, puis désactiver l'ancien (`disable-account.sh`).

Un refus de connexion reste générique pour l'utilisateur. La raison précise (`UNKNOWN_LOGIN`, `BAD_PASSWORD`,
`BAD_TOTP`, `TOTP_REPLAY`, `RECOVERY_ON_PENDING`, `ACCOUNT_DISABLED`, `THROTTLED`, `TENANT_UNKNOWN`…) est dans le
journal de WildFly (ligne « Refus /oauth/authorize : raison=… », identifiant échappé, adresse pseudonymisée) et dans
`audit_log` (type `AUTH_FAILURE`, ressource `LOGIN_REFUSED:<raison>` ou `TOKEN_REFUSED:<raison>`) :

```bash
sudo -iu deploy grep 'Refus /oauth' /opt/medimage/wildfly/standalone/log/server.log
```

### Étape 4 : vérification de bout en bout

Sur le serveur :

```bash
systemctl is-active postgresql@18-main medimage-wildfly medimage-pg-backup.timer   # trois fois « active »
sudo ss -ltnH 'sport = :5432'                                                        # 127.0.0.1 et [::1] seulement
sudo -u postgres psql -d medimage -Atc "SELECT version, description, success FROM flyway_schema_history ORDER BY installed_rank"
sudo -u postgres psql -d medimage -Atc "SELECT name, status FROM tenant ORDER BY name"
```

Attendu : migrations 1 à 15, `success` à `t` ; le tenant plateforme, le tenant par défaut et le tenant créé à l'étape
3, `active`. Depuis un poste Linux ou WSL, le test de fumée public complet, dont le contrôle « base de données (iam) » :

```bash
bash scripts/prod/smoke-public.sh medimage-trust.dev
```

Enfin, la connexion du premier administrateur (étape 3, point 4) prouve la chaîne complète : PWA, iam, base, TOTP.

### Fonctions métier d'api : ordre des étapes

À faire **une fois**, avant d'approuver le premier déploiement qui apporte les migrations V7 à V17. L'ordre compte. Les étapes 1 et 2
clonent `main`. Le job `prod` reste en attente jusqu'à l'étape 3.

Avant l'étape 1, vérifier qu'aucun compte ne cumule `administrateur` et un autre rôle. Aucune ligne attendue ; sinon s'arrêter, V11
refuserait toutes les migrations :

```bash
sudo -u postgres psql -d medimage -Atc "SELECT tenant_id, id FROM account WHERE 'administrateur' = ANY (roles) AND cardinality(roles) > 1"
```

| # | Où | Commande | Si elle manque |
|---|---|---|---|
| 1 | serveur, root | `bootstrap-postgres.sh` (étape 1, copie à jour du dépôt) : rôles `api_owner`, `api_app`, `api_admin`, `iam_account_manager` ; copie des fichiers chiffrés et des ancrages | la migration échoue, la base et la version active restent inchangées |
| 1 bis | serveur, root | `bootstrap-postgres.sh --renew-store`, même copie du dépôt : nouveaux mots de passe pour le magasin `medimage-db`, `medimage_api` et `medimage_iam` | le mot de passe du magasin, affiché par les anciennes versions du script, reste valable |
| 2 | serveur, deploy | `prepare-api.sh` : magasin des KEK, répertoire de données, tas mémoire, HTTP/2 désactivé, filtre de désérialisation | `activate.sh` s'arrête avant la migration |
| 3 | poste | déploiement (étape 2) : V7 à V17, puis bascule | V11 refuse un compte qui cumule `administrateur` et un autre rôle : base inchangée. Sans V12 et V13, les nouveaux WAR refusent tout jeton (échec fermé) |
| 4 | serveur, deploy | `api-admin.sh` : `platform-key-new` une fois, `issuer` et `key-new` pour chaque établissement, puis un seul `key-export` | sans KEK d'établissement : import et émission refusés en 503 « service non configuré », avec audit et alerte ; sans KEK de plateforme : alerte `ANCHOR_FAILURE` chaque jour ; sans export : alerte `KEY_NOT_EXPORTED` chaque jour |
| 5 | serveur, deploy | `api-admin.sh` : politiques, relations d'échange, destinataires, protocoles, habilitations | aucun destinataire proposé ; export de recherche et extraction du lien interdits |

À la bascule qui apporte V13, chaque session déjà ouverte est refusée une fois : son jeton n'a pas de version des rôles. Les
utilisateurs rechargent la page ou se reconnectent. Prévenir, et choisir une heure creuse.

Le magasin est prêt avant la migration, mais chaque KEK est créée après : son numéro (kid) vient d'une séquence que V7
installe.

**Le compte `deploy` est à protéger comme les KEK elles-mêmes.** Accès SSH par clé seulement, réservé à la CI et à l'administration
(`middleware/api/docs/stockage.md`).

#### Renouveler le magasin des mots de passe de la base (étape 1 bis)

Jusqu'ici, `bootstrap-postgres.sh` affichait sur son terminal le mot de passe du magasin `medimage-db`. À faire une
fois l'étape 1 réussie, avant l'étape 2, à une heure creuse : **le service est coupé une minute environ**. Dans la copie du dépôt de
l'étape 1, contrôler d'abord que la correction est là (réponse attendue : `1` ; sinon s'arrêter) :

```bash
cd ~/medimage-bootstrap
grep -c 'read-attribute(name=location)' scripts/wildfly/iam-datasources-prod.cli
```

Puis, **seule** (elle attend une réponse) :

```bash
sudo bash scripts/prod/bootstrap-postgres.sh --renew-store
```

Le script demande de taper `oui` avant toute action ; toute autre réponse l'arrête sans rien changer. Attendu à la fin :
`mot de passe de medimage_api : nouveau`, la même ligne pour `medimage_iam`, puis `OK : MedImageDS se connecte` et
`OK : MedImageIamDS se connecte`. Aucun mot de passe n'est affiché.

Si le script s'arrête en route (connexion perdue, erreur), **relancer la même commande** : elle reprend tout, quelle que soit l'étape
atteinte. D'ici là, la connexion et les envois d'images peuvent rester coupés. Effacer ensuite toute ancienne sortie du script gardée
dans un fichier ou une capture. Ne pas lancer `read-resource` sur ce magasin dans `jboss-cli` : il afficherait le nouveau mot de passe.

#### Étape 2

En `<admin>` ; WildFly redémarre une fois (quelques secondes de coupure). Relancer ne change rien :

```bash
sudo -iu deploy
git clone --depth 1 https://github.com/<dépôt>.git /opt/medimage/install-src
MIT_DOMAIN=medimage-trust.dev bash /opt/medimage/install-src/scripts/prod/prepare-api.sh
rm -rf /opt/medimage/install-src
exit
```

Étape 4, dans un terminal :

```bash
sudo -iu deploy
a=/opt/medimage/current/scripts/prod/api-admin.sh
bash $a platform-key-new            # une fois : ancre le journal de la plateforme et des établissements sans clé
bash $a issuer --tenant <uuid> --label "<libellé pseudonyme>"
bash $a key-new --tenant <uuid>
bash $a keys --tenant <uuid>        # attendu : « actif, KEK conforme au registre »
bash $a platform-keys               # même contrôle pour la plateforme
bash $a --help                      # politique, échanges, annuaire, protocoles, habilitations
exit
```

Puis l'export (« KEK » plus bas), une seule fois pour toutes les clés.

Étape 5, en `deploy` aussi. Une relation d'échange va dans **un seul sens** ; les deux établissements ont déjà leur KEK :

```bash
a=/opt/medimage/current/scripts/prod/api-admin.sh
bash $a exchange --tenant <émetteur> --to <destinataire> --flow clinique --active on
bash $a recipient-add --tenant <émetteur> --to <destinataire> --login <identifiant> --flow clinique \
    --label "<libellé pseudonyme>" --institution "<établissement>"
bash $a second-person --tenant <uuid> --active on   # RONI validée par une autre personne ; désactivé par défaut
bash $a policy --tenant <uuid> --degraded on        # copie non marquée, selon la cause ; permise à la déclaration
bash $a burned-in --tenant <uuid> --active on       # aussi, avec un motif : annotation, overlay, zone utile trop petite, RONI refusée ; interdit par défaut
bash $a unmarked-copies --tenant <uuid> --accept off   # chez le destinataire : refuser toute copie non marquée
```

Fermer la relation (`exchange … --active off`) arrête les émissions suivantes, même déjà en file. **Les copies reçues
restent lisibles** : elles appartiennent au dossier de l'établissement destinataire. La fermeture est inscrite dans les deux
journaux (`EXCHANGE_CLOSED`).

Recherche et réidentification, par défaut fermées :

```bash
bash $a exchange --tenant <émetteur> --to <laboratoire> --flow recherche --active on
bash $a recipient-add --tenant <émetteur> --to <laboratoire> --login <chercheur> --flow recherche \
    --label "<libellé pseudonyme>" --institution "<établissement>"
bash $a protocol-add --tenant <émetteur> --laboratory <id du destinataire> --label "<libellé>" --token off
bash $a capability --tenant <émetteur> --login <clinicien> --capability export_recherche --active on
bash $a capability --tenant <émetteur> --login <clinicien> --capability extraction_lien --active on
```

`--token on` seulement si le protocole permet de réidentifier : la copie porte alors la référence de dossier chiffrée.

#### Serveur déjà en service : filtre de désérialisation, V16 et V17

À faire **une fois**, avant d'approuver le déploiement qui apporte V16 et V17. Aucun nouveau rôle : `bootstrap-postgres.sh` n'est pas à
relancer.

1. En `<admin>`, relancer l'étape 2 ci-dessus (`prepare-api.sh`, copie à jour du dépôt), à une heure creuse : WildFly redémarre une fois. Attendu :
   `filtre de désérialisation modifié`, puis `OK : serveur prêt pour api`. Relancer ne change rien. Sans cette étape, `activate.sh`
   s'arrête avant la migration : base et version active inchangées.
2. Approuver le déploiement. Attendu : `17 migrations appliquées, dernière version V17`, puis, au test de fumée,
   `filtre de désérialisation actif dans la JVM de WildFly`.
3. Se connecter en responsable sécurité et ouvrir l'écran Alertes.
4. Se connecter en administrateur : les quatre quotas d'import sont dans l'écran Administration. Les adapter si l'établissement importe plus de
   200 fichiers ou 2 Gio par personne et par jour.

Si la base ne répond plus après l'étape 1, lire `journalctl -u medimage-wildfly` : `filter status: REJECTED` nomme une classe refusée. Ne pas
élargir le filtre sur le serveur. Retirer le bloc `medimage-serial` de `/opt/medimage/wildfly/bin/standalone.conf`, redémarrer le service, puis
corriger la liste dans le dépôt.

**Retour arrière.** La base reste en V17 et la version précédente démarre avec elle. Mais si une nouvelle alerte ou un résumé de refus est déjà
au journal, son écran Alertes et sa vérification du journal échouent sur ces entrées : elle ne les connaît pas. Rien n'est perdu ni altéré.
Remettre la version suivante dès que possible.

### Quand une alerte arrive

Pour le **responsable sécurité** de l'établissement. L'écran Alertes montre la règle, le compte et le nombre de fois ; la corrélation retrouve
l'événement dans l'écran Audit. Joindre la personne **au numéro de l'annuaire**, jamais à celui d'un message.

| Alerte | D'abord | Ensuite |
|---|---|---|
| **`SUCCESS_AFTER_FAILURES`**, tout de suite | Appeler la personne : « Est-ce vous, à cette heure ? » | **Non, ou injoignable** : faire désactiver le compte par un administrateur ; ses sessions se ferment aussitôt. Lire dans le journal ce que le compte a fait depuis. Puis « Mot de passe oublié » et nouveau second facteur, en main propre. **Oui** : noter, rien d'autre |
| `ORIGIN_FAILURES` | Chercher une alerte `SUCCESS_AFTER_FAILURES` à la même heure : si oui, la traiter d'abord | Donner le pseudonyme `origine.…` à l'exploitant : il le retrouve dans le journal du serveur (`ip=…`) et peut bloquer l'origine en amont |
| `A1`, `A1B` | Appeler la personne | Ce n'est pas elle : son mot de passe a pu fuiter, le faire changer. Rien ne presse tant qu'aucune connexion n'a réussi : le ralentissement freine les essais |
| `A5` | Lire la précision : `.a…` rôle donné, `.r…` rôle retiré, `.mfa` second facteur, `.pwd` mot de passe oublié, `.aad` rôle administrateur donné, à la création ou ensuite, `.on` administrateur réactivé ; sans précision : réglage ou quota | Demander à l'administrateur qui l'a fait, et pourquoi. Personne ne le reconnaît : désactiver le compte visé **et** celui de l'administrateur |
| `EMISSION_LIMITED` | Appeler le clinicien : une copie attendue n'est pas partie | La faire renvoyer, ou émettre par un collègue. Il n'a rien demandé : traiter comme un compte pris |
| `A2`, `A3`, `A4` | Appeler la personne : fichiers refusés, extractions refusées, copies non marquées | Besoin réel : l'aider à préparer ses fichiers, ou revoir sa demande. Sinon : traiter comme un compte pris |
| `LIMIT_EXCEEDED` | Appeler la personne | Besoin réel (`quota_cpt`, `quota_etab`) : l'administrateur relève le quota. Sinon : traiter comme un compte pris |

- Précision « autres » : plus de dix cas en une heure pour cette règle. C'est une vague : prévenir l'exploitant tout de suite.
- Un administrateur désactive un compte dans l'écran Administration ; sans administrateur, `disable-account.sh` sur le serveur.
- Compte administrateur en cause : passer par un autre administrateur, ou par le serveur.
- Ne rien effacer. Noter l'heure, la corrélation, la personne jointe et la décision.
- Établissement inconnu ou absent : l'alerte est sur la chaîne de la plateforme, sans écran. L'**exploitant** la lit avec
  `api-admin.sh journal-verify`, chaque semaine et après toute vague.

### Mémoire d'une VM de 8 Go

Une VM de 8 Go donne environ 7 900 Mio au système. Pire cas, chaque ligne à son maximum en même temps :

| Poste | Maximum | Origine du chiffre |
|---|---|---|
| WildFly, tas | 2 560 Mio | `-Xmx2560m` ; pic mesuré sur 5 passages : 1 283 à 1 696 Mio (66 %) ; 1 753 Mio au plus depuis le début des mesures |
| WildFly, hors tas (classes, code compilé, piles, tampons) | 500 Mio | estimé ; processus entier mesuré à 2 916 Mio au plus |
| PostgreSQL, cache partagé | 1 024 Mio | `shared_buffers` |
| PostgreSQL, 50 connexions | 900 Mio | estimé : 10 Mio chacune, plus un `work_mem` de 8 Mio |
| PostgreSQL, 3 nettoyages automatiques | 768 Mio | `maintenance_work_mem` de 256 Mio chacun |
| Outil d'administration ou de migration | 600 Mio | `-Xmx512m`, un seul à la fois |
| Système, sshd, journaux, sauvegarde | 500 Mio | estimé |
| **Total** | **6 850 Mio** | **reste environ 1 000 Mio pour le cache de fichiers** |

En usage courant, il reste bien plus : les pools de WildFly ouvrent 30 connexions au plus, et les nettoyages sont rares.
Ne pas augmenter le tas sans agrandir la VM. À contrôler sur le serveur après le premier envoi de grandes images :

```bash
free -m
systemctl status medimage-wildfly --no-pager | grep Memory
```

### KEK : exporter, garder hors ligne, restaurer

**À faire après chaque nouvelle clé** : `key-new` ou `platform-key-new` ici, « Renouveler » ou « Créer une clé » dans l'écran
Clés de la PWA. La base garde la date du dernier export de chaque KEK, jamais son contenu. Tant qu'une clé active n'en a pas,
une alerte `KEY_NOT_EXPORTED` est levée chaque jour. `keys` et `platform-keys` montrent la date. Elle dit que le fichier a été
écrit, pas qu'il a été mis à l'abri : les étapes 1 à 4 restent à la main. Le responsable sécurité prévient la personne qui garde l'export. Sans export, la perte du serveur rend tous les fichiers et toutes les copies émises
illisibles, même avec les sauvegardes : elles ne contiennent jamais les KEK.

Exporter, sur le serveur en `deploy`. Commande **seule** : elle demande la phrase de passe deux fois.

```bash
bash /opt/medimage/current/scripts/prod/api-admin.sh key-export --file ~/kek-$(date +%Y%m%d).kek
```

La phrase de passe a 20 caractères au moins. Le fichier n'est lisible que par `deploy`. Puis :

1. en `<admin>`, déplacer le fichier : `sudo mv ~deploy/kek-*.kek ~/ && sudo chown "$USER" ~/kek-*.kek` ;
2. le copier sur le poste avec `scp`, puis sur deux supports hors ligne ;
3. le supprimer du serveur : `shred -u ~/kek-*.kek` ;
4. garder la phrase de passe ailleurs que le fichier. Perdue, elle ne se retrouve pas : refaire un export.

Restaurer, sur un serveur neuf, **dans cet ordre** :

1. installer WildFly, PostgreSQL et déployer (sections 3 à 6, `prepare-api.sh` compris) ;
2. restaurer la base : le registre des clés publiques sert à contrôler les KEK ;
3. recopier les fichiers chiffrés de `/var/backups/medimage-files/` dans `/opt/medimage/data/files/` (deploy, 700 et
   600) ;
4. `api-admin.sh key-restore --file <export>`, seule (elle demande la phrase de passe) : une KEK qui ne correspond pas au registre est refusée, rien n'est
   écrit ;
5. `api-admin.sh keys --tenant <uuid>` pour chaque établissement ; supprimer l'export du serveur ;
6. recopier `anchors/` et `anchors-copy/` de `/var/backups/medimage-files/` dans `/opt/medimage/data/` (deploy, 700 et 600), puis
   `api-admin.sh journal-verify`. Une base restaurée plus ancienne que le dernier ancrage donne une anomalie : c'est attendu,
   et à noter par écrit.

Essai sans toucher à la production : test `ApiAdminPostgresTest.exportAndRestore` et banc `e2e-iam`. Une fois par an,
refaire l'essai avec le vrai export, sur une machine jetable.

### Journal d'audit : contrôles quotidiens et ancrages

WildFly s'en charge, sans minuterie à installer : premier passage 10 minutes après le démarrage, puis toutes les heures. Chaque jour
(UTC), pour chaque établissement et pour la plateforme :

1. la chaîne du journal est vérifiée en entier ;
2. si elle est intègre, l'empreinte de sa tête est signée et écrite hors de la base, dans `/opt/medimage/data/anchors/<uuid>` et
   `/opt/medimage/data/anchors-copy/<uuid>` ; la clé est celle de l'établissement, sinon celle de la plateforme ;
3. chaque original chiffré est relu et comparé à son empreinte ;
4. l'export hors ligne de la clé active est contrôlé.

Une fois par jour aussi, les fichiers chiffrés de plus de 24 heures qu'aucune ligne ne désigne sont comptés, et chaque nouveau est
inscrit au journal de la plateforme avec son identifiant. **Aucun n'est supprimé.**

Un échec lève une alerte dans l'écran Alertes et une ligne dans le journal du serveur. Les alertes de la **plateforme** (fichiers
orphelins, sa clé, sa chaîne) n'ont pas d'écran : `journal-verify` montre celles des 7 derniers jours. La lancer chaque semaine.

**À la main**, à tout moment et après chaque restauration, en `deploy` :

```bash
bash /opt/medimage/current/scripts/prod/api-admin.sh journal-verify   # code 0 : tout est intègre ; 3 : anomalie
```

La commande contrôle toutes les chaînes, y compris celle de la plateforme et la chaîne historique du tenant par défaut.

**Fichiers orphelins.** Un arrêt brutal pendant un import peut en laisser un. Avant toute décision, vérifier que la base n'a pas été
restaurée d'une sauvegarde plus ancienne que ces fichiers : dans ce cas, ils sont peut-être les seuls exemplaires d'originaux.

**Mettre la copie des ancrages hors du serveur : réglage `medimage.anchors.copy.path`.** Par défaut, les deux dossiers sont sur le
disque du serveur : qui le contrôle peut effacer les deux. Un second disque de la même VM ne suffit pas. Il faut un support **hors du
serveur**, monté dans un dossier : partage de fichiers d'un compte de stockage séparé, avec un accès différent de celui de la VM et des
instantanés que la VM ne peut pas supprimer. Exemple : partage Azure Files, monté par `/etc/fstab` avec
`uid=deploy,gid=deploy,dir_mode=0700,file_mode=0600,nosuid,nodev,noexec,_netdev` ; sa clé d'accès dans un fichier root, 600.

Créer le point de montage en root, et le laisser à root (755) : si le partage n'est pas monté, `deploy` ne peut alors rien y écrire, et
l'alerte `ANCHOR_FAILURE` est levée au lieu d'une copie silencieuse sur le disque du serveur. L'application exige un chemin absolu, un
dossier de `deploy` fermé aux autres (700), et refuse un lien. Une fois le partage monté :

```bash
mountpoint <dossier monté>          # doit répondre « is a mountpoint » : sinon la copie resterait sur le disque du serveur
sudo -iu deploy
mkdir -m 700 <dossier monté>/anchors-copy
cp -r /opt/medimage/data/anchors-copy/. <dossier monté>/anchors-copy/
/opt/medimage/wildfly/bin/jboss-cli.sh --connect \
    --command='/system-property=medimage.anchors.copy.path:add(value=<dossier monté>/anchors-copy)'
bash /opt/medimage/current/scripts/prod/api-admin.sh journal-verify
exit
```

Le réglage vaut tout de suite, sans redémarrage. Cette procédure n'a pas encore été essayée sur un vrai partage. `update-wildfly.sh`
garde ce réglage et contrôle qu'il est toujours là ; s'il manque, la mise à jour est annulée et l'ancienne version repart. La sauvegarde quotidienne ne copie plus ce dossier, déjà hors du serveur.

L'empreinte de tête est aussi écrite dans le journal du serveur (`journalctl -u medimage-wildfly`), chaque jour : la recopier hors du
serveur de temps en temps rend une réécriture du journal détectable même si le serveur entier est pris.

**Une anomalie** : ne rien redémarrer ni corriger. Copier la base, les deux dossiers d'ancrage et le journal du serveur, puis prévenir le
responsable sécurité.

### Clé compromise : ordre des gestes

Dans l'écran Clés, en responsable sécurité. Révoquer la clé active **bloque aussitôt l'import et l'émission** (503) :

1. révoquer la clé, avec le motif ;
2. créer aussitôt une nouvelle clé (« Créer une clé ») ;
3. exporter les KEK (ci-dessus) ;
4. réémettre les copies dont l'émission n'est pas au registre : elles sont maintenant refusées.

La révocation est définitive. La KEK reste dans le magasin : les fichiers déjà chiffrés restent lisibles.

### Étape 5 : restaurer une sauvegarde dans une base de test

Sauvegarde : `medimage-pg-backup.timer` chaque nuit (02:30 UTC, rattrapée au démarrage si la VM était arrêtée),
`pg_dump -Fc` contrôlé par `pg_restore --list` avant d'être gardé, rôles sans mot de passe
(`pg_dumpall --globals-only --no-role-passwords`), dans `/var/backups/medimage/` (postgres, 700), **7 jours gardés**.
Après chaque sauvegarde réussie, `medimage-files-backup.service` copie les nouveaux fichiers chiffrés et les ancrages du journal dans
`/var/backups/medimage-files/` : tout fichier cité par la base sauvegardée y est. Rien n'y est supprimé : surveiller
l'espace disque (les fichiers occupent deux fois leur taille).
**Aucune copie hors du serveur pour l'instant** : la perte du disque de la VM perd aussi les sauvegardes (voir « Ce
qui n'est pas automatisé »).

Restauration de la dernière sauvegarde dans une base jetable, puis contrôle et suppression (à faire après chaque
changement de schéma, et au moins une fois par mois) :

```bash
f="$(sudo -u postgres bash -c 'ls -1t /var/backups/medimage/medimage-*.dump | head -n 1')"; echo "$f"
sudo -u postgres createdb -T template0 -E UTF8 -O medimage_owner medimage_restore_test
sudo -u postgres pg_restore --exit-on-error -d medimage_restore_test "$f"
sudo -u postgres psql -d medimage_restore_test -Atc "SELECT max(version::int) FROM flyway_schema_history WHERE success"
sudo -u postgres psql -d medimage_restore_test -Atc "SELECT (SELECT count(*) FROM tenant), (SELECT count(*) FROM audit_log)"
sudo -u postgres dropdb medimage_restore_test
```

Attendu : `15` (dernière migration), puis des nombres égaux à ceux de `medimage` au moment de la sauvegarde. Aucun
compte d'application ne peut se connecter à `medimage_restore_test` (`pg_hba.conf` : base `medimage` seulement).

### Migrations : règles

- **Immuables.** Une migration publiée sur `main` ne change plus jamais, et n'est jamais supprimée ni renommée. Le
  job CI « migrations immuables » compare chaque `V*.sql` de `main` avec la branche et échoue au moindre écart ;
  Flyway refuserait de toute façon sa somme au déploiement (`validate`). Une erreur se corrige par une
  nouvelle migration.
- **Nommage.** `V<n>__<description>.sql`, `n` plus grand que toutes les versions publiées, unique sur les deux
  dossiers (une seule base) ; `outOfOrder=false`.
- **Retour arrière = code seulement.** Le retour arrière automatique (`rollback.sh`) remet la version précédente du
  code ; la base garde les migrations appliquées. Il n'existe aucune migration d'annulation. D'où la règle
  **étendre, utiliser, retirer** :
  1. *étendre* : une migration n'ajoute que ce que l'ancien code ignore sans erreur (table, colonne nullable ou avec
     valeur par défaut, index, fonction nouvelle) ;
  2. *utiliser* : une version ultérieure du code s'en sert ;
  3. *retirer* : l'ancien élément (colonne, table, contrainte) n'est supprimé que par une migration **plus tard**,
     quand ni la version active ni la version précédente (`previous`, cible du retour arrière) ne l'utilisent plus.
  Un renommage devient donc : ajout du nouvel élément, code qui écrit les deux et lit le nouveau, recopie, puis
  retrait de l'ancien deux versions plus tard.
- **Rôles.** Une migration ne crée pas de compte de connexion et ne donne aucun droit à `PUBLIC`. Un nouveau rôle
  NOLOGIN s'ajoute d'abord à `middleware/db/roles.conf` (relancer `bootstrap-postgres.sh` avant le déploiement), car
  `medimage_owner` n'a pas `CREATEROLE`. Un nouveau rôle propriétaire (« oui ») entre aussi dans la fenêtre de
  migration : `bootstrap-postgres.sh` réécrit `/usr/local/lib/medimage/db-window.conf`.

## 7. Vérifications finales

- SSL Labs : https://www.ssllabs.com/ssltest/analyze.html?d=api.medimage-trust.dev — objectif **A+** (TLS 1.3 seul,
  HSTS d'au moins 6 mois, CAA). Refaire pour `iam`, `medimage-trust.dev`, `www` et `admin`.
- Security Headers : https://securityheaders.com/?q=https://www.medimage-trust.dev&followRedirects=on (et l'hôte
  d'api).
- `curl` depuis le poste :

```powershell
curl.exe -sS https://api.medimage-trust.dev/api/health
curl.exe -sS https://iam.medimage-trust.dev/health
curl.exe -sS https://iam.medimage-trust.dev/.well-known/jwks.json
curl.exe -sS https://iam.medimage-trust.dev/.well-known/oauth-authorization-server
curl.exe -sSI https://www.medimage-trust.dev/ | Select-String strict-transport-security
curl.exe -sS --tlsv1.2 --tls-max 1.2 https://api.medimage-trust.dev/api/health   # doit échouer
```

- Depuis un poste Linux ou WSL, tout le test de fumée public :
  `bash scripts/prod/smoke-public.sh medimage-trust.dev`.

## 8. Arrêt et redémarrage de la VM (économie de crédit)

```powershell
az vm deallocate -g <rg> -n <vm>   # arrêt et libération : plus de facturation du calcul
az vm start -g <rg> -n <vm>
```

Avec une adresse IP publique **statique**, l'adresse est conservée : rien à changer dans le DNS ni dans
`PROD_HOST` / `PROD_KNOWN_HOSTS`. Avec une adresse dynamique, elle change au redémarrage : passer l'adresse en
statique (`az network public-ip update -g <rg> -n <nom de l'IP> --allocation-method Static`) avant le premier arrêt.

Redémarre seul : WildFly (service `medimage-wildfly`, activé), sshd, `fail2ban`, `unattended-upgrades` et le minuteur
de renouvellement `certbot.timer` (un renouvellement manqué pendant l'arrêt est rattrapé : le minuteur est persistant,
et certbot renouvelle 30 jours avant l'échéance). Après `az vm start`, vérifier :

```powershell
curl.exe -sS https://api.medimage-trust.dev/api/health
```

Une VM arrêtée plus de 30 jours avec un certificat proche de l'échéance peut servir un certificat expiré au
redémarrage, le temps que `certbot.timer` passe (au plus 12 h) : lancer alors `sudo certbot renew` sur le serveur.
Pendant l'arrêt, un job `deploy-prod` approuvé échoue (SSH injoignable) sans rien changer sur le serveur.

## Ce qui n'est pas automatisé

- Copie des sauvegardes de la base et des fichiers chiffrés **hors du serveur** : à prévoir. Azure Backup de la VM, ou copie chiffrée vers
  un compte de stockage à rétention immuable.
- Export des KEK après chaque nouvelle clé (outil ou écran Clés), et sa conservation hors ligne : à la main, « KEK ». Une alerte
  quotidienne signale une clé active jamais exportée.
- Copie des ancrages du journal hors du serveur (`medimage.anchors.copy.path`) : à la main, « Journal d'audit ».
- Suppression et durée de conservation des images : rien ([état d'avancement](etat-avancement.md#ce-qui-reste)).
- Lancement de `bootstrap-postgres.sh` (root, une fois, puis à chaque changement de `roles.conf`) et de
  `create-first-admin.sh` (une fois) : à la main, « Base de données », étapes 1 et 3.
- Contrôle de restauration d'une sauvegarde : à la main, « Base de données », étape 5.
- Le préchargement HSTS (`preload`) : à décider une fois la prod stable.
- Redémarrage automatique après une mise à jour du noyau : non activé ; surveiller `/var/run/reboot-required` et
  redémarrer à la main (WildFly repart seul).
