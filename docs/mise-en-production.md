# Mise en production

Procédure complète, dans l'ordre, pour une VM Azure Ubuntu 24.04 neuve et le domaine `medimage-trust.dev` (zone
gérée par Cloudflare). Commandes PowerShell côté poste, bash côté serveur. Aucun secret n'est écrit dans le dépôt :
jeton Cloudflare, clés SSH, mots de passe et adresse IP du serveur restent sur le serveur, dans GitHub ou sur le poste.

Hôtes servis par WildFly (voir `scripts/README.md`) :

| Nom | Rôle |
|---|---|
| `api.medimage-trust.dev` | api (santé : `https://api.medimage-trust.dev/api/health`) |
| `iam.medimage-trust.dev` | iam, hôte distinct (dossier v2.6, §7.1) ; émetteur des jetons `https://iam.medimage-trust.dev` |
| `www.medimage-trust.dev` | PWA |
| `admin.medimage-trust.dev` | PWA d'administration |
| `medimage-trust.dev` | domaine nu : hôte par défaut (PWA) ; ni api ni iam n'y répondent |

Dans les commandes, remplacer `<IP>` par l'adresse publique de la VM, `<rg>` par son groupe de ressources, `<vm>` par
son nom, `<admin>` par le compte d'administration de la VM, `<dépôt>` par `<propriétaire>/MedImage-Trust` (sortie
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
foreach ($n in "medimage-trust.dev","www.medimage-trust.dev","api.medimage-trust.dev","admin.medimage-trust.dev") {
  Resolve-DnsName $n -Type A -Server 1.1.1.1 | Select-Object Name, IPAddress
}
Resolve-DnsName medimage-trust.dev -Type CAA -Server 1.1.1.1
Resolve-DnsName medimage-trust.dev -Type A -Server 1.1.1.1 -DnssecOk | Select-Object Name, Type
```

Attendu : les quatre noms donnent `<IP>` ; les CAA ne citent que `letsencrypt.org` (et `iodef`) ; la troisième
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

Avant tout, côté Azure : dans le NSG de la VM, supprimer la règle SSH ouverte à `Any` créée avec la VM, et ouvrir
TCP 80 et 443 depuis `Internet`. Pour l'administration, une règle SSH limitée à l'adresse du poste :

```powershell
$rg = "<rg>"; $nsg = "<nom du NSG>"
$myIp = (Invoke-RestMethod https://api.ipify.org)
az network nsg rule list -g $rg --nsg-name $nsg -o table      # repérer la règle SSH ouverte à tous
az network nsg rule delete -g $rg --nsg-name $nsg -n SSH       # nom donné par le portail (CLI : default-allow-ssh)
az network nsg rule create -g $rg --nsg-name $nsg -n admin-ssh --priority 300 --direction Inbound --access Allow `
  --protocol Tcp --source-address-prefixes "$myIp/32" --destination-port-ranges 22
az network nsg rule create -g $rg --nsg-name $nsg -n https --priority 320 --direction Inbound --access Allow `
  --protocol Tcp --source-address-prefixes Internet --destination-port-ranges 80 443
```

Le compte `<admin>` doit déjà se connecter par clé (le script refuse de continuer sinon, pour éviter de perdre
l'accès). Sur le serveur, en `<admin>` :

```bash
# Jeton Cloudflare : fichier créé à la main, jamais par le script, jamais dans le dépôt.
sudo install -d -m 700 -o root -g root /root/.secrets
sudo bash -c 'umask 077; read -rsp "Jeton Cloudflare : " t; echo; printf "dns_cloudflare_api_token = %s\n" "$t" > /root/.secrets/cloudflare.ini'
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
```

`PROD_HOST` doit être écrit exactement comme le premier champ de `PROD_KNOWN_HOSTS`. `PROD_USER` est une
**variable** (un secret `deploy` serait masqué partout dans les journaux) : si un ancien secret du même nom existe,
le supprimer (`gh secret delete PROD_USER --env prod`). Ensuite :

- supprimer le secret `CERTBOT_DNS01_MEDIMAGE_TRUST_PROD` de l'environnement `production` : le jeton Cloudflare ne
  sert que sur le serveur, et `deploy-prod` ne le lit pas ;
- supprimer la clé privée de déploiement du poste si elle n'y sert plus :
  `Remove-Item "$env:USERPROFILE\.ssh\medimage_deploy_prod"`.

## 6. Premier `install-wildfly.sh prod`, puis premier `deploy-prod`

Sur le serveur, en `<admin>`, une fois. iam attend deux mots de passe de comptes PostgreSQL ; tant qu'aucune base
n'existe, en générer deux (ils sont gardés dans `/opt/medimage/iam/db-*.pass`, 600, et serviront à créer les comptes) :

```bash
sudo -iu deploy
git clone --depth 1 https://github.com/<dépôt>.git /opt/medimage/install-src
cd /opt/medimage/install-src
export MIT_DOMAIN=medimage-trust.dev
export MEDIMAGE_DB_API_PASSWORD="$(openssl rand -hex 24)" MEDIMAGE_DB_IAM_PASSWORD="$(openssl rand -hex 24)"
bash scripts/install-wildfly.sh prod
systemctl status medimage-wildfly --no-pager
exit
```

`install-wildfly.sh prod` vérifie la somme de WildFly, reprend le magasin TLS préparé par `bootstrap-server.sh`, prépare iam, applique les `.cli`
(dont `hsts.cli`), puis confie WildFly au service systemd. Sans base de données, iam refuse les connexions, mais santé
et jeu de clés répondent : le test de fumée passe.

Puis, depuis le poste, le premier déploiement (ou attendre le prochain push sur `main`) :

```powershell
gh workflow run cd.yml --ref main -f environment=prod
gh run watch
```

Approuver le job `prod` dans l'onglet Actions. Au premier déploiement, il n'y a pas de version précédente : un échec
ne peut pas être annulé automatiquement (le job le dit). Ensuite, supprimer la copie d'installation :
`sudo rm -rf /opt/medimage/install-src ~/medimage-bootstrap`.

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

- PostgreSQL de prod (base, comptes `medimage_api` et `medimage_iam`, schémas d'api et d'iam) : hors de ce script.
- Le premier compte administrateur d'iam : `scripts/iam/create-account.sh`, une fois la base prête.
- Le préchargement HSTS (`preload`) : à décider une fois la prod stable.
- Redémarrage automatique après une mise à jour du noyau : non activé ; surveiller `/var/run/reboot-required` et
  redémarrer à la main (WildFly repart seul).
