# KEK, fichiers chiffrés, file de traitement

## KEK

Une KEK par établissement et par kid. Toutes les autres clés en sont dérivées ([`crypto.md`](crypto.md)).

| Élément | Où |
|---|---|
| Octets des KEK | credential store Elytron `/opt/medimage/api/kek-store.cs` (PKCS#12, 600), alias `mit-kek-<kid>` ; ressource `medimage-api-keks` |
| Mot de passe du magasin | masqué (`MASK-…`) dans `/opt/medimage/api/kek-store.cs.mask` (600) et dans `standalone.xml` ; jamais écrit en clair |
| Numéros, appartenance, état, date du dernier export | table `kek_key` ; plateforme : `platform_kek` |
| Clés publiques | table `signing_key` |

`KekStore` lit le fichier et le relit quand il change. `TenantKeyProvider` n'accorde une KEK qu'après avoir vérifié en
base que son kid appartient à l'établissement : le kid d'un autre est refusé comme un kid inconnu. Seule exception,
`DepositKeyProvider` : la KEK du destinataire d'une émission permise, donnée par la base, pour chiffrer sa copie.

KEK absente : **503** « service non configuré », sans `Retry-After`, avec un événement d'audit et une alerte. La réponse ne
dit pas ce qui manque ; le journal le dit (`kek_active`, `kek_magasin`, `kek_destinataire`, `emetteur`).

**KEK de la plateforme** (`api-admin.sh platform-key-new`) : même magasin, même séquence de kid, même export. Elle signe les ancrages des
journaux sans clé d'établissement ([`audit.md`](audit.md)) et ne chiffre aucun fichier.

Une KEK n'est jamais remplacée ni supprimée. Rotation : `api-admin.sh key-new` ou l'écran Clés crée un kid ; l'ancien ne
sert plus qu'à lire et à vérifier. **Un nouvel export hors ligne est à faire après chaque nouvelle clé.**

Le magasin est créé vide par `prepare-api.sh` (`KekStoreInit`), avec un mot de passe tiré au hasard et aussitôt masqué.
`api-admin.sh` et api y écrivent (`KekStore.add`, fichier remplacé d'un coup) : l'écran Clés crée une KEK, sans jamais la montrer. La ressource Elytron est en lecture seule (`modifiable=false`) : ne jamais ajouter d'alias
par `jboss-cli`, la KEK n'aurait ni ligne en base ni trace d'audit.

**Le masquage n'est pas une protection.** Il est réversible : le sel et le nombre de tours sont écrits à côté. Il évite
seulement un mot de passe lisible d'un coup d'œil. Sur un seul serveur, la prise du compte `deploy` donne les KEK, donc
tous les fichiers. Ce qui protège vraiment : les droits du compte `deploy`, l'accès SSH par clé, l'export hors ligne.

**Amélioration prévue en v2 : Azure Key Vault.** La KEK resterait dans le coffre, et le serveur demanderait le
déchiffrement sans jamais la lire. Rien n'est commencé.

iam garde son key-store PKCS#12 et son mot de passe dans un fichier 600.

## Export et restauration

Sans export, la perte du serveur rend **tous** les fichiers et toutes les copies émises illisibles. L'export est un
fichier chiffré par une phrase de passe : Argon2id (256 Mio, 3 passes), puis AES-256-GCM (`KekArchive`). La restauration
dérive la clé publique de chaque KEK et la compare au registre : une KEK fausse est refusée, rien n'est écrit.
La base garde la date du dernier export de chaque KEK, jamais son contenu (`exported_at`, écrite par `kek_exported()`, réservée à
l'outil). Une KEK absente du registre ou différente n'est pas datée. Date impossible à écrire : l'export est retiré et refusé. Une clé
active sans date lève `KEY_NOT_EXPORTED` chaque jour. Une base restaurée d'une sauvegarde plus ancienne que l'export peut avoir perdu la
date : refaire l'export.

Procédure : `docs/mise-en-production.md`, « KEK ». Tests : `KekArchiveTest`, `ApiAdminPostgresTest.exportAndRestore`, et
le banc `e2e-iam`, qui restaure dans un magasin vide.

## Fichiers

`EncryptedFileStore` écrit chaque fichier dans `/opt/medimage/data/files/<2 caractères>/<UUID aléatoire>`.

- Contenu : nonce, chiffré, étiquette ; clé propre au fichier, liée à son identifiant et au kid.
- Aucun nom d'origine, aucune métadonnée, aucun établissement sur le disque.
- Répertoires 700, fichiers 600. Refus si la racine est ouverte au groupe, est un lien, ou se trouve dans `releases/` ou
  un site publié.
- Fichier temporaire, synchronisation, renommage : un fichier visible est complet.
- Fichier d'abord, ligne en base ensuite ; si la base refuse, le fichier est supprimé.

Chaque jour, api relit tous les originaux et les compare à leur empreinte ([`audit.md`](audit.md)).

Les fichiers temporaires de plus d'une heure sont supprimés au démarrage d'api.

Un arrêt brutal entre les deux laisse un fichier chiffré sans ligne. Contrôle quotidien (`DailyChecks`) : les fichiers complets de plus de
24 heures que ni une image, ni une émission, ni une réception ne désigne sont comptés (`ORPHANS_CHECKED`, `orphans:<contrôlés>.<orphelins>`)
et chaque nouveau est inscrit une seule fois avec son identifiant (`ORPHAN_FILE`, 100 par jour au plus). Alerte `ORPHAN_FILES` tant qu'il
en reste. **Aucun n'est supprimé.** Un fichier plus récent est ignoré : un import peut être en cours. Aucune suppression ni durée de conservation en v1 : écart noté dans `docs/revue-coherence.md`, section 16.

## Mémoire et file

- Tas explicite : `-Xms1g -Xmx2560m` (`MIT_HEAP_MIN`, `MIT_HEAP_MAX`), pour une VM de 8 Go partagée avec PostgreSQL.
  Mémoire épuisée : la JVM s'arrête et systemd la relance.
- Traitements (`ProcessingQueue`) : 4 fils, file de 20. Pleine : **503** avec `Retry-After: 15`. Sert aux
  émissions ; l'import analyse l'image dans sa propre place d'envoi.
- Calculs lourds : 2 en même temps, émissions et contrôles de copies ensemble. Un contrôle attend 30 s au plus, puis même
  503.
- Copies téléchargées : 2 en même temps ; au-delà, même 503.
- Envois : 3 corps de 80 Mio en même temps, y compris les copies à vérifier ou à analyser ; au-delà, même 503.
- Fichiers chiffrés au fil de l'écriture et déchiffrés dans un seul tampon : jamais le clair et le chiffré entiers ensemble.
- Une tâche en file ne garde que des identifiants, jamais le contenu d'une image.

- Aperçus et masques : 2 rendus en même temps ; au-delà, 5 s d'attente, puis même 503.

Le banc échoue si le pic du tas dépasse 75 %. Mesures : `docs/revue-coherence.md`, sections 17.4, 18.4 et 19.4. Partage de la
VM avec PostgreSQL : `docs/mise-en-production.md`, « Mémoire d'une VM de 8 Go ».

## Mode dégradé

Une image non marquable ne sort que si l'établissement l'a permis (`api-admin.sh policy --degraded on`, interdit par
défaut). La base garde la trace : `emission.degraded`, statut distinct, `reception.degraded`, événement
`COPY_ISSUED_DEGRADED`, alerte. Détail : [`emission.md`](emission.md).
