# KEK, fichiers chiffrés, file de traitement

## KEK

Une KEK par établissement et par kid. Toutes les autres clés en sont dérivées ([`crypto.md`](crypto.md)).

| Élément | Où |
|---|---|
| Octets des KEK | `/opt/medimage/api/api-keys.p12` (PKCS#12, 600), déclaré dans Elytron : `medimage-api-keys` |
| Mot de passe du magasin | `/opt/medimage/api/keystore.pass` (600), donné à WildFly par `api.env` |
| Numéros, appartenance, état | table `kek_key` |
| Clés publiques | table `signing_key` |

`KekStore` lit le fichier et le relit quand il change. `TenantKeyProvider` n'accorde une KEK qu'après avoir vérifié en
base que son kid appartient à l'établissement : le kid d'un autre est refusé comme un kid inconnu.

Une KEK n'est jamais remplacée ni supprimée. Rotation : `api-admin.sh key-new` crée un kid ; l'ancien ne sert plus qu'à
lire et à vérifier.

**Écart avec le dossier (§8.2, §8.6).** Le dossier demande un credential-store ouvert par un mot de passe masqué.
Ici, comme pour iam : key-store PKCS#12, mot de passe dans un fichier 600, dans l'environnement de WildFly et dans
`standalone.xml`. Conséquence : qui lit les fichiers du compte `deploy` lit les KEK. Un credential-store aurait la même
limite sans coffre matériel, car son mot de passe masqué est réversible.

## Export et restauration

Sans export, la perte du serveur rend **tous** les fichiers et toutes les copies émises illisibles. L'export est un
fichier chiffré par une phrase de passe : Argon2id (256 Mio, 3 passes), puis AES-256-GCM (`KekArchive`). La restauration
dérive la clé publique de chaque KEK et la compare au registre : une KEK fausse est refusée, rien n'est écrit.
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

Un arrêt brutal entre les deux laisse un fichier chiffré sans ligne : sans danger, à relever par le contrôle quotidien
(phase 4b). Aucune suppression ni durée de conservation en v1 : écart noté dans `docs/revue-coherence.md`, section 16.

## Mémoire et file

- Tas explicite : `-Xms1g -Xmx2560m` (`MIT_HEAP_MIN`, `MIT_HEAP_MAX`), pour une VM de 8 Go partagée avec PostgreSQL.
  Mémoire épuisée : la JVM s'arrête et systemd la relance.
- Traitements (`ProcessingQueue`) : 4 fils, file de 20. Pleine : **503** avec `Retry-After: 15`.
- Envois : 3 corps de 80 Mio en même temps ; au-delà, même 503.
- Une tâche en file ne garde que des identifiants, jamais le contenu d'une image.

Ces valeurs seront mesurées avec de vraies tailles d'image en phases 2 et 3.

## Mode dégradé

Une image non marquable ne sort que si l'établissement l'a permis (`api-admin.sh policy --degraded on`, interdit par
défaut). La base garde la trace : `emission.degraded`, statut distinct, `reception.degraded`, événement
`COPY_ISSUED_DEGRADED`. L'endpoint d'émission arrive en phase 3a.
