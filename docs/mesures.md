# Mesures et décisions

Les chiffres et les choix encore utiles. Mesures faites sur un banc local : WildFly 42.0.0.Final en conteneur, images de
6 000 × 6 000 pixels (72 Mo, la taille maximale), une connexion par appel. Une autre machine donnera d'autres durées.

## HTTP/2

Même envoi de 72 Mo :

| Réglage de l'écouteur HTTPS | Un envoi, client direct | Trois envois ensemble, client direct | Depuis le navigateur |
|---|---|---|---|
| HTTP/2 par défaut (fenêtre 65 535 octets, trame 16 Kio) | 4,4 à 5,4 s | 2 sur 3 coupés, le troisième en 12,3 à 14,6 s | plus de 20 s, délai dépassé |
| `http2-initial-window-size` 4 Mio | bloqué (plus de 20 s) | bloqué | bloqué |
| `http2-initial-window-size` 16 Mio | bloqué | bloqué | bloqué |
| 16 Mio et `http2-max-frame-size` 1 Mio | bloqué | bloqué | bloqué |
| **HTTP/1.1** | **2,0 s** | **7,1 à 7,2 s** | **aucun échec** |

Cause : en HTTP/2, la connexion a sa propre fenêtre, de 65 535 octets au départ. Undertow n'agrandit que celle de chaque flux.
Aucun attribut de l'écouteur ne change celle de la connexion.

**Décision** : HTTP/1.1 seulement. À remesurer à chaque montée de version de WildFly.

## Mémoire et charge

Tas livré : 2 560 Mio. Limite contrôlée par le banc : pic de l'ancienne génération sous 75 % du tas, soit 1 920 Mio. Le pic compte
aussi des objets morts, pas encore ramassés : il change d'un passage à l'autre, à code égal.

**Import**, cinq envois et quatre rendus en même temps, trois fois de suite :

| Tas maximal | Import seul | Envois simultanés | Pic de l'ancienne génération |
|---|---|---|---|
| 2 560 Mio | 1,9 s | 3 acceptés en 3,2 s au plus, 2 refusés en 503 | 1 878 Mio |
| 2 000 Mio | 2,0 s | idem | 1 824 Mio |
| 1 500 Mio | 1,9 s | idem | 1 370 Mio |

**Émission et vérification**, avant et après l'allègement. « Émission » : quatre émissions, trois envois et deux aperçus ensemble.
« Complet » : la même charge, puis trois analyses et trois vérifications ensemble.

| Code | Scénario | Pic de l'ancienne génération | Quatre émissions finies en | Mémoire résidente de WildFly |
|---|---|---|---|---|
| Avant | émission | 2 515 Mio (98 %) | 6,9 s | non mesurée |
| Émission allégée | émission | 1 740 Mio (68 %) | 7,0 s | 2 478 Mio |
| Émission allégée | complet | 1 847 Mio (72 %) | 7,1 s | 2 397 Mio |
| Vérification allégée (code livré), passage 1 | complet | 1 492 Mio (58 %) | 6,2 s | 2 668 Mio |
| Vérification allégée (code livré), passage 2 | complet | 1 753 Mio (68 %) | 6,5 s | 2 916 Mio |

**Banc complet**, cinq passages de suite, base neuve à chaque fois :

| Passage | Pic de l'ancienne génération | Part du tas | Mémoire résidente maximale de WildFly |
|---|---|---|---|
| 1 | 1 283 Mio | 50 % | 2 224 Mio |
| 2 | 1 481 Mio | 57 % | 2 332 Mio |
| 3 | 1 340 Mio | 52 % | 2 212 Mio |
| 4 | 1 488 Mio | 58 % | 2 414 Mio |
| 5 | 1 696 Mio | 66 % | 2 740 Mio |

**Décisions**

- Une émission garde deux images en mémoire au lieu de trois : la copie est chiffrée au fil de l'écriture.
- Deux calculs lourds à la fois, émissions et contrôles de copies ensemble ; trois envois à la fois.
- La recherche du masque (jusqu'à 288 essais) réutilise ses tableaux : 48 Mio alloués pour une image de 36 millions de pixels, au
  lieu de 1 680 Mio. Masques identiques à ceux de l'ancien code.
- Ramassage déclenché plus tôt (`InitiatingHeapOccupancyPercent=30`) : essayé, écarté. Gain dans la marge de variation.

Partage de la machine avec PostgreSQL et le système : [Mémoire d'une VM de 8 Go](mise-en-production.md#mémoire-dune-vm-de-8-go).

## Essai de marquage à l'import

Temps ajouté à l'analyse par l'[essai de marquage](../middleware/api/docs/images.md#essai-de-marquage). Médianes, sur un poste de
développement :

| Image | Zone seule | Zone et essai | Temps ajouté |
|---|---|---|---|
| corpus, scanner et IRM (25 images, 512 × 512 au plus) | 1 à 2 ms | 1 à 22 ms | 0 à 21 ms, 5 ms le plus souvent |
| corpus, mammographie (3 000 × 1 500) | 19 ms | 36 ms | 16 ms |
| fantôme de 36 millions de pixels | 158 ms | 577 ms | 419 ms |

Chaque image du corpus a été essayée 50 fois, avec 50 clés et 50 destinataires différents : toujours la même conclusion. 20 images
marquables, 3 `capacite_insuffisante`, 3 `marquage_impossible`. Rejouer : `-Dgroups=perf`, `MarkingTrialPerformanceTest`.

**Banc complet**, un passage avant et deux après : import seul de 72 Mo, 1,4 s puis 1,9 et 1,8 s ; pic de l'ancienne génération,
1 472 Mio puis 1 499 et 1 657 Mio. Ces pics restent dans l'intervalle des cinq passages ci-dessus.

**Pics du banc**, en opérations par minute. Limite : 20 imports et 20 émissions par compte, inchangée. Les scénarios de charge utilisent
maintenant `e2e-charge` :

| Compte | Imports avant | Imports après | Émissions avant | Émissions après |
|---|---|---|---|---|
| `e2e-premier` | 19 | 10 | 7 | 6 |
| `e2e-charge` | 2 | 13 | 1 | 5 |

## Désérialisation Java

Classes vues par l'enregistreur de la JVM (`jdk.Deserialization`) :

| Configuration | Classes vues |
|---|---|
| dev : démarrage, rechargements, banc complet | aucune |
| prod (`update-wildfly-test.sh`) : démarrage, rechargements, mise à jour | `SealedObjectForKeyProtector`, `SealedObject`, `SecretKeySpec` |

**Décision** : ces trois classes sont permises, tout le reste est refusé. Tout refuser empêcherait WildFly d'ouvrir le magasin des
mots de passe de la base.

## Autres décisions

| Sujet | Décision | Preuve |
|---|---|---|
| Propriétaire des migrations | Aucune connexion ni appartenance au repos ; ses droits n'existent que pendant la fenêtre de migration, toujours refermée | `scripts/ci/db-window-test.sh` |
| Suppression dans le journal | Seule la fonction de purge peut supprimer, jamais la dernière entrée | `001_audit_log_test.sql` |
| Chaîne d'audit antérieure au multi-tenant | Elle garde sa genèse à zéro ; toute autre chaîne part d'une genèse propre à l'établissement | `OversightPostgresTest` |
| Identifiants du journal | Une seule définition par champ, la plus stricte, dans core, api et la base | `AuditIdentifiersSyncTest` |
| Aléa | `SecureRandom` partout en production, sans exception | règle ArchUnit 8 |
| Révocation des jetons | Toujours lue dans l'établissement du jeton | règle ArchUnit 16 |
| Doublures en mémoire | Dans les tests seulement | règle ArchUnit 17, job `livraison` |
| Rechargement de WildFly | L'état du serveur décide, pas la réponse de `jboss-cli`, parfois perdue | `scripts/ci/deploy-rollback-test.sh` |
