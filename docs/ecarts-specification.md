# Écarts avec la spécification

Ce document liste les choix qui diffèrent du [dossier v2.6](MedImage-Trust_v2.6_complet.pdf), avec leur raison. Ce qui manque encore est
dans l'[état d'avancement](etat-avancement.md).

## Connexion et comptes

| Dossier | Choix | Raison |
|---|---|---|
| Mot de passe haché en SHA3-224 dans le navigateur, puis Argon2id (§8.2, SEC02) | Mot de passe envoyé sous TLS, Argon2id sur le serveur | Un condensat fait par le client devient le mot de passe. Le serveur ne pourrait plus contrôler sa qualité ([iam](../middleware/iam/docs/iam.md#mots-de-passe)) |
| Rien sur l'état des instances | iam sans état : codes et jetons de rafraîchissement chiffrés (PASETO `v4.local`) | Toute instance sert toute requête ([iam](../middleware/iam/docs/iam.md#iam-sans-état)) |
| Jeton refusé après déconnexion | Jeton aussi refusé dès que le compte est désactivé ou ses rôles changés | Un droit retiré l'est tout de suite |
| Cumul interdit : administrateur et responsable sécurité (SEC10) | Un administrateur n'a aucun autre rôle | Règle plus simple et plus stricte |
| Compte créé par l'administrateur | Code d'activation à usage unique ; la personne choisit son mot de passe | L'administrateur ne connaît jamais le mot de passe |
| Clés dans un credential store Elytron (§8.6) | iam garde un key-store PKCS#12 | L'outil d'Elytron ne crée pas de clé Ed25519 ([iam](../middleware/iam/docs/iam.md#clés-elytron)) |

## Établissements

| Dossier | Choix | Raison |
|---|---|---|
| Un attribut « établissement » dans le jeton | Un établissement = un tenant, présent dans chaque table, avec deux barrières : Hibernate et règles de la base (RLS) | L'erreur d'une barrière est arrêtée par l'autre ([middleware](../middleware/README.md#multi-tenant)) |
| Transmission entre établissements, sans détail | Relation d'échange ouverte dans un seul sens ; copie rechiffrée avec la clé du destinataire | Le destinataire lit sa copie sans la clé de l'émetteur ([schéma](../middleware/api/docs/schema.md#dépôt-chez-un-autre-établissement)) |
| Une chaîne d'audit | Une chaîne par établissement, plus une pour la plateforme | Une entrée ne peut pas passer d'une chaîne à l'autre |

## Marques

| Dossier | Choix | Raison |
|---|---|---|
| Zone choisie pixel par pixel, garde de 4 niveaux (§4.1, profil 2, SEC-M01) | Zone choisie par blocs, avec bandes de stabilité (profil 4) | Plus d'images réelles marquables ; même masque avant et après, avec un argument écrit ([embedding](../middleware/api/docs/embedding.md)) |
| Pas de 12 pour la marque robuste | Pas proportionnel à la profondeur réelle de l'image | Avec un pas fixe, la marque d'une image 12 bits disparaissait sous JPEG |
| O3 : écart de 1 au plus dans toute la RONI. AC03, SEC-M03 : 12 au plus dans les blocs F | W et S : 1. F : borne égale au pas, donc plus grande au-delà de 8 bits | Suite du choix précédent : avec 1 ou 12, la marque F d'une image 12 bits ne survit pas à JPEG. Écarts réels et PSNR mesurés à chaque passage par le [banc des objectifs](ci-cd.md#banc-des-objectifs). Test d'affichage par fenêtrage : lot 6 |
| Version et numéro de clé lisibles dans S (§8.3, SEC-K03) | S sans aucun octet en clair | Une marque ne se distingue plus de bits aléatoires ([stego](../middleware/api/docs/stego.md)) |
| Copie valide si elle date d'avant la révocation (§8.4, SEC-K05) | Refus de toute copie d'une clé révoquée, sauf si le registre prouve son émission avant | La date dans la copie est écrite par le signataire : une clé volée peut l'antidater ([watermark](../middleware/api/docs/watermark.md)) |
| 95 % des symboles relus après JPEG Q75 (SEC-D04, AC03) | 73 à 75 % mesurés, sans blocage ; c'est l'attribution qui bloque la CI | Le code tolère ces pertes ([banc](ci-cd.md#banc-de-robustesse)) |
| Stratégie de collusion « entrelacement » | Remplacée par un mélange bloc par bloc | C'est l'attaque réaliste quand les blocs sont secrets ([fingerprint](../middleware/api/docs/fingerprint.md)) |

## Images DICOM

| Dossier | Choix | Raison |
|---|---|---|
| Explicit VR Little Endian seulement (§6.1, SEC-F01) | Implicit VR Little Endian accepté en entrée ; sortie toujours en Explicit | Syntaxe par défaut de DICOM, présente dans le corpus |
| Modalités CR, DX, CT, MR (SEC-F01) | MG en plus | Même forme de pixels |
| Texte avec `<script>` rejeté ou neutralisé (SEC-D02) | Accepté et signalé, affiché comme du texte | `<` et `>` sont permis dans un en-tête DICOM ([dicom](../middleware/api/docs/dicom.md)) |
| Liste d'attributs à retirer pour la recherche (SEC-D06) | Liste d'attributs autorisés ; tout le reste est supprimé | Un attribut inconnu ne sort jamais |
| Copie identique à l'original, hors pixels marqués (SEC-D07) | En-tête différent : nouvel identifiant, référence à la source, type d'image « dérivé » | Exigé par SEC-M06 ; les pixels hors marques restent identiques |
| Analyse de la zone après l'import | Analyse pendant l'import | Un seul décodage ; aucune image oubliée après un arrêt |
| Mode dégradé ouvert (SEC-D08) | Permis si l'image ne peut pas être marquée, avec une attestation « aucun texte visible ». Interdit par défaut pour les autres causes ; l'établissement peut l'autoriser, avec un motif. Le destinataire peut tout refuser | Les soins passent avant la marque, mais une copie qui peut montrer un nom ne part pas par défaut ([émission](../middleware/api/docs/emission.md#règle-par-cause)) |
| Marquage contrôlé à l'émission seulement | Essai de marquage dès l'import, en plus | La personne sait tout de suite si l'image est marquable ([import](../middleware/api/docs/images.md#essai-de-marquage)) |

## Serveur et livraison

| Dossier | Choix | Raison |
|---|---|---|
| Agrafage OCSP (§7.1) | Retiré ; contrôle de la chaîne, du nom, de la durée, de CAA et de DNSSEC | Let's Encrypt a arrêté OCSP en 2025 ([CI/CD](ci-cd.md#fin-de-locsp-chez-lets-encrypt)) |
| Domaine chez deSEC (SEC04) | Zone DNS chez Cloudflare, sans son mandataire | Défi DNS-01 pour le certificat ; TLS se termine sur WildFly |
| Rien sur la version de HTTP | HTTP/1.1 seulement | En HTTP/2, l'envoi d'une grande image se bloquait ([mesures](mesures.md#http2)) |
| PWA d'administration sur l'hôte `admin` (§7.1) | Un écran de la PWA sur `www` ; `admin` sert une page de remplacement | Une seule application à livrer. Un hôte séparé reste possible |
| Limite de 20 opérations sensibles par minute et par compte (SEC08) | Même valeur, par famille ; 60 pour l'administration, 300 pour la lecture | La PWA suit une émission chaque seconde ([limites](../middleware/api/docs/limites.md)) |
| Alerte au-delà de 2 % de réponses 5xx (SEC-R04) | Alerte à partir de 5 réponses 5xx en 5 minutes, par application, comptées en base | Une part obligerait à compter chaque requête en base : trop cher. Un compteur en mémoire serait perdu au redémarrage et propre à chaque instance ([audit](../middleware/api/docs/audit.md#alertes-dexploitation-sec-r04)) |
| Tas de 2 Gio, 4 traitements ensemble (SEC08) | Tas de 2,5 Gio ; 2 calculs lourds et 3 envois à la fois | Mesures de charge ([mesures](mesures.md#mémoire-et-charge)) |
| Partition dédiée de 30 Go pour les fichiers | Répertoire réservé au compte du service, sur le disque du serveur | Une seule machine. Un disque plein touche donc aussi le système |
| Désérialisation Java refusée en entier, `jdk.serialFilter` à `!*` (SEC-A03) | Tout refusé, sauf trois classes du JDK, avec des limites de taille | Mesuré : le magasin des mots de passe de la base les désérialise à l'ouverture. Avec `!*` seul, WildFly ne joint plus la base ([scripts](../scripts/README.md#filtre-de-désérialisation)) |
| JPA (§7.2) | Dépôts Jakarta Data sur Hibernate | Requêtes vérifiées à la compilation ; aucun JDBC écrit à la main |
| Rien sur les migrations | Flyway, par un outil construit avec le projet | Migrations immuables, appliquées avant la bascule ([db](../middleware/db/README.md)) |

## Interface

| Repère | Choix | Raison |
|---|---|---|
| E1 | Le vérificateur PKCE passe par `sessionStorage`, 10 minutes au plus | iam répond par une redirection que `fetch` ne peut pas suivre. Ni mot de passe ni jeton n'y passent |
| E6 | Administration dans la même PWA | Voir « Serveur et livraison » |
| E7 | Alertes en lecture seule | Qualification prévue au lot 4, dans une table séparée du journal |
| E10 | Icône de l'application en SVG seulement | Certaines plateformes demandent un PNG pour l'installation : à ajouter |
| E13 | La PWA saisit le mot de passe | Page de connexion d'iam à faire. Risque réduit par la politique de sécurité de la page (CSP) |
