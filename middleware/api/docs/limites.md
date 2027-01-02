# Limites d'usage

Exigences : SEC08, SEC-A05. Ce document décrit les limites **par compte et par établissement**. Les places communes à tous (envois lus
ensemble, calculs) sont dans [images](images.md) et [émission](emission.md).

Toutes les valeurs sont dans une seule classe, `UsagePolicy` ([core](../../core/README.md)). La base les reçoit en paramètres.

## Requêtes par compte

Fenêtre d'une minute. Chaque opération de la [matrice des droits](droits.md) a une famille ; une opération sans famille empêche api de
démarrer.

| Famille | Opérations | Par minute | Raison |
|---|---|---|---|
| lecture | listes, détails, aperçus, suivi, téléchargement | 300 | Le suivi d'une émission lit son état chaque seconde : 60 par minute et par onglet, plus la navigation |
| import | import, décision sur la zone | 20 | Le dossier demande 20 opérations sensibles par minute. Une personne choisit chaque fichier |
| émission | émission clinique, export de recherche | 20 | Même règle. Une émission avec ré-authentification compte pour deux : dix par minute restent possibles |
| contrôle | vérification, analyse, extraction du lien, vérification du journal | 20 | Même règle. Chaque contrôle relit un fichier entier |
| administration | comptes (hôte iam), réglages, clés | 60 | Créer un compte prend deux à trois requêtes : vingt comptes par minute restent possibles |

`GET /health` n'a pas de compte, donc pas de limite. Un rôle interdit reçoit toujours son 404, jamais un 429.

## Quota quotidien d'import

Journée en heure universelle (UTC). Quatre quotas ; le premier atteint refuse.

| Quota | Par défaut | Bornes | Raison du défaut |
|---|---|---|---|
| fichiers par compte | 200 | 1 à 2 000 | Valeur du dossier |
| volume par compte | 2 048 Mio | 80 à 20 480 | Valeur du dossier : 2 Gio |
| fichiers par établissement | 2 000 | 1 à 20 000 | Dix comptes au quota le même jour |
| volume par établissement | 20 480 Mio | 80 à 204 800 | Même règle |

- L'administrateur change un quota dans l'écran Administration. Chaque changement est au journal et lève l'alerte A5.
- Un volume ne descend pas sous 80 Mio, la taille du plus gros fichier accepté.
- Le quota est réservé avec la taille annoncée, **avant la lecture du fichier**. Un fichier refusé ensuite compte aussi : le serveur a
  fait le travail. Sans place d'envoi (503), rien n'est consommé ; un import arrêté
  plus tard, pendant l'[essai de marquage](images.md#essai-de-marquage), l'est.

## Réponse

`429`, avec `Retry-After` en secondes. Rien n'est enregistré.

| Type | Cas | Attente |
|---|---|---|
| `urn:medimage:problem:rate-limited` | limite d'une famille | 60 secondes au plus |
| `urn:medimage:problem:import-quota-exceeded` | quota d'import | jusqu'à minuit UTC |

Le corps d'un envoi refusé est reçu et jeté, sans être gardé ni analysé. Sans cela, le navigateur perdrait la réponse. La PWA affiche la
cause et le délai. Le suivi d'une émission attend, puis reprend.

## Émission clinique refusée

Elle n'est jamais perdue en silence :

1. la PWA dit que la copie **n'est pas partie**, garde la saisie et donne le délai ;
2. l'alerte `EMISSION_LIMITED` est levée dès le premier refus, avec le compte ; chaque refus suivant fait avancer son compteur.

La demande n'est pas mise en attente : la personne décide de la renvoyer, ou de passer par un collègue.

## Alertes

| Alerte | Quand | Gravité |
|---|---|---|
| `EMISSION_LIMITED` | premier refus d'une émission clinique | haute |
| `LIMIT_EXCEEDED` | 5 refus en une heure pour une même limite ; précision : le compte, puis la famille, `quota_cpt` ou `quota_etab` | moyenne |

Une alerte par compte, par limite et par heure, avec son compteur. Que faire :
[mise en production](../../../docs/mise-en-production.md#quand-une-alerte-arrive).

## Comment c'est compté

| Élément | Où |
|---|---|
| Compteurs | tables `usage_counter` et `import_usage` ([schéma](schema.md)) ; une ligne par compte et par famille, réutilisée à chaque fenêtre |
| Fonctions | `usage_take`, `import_take` : lecture, décision et écriture sous **verrou de ligne** |
| Filtres | `UsageLimitFilter` (api), `AccountLimitFilter` (iam), même code : `UsageGate` |

Aucun compteur n'est dans l'application : un redémarrage ne remet rien à zéro, et deux instances comptent ensemble. Deux requêtes
simultanées ne passent pas ensemble au-dessus d'une limite. Compteur illisible : 503, la requête est refusée.

## Usage mesuré

Banc de bout en bout du 25 décembre 2026, 36 scénarios contre un vrai WildFly : une machine enchaîne en trois minutes ce qu'une personne fait
en une journée. Plus grand nombre de requêtes d'un même compte dans une fenêtre, sur trois passages :

| Famille | Pic du banc | Limite | Part |
|---|---|---|---|
| lecture | 45 | 300 | 15 % |
| import | 17 | 20 | 85 % |
| émission | 7 | 20 | 35 % |
| contrôle | 9 | 20 | 45 % |
| administration | 18 | 60 | 30 % |

Aucun refus hors du scénario qui éprouve les limites : le banc échoue sinon (`check_usage`, `run.sh`). Le pic d'import vient de neuf envois de
72 Mo lancés ensemble ; à la main, un envoi de cette taille prend déjà plusieurs secondes. Import de la journée, au plus : 13 fichiers et
551 Mio pour un compte.

Pic du tas pendant ce banc : 1 625 Mio sur 2 560, soit 63 %.

## Limites assumées

- Un compte sans jeton valide n'est pas compté ici : iam ralentit les connexions, et le journal est borné
  ([iam](../../iam/docs/iam.md#alertes-sur-les-comptes)).
- `/reauth` et `/mfa/confirm` ont leur propre frein, par compte et bien plus strict : 5 essais ([iam](../../iam/docs/iam.md#ralentissement-dossier-v26-sec02)).
- La preuve de travail (ALTCHA) du dossier reste à faire.
