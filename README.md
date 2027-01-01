# MedImage-Trust

**Français** · [English](README.en.md)

[![CI](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/ci.yml)
[![CD](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/cd.yml/badge.svg?branch=main)](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/cd.yml)

MedImage-Trust est un prototype pour les hôpitaux et les laboratoires qui s'échangent des images médicales (DICOM) :
chaque copie envoyée porte des marques qui aident à contrôler son origine, son intégrité et son destinataire.

## Le problème, la réponse

Une image médicale quitte l'hôpital. Trois questions restent :

- vient-elle bien de cet hôpital, sans retouche ?
- à quel dossier appartient-elle, si son en-tête est perdu ?
- si elle fuite, quelle copie a fuité ?

MedImage-Trust garde l'original chiffré et intact. À chaque envoi, il fabrique une copie pour un seul destinataire et y
écrit trois marques. Elles vont seulement dans le fond de l'image, hors de la zone utile au diagnostic. Une personne
valide cette zone avant tout envoi.

## Le parcours

![Écran de validation : image synthétique avec la zone de marquage proposée en surbrillance, case d'attestation, boutons Valider et Refuser](docs/images/pwa-validation-roni.png)

1. **Import.** Le fichier DICOM est contrôlé, puis chiffré.
2. **Zone de marquage.** Le système propose une zone. Une personne la valide ou la refuse.
3. **Émission.** Une copie marquée est fabriquée, relue, puis déposée chez le destinataire.
4. **Réception.** Seul le destinataire voit et télécharge sa copie.
5. **Vérification.** La copie est comparée à sa preuve signée et au registre.

![Écran de vérification : empreinte du fichier confirmée et verdict « conforme »](docs/images/pwa-verification.png)

Captures de la version de démonstration : serveur simulé, données synthétiques.

## Architecture

```mermaid
flowchart LR
    ci["CI<br/>tests et contrôles"] --> cd["CD<br/>essai, approbation"]
    user(["Navigateur"]) --> pwa["PWA<br/>React, TypeScript"]
    subgraph srv["Serveur : WildFly 42, TLS 1.3"]
        pwa -- "connexion" --> iam["iam<br/>comptes et jetons"]
        pwa -- "jeton PASETO" --> api["api<br/>images et marques"]
        iam --> db[("PostgreSQL 18<br/>isolation par établissement")]
        api --> db
        api --> files[("Fichiers chiffrés<br/>AES-256-GCM")]
    end
    cd -- "livraison" --> api
    cd --> iam
    cd --> pwa
```

`api` et `iam` sont deux applications Java 25 / Jakarta EE 11, sur deux hôtes distincts. Détail :
[middleware](middleware/README.md), [PWA](frontend/README.md), [scripts](scripts/README.md).

## Les trois marques

| Marque | Rôle | Technique | Ce qu'elle détecte | Ce qu'elle ne prouve pas |
|---|---|---|---|---|
| **Fragile** ([W](middleware/api/docs/watermark.md)) | origine et intégrité | preuve de 208 octets signée Ed25519, bits de poids faible | une modification de la zone utile, du masque ou de la marque secrète | l'exactitude de l'en-tête DICOM ; l'auteur, en tant que personne |
| **Secrète** ([S](middleware/api/docs/stego.md)) | retrouver le dossier | référence chiffrée AES-256-GCM, bits de poids faible | rien à elle seule : elle rend une référence opaque à une personne habilitée | l'anonymat : la copie reste liée à un dossier |
| **Robuste** ([F](middleware/api/docs/fingerprint.md)) | orienter l'enquête après une fuite | code de Tardos, écrit dans les fréquences (DCT) | les destinataires probables, même après une réduction à 75 % ou un JPEG Q75 avec fenêtrage ([banc](docs/ci-cd.md#banc-de-robustesse)) | la culpabilité : le résultat est statistique |

## Choix de sécurité

| Choix | Preuve |
|---|---|
| Connexion OAuth 2.1 avec PKCE | [`EndToEndTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/rest/EndToEndTest.java), [scénarios sur un vrai serveur](frontend/e2e-iam/connexion-iam.spec.ts) |
| Jetons PASETO signés, 5 minutes au plus | [`AccessTokenVerifier`](middleware/core/src/main/java/tn/medimagetrust/common/token/AccessTokenVerifier.java), [vecteurs officiels](middleware/core/src/test/java/tn/medimagetrust/common/token/PasetoV4VectorsTest.java) |
| Mot de passe haché avec Argon2id, second facteur TOTP pour tous | [`PasswordHasherTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/password/PasswordHasherTest.java), [`TotpTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/mfa/TotpTest.java) |
| Un établissement ne voit pas les données d'un autre : filtre de l'application et règles de la base (RLS) | [`TenantIsolationTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/rest/TenantIsolationTest.java), [`DatabaseRolesTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/it/DatabaseRolesTest.java) |
| Compte et rôles relus à chaque requête : un droit retiré l'est tout de suite | [`ActivationResourceTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/rest/ActivationResourceTest.java), [matrice des droits](middleware/api/src/test/java/tn/medimagetrust/api/rest/AccessMatrixTest.java) |
| Fichiers chiffrés, une clé maîtresse par établissement | [`EncryptedFileStoreTest`](middleware/api/src/test/java/tn/medimagetrust/api/storage/EncryptedFileStoreTest.java), [`TenantKeyProvider`](middleware/api/src/main/java/tn/medimagetrust/api/keys/TenantKeyProvider.java) |
| Journal d'audit chaîné, tête signée et ancrée chaque jour hors de la base | [`OversightPostgresTest`](middleware/api/src/test/java/tn/medimagetrust/api/journal/OversightPostgresTest.java) |
| Essais répétés, connexion suspecte et changement de compte : le responsable sécurité est alerté | [`SignInAlertsPostgresTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/it/SignInAlertsPostgresTest.java) |
| Limites par compte et quota d'import, comptés en base sous verrou | [`UsageLimitsPostgresTest`](middleware/api/src/test/java/tn/medimagetrust/api/rest/UsageLimitsPostgresTest.java) |
| TLS 1.3 seulement | [`tls.cli`](scripts/wildfly/tls.cli), contrôlé à chaque déploiement par [`deploy.sh`](scripts/deploy.sh) |

## Livraison

1. **Contrôles** à chaque pull request : tests, analyse statique, secrets, dépendances, robustesse des marques.
2. **Essai** sur un WildFly neuf, avec test de charge et analyse des pages servies.
3. **Approbation** par une personne avant la production.
4. **Livraison par version** : les fichiers testés sont livrés tels quels, avec leurs sommes de contrôle.
5. **Retour arrière** automatique du code si le test de fumée échoue. La base, elle, garde ses migrations.

Détail : [chaîne CI/CD](docs/ci-cd.md). Le serveur est arrêté quand il ne sert pas : le site n'est pas toujours en ligne.

## Lancer le projet en local

Mêmes commandes sous Windows (PowerShell) et Linux.

**La PWA avec un serveur simulé.** Il faut Node 24.15 ou plus récent.

```shell
git clone https://github.com/Amal-wa/MedImage-Trust.git
cd MedImage-Trust/frontend
npm ci --ignore-scripts
npm run dev:mock
```

Ouvrir http://localhost:5174. Les [comptes de démonstration](frontend/README.md#comptes-de-démonstration) sont fictifs.

**Le serveur : construction et tests.** Il faut un JDK 25 (`JAVA_HOME`) et Maven 3.9. Depuis la racine du dépôt :

```shell
mvn -B -f middleware/pom.xml clean verify
```

**Tout ensemble**, avec un vrai serveur et une vraie base, dans Docker : [banc de bout en bout](scripts/README.md#banc-de-bout-en-bout).

## Limites

- Une attribution n'est jamais une preuve. C'est un indice statistique, à confirmer par une enquête.
- La marque robuste ne résiste pas à toutes les transformations de l'image ([banc de robustesse](docs/ci-cd.md#banc-de-robustesse)).
- L'export de recherche retire les identifiants de l'en-tête, mais aucune conformité à DICOM PS3.15 n'est revendiquée.
- Un texte incrusté dans l'image et non déclaré n'est pas détecté. Une personne doit attester son absence.
- La copie des clés et des sauvegardes hors du serveur se fait à la main.
- Ce n'est pas un dispositif médical certifié.
- Images synthétiques ou [corpus publics](docs/CORPUS.md) seulement. Aucune donnée de patient.

Ce qui est fait, partiel ou absent : [état d'avancement](docs/etat-avancement.md).

## Documents

| Besoin | Document |
|---|---|
| Choisir un document | [docs/README.md](docs/README.md) |
| Comprendre l'avancement et les écarts | [état d'avancement](docs/etat-avancement.md), [écarts avec la spécification](docs/ecarts-specification.md) |
| Développer | [middleware](middleware/README.md), [PWA](frontend/README.md) |
| Livrer et exploiter | [CI/CD](docs/ci-cd.md), [mise en production](docs/mise-en-production.md) |
| Lire la spécification | [dossier v2.6 (PDF)](docs/MedImage-Trust_v2.6_complet.pdf) |

Auteurs, sources et usage de l'IA : [ATTRIBUTION.md](ATTRIBUTION.md).
