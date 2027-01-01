# Quel document lire ?

## Comprendre

| Question | Document |
|---|---|
| Que fait le projet ? | [README](../README.md) |
| Qu'est-ce qui est fait, partiel, absent ? | [État d'avancement](etat-avancement.md) |
| Quel test prouve quelle exigence ? | [Traçabilité](ci-cd.md#traçabilité) |
| Qu'est-ce qui diffère de la spécification, et pourquoi ? | [Écarts avec la spécification](ecarts-specification.md) |
| Que demandait la spécification ? | [Dossier v2.6 (PDF)](MedImage-Trust_v2.6_complet.pdf) |

## Développer

| Sujet | Document |
|---|---|
| Les modules du serveur, les règles entre eux | [middleware](../middleware/README.md) |
| Vérification des jetons, filtres, erreurs | [socle de sécurité](../middleware/core/docs/socle-securite.md) |
| Images, émission, vérification | [api](../middleware/api/README.md) et ses documents |
| Connexion, comptes, jetons | [iam](../middleware/iam/README.md) |
| Migrations de la base | [db](../middleware/db/README.md) |
| L'interface | [PWA](../frontend/README.md) |
| Les images réelles des tests | [Corpus](CORPUS.md) |

## Déployer

| Sujet | Document |
|---|---|
| Ce que fait la CI et ce qu'elle bloque | [Chaîne CI/CD](ci-cd.md) |
| Installer un serveur, livrer, sauvegarder, restaurer | [Mise en production](mise-en-production.md) |
| Les scripts et le banc local | [scripts](../scripts/README.md) |
| Nos changements dans les scripts WildFly fournis | [Modifications](../scripts/wildfly/MODIFICATIONS.md) |

## Auditer

| Sujet | Document |
|---|---|
| Qui a le droit de faire quoi | [Matrice des droits](../middleware/api/docs/droits.md) |
| Clés, chiffrement, export des clés | [Stockage](../middleware/api/docs/stockage.md), [cryptographie](../middleware/api/docs/crypto.md) |
| Journal, ancrages, alertes | [Audit](../middleware/api/docs/audit.md), [schéma du journal](../middleware/api/docs/audit-schema.md) |
| Constats et corrections, dans l'ordre du temps | [Revue de cohérence](revue-coherence.md) (historique) |
| Prompts donnés à l'IA | [Prompts](prompts/README.md) |
| Auteurs, sources, usage de l'IA | [ATTRIBUTION.md](../ATTRIBUTION.md) |
