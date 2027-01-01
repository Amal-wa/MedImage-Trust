# db

L'outil de migration de la base. Un seul outil pour la production, la CI et les tests : `db-migrate.jar`, construit avec Flyway.
Il n'entre dans aucun WAR.

| Fichier | Rôle |
|---|---|
| [`DbMigrate.java`](src/main/java/tn/medimagetrust/db/DbMigrate.java) | commandes `validate`, `migrate`, `info` ; `clean` refusé |
| [`flyway.conf`](flyway.conf) | réglages communs à tous les environnements |
| [`roles.conf`](roles.conf) | rôles PostgreSQL, une seule liste |

## Migrations

Une seule base, une seule suite de numéros, deux dossiers :

| Dossier | Versions |
|---|---|
| [`api/db/migration`](../api/db/migration) | V1, V2, V7 à V10, V14 à V17 |
| [`iam/db/migration`](../iam/db/migration) | V3 à V6, V11 à V13 |

Une migration publiée ne change plus jamais. Règles pour en écrire une :
[Mise en production](../../docs/mise-en-production.md#migrations--règles). Lancement au déploiement : [CI/CD](../../docs/ci-cd.md#migrations-de-base-flyway).

## Tester

Depuis la racine du dépôt. La seconde commande demande une base PostgreSQL 18 jetable, désignée par `PGHOST` et `PGUSER`, et l'outil déjà
construit.

```shell
mvn -B -f middleware/pom.xml -pl db package
bash scripts/ci/flyway-empty-db.sh medimage_essai
```
