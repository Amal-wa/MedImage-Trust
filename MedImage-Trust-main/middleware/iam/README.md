# iam

`iam-1.0.war` : le fournisseur d'identité. Il vérifie le mot de passe et le code TOTP, puis émet les jetons d'accès. Il gère aussi les
comptes. Il ne garde aucune session : deux instances sont interchangeables.

| Package (`tn.medimagetrust.iam`) | Rôle |
|---|---|
| `rest`, `oauth` | points d'accès, connexion OAuth 2.1 avec PKCE, jetons |
| `password`, `mfa`, `throttle` | Argon2id, TOTP et codes de secours, ralentissement des essais |
| `account` | comptes et codes d'activation |
| `keys` | clés de signature et de chiffrement, rotation |
| `store`, `audit`, `data` | accès à la base, chaîne d'audit |
| `web` | refus de toute session HTTP |
| `cli` | outils lancés par `scripts/iam`, `scripts/prod` et `scripts/wildfly` |

Tout le détail : [iam, documentation complète](docs/iam.md).

## Tester

Depuis la racine du dépôt :

```shell
mvn -B -f middleware/pom.xml -pl iam -am test
```

Tests avec une vraie base : [middleware](../README.md#construire-et-tester). Tests SQL : `db/test/run.sh`.
