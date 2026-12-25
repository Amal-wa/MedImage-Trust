# core

Le code commun aux deux WAR. Un jar, sans serveur ni base propres.

| Package (`tn.medimagetrust.common`) | Contenu |
|---|---|
| `token` | PASETO `v4.public` et `v4.local`, identifiants PASERK, clés JWK, vérification des jetons |
| `security` | authentification, rôles, attributs, ré-authentification, révocation, cookie d'empreinte |
| `tenant` | identifiant d'un établissement |
| `data` | une session de base par opération, ouverte pour un établissement |
| `audit` | événements d'audit, format commun de la chaîne |
| `error` | erreurs génériques (RFC 9457) |
| `log` | `SafeLog` : journal sans injection de ligne ; identifiant de corrélation |
| `web` | `Cache-Control: no-store` |

Comment une requête est contrôlée : [socle de sécurité](docs/socle-securite.md).

## Tester

Depuis la racine du dépôt :

```shell
mvn -B -f middleware/pom.xml -pl core test
```
