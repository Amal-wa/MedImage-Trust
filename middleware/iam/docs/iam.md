# iam : fournisseur d'identité

iam authentifie (OAuth 2.1, code d'autorisation et PKCE `S256` ; mot de passe et TOTP) et émet les jetons d'accès PASETO
`v4.public`. api et iam les vérifient avec [le même code](../../core/docs/socle-securite.md). Exigences : SEC01, SEC02, SEC07, SEC10.

## Connexion

```mermaid
sequenceDiagram
    actor U as Personne
    participant P as PWA (www)
    participant I as iam
    participant A as api
    U->>P: établissement, identifiant, mot de passe, code TOTP
    P->>P: tire le vérificateur PKCE et le state
    P->>I: POST /oauth/authorize (navigation de formulaire)
    I->>I: Argon2id, puis TOTP
    alt refus, quelle que soit la cause
        I-->>P: 303 avec la même erreur générique
    else accord
        I-->>P: 303 avec code (60 s), state, iss
        P->>P: contrôle state et iss
        P->>I: POST /oauth/token (code, vérificateur)
        I-->>P: jeton d'accès (5 min), cookies HttpOnly
        P->>A: requête avec le jeton et le cookie d'empreinte
        A->>A: signature, établissement, compte et rôles relus en base
        A-->>P: réponse
    end
```

## Packages

```
tn.medimagetrust.iam
├── IamApplication           racine de l'hôte iam-host (iam.<domaine>) : émetteur https://iam.<domaine>
├── HealthResource           GET /health (sonde https://iam.<domaine>/health du test de fumée)
├── IamComponents            assemblage (propriétés système, unité de persistance iam, clés) construit à la première requête ;
│                            IamComponents.assemble : le même assemblage pour la production et les tests
├── ExpiredEntriesPurge      minuterie EJB (5 min, non persistante) : purge de revoked_token et login_throttle, entretien des alertes
├── IamProducers             AuditSink (audit_log) pour les filtres de core (aucune liste de révocation propre)
├── IamSecurityConfiguration filtre de core dans iam : clés locales publiées, audience medimage-iam
├── password/   PasswordPolicy (NFKC, longueur, liste NCSC, mots du service), PasswordHasher (Argon2id, PHC)
├── mfa/        Totp (RFC 6238), TotpSecretCipher (AES-256-GCM), RecoveryCodes, MfaService (enrôlement)
├── throttle/   ThrottlePolicy, ThrottleStore (compteurs en base : IP, identifiants inconnus), ClientAddress
├── keys/       SigningKeyProvider, KeySchedule (publication puis activation), LocalKeyProvider, LocalKeySchedule
│               (clés symétriques v4.local), KeyStoreSigningKeyProvider (PKCS#12)
├── data/       IamPersistence (unité iam hors serveur : CLI, tests ; réglages communs : core, LocalPersistence)
├── store/      Account (tenant compris), IamStore ; data/ : entités (@TenantId), TenantEntity (registre),
│               IamRepository (Jakarta Data), RepositoryIamStore,
│               RepositoryThrottleStore (login_throttle)
├── audit/      data/ : AuditLogEntry, AuditRepository (Jakarta Data), RepositoryAuditSink (audit_log, AuditChainFormat),
│               AccountAlerts (changements de compte qui lèvent A5)
├── oauth/      OAuthSettings, Pkce, LoginService, TokenIssuer, OAuthService, OAuthError, GrantTokens,
│               PasetoGrantTokens (codes et jetons de rafraîchissement v4.local), Tenant (valeur « default » d'avant le multi-tenant,
│               refusé)
├── account/    AccountService (comptes de l'établissement), ActivationService, ActivationCode, Activation
├── rest/       OAuthResource, LogoutResource, ReauthResource, MfaResource, AccountResource (AdminOnly), ActivationResource,
│               WellKnownResource, HttpSupport
├── web/        NoHttpSessionFilter (aucune session HTTP, aucun cookie JSESSIONID)
└── cli/        CreateAccount (scripts/iam/create-account.sh, scripts/prod/create-first-admin.sh et add-account.sh ;
                --tenant ou --create-tenant ; refus précis), AccountAdmin (disable, enable, reset-mfa :
                scripts/prod/disable-account.sh, reset-mfa.sh), RecordKeyRotation (KEY_ROTATION,
                scripts/wildfly/iam-rotate-key.sh), MigrateKeyStore (migration idempotente du magasin,
                scripts/wildfly/iam-migrate-keys.sh)
```

## Points d'accès

iam a son propre hôte virtuel, `iam-host`, alias `iam.<domaine>` (dossier v2.6, §7.1), distinct de l'hôte d'api
(`api.<domaine>`). Le WAR y est servi à la racine (`default-web-module` de l'hôte, `scripts/wildfly/add-api.cli`
appliqué avec les propriétés `iam.api.*`) ; il n'a pas de `jboss-web.xml`. Chemins relatifs à
`https://iam.<domaine>` : par exemple `https://iam.<domaine>/oauth/token`. L'émetteur n'a pas de chemin : les
métadonnées RFC 8414 sont à `https://iam.<domaine>/.well-known/oauth-authorization-server` (§3). iam ne répond pas
sur l'hôte d'api ni sur le domaine nu, et api ne répond pas sur l'hôte d'iam : le test de fumée le vérifie (404).

| Méthode et chemin | Accès | Rôle |
|---|---|---|
| `POST /oauth/authorize` | `@PermitAll` | `tenant` (identifiant du tenant, UUID canonique en minuscules), identifiant, `password` (sous TLS), `totp` ou `recovery_code`, `client_id`, `redirect_uri` (égalité exacte), `state`, `code_challenge`, `code_challenge_method=S256` ; 303 vers la `redirect_uri` avec `code`, `state` et `iss` (RFC 9207) ; refus : 303 vers la même `redirect_uri` avec `error`, `state` et `iss` (voir « Erreurs ») |
| `POST /oauth/token` | `@PermitAll` | `authorization_code` (PKCE) ; `refresh_token` (cookie `__Host-mit-refresh`, `Origin` de la liste blanche) ; tout autre `grant_type` : `unsupported_grant_type` |
| `POST /oauth/revoke` (RFC 7009), `POST /logout` | `@PermitAll`, `Origin` exigée | révoquent le `jti` présenté et la famille de rafraîchissement, effacent les deux cookies, émettent `TOKEN_REVOKED` (chaîne : `LOGOUT`) |
| `POST /reauth` | `@RolesAllowed` | mot de passe et TOTP ; nouveau jeton, `auth_time` à jour ; l'ancien est révoqué |
| `POST /mfa/enroll`, `POST /mfa/confirm` | `@RolesAllowed` + `@RequireRecentAuth` | nouveau secret en attente, URI `otpauth://` une fois ; activation après un code juste, 10 codes de secours une fois |
| `GET`, `POST /admin/comptes`, `PATCH /admin/comptes/{id}`, `POST …/activation`, `POST …/second-facteur`, `POST …/mot-de-passe` | `administrateur` (tout autre rôle : 404) ; ré-authentification pour toute écriture | comptes de l'établissement, voir « Comptes et activation » ; erreurs `application/problem+json` |
| `POST /activation/debut`, `POST /activation/fin` | `@PermitAll` | activation par le titulaire, voir « Comptes et activation » |
| `GET /.well-known/jwks.json` | `@PermitAll` | clés publiées (`JwkSet` de core), `Cache-Control: public, max-age=300` |
| `GET /.well-known/oauth-authorization-server` | `@PermitAll` | RFC 8414, seulement ce qui est pris en charge |

Erreurs : `{"error":"<code>"}` (RFC 6749 §5.2), jamais de description ; `Cache-Control: no-store`.

`/oauth/authorize` (RFC 6749 §4.1.2.1) : quand `client_id` et `redirect_uri` sont enregistrés, tout refus revient au
client par **redirection 303** vers la `redirect_uri` de la configuration, avec `error`, `state` (repris seulement
s'il est bien formé) et `iss`, sans corps, avec `Cache-Control: no-store` et `Referrer-Policy: no-referrer` :

- identification refusée, pour toute cause (identifiant, mot de passe, TOTP ou code de secours faux, compte en
  attente, tenant absent, inconnu, suspendu ou mal formé) : `error=access_denied`, même `Location` et mêmes en-têtes
  à `state` égal, un seul Argon2id (même temps de réponse) ;
- `response_type`, PKCE ou `state` invalides : `error=invalid_request` ;
- adresse ralentie : `error=temporarily_unavailable` avec `Retry-After` ; journal, base ou clés indisponibles :
  `error=temporarily_unavailable` sans `Retry-After`.

`client_id` ou `redirect_uri` non enregistrés : aucune redirection, `400 {"error":"invalid_request"}` affiché par
iam. Paramètre en double : même réponse JSON, avant toute vérification.

Construction des redirections (succès et refus) : le client est cherché par `client_id` dans le registre des clients
(`OAuthSettings.client`) ; la `redirect_uri` reçue n'est comparée qu'à l'égalité exacte (caractère pour caractère :
casse, port, fragment, chemin, encodage) avec les adresses enregistrées de ce client ; ensuite seule l'adresse
**enregistrée** sert (l'instance de la configuration, jamais la chaîne reçue). Le `state` renvoyé n'est jamais la valeur
brute : seulement la valeur rendue par `OAuthService.parseState` (forme `[A-Za-z0-9._~-]{16,128}`, caractères non
réservés d'une URL). Une seule fonction, `HttpSupport.redirectToClient`, construit le `Location` : elle part
de cette valeur et ajoute `code`, `error`, `state` et `iss` par `UriBuilder.queryParam` (gabarit fixe par nom, valeurs
passées par `buildFromMap`, donc encodées en entier : `&`, `=`, `#`, retour à la ligne, accolades) ; aucun autre nom de
paramètre n'est accepté, aucune concaténation de chaînes ; chaque valeur est de plus contrôlée contre la forme de son
nom juste avant la construction (sinon exception, aucune redirection). api ne pose aucune redirection.

Origines permises (`medimage.iam.allowed-origins`, contrôle anti-CSRF du rafraîchissement, de `/oauth/revoke` et de
`/logout`) : `https://www.<domaine>` seulement, l'origine de la PWA, comme le CORS de `scripts/wildfly/cors.cli`.
Toute autre origine, `https://admin.<domaine>` comprise, reçoit `403`. **Une origine admin sera ajoutée avec
l'interface d'administration** (hôte `admin.<domaine>`, aujourd'hui une page de remplacement) : dans
`dev.properties`, `prod.properties` et, si elle appelle api ou iam, dans `cors.cli`. `iam-properties.cli` remplace la
valeur d'une propriété déjà présente ; `deploy.sh` le réapplique et vérifie qu'un rafraîchissement depuis
`admin.<domaine>` est refusé.

## Contrat avec la PWA

Ce que la PWA envoie, ce qu'iam attend. iam est la référence. Les écarts trouvés puis corrigés sont dans la
[revue de cohérence](../../../docs/revue-coherence.md), section 15. Au retour, la PWA contrôle `state`, puis `iss` (RFC 9207).

| Élément | La PWA envoie | iam attend (référence) |
|---|---|---|
| Page de départ | `https://www.<domaine>/connexion` | origine `https://www.<domaine>` seulement (`redirect_uri`, `Origin`, CORS) |
| URL, méthode | navigation de formulaire `POST https://iam.<domaine>/oauth/authorize` | idem, `application/x-www-form-urlencoded`, chaque paramètre une fois |
| `response_type`, `client_id` | `code`, `medimage-pwa` | `code` ; client enregistré |
| `redirect_uri` | `https://www.<domaine>/connexion/retour` | égalité exacte avec l'adresse enregistrée |
| `state` | 43 caractères base64url | `[A-Za-z0-9._~-]{16,128}` |
| `code_challenge`, `code_challenge_method` | SHA-256 du vérificateur, `S256` | `S256` seulement |
| `tenant` | `id` choisi dans `etablissements.json` (`MIT_ETABLISSEMENTS`) | UUID canonique en minuscules, tenant connu et actif |
| `username` | saisie, espaces retirés, minuscules (`normalizeLogin`) | `^[a-z0-9][a-z0-9._-]{2,63}$`, sans normalisation |
| `password` | tel que saisi ; seul contrôle : champ requis | 12 à 128 points de code après NFKC ; hors bornes : refus sans Argon2id |
| `totp` | 6 chiffres | `[0-9]{6}` ; champ présent, même vide : seul le TOTP est vérifié |
| `recovery_code` | forme canonique (`canonicalRecoveryCode`) : majuscules, sans espace ni tiret | 10 caractères de `ABCDEFGHJKMNPQRSTUVWXYZ23456789` ; refusé tant que le TOTP n'est pas confirmé |
| Réponse | — | `303` vers la `redirect_uri` enregistrée avec `code`, `state`, `iss`, ou `error` (`access_denied`, `invalid_request`, `temporarily_unavailable` + `Retry-After`), `state`, `iss` ; `400 {"error":"invalid_request"}` si client ou `redirect_uri` inconnus |
| `POST /oauth/token` (code) | `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier`, `client_id` ; `credentials: include` | idem ; pose `__Host-mit-refresh` (iam) et `__Secure-Fgp` (`Domain=<domaine>`) |
| `POST /oauth/token` (rafraîchissement) | `grant_type=refresh_token`, `client_id`, cookie | cookie `__Host-mit-refresh` seul (jamais dans le corps), `Origin` www |
| `POST /oauth/revoke` | Bearer, `credentials: include` | `Origin` www exigée ; révoque le jeton et la famille, efface les cookies |
| Erreur affichée | « Identification refusée. Vérifiez vos informations et réessayez. » pour tout refus | même réponse pour toute cause |

Le contrat de `POST /oauth/authorize` est aussi un fichier : `frontend/contract/iam-authorize.json` (28 cas : champs,
formats, compte confirmé ou en attente, résultat attendu). Il est joué contre le vrai iam
(`middleware/iam/src/test/java/tn/medimagetrust/iam/rest/IamAuthorizeContractTest.java`) et contre l'iam simulé de la
PWA (`frontend/tests/unit/iam-contract.test.ts`) : si l'un s'écarte, son test échoue. La connexion réelle est prouvée
de bout en bout par le [banc](../../../scripts/README.md#banc-de-bout-en-bout).

Flux de première connexion (compte créé par `CreateAccount`, `add-account.sh` ou `reset-mfa.sh`, TOTP en attente) :

1. la personne enregistre l'URI `otpauth://` dans son application d'authentification, et les codes de secours dans
   un gestionnaire de mots de passe ;
2. sur `https://www.<domaine>/connexion` : établissement, identifiant, mot de passe et **code TOTP** du moment ;
3. iam vérifie le mot de passe puis le TOTP contre le secret en attente ; un code juste confirme le secret
   (`totp_confirmed` passe à vrai) et retient son pas (`totp_last_step`, anti-rejeu) ;
4. un code de secours est refusé tant que le secret n'est pas confirmé (raison `RECOVERY_ON_PENDING`) ; ensuite, il
   sert une seule fois.

### Refus diagnosticables

La réponse au client ne change pas (ci-dessus). La raison précise ne va que dans le journal et l'audit
(`oauth/RefusalLog`, `oauth/RefusalReason`) : une ligne « Refus /oauth/authorize : raison=… tenant=… identifiant=…
ip=… compte=… » (identifiant échappé par `SafeLog`, adresse remplacée par un pseudonyme HMAC de 16 caractères
hexadécimaux, clé `mit-throttle-hmac` ; identifiant de corrélation ajouté par `SafeLog`), et un événement
`LOGIN_REFUSED` (`/oauth/authorize`, `/reauth`) ou `TOKEN_REFUSED` (`/oauth/token`), type commun `AUTH_FAILURE`,
ressource `LOGIN_REFUSED:<raison>` dans la chaîne du tenant du compte (plateforme si le compte ou le tenant est
inconnu). Jamais de mot de passe, de code TOTP, de code de secours ni de jeton.

| Point d'accès | Raisons |
|---|---|
| `/oauth/authorize`, `/reauth` | `BAD_REQUEST` (paramètre en double ou invalide), `THROTTLED`, `BAD_LENGTH` (mot de passe hors bornes), `TENANT_UNKNOWN`, `TENANT_SUSPENDED`, `UNKNOWN_LOGIN`, `ACCOUNT_DISABLED`, `LOCKED`, `BAD_PASSWORD`, `ACCOUNT_PENDING` (aucun TOTP sur un compte en attente), `BAD_TOTP`, `TOTP_REPLAY`, `RECOVERY_ON_PENDING`, `BAD_RECOVERY` |
| `/oauth/token` | `BAD_GRANT_TYPE`, `BAD_CLIENT`, `FORBIDDEN_ORIGIN`, `BAD_CODE`, `CODE_REPLAY`, `CODE_EXPIRED`, `REDIRECT_MISMATCH`, `BAD_VERIFIER`, `NO_REFRESH`, `BAD_REFRESH`, `REFRESH_REUSE`, `REFRESH_EXPIRED`, `FAMILY_REVOKED`, `UNKNOWN_ACCOUNT`, `ACCOUNT_DISABLED` |

`NO_REFRESH` (aucun cookie : tout visiteur sans session, la PWA tentant un rafraîchissement à l'ouverture) est
écrit au niveau INFO et n'est **pas** audité : sinon n'importe quel client anonyme remplirait la chaîne de la
plateforme. Les autres refus sont écrits un par un en nombre borné, puis résumés (« Alertes sur les comptes »). Un cookie en double reste `BAD_REFRESH`, audité. Tests : `RefusalReasonTest` (réponse identique pour
chaque raison, un seul Argon2id, raison dans le journal et l'audit seulement).

### Alertes sur les comptes

Le responsable sécurité de l'établissement est prévenu dans ces cas, par l'écran Alertes. La personne qui échoue ne voit aucune
différence : même réponse, même durée.

| Cas | Alerte | Seuil | Raison du seuil |
|---|---|---|---|
| **Connexion réussie juste après une série de refus. Le plus grave : un accès a peut-être été obtenu** | `SUCCESS_AFTER_FAILURES`, `<compte>.cpt` ou `.ori` | 5 refus sur le compte en une heure, ou 5 autres comptes refusés depuis la même origine | Compté sur une heure, pour voir aussi un essai lent |
| Refus répétés sur un compte | `A1` | 5 en 5 minutes | Celui du ralentissement (SEC02) : un oubli ordinaire s'arrête avant |
| Même chose, plus lentement | `A1B` | 20 en une heure | Sous le seuil d'A1 |
| Un essai sur plusieurs comptes depuis une même origine | `ORIGIN_FAILURES`, `origine.<pseudonyme>` | 5 comptes en une heure | Un compte qui finit par se connecter n'est plus compté : les fautes de frappe derrière une adresse commune n'alertent pas |
| Rôle donné ou retiré ; second facteur retiré, seul ou avec un mot de passe oublié ; administrateur créé ou réactivé | `A5`, `<compte>.<code>` | chaque fois | Action rare et sensible |

- **Seuils** : classe `AlertPolicy` de core, et nulle part ailleurs.
- **Quels essais** : `/oauth/authorize`, `/reauth` et `/activation`. Une ré-authentification compte avec les connexions du même compte. Un
  essai depuis une origine déjà ralentie n'est pas compté : rien n'y est vérifié.
- **Quelle chaîne** : celle de l'établissement déclaré, même si le compte n'existe pas (`inconnu.<pseudonyme>`). Établissement inconnu,
  absent ou suspendu : chaîne de la plateforme. Une origine qui essaie un compte dans chaque établissement lève aussi
  `ORIGIN_FAILURES` sur la plateforme.
- **Outils du serveur** : création d'un administrateur, réactivation et nouveau second facteur lèvent aussi A5.
- **Une alerte par cas et par heure**, avec un compteur ; dix cas par règle et par heure, puis une alerte « autres ». Les refus sont écrits
  un par un jusqu'à 30 par origine et 300 par établissement et par quart d'heure, puis résumés. Règles communes :
  [journal d'audit](../../api/docs/audit.md#alertes-sur-les-comptes-et-les-limites).
- **Aucune fuite.** Ni adresse, ni identifiant saisi, ni dans les alertes ni dans les compteurs : des HMAC-SHA256 avec la clé
  `mit-throttle-hmac`. Le pseudonyme d'une origine est celui du journal du serveur (`ip=…`) : on peut les rapprocher.
- **Même durée.** Toute cause de refus passe par le même appel, `login_refused`, avec les mêmes compteurs, que le compte existe ou non.
- **Pannes.** Alerte impossible à écrire : une réussite n'est pas accordée (503) et un changement de compte n'a pas lieu. Un refus reste le même
  refus, et s'écrit au journal.

Conduite à tenir : [mise en production](../../../docs/mise-en-production.md#quand-une-alerte-arrive).

### Comptes et activation

Le contrat est dans `frontend/openapi/medimage.yaml` (opérations dont le serveur est l'hôte iam) ; `AccountContractTest` compare
les ressources à ce fichier.

- **Aucun mot de passe donné.** L'administrateur crée un compte (identifiant, rôles, unité facultative :
  la sienne par défaut, `[A-Za-z0-9._:-]`, 32 caractères au plus). Il reçoit un code d'activation, montré une
  seule fois : 16 caractères (79 bits), 24 heures, usage unique. La base n'en garde que le condensat Argon2id
  (`account_activation`, un seul code ouvert par compte ; un nouveau code ferme le précédent).
- **Activation.** Sur `https://www.<domaine>/activation`, le titulaire donne son établissement, son identifiant et son code. Il reçoit
  un secret TOTP (QR code dessiné dans la page, et clé à copier), choisit son mot de passe, saisit un code TOTP juste, puis reçoit dix codes de secours, une fois. Un mot de passe
  ou un TOTP refusé (422) ne consomme pas le code.
- **Second facteur réinitialisé.** Même mécanisme : le secret TOTP et les codes de secours sont retirés, les sessions fermées
  (`sessions_from`). Le mot de passe ne change pas : le titulaire doit saisir l'actuel. Le code seul ne suffit donc pas.
- **Mot de passe oublié.** Même compte, même historique. Mot de passe, secret TOTP et codes de secours sont retirés, les sessions
  fermées tout de suite, un code émis (24 heures, usage unique). Le titulaire choisit de nouveau les deux. Ici, le code suffit pour
  prendre le compte : vérifier l'identité de la personne, le remettre en main propre. Refusé (409) pour un compte désactivé, sans mot
  de passe, ou pour son propre compte.
- **Alerte « même origine ».** Un compte activé depuis l'adresse, ou une session, de l'administrateur qui a émis le code lève
  `SAME_ORIGIN_ACTIVATION` (`ALERT_RAISED` dans la chaîne de l'établissement) : ressource `<compte>.ip` ou `<compte>.ses`. L'adresse
  n'est gardée que sous forme de pseudonyme (HMAC, `account_activation.origin_ip`). L'activation n'est pas bloquée ; alerte
  impossible à écrire : activation refusée (503).
- **Refus.** Compte, établissement ou code faux, expiré ou déjà utilisé : même réponse, `400 access_denied`. Raison précise au
  journal et à l'audit seulement : `NO_ACTIVATION`, `ACTIVATION_EXPIRED`, `BAD_ACTIVATION`. Ralentissement par adresse
  (`429`, `Retry-After`) et par identifiant (même refus générique : il ne révèle rien).
- **Limite.** 60 requêtes d'administration par minute et par compte, comptées avec celles d'api ; au-delà, 429
  ([limites](../../api/docs/limites.md)).
- **Règles.** Un administrateur n'a aucun autre rôle (SEC10, contrôlé aussi en base) ; il ne peut pas modifier son propre compte ;
  le rôle `service` n'est ni affiché ni attribuable. Désactivation ou réinitialisation : sessions
  fermées tout de suite, voir « Comptes désactivés ».
- **Audit.** `ROLE_CHANGE`, écrit avant le changement ; audit impossible, rien n'est changé. Ressource : identifiant du compte, puis
  `.new`, `.a<rôle>`, `.r<rôle>` (`cl`, `sp`, `ch`, `rs`, `ad`), `.off`, `.on`, `.cod` (nouveau code), `.mfa`,
  `.pwd` (mot de passe oublié), `.act` (activé).
- **Droits en base.** Rôle dédié `iam_account_manager` (V11) : création sans mot de passe, rôles, désactivation, codes. Il peut
  retirer un mot de passe (fonction `iam_forget_password`, V12), jamais en lire ni en écrire un. Ni `DELETE`, ni
  changement d'identifiant ou d'unité, ni lecture des autres établissements. `iam_admin` reste aux outils.

Limites :

- L'administrateur connaît le code qu'il remet : il pourrait activer lui-même un compte neuf, ou un compte dont il a déclaré le mot de
  passe oublié. Le titulaire le verrait (son code est refusé), et l'événement est au journal. L'alerte « même origine » ne voit pas
  une activation faite depuis un autre réseau et un autre navigateur. Elle se lève aussi, à tort, si tout l'établissement sort par
  une seule adresse : le responsable sécurité vérifie auprès de la personne.
- Un pas TOTP ne sert qu'une fois, même après un changement de secret : attendre le code suivant (30 s au plus).

#### Remettre un code d'activation

Un code vaut 24 heures et une seule fois. Pour un compte neuf ou un mot de passe oublié, **le code suffit pour prendre le compte** :
c'est la remise qui le protège.

| # | Qui | Quoi |
|---|---|---|
| 1 | administrateur | Vérifier l'identité **avant** de créer le code : en personne avec une pièce ou un badge ; à défaut, rappeler la personne au numéro de l'annuaire de l'établissement, jamais au numéro donné dans la demande. |
| 2 | administrateur | Créer le code quand la personne est là, ou va l'être. Un code qui attend est un code exposé. |
| 3 | administrateur | Remettre le code en main propre. À défaut, le dicter pendant le rappel de l'étape 1. Ni message électronique, ni SMS, ni messagerie, ni papier laissé sur un bureau, ni capture d'écran. |
| 4 | administrateur | Ne jamais donner l'identifiant et le code par la même voie. Le nom de l'établissement et l'identifiant peuvent être envoyés avant. |
| 5 | titulaire | Activer soi-même, sur **son** poste, à l'adresse `https://www.<domaine>/activation` tapée à la main. L'administrateur ne saisit rien, ne prête pas son poste et ne regarde pas l'écran. |
| 6 | titulaire | Choisir son mot de passe, enregistrer le second facteur, ranger les codes de secours dans un gestionnaire de mots de passe. Ne les donner à personne, administrateur compris. |
| 7 | administrateur | Vérifier dans la liste que le compte est « actif ». Détruire toute note du code. |

Cas particuliers :

| Cas | Conduite |
|---|---|
| Code perdu, expiré ou lu par un tiers | « Nouveau code » : l'ancien ne sert plus. Reprendre à l'étape 1. |
| Le titulaire voit « Activation refusée » avec un code neuf | Le code a pu servir à quelqu'un d'autre. Si le compte est « actif » : le désactiver, prévenir le responsable sécurité, puis « Mot de passe oublié » après son accord. |
| La personne ne reconnaît pas la demande | Ne rien remettre. Ne pas créer de code. Prévenir le responsable sécurité : tentative de prise de compte. |
| Alerte « même origine » (`SAME_ORIGIN_ACTIVATION`) | Le responsable sécurité, et non l'administrateur, joint la personne et lui demande si elle a activé son compte. Non : désactiver le compte. Oui, sur un réseau commun : fausse alerte. |
| Compte d'un administrateur | Un autre administrateur remet le code. S'il n'y en a pas : outils du serveur (`docs/mise-en-production.md`). |
| Personne qui part | Désactiver le compte : le code encore ouvert ne sert plus, les sessions se ferment. |

Contrôle : chaque code laisse une entrée au journal (`.new`, `.cod`, `.mfa`, `.pwd`), chaque activation aussi (`.act`). Le responsable
sécurité les lit dans l'écran « Audit ». Cette procédure est une règle d'organisation : la plateforme ne peut pas prouver que la remise a été
faite en main propre.

### Comptes désactivés

Colonne `account.disabled` (`V6__iam_account_admin.sql`, défaut faux ; `iam_admin` peut la modifier, avec le second
facteur et `recovery_code.used_at`). Un compte désactivé ne se connecte plus (`ACCOUNT_DISABLED`, réponse générique),
ni à `/reauth` ; un échange de code ou un rafraîchissement est refusé et la famille présentée révoquée.

**Refus immédiat des jetons déjà émis.** Les familles d'un compte ne sont pas énumérables (iam sans état) : on ne peut pas les
inscrire une à une. Le compte porte donc l'instant à partir duquel ses sessions valent (`sessions_from`), et chaque vérification de
jeton, dans api comme dans iam, lit `disabled` et `sessions_from` (dernier contrôle d'`AccessTokenVerifier`). Un jeton dont
l'authentification (`auth_time`) est antérieure est refusé dès la requête suivante, quelle que soit sa famille, même après une
réactivation. Base injoignable : refus. Le rôle `revocation_reader` ne lit que cinq colonnes de `account` (V12 et V13), jamais les rôles.

**Version des rôles.** Le compte porte un numéro, `account.roles_version` : 1 à la création, plus 1 à chaque changement de rôles. Un
déclencheur de la base l'écrit (V13) : aucune voie ne change les rôles sans changer le numéro, et personne ne le choisit. Le jeton
d'accès porte le numéro du moment de son émission (revendication `roles_version`). Le même contrôle le compare à la base : rôle retiré ou
ajouté, le jeton est refusé dès la requête suivante, dans api comme dans iam. Le numéro ne revient jamais : un rôle rendu ne ranime
pas un ancien jeton. La session n'est pas fermée : le rafraîchissement suivant donne un jeton aux nouveaux rôles ; la PWA,
elle, revient à la connexion au premier refus ; recharger la page suffit. Jeton sans numéro : refusé.

**Cookie représenté après une désactivation.** Un jeton de rafraîchissement n'est inscrit comme utilisé que s'il est échangé. Refusé
pour un autre motif, il révoque sa famille, et son retour est noté `ACCOUNT_DISABLED`, `SESSION_CLOSED` ou `FAMILY_REVOKED`.
`REFRESH_REUSE` reste réservé à un jeton déjà échangé : un vol possible.

Outil
`cli/AccountAdmin` (`disable`, `enable`, `reset-mfa`), lancé par `scripts/prod/disable-account.sh` et
`scripts/prod/reset-mfa.sh` : événement `ACCOUNT_ADMIN` (type commun `ROLE_CHANGE`, motifs `account_disabled`,
`account_enabled`, `admin_enabled`, `mfa_reset`) écrit avant le changement ; audit impossible, rien n'est changé.

## Mots de passe

Chaîne serveur (`PasswordPolicy`, OWASP Password Storage, NIST SP 800-63B) : le serveur reçoit le mot de passe,
protégé par TLS, et applique lui-même toute la politique.

```
mot de passe → NFKC → longueur 12 à 128 points de code (refus au-delà, avant tout calcul)
             → liste NCSC → mots du service → Argon2id (PHC)
```

- **Longueur d'abord.** Une saisie de plus de 1 024 unités UTF-16 est refusée sans même être normalisée ; sinon la
  longueur est comptée en points de code après NFKC. Hors de 12 à 128 : refus, sans Argon2id. À la connexion, ce
  refus ne cherche même pas le compte (il ne dépend que de la saisie, pas du compte : aucune énumération) et compte
  comme un échec pour l'adresse IP ; la réponse est la réponse générique.
- **Liste NCSC.** `common-passwords.sha3-224.txt` ne contient **que des condensats** : un par entrée,
  `SHA3-224(UTF-8(repli de casse(NFKC(entrée))))` (repli : majuscules puis minuscules, `Locale.ROOT`, puis NFKC à
  nouveau), triés, sans doublon, avec source, SHA-256 de la liste source et licence en tête. **Toutes** les entrées y
  sont, sans filtre de longueur (« password » et « 123456 » compris). Le serveur les charge dans un seul tableau
  d'octets (28 octets par entrée, 2,8 Mo pour 100 000 entrées) et les cherche par dichotomie ; un fichier non trié,
  avec doublon ou mal formé fait échouer le démarrage. Source : liste NCSC « PwnedPasswordsTop100k », copie SecLists
  (99 840 entrées, SHA-256 `c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0`, licence MIT), jamais
  versionnée. L'outil `scripts/dev/CommonPasswordDigests.java` et le serveur appellent la même fonction
  (`PasswordPolicy.listDigest`) ; l'outil vérifie le SHA-256 de la liste avant d'écrire.
- **Mots du service** (`medimage`, `imagetrust`), absents d'une liste publiée : règle à part (`CONTEXT_WORD`, NIST
  SP 800-63B : « context-specific words »).
- **Argon2id** (Bouncy Castle `Argon2BytesGenerator`) sur `UTF-8(NFKC(mot de passe))`, 512 octets au plus :
  **m = 19 456 Kio (19 Mio), t = 2, p = 1** (dossier v2.6 §8.2 et SEC02 ; c'est aussi le profil OWASP), sel de
  16 octets `SecureRandom`, condensat de 32 octets, format PHC `$argon2id$v=19$m=19456,t=2,p=1$<sel>$<hash>`.
  Condensat stocké avec des paramètres plus faibles : recalculé à la connexion réussie. Compte inconnu : Argon2id
  sur une entrée factice (mêmes paramètres), même coût ; un mauvais mot de passe est toujours vérifié.

Création d'un mot de passe : `PasswordPolicy.hashNew` (toute la chaîne ; un refus ne calcule aucun Argon2id), appelé
par l'outil `create-account.sh`. Codes de secours : Argon2id sur leurs 10 octets ASCII.

**Pourquoi aucun hachage dans le navigateur.** Le dossier v2.6 (§8.2, SEC02) prévoyait un SHA3-224 côté client. Le formulaire envoie
`password` tel que saisi, sous TLS. Raisons :

1. Un condensat non salé calculé par le client **devient le mot de passe** : qui l'intercepte ou le lit dans un
   journal se connecte avec, sans connaître le mot de passe. Il n'ajoute rien à TLS, qui protège déjà le transport.
2. Le serveur ne peut appliquer la politique qu'**en voyant le mot de passe** : avec un condensat, ni la longueur ni
   les mots du service ne sont contrôlables, et un client contourné (requête forgée) envoie ce qu'il veut. OWASP
   Password Storage et NIST SP 800-63B §3.1.1.2 placent ces contrôles côté vérificateur.
3. Seul Argon2id est exigé pour le stockage ; la borne d'entrée que donnait le SHA3-224 (28 octets) est remplacée
   par le refus au-delà de 128 caractères, avant tout calcul.

SHA3-224 reste utilisé, mais seulement pour la liste NCSC (le dépôt ne contient aucun mot de passe en clair).

Régénérer la liste (liste source téléchargée hors du dépôt, ou dans un dossier ignoré) :

```
mvn -B -f middleware/pom.xml -pl iam -am -DskipTests compile
java -cp middleware/iam/target/classes scripts/dev/CommonPasswordDigests.java <liste.txt> \
     "NCSC PwnedPasswordsTop100k, copie SecLists (danielmiessler/SecLists, Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt)" \
     c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0 "MIT (SecLists)" \
     middleware/iam/src/main/resources/tn/medimagetrust/iam/password/common-passwords.sha3-224.txt
```

## TOTP

RFC 6238 : HMAC-SHA-1 (JCA), 6 chiffres, pas de 30 s, fenêtre ±1 pas, secret de 20 octets `SecureRandom`, chiffré au
repos en AES-256-GCM (`AAD = "MIT-TOTP-v1" ‖ uuid du compte`, clé `mit-totp-aes` du magasin PKCS#12). Anti-rejeu :
`totp_last_step` mis à jour par un `UPDATE … WHERE totp_last_step < ?` atomique. Codes de secours : 10 × 10 caractères,
Argon2id, usage unique.

**Second facteur obligatoire pour tous les rôles** (dossier v2.6, SEC02). Le secret est créé à l'activation, ou avec le compte (outil
CLI) et confirmé par le premier code juste de la première connexion ; un code de secours n'y est pas accepté. Ensuite,
`/mfa/enroll` sert à changer d'appareil ; sans accès au compte, `scripts/prod/reset-mfa.sh` remet un secret en attente
et de nouveaux codes (voir « Comptes désactivés »).

## Ralentissement (dossier v2.6, SEC02)

5 échecs en 5 min : attente de 1 min, doublée à chaque série jusqu'à 15 min, sans verrouillage définitif ; remise à
zéro au succès. **L'essai est compté avant la vérification**, sous verrou de ligne, et la réussite l'efface : des essais simultanés, même sur
deux instances, ne dépassent jamais 5. Un code TOTP ne sert qu'une fois : le pas accepté est inscrit au compte par une mise à jour
conditionnelle, commune à toutes les adresses (`totp_last_step`). **Tous les compteurs sont en base**, partagés par toutes les instances d'iam :

- par compte : colonnes `failed_count`, `failure_window_start`, `lockout_level`, `locked_until` de `account`
  (`IamStore.takeAttempt`), pour `/oauth/authorize`, `/reauth` et le mot de passe actuel demandé par `/activation/fin` ;
- par compte aussi, pour `/mfa/confirm` : ligne `mfa/<établissement>/<compte>` de `login_throttle`. Compteur à part : une confirmation
  réussie ne remet pas à zéro les essais de mot de passe, et un nouvel `/mfa/enroll` ne remet rien à zéro ;
- par adresse IP (refus `temporarily_unavailable` avec `Retry-After` : redirection à `/oauth/authorize`, 429 ailleurs)
  et par identifiant inconnu (valeur : « tenant déclaré/identifiant ») :
  table `login_throttle` (`RepositoryThrottleStore`, lignes du tenant plateforme : une adresse est ralentie quel que
  soit le tenant visé), clé = **HMAC-SHA256** de `"<portée>:<valeur>"` avec la clé secrète de 256 bits
  `mit-throttle-hmac` du magasin Elytron (ni adresse ni identifiant en clair). C'est une **pseudonymisation par clé** :
  un SHA-256 simple d'une adresse IPv4 se renverse en parcourant les 2<sup>32</sup> adresses en quelques minutes ; sans
  la clé, ce parcours ne donne rien, et une fuite de la base seule ne révèle aucune adresse. Les lignes inactives
  depuis 1 h sont en plus purgées. Clé absente : connexion refusée (échec fermé) ; ligne créée par
  `insert … on conflict do nothing`, relue sous verrou (`for no key update`), mise à jour dans la même transaction.

Deux échecs simultanés, sur une instance ou sur deux, comptent pour deux (`PostgresRepositoriesTest.throttleCounters`,
8 échecs concurrents). L'adresse est celle de la connexion ; `X-Forwarded-For` n'est lu que derrière un mandataire
déclaré dans `medimage.iam.trusted-proxies`. Pendant l'attente, tout essai reçoit la réponse générique. Base
injoignable : la connexion est refusée (échec fermé).

## Jetons

- Accès : PASETO `v4.public`, clé courante, pied `{"kid": paserkId}`, `iss`, `sub` (uuid du compte), `tid` (tenant
  du compte, UUID), `aud`
  (`medimage-api` et `medimage-iam`), `iat`, `nbf`, `exp ≤ iat + 5 min`, `jti` de 128 bits, `roles`, `roles_version`, `auth_time`,
  `amr` (`pwd`, `otp`, `mfa` ; code de secours : `pwd`, `mfa`), `fph`, `etab`, `fam` (famille : la connexion qui
  l'a émis). `AccessTokenVerifier` (core, donc api aussi) refuse un jeton dont le `jti` **ou** la famille `fam` est
  dans la liste de révocation.
- Empreinte : cookie `__Secure-Fgp` (`FingerprintCookie` de core), `Domain=<domaine>`, `Path=/`, Secure, HttpOnly,
  SameSite=Strict : posé par `iam.<domaine>`, il doit atteindre `api.<domaine>`. Le domaine vient de
  `medimage.iam.cookie-domain` ; il est obligatoire, et l'émetteur, les `redirect_uri` et les origines doivent en
  faire partie (sinon toute opération OAuth est refusée).
- Code d'autorisation : PASETO `v4.local` (voir « iam sans état »), valable 60 s, lié au client et à la
  `redirect_uri` par l'assertion implicite.
- Rafraîchissement : PASETO `v4.local`, cookie `__Host-mit-refresh` (HttpOnly, Secure, SameSite=Strict, Path=/,
  sans Domain : envoyé à `iam.<domaine>` seulement), rotation à chaque usage ; 15 min d'inactivité, 8 h au plus après
  la connexion.
- Code d'autorisation rejoué : refus et révocation de sa famille (le jeton d'accès et le jeton de rafraîchissement
  qu'il a émis) ; jeton de rafraîchissement réutilisé : révocation de toute la famille (RFC 9700).
- Décision à refus par défaut (`LoginService.decide`, `OAuthService` : `CodeDecision`, `TokenDecision`) : tous les
  contrôles sont faits, sans retour anticipé qui en saute un ; le code ou les jetons ne sont émis qu'après un accord.
  À `/oauth/authorize`, la connexion est vérifiée même si le client, la `redirect_uri` ou PKCE sont invalides
  (Argon2id une fois, second facteur non consommé, refus `invalid_request`) ; la redirection (code ou erreur) part
  de la `redirect_uri` de la configuration, jamais de la valeur reçue. À `/oauth/token`, un code ou un jeton de rafraîchissement qui se déchiffre est
  toujours consommé : un essai faux le rend inutilisable ; un jeton de rafraîchissement présenté avec un autre
  client (ou sans client) révoque sa famille. Un code présenté avec un autre client ou une autre `redirect_uri` ne
  se déchiffre pas (assertion implicite) : il est refusé sans être consommé, et reste utilisable par le client
  légitime pendant ses 60 s.

## iam sans état

Aucune donnée de connexion n'est gardée par une instance : toute instance d'iam sert toute requête, et deux instances
sur la même base et le même magasin de clés sont interchangeables (`InterchangeabilityTest` en mémoire,
`PostgresInterchangeabilityTest` sur PostgreSQL avec deux unités de persistance et deux lecteurs du même PKCS#12).

- **Aucune session HTTP.** `NoHttpSessionFilter` (`web.xml`, `/*`, tous les types de répartition) : `getSession()` et
  `getSession(true)` lèvent, `getSession(false)` rend `null`, un cookie `JSESSIONID` est refusé. Configuration de
  session réduite au minimum (suivi par cookie seulement, Secure, HttpOnly, 1 min). Aucune classe n'appelle
  `getSession` (règle ArchUnit 15). `NoHttpSessionTest` appelle chaque point d'accès et compare la liste, par
  réflexion, à toutes les méthodes de ressource.
- **Code d'autorisation** : PASETO `v4.local` (XChaCha20 et BLAKE2b, `PasetoV4Local` de core sur les primitives de
  Bouncy Castle, vérifié contre les vecteurs officiels), 60 s. Revendications : `typ=code`, `tid`, `sub`,
  `client_id`, `redirect_uri`, `code_challenge`, `jti`, `fam`, `auth_time`, `amr`, `iat`, `exp`. Assertion
  implicite : `PAE("medimage-iam/code", client_id, redirect_uri)`. Pied : `{"kid":"k4.lid.…"}` (PASERK).
- **Jeton de rafraîchissement** : PASETO `v4.local`. Revendications : `typ=refresh`, `tid`, `sub`, `client_id`,
  `fam`, `jti`, `auth_time`, `amr`, `iat`, `exp` (min(`iat` + 15 min, `auth_time` + 8 h)). Assertion implicite :
  `PAE("medimage-iam/refresh", client enregistré)` ; le `client_id` de la requête est comparé à la revendication.
- **`tid`** (tenant) : dans les deux jetons, le tenant du compte (UUID canonique) ; `default` (`Tenant.DEFAULT`, valeur
  d'avant le multi-tenant), la plateforme et toute forme non canonique sont refusés. Voir « Multi-tenant ».
- **Usage unique et rejeu, sans stocker les jetons.** La seule donnée côté serveur est la liste partagée
  `revoked_token`. À chaque échange, le `jti` présenté y est inscrit jusqu'à son expiration
  (`UsedTokenList.markUsed` : `insert … on conflict do nothing`, vrai au premier usage seulement, atomique entre
  instances). `jti` déjà inscrit = rejeu : la famille `fam` est inscrite à son tour (jusqu'à `auth_time` + 8 h +
  durée de vie maximale d'un jeton d'accès + tolérance d'horloge), et tout jeton de cette famille est refusé : codes,
  jetons de rafraîchissement (`OAuthService`) et jetons d'accès (`AccessTokenVerifier`, dans api comme dans iam).
  Un code ou un jeton de rafraîchissement authentique qui n'aboutit pas à une émission (expiré, mauvais
  `code_verifier`, autre client, famille déjà inscrite, compte absent) fait aussi inscrire sa famille : rejoué après la
  purge de son `jti`, il révoque encore sa famille. `/logout` et `/oauth/revoke` inscrivent le `jti` du jeton d'accès
  et la famille (décision unique : les deux jetons toujours vérifiés, inscriptions calculées à partir des seuls jetons
  authentiques).
- **Purge automatique** : `ExpiredEntriesPurge` (minuterie EJB non persistante, toutes les 5 min, sur chaque instance)
  appelle `iam_purge_expired()` : entrées expirées de `revoked_token` (1 min de marge) et compteurs inactifs de
  `login_throttle` (1 h). Puis `security_watch_sweep()`, établissement par établissement : refus non écrits résumés dans le journal, compteurs
  d'alerte inactifs retirés (1 h). Idempotente : deux instances qui purgent ensemble ne se gênent pas.
- **TOTP** : le dernier pas accepté (`totp_last_step`) reste une donnée du compte, en base.
- **Plus de tables `auth_code` ni `refresh_token`** (supprimées par `V4__iam_stateless.sql`, avec leur code). À la
  migration, les connexions en cours doivent être refaites (les jetons d'accès déjà émis restent valables jusqu'à leur
  expiration, 5 min au plus).

### Ce qui est en mémoire, et pourquoi c'est sans risque à plusieurs instances

| En mémoire | Nature | Pourquoi c'est sans risque |
|---|---|---|
| Cache du magasin de clés (`KeyStoreSigningKeyProvider`) | configuration relue quand le fichier change (au plus toutes les 10 s) | chaque instance relit le même fichier ; une clé nouvelle est publiée (signature) ou acceptée (déchiffrement) avant d'être active : deux instances qui ne l'ont pas encore relue au même instant produisent et acceptent les mêmes jetons |
| Assemblage `IamComponents` (services construits à la première requête) | objets de service, réglages lus dans les propriétés système | reconstructible à l'identique sur toute instance ; aucune donnée de requête ni de connexion |
| Compteur `PasswordHasher.computations` | nombre de calculs Argon2id de l'objet | lu par les tests seulement ; aucun code de production ne le lit, il ne pèse sur aucune décision |
| Liste NCSC (`PasswordPolicy`) | ressource du WAR, chargée une fois | identique sur toutes les instances, en lecture seule |

Rien d'autre : codes, jetons de rafraîchissement, usages, familles révoquées et compteurs de ralentissement sont en
base ou dans les jetons chiffrés. Le journal de rotation des clés n'est plus déduit de la mémoire d'une instance
(l'ancien `TokenIssuer.lastKey` est supprimé) : `KEY_ROTATION` est écrit par l'outil de rotation (voir « Clés »).

## Multi-tenant

Un tenant = un établissement ; base partagée, colonne `tenant_id` non nulle sur `account`, `recovery_code`,
`revoked_token`, `login_throttle` et `audit_log`. Modèle commun à api et iam, règle pour les tables futures :
[middleware](../../README.md#multi-tenant).

- **Tenant choisi à la connexion.** `/oauth/authorize` reçoit `tenant` (UUID canonique en minuscules). Le compte n'est
  cherché que dans ce tenant : l'identifiant est unique **par tenant** (`UNIQUE (tenant_id, login)`), et le même
  identifiant peut exister dans deux tenants (deux comptes distincts). Un compte de A qui déclare B est un compte
  inconnu de B.
- **Réponse générique.** Tenant absent, inconnu, suspendu, plateforme, `default` ou mal formé (majuscules, accolades,
  vide) : la recherche est faite quand même dans le tenant plateforme, où aucun compte ne peut exister (contrainte
  SQL) ; Argon2id est calculé sur l'entrée factice ; la réponse est le refus générique, au même corps et aux mêmes
  en-têtes qu'un mauvais mot de passe (`TenantIsolationTest.genericResponse`). Aucune énumération des tenants ni des
  comptes. L'échec est audité dans la chaîne de la plateforme (aucun tenant identifié).
- **Ensuite, le tenant vient des jetons authentifiés seulement** : `tid` du code (chiffré, `v4.local`), du jeton de
  rafraîchissement (idem) ou du jeton d'accès (signé). Aucun en-tête ni paramètre ne le change. `TokenIssuer` écrit le
  tenant du compte dans le `tid` du jeton d'accès ; l'ancien « tid par défaut » est devenu, par la migration,
  un vrai tenant (`tenant.legacy_default`).
- **Tenant suspendu** : plus de connexion, plus d'échange de code ni de rafraîchissement (même refus qu'un jeton
  inconnu) ; les jetons d'accès déjà émis expirent en 5 min au plus.
- **Révocations et familles par tenant.** `revoked_token` a pour clé `(tenant_id, jti)` : `/logout`, `/oauth/revoke`,
  usage unique d'un code ou d'un jeton de rafraîchissement et révocation d'une famille sont inscrits dans le tenant du
  jeton, et sans effet dans un autre (`TenantIsolationTest.revocationScopedToTenant`). La protection contre le rejeu
  d'une famille est inchangée, limitée à son tenant.
- **Audit** : une chaîne par tenant (`RepositoryAuditSink` verrouille la chaîne du tenant de l'événement, genèse
  `AuditChainFormat.genesis(tenant)`). Rotation et migration des clés : chaîne de la plateforme.
- **Deux niveaux.** Hibernate `@TenantId` sur les entités, session ouverte avec le tenant
  (`DataSessions.inTransaction`), et sécurité au niveau des lignes `ENABLE` + `FORCE` (`V5__iam_multi_tenant.sql`).
  Les compteurs de ralentissement par adresse et par identifiant inconnu sont dans le tenant plateforme ; ceux d'un
  compte sont des colonnes du compte, donc de son tenant.
- **Création.** `scripts/iam/create-account.sh` exige exactement une option : `--tenant <uuid>` (tenant existant et
  actif, par exemple le tenant par défaut créé par la migration) ou `--create-tenant <nom>` (crée un tenant actif
  d'identifiant aléatoire, affiché, puis le compte dedans : c'est ainsi qu'on crée le premier tenant). Le registre
  `tenant` n'est modifiable que par `iam_admin` (création, nom, statut) ; iam le lit (tenant connu et actif) ; api ne
  le lit pas.
- **Client.** La PWA envoie `tenant` avec le formulaire de connexion, choisi dans la liste des établissements ; sans lui, la connexion est
  refusée.

### Une seule paire de clés de signature pour la plateforme : pourquoi

iam signe les jetons d'accès de tous les tenants avec la même paire Ed25519 (et chiffre codes et jetons de
rafraîchissement avec la même clé `v4.local`) ; le tenant est la revendication `tid`, couverte par la signature.

- **Une clé par tenant n'isolerait rien.** Toutes les clés seraient dans le même magasin PKCS#12, lues par le même
  processus iam, qui peut émettre pour n'importe quel tenant : qui compromet iam ou son magasin obtient toutes les
  clés à la fois. Des clés par tenant ne protègent que si chaque tenant a son propre émetteur dans un domaine de
  confiance séparé (instance, magasin, opérateur), ce qui n'est pas le modèle (une plateforme, une base partagée).
- **L'isolation tient au `tid` signé**, vérifié partout où il compte : api et les filtres de core lisent le tenant
  dans le `tid` du jeton vérifié (jamais dans la requête), un chemin d'établissement différent donne 404, la liste de
  révocation est lue dans ce tenant, et la base n'affiche que les lignes du tenant de session. Un jeton ne peut pas
  changer de tenant sans casser la signature.
- **Moins de risques d'exploitation.** Une seule rotation (`iam-rotate-key.sh`), un seul `jwks.json`, une seule
  liste de clés en cache côté api, aucune table de correspondance « clé → tenant » à garder exacte. Avec N clés, une
  correspondance fausse ou un tenant oublié à la rotation serait une faille ou une panne.
- **Coût assumé** : une fuite de la clé de signature touche tous les tenants. Mesures : magasin `600`, mot de passe
  hors du dépôt, clé active 10 min après publication, rotation outillée et auditée, révocation par `jti` et par
  famille. Si un établissement exigeait une isolation cryptographique, il faudrait un émetteur séparé (autre
  instance d'iam, autre `iss`), pas une clé de plus dans ce magasin.

## Configuration

Propriétés système posées par `scripts/wildfly/iam-properties.cli` et `iam-keys.cli`. Une propriété obligatoire absente ou invalide rend
toute opération OAuth indisponible (503).

| Propriété | Rôle | Défaut | dev |
|---|---|---|---|
| `medimage.iam.client-id` | identifiant du client PWA (client public, PKCE obligatoire) | obligatoire | `medimage-pwa` |
| `medimage.iam.redirect-uris` | liste **exacte** des `redirect_uri` (virgules, `https`, sans fragment ni joker) | obligatoire | `https://www.medimage.localhost/connexion/retour` |
| `medimage.iam.allowed-origins` | origines permises (`Origin`) pour `/oauth/token` en rafraîchissement, `/oauth/revoke`, `/logout` | obligatoire | `https://www.medimage.localhost` (origine de la PWA seulement ; une origine admin sera ajoutée avec l'interface d'administration) |
| `medimage.iam.cookie-domain` | attribut `Domain` du cookie `__Secure-Fgp` (domaine commun à iam et api, sans point initial) ; l'hôte de l'émetteur, des `redirect_uri` et des origines doit en faire partie | obligatoire | `medimage.localhost` |
| `medimage.iam.access-token-ttl` | durée d'un jeton d'accès, en secondes (300 au plus) | `300` | — |
| `medimage.iam.refresh-idle`, `medimage.iam.refresh-max` | inactivité et durée maximale d'une famille de rafraîchissement, en secondes | `900`, `28800` | — |
| `medimage.iam.trusted-proxies` | mandataires de confiance pour `X-Forwarded-For` (adresses, virgules) | vide (en-tête ignoré) | — |
| `medimage.iam.keystore.path` | magasin PKCS#12 des clés (Ed25519, AES du TOTP) ; mot de passe dans la variable d'environnement `MEDIMAGE_IAM_KEYSTORE_PASSWORD` | obligatoire | `/opt/medimage/iam/iam-keys.p12` |

L'émetteur (`medimage.iam.issuer`) est commun à api et iam : [socle de sécurité](../../core/docs/socle-securite.md#configuration).

## Clés (Elytron)

Magasin **PKCS#12** géré par la ressource Elytron `key-store=medimage-iam-keys` (`scripts/wildfly/iam-keys.cli`).
Le `credential-store` d'Elytron a été écarté : son opération `generate-key-pair` ne propose que RSA, DSA et EC (pas
Ed25519). Un PKCS#12 contient des paires Ed25519 (keytool, JDK 15 et plus) et la clé secrète AES du TOTP, et iam le lit
par la JCA seule. Il contient aussi les clés symétriques de 256 bits des jetons `v4.local` (entrées `SecretKeyEntry`,
alias `mit-local-<activation>`, identifiant PASERK `k4.lid`) et la clé HMAC-SHA256 de 256 bits des compteurs de
ralentissement (alias `mit-throttle-hmac`). Mot de passe : `$MIT_BASE/iam/keystore.pass` (aléatoire, 600), passé à la `credential-reference`
Elytron par le fichier temporaire d'`install-wildfly.sh` (comme le magasin TLS) et à iam par la variable
`MEDIMAGE_IAM_KEYSTORE_PASSWORD` (`$MIT_BASE/iam/iam.env`, lu par `bin/standalone.conf`).

Rotation (`scripts/wildfly/iam-rotate-key.sh`), comme pour la clé de signature : nouvelle paire sous l'alias
`mit-sign-<activation>` et nouvelle clé symétrique `mit-local-<activation>`, activation dans 10 min. La clé de
signature est publiée tout de suite et active ensuite ; l'ancienne reste publiée 10 min (durée de vie d'un jeton +
5 min). La clé symétrique est acceptée au déchiffrement dès son ajout ; l'ancienne reste acceptée 8 h 05 après son
remplacement (durée d'une famille de rafraîchissement + 5 min).

**Migration d'un magasin antérieur** (`scripts/wildfly/iam-migrate-keys.sh`, outil `iam.cli.MigrateKeyStore`). Un
magasin créé avant iam sans état n'a ni clé symétrique ni clé HMAC : iam répondrait 503 et le test de fumée échouerait.
La migration est appelée par `install-wildfly.sh` et par `deploy.sh` (donc par `scripts/prod/activate.sh`), avant le
test de fumée, par la fonction `migrate_iam_keys` de `scripts/lib/common.sh`. Elle est **idempotente** :

- magasin complet (cas normal, et tout magasin créé par `--init` depuis iam sans état) : rien n'est fait, aucun
  fichier n'est écrit, la base n'est pas contactée ;
- sinon : seules les clés manquantes sont ajoutées (`mit-local-<maintenant>`, active tout de suite ;
  `mit-throttle-hmac`), les clés de signature et la clé du TOTP sont recopiées telles quelles et contrôlées (mêmes
  alias, mêmes clés publiques) ; un événement `KEY_ROTATION` (acteur `cli:<utilisateur>`, ressource = alias ajouté, motif
  `key_migration`) est écrit par clé ajoutée ; le magasin complété, écrit dans une copie (600) et relu, remplace
  l'ancien par un renommage atomique. Audit impossible (base injoignable, droits) : magasin inchangé, déploiement
  arrêté avant le test de fumée (échec fermé ; le retour arrière garde l'ancien magasin, que l'ancienne version lit).

Le compte et l'URL de la base viennent de `<env>.properties` : en dev, `db.url`, `db.iam.user` et le mot de passe
de `$MIT_BASE/iam/db-iam.pass` ; en prod, `db.url`, `db.admin.user` (`medimage_admin`) et le mot de passe de
`db.admin.password-file` (`/etc/medimage/db-admin.pass`, 600, deploy, créé par `scripts/prod/bootstrap-postgres.sh`).
Le pilote vient du module `org.postgresql` de WildFly ; l'outil a besoin du WAR et de
`iam/target/cli-lib`, livrés avec chaque version (`cd.yml`, sommes SHA-256 vérifiées sur le serveur).

**Audit de la rotation.** L'événement `KEY_ROTATION` (acteur `cli:<utilisateur>`, ressource `mit-sign-<activation>`, motif
`key_scheduled`) est écrit par le script, par l'outil `iam.cli.RecordKeyRotation` : les clés sont ajoutées à une
copie du magasin, l'outil vérifie la copie et écrit l'événement, puis la copie remplace le magasin. Audit
impossible : le magasin reste inchangé. Variables : `IAM_JDBC_URL`, `IAM_DB_USER` (compte d'iam),
`IAM_DB_PASSWORD_FILE` (fichier, jamais le mot de passe), `PG_JDBC_JAR`. En prod, `IAM_DB_USER=medimage_admin` et
`IAM_DB_PASSWORD_FILE=/etc/medimage/db-admin.pass` : les mots de passe des comptes de WildFly sont dans le magasin
d'identifiants Elytron et n'existent plus dans un fichier. `--init` (installation) crée toutes les
clés (signature, symétrique, TOTP, HMAC) et n'écrit pas d'événement : la base peut ne pas exister encore. Dev : `scripts/dev/iam-keys.sh` ou `.ps1`, dans `.dev/iam/` (ignoré
par git, vérifié par `git check-ignore`).

## Base de données

Une seule base, `medimage`, pour api et iam : les tables d'iam portent des clés étrangères vers `tenant`, et api lit
`revoked_token`. Les migrations, leur ordre et leurs règles : [db](../../db/README.md). Celles d'iam sont V3 à V6 et V11 à V13. V11 échoue,
sans rien changer, si un compte cumule `administrateur` et un autre rôle : retirer ce cumul avant.

Tables d'iam : `account`, `account_activation`, `recovery_code`, `revoked_token` (révocations, usages uniques, familles) et
`login_throttle` (compteurs par adresse et par identifiant inconnu). Toutes ont `tenant_id` et la sécurité au niveau des lignes (`ENABLE` +
`FORCE`). La fonction `iam_purge_expired()` (`SECURITY DEFINER`) parcourt les tenants. Le registre `tenant` est à la plateforme.

### Rôles

Deux sortes de rôles. Les rôles de groupe (`NOLOGIN`) portent les droits ; ils sont créés par les migrations et
listés dans `middleware/db/roles.conf`. Les comptes de connexion (`LOGIN`) n'ont aucun droit propre : ils héritent
d'un ou deux groupes. `roles.conf` est la seule liste ; `scripts/prod/bootstrap-postgres.sh` (serveur) et
`PostgresSupport` (tests, module `db`) la lisent.

| Rôle | Sorte | Droits |
|---|---|---|
| `medimage_owner` | Flyway seulement, `NOLOGIN` hors fenêtre de migration | propriétaire de la base ; `USAGE, CREATE` sur `public` (schéma possédé par `platform_owner`) ; membre de `audit_owner`, `platform_owner`, `iam_owner`, `api_owner` **pendant la fenêtre seulement** (`medimage-db-window open`/`close`, constat 62) ; applique les migrations |
| `audit_owner`, `platform_owner`, `iam_owner`, `api_owner` | groupe | propriétaires du journal, du registre, des tables d'iam et des tables d'api |
| `api_app`, `api_admin` | groupe | données métier d'api : WildFly, outils ([schéma](../../api/docs/schema.md)) |
| `app_role` | groupe | api : écriture de l'audit (insertion seulement) |
| `audit_maint_role` | groupe | maintenance de l'audit (aucun compte de connexion en prod) |
| `iam_app` | groupe | iam : lecture, mises à jour des seules colonnes de connexion et des compteurs, aucun `DELETE` |
| `iam_admin` | groupe | création de compte et de tenant, rôles |
| `iam_account_manager` | groupe | iam : comptes de l'établissement et codes d'activation, sans mot de passe ni `DELETE` |
| `revocation_reader` | groupe | api : lecture de `revoked_token`, et de l'état des sessions d'un compte (`tenant_id`, `id`, `disabled`, `sessions_from`, `roles_version`) |
| `migration_reader` | groupe | lecture de `flyway_schema_history` (commande `info` hors fenêtre) |
| `medimage_api` | connexion, WildFly (`MedImageDS`) | `revocation_reader`, `api_app`, `app_role` |
| `medimage_iam` | connexion, WildFly (`MedImageIamDS`) | `iam_app`, `iam_account_manager`, `app_role` |
| `medimage_admin` | connexion, outils seulement | `iam_admin`, `api_admin`, `app_role`, `migration_reader` (`CreateAccount`, `ApiAdmin`, `MigrateKeyStore`, `iam-rotate-key.sh`, `info` des migrations) |

Tous les comptes de connexion sont `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS` ; ils héritent
des seuls groupes de `roles.conf` (toute autre appartenance est retirée à chaque passage du script). `PUBLIC` n'a aucun droit sur la base ni sur le schéma `public`. Les privilèges
par défaut de l'owner ne donnent rien : chaque droit est accordé par une migration, nommément.

### Pourquoi l'application n'a pas de DDL

- Le schéma ne change que par une migration relue, versionnée et contrôlée par la CI (somme, ordre, immuabilité).
  Un compte applicatif qui pourrait créer, modifier ou supprimer un objet contournerait ce contrôle.
- La sécurité au niveau des lignes (`FORCE`) ne protège que si le compte ne peut ni la désactiver
  (`ALTER TABLE … DISABLE/NO FORCE ROW LEVEL SECURITY`, réservé au propriétaire), ni la contourner (`BYPASSRLS`), ni
  modifier une politique. Les comptes de WildFly ne sont propriétaires de rien et n'ont pas `CREATE` sur le schéma.
- Une faille dans l'application (injection SQL, par exemple) ne peut donc ni lire un autre tenant en retirant la
  politique, ni effacer l'audit en changeant la table, ni créer une fonction `SECURITY DEFINER`.
- Hibernate valide le schéma au démarrage (`validate`) et ne le crée jamais.

`DatabaseRolesTest` (groupe `postgres`) le prouve sur PostgreSQL 18 : avec les comptes de l'application, `CREATE
TABLE` (y compris temporaire), `ALTER TABLE`, `DROP TABLE`, `CREATE FUNCTION`, le changement de propriétaire, la
désactivation de la sécurité au niveau des lignes, `DROP POLICY` et `CREATE POLICY` échouent ; avec
`row_security = off`, la lecture d'une table protégée échoue ; aucun compte n'a `BYPASSRLS`, `SUPERUSER`,
`CREATEROLE`, `CREATEDB` ni `REPLICATION`.

### Mots de passe

Générés sur le serveur par `bootstrap-postgres.sh` (`openssl rand`, 32 octets au moins), jamais affichés ni passés en
argument, jamais régénérés à la relance (`--renew-password <compte>` pour un changement voulu). Comptes de WildFly :
magasin d'identifiants Elytron `medimage-db` (alias = nom du compte), lu par `credential-reference` des sources de
données. `medimage_owner` : `/etc/medimage/flyway-medimage.conf` (600, deploy), lu par Flyway lors du déploiement.
`medimage_admin` : `/etc/medimage/db-admin.pass` (outils). WildFly ne peut pas lire `/etc/medimage`
(`InaccessiblePaths` de son unité systemd).

### Accès aux données : Jakarta Data

Tout l'accès aux données passe par des dépôts Jakarta Data 1.0 (`@Repository`), dont `hibernate-processor` génère
l'implémentation à la compilation, sur des entités Jakarta Persistence. Fournisseur : Hibernate ORM de WildFly 42.
Versions, relevées dans les POM de WildFly 42.0.0.Final sur Maven Central :

| Composant | Version | Où |
|---|---|---|
| Hibernate ORM (WildFly 42.0.0.Final) | 7.4.13.Final | `version.org.hibernate.orm` du BOM `org.wildfly.bom:wildfly-ee` |
| `hibernate-processor` (build) | 7.4.13.Final | `hibernate.version` du POM parent : toujours égale à celle de WildFly |
| Jakarta Data (WildFly) | 1.0.2 | `version.jakarta.data` du même BOM (compilation : 1.0.1, apportée par `jakartaee-api` 11.0.0) |
| Jakarta Persistence (WildFly) | 3.2.0 | `version.jakarta.persistence` du même BOM |

| Dépôt | Entités | Utilisé par |
|---|---|---|
| `IamRepository` | `AccountEntity`, `AccountActivationEntity`, `LoginThrottleEntity`, `RecoveryCodeEntity`, `TenantEntity` (registre, lecture et création) | `RepositoryIamStore` (WAR et outil CLI), `RepositoryThrottleStore` |
| `AuditRepository` | `AuditLogEntry` | `RepositoryAuditSink` |
| `RevokedTokenRepository` (core) | `RevokedToken` | `RepositoryTokenRevocationList` (api, filtres d'iam, écriture par iam) |

- **Requêtes.** JDQL paramétrée (`@Query`, `@Find`, `@Insert`). Les protections contre le rejeu sont des
  `update … where` conditionnels : la seconde transaction attend le verrou de ligne, réévalue la condition et ne
  modifie rien. Ce que JDQL ne sait pas exprimer passe par la méthode d'accès à la ressource du dépôt
  (`StatelessSession session()`) : verrou `pg_advisory_xact_lock(hashtext(:key))` de la chaîne d'audit (SQL natif, clé
  liée), `insert … on conflict do nothing` de la liste de révocation et des compteurs (HQL), lecture sous verrou de
  ligne d'un compte ou d'un compteur (`LockMode.PESSIMISTIC_WRITE`, `for no key update`), appel de
  `iam_purge_expired()` (SQL natif). Aucune connexion JDBC ouverte à la main (règle ArchUnit 14).
- **Une session par opération.** L'implémentation générée est un bean `@Dependent` qui garde une seule
  `StatelessSession` ; injectée dans un bean `@ApplicationScoped`, elle serait partagée entre les fils de requête.
  `common.data.DataSessions` construit donc le dépôt généré sur une session neuve (`new IamRepository_(session)`),
  dans sa propre transaction, puis la ferme.
- **Unités de persistance** (`META-INF/persistence.xml`, `transaction-type="JTA"`, mêmes sources JNDI qu'avant) :
  `iam` (`java:jboss/datasources/MedImageIamDS`, compte `medimage_iam` : écriture) et
  `revocation` (`java:jboss/datasources/MedImageDS`, compte `medimage_api` : lecture seule de
  `revoked_token` et de l'état des comptes, dans api comme dans iam). Les rôles SQL restent distincts. Chaque dépôt nomme son unité
  (`@Repository(dataStore = …)`).
- **Schéma.** Géré par les migrations (`V<n>__*.sql`) : `hibernate.hbm2ddl.auto=none` et
  `jakarta.persistence.schema-generation.database.action=none`. `SchemaValidationTest` valide les entités contre ce
  schéma sur PostgreSQL 18 (`validate`), avec le compte de chaque application.
- **Base absente au démarrage.** Dialecte déclaré, `hibernate.boot.allow_jdbc_metadata_access=false` : l'unité se
  construit sans connexion ; la première requête échoue, et l'opération est refusée (exception, jeton révoqué).
  Une source de données **non déclarée** dans WildFly, elle, fait échouer le déploiement (dépendance de l'unité) :
  les deux sources sont créées par `scripts/wildfly/iam-datasources.cli`.
- **Outil CLI.** `CreateAccount` (`--tenant <uuid>` ou `--create-tenant <nom>`) passe par `RepositoryIamStore`, sur l'unité `iam` décrite par `IamPersistence`
  (transactions locales). Hibernate et les API Jakarta, fournis par WildFly au WAR, sont copiés dans
  `iam/target/cli-lib` par `mvn package` ; `scripts/iam/create-account.sh` les ajoute au classpath.

## Tests

| Classe | Ce qu'elle prouve |
|---|---|
| `PasswordHasherTest` | vecteur Argon2id de la RFC 9106 §5.3 ; PHC ; recalcul après changement de paramètres ; entrée de 1 à 512 octets ; compteur de calculs ; vérification factice au même coût |
| `PasswordPolicyTest` | SHA3-224 : 8 vecteurs NIST CAVP ; repli de casse et NFKC ; 12 à 128 points de code (1 Mio refusé avant NFKC) ; liste NCSC complète, triée, condensats seulement ; « password » et « 123456 » refusés par le serveur sans Argon2id ; liste mal formée refusée ; même fonction pour l'outil et le serveur |
| `TotpTest` | vecteurs SHA-1 de la RFC 6238 annexe B ; fenêtre ±1 et ±2 ; rejeu ; URI `otpauth` |
| `TotpSecretCipherTest` | AES-256-GCM lié au compte ; codes de secours |
| `ThrottleTest` | 1, 2, 4, 8, 15 min ; fenêtre de 5 min ; IP isolée, portées séparées (magasin partagé) ; adresse de la connexion |
| `SignInWatchTest` | un signalement par essai, le même pour toute cause ; origine ralentie non comptée ; ré-authentification comptée avec le compte ; panne des alertes : refus inchangé, réussite non accordée |
| `SignInAlertsPostgresTest` (groupe `postgres`) | alertes sur PostgreSQL 18, deux instances : essais répétés, lents, répartis sur des comptes ou des établissements ; réussite après des refus ; fautes de frappe sans alerte ; 16 refus simultanés, une alerte ; inondation bornée, résumé au compte exact ; aucune adresse ni identifiant en base ; A5 par iam et par les outils |
| `AttemptLimitTest` | `/reauth`, `/mfa/enroll`, `/mfa/confirm`, à travers les ressources, une origine par essai : frein par compte pour le mot de passe et le code TOTP ; 24 essais simultanés sur deux instances, 5 vérifiés ; un code TOTP accepté une seule fois, puis refusé partout |
| `AttemptLimitPostgresTest` (groupe `postgres`) | mêmes règles avec les vrais verrous de PostgreSQL 18, 16 essais simultanés sur deux instances |
| `ThrottleKeyHashTest` | clé des lignes de `login_throttle` : HMAC-SHA256 déterministe (référence JCA), différent du SHA-256 simple de l'adresse, dépend de la clé ; clé absente ou de 16 octets refusée |
| `KeysTest` | publication avant activation, retrait après 10 min ; PKCS#12 créé par keytool et lu par la JCA ; refus sans mot de passe ; clés symétriques `mit-local-*` (k4.lid, clé suivante acceptée, magasin sans clé symétrique : refus) |
| `PasetoGrantTokensTest` | codes et jetons de rafraîchissement `v4.local` : aller-retour, contenu chiffré, liaison au client et à la `redirect_uri`, types séparés, `tid` = UUID canonique d'un établissement seulement (« default », plateforme, majuscules refusés), altération de chaque partie, autre clé, rotation (ancienne clé 8 h 05) |
| `InterchangeabilityTest` | deux instances indépendantes (objets distincts, mêmes données et clés) : code émis par A échangé sur B ; rafraîchissement émis par B utilisé sur A ; rejeu sur l'une détecté par l'autre ; ralentissement partagé ; durées du rafraîchissement (15 min d'inactivité, 8 h au total) sur les deux instances |
| `StatelessBypassAttemptsTest` | alertes CodeQL 20 à 22 : en-tête `Authorization` et cookie de rafraîchissement absents, vides, en double, mal formés, tronqués, d'un autre client ou d'une autre clé, expirés : rien révoqué ni accordé ; valides : `jti` et famille inscrits (famille gardée au-delà de la purge) ; code et jeton de rafraîchissement : un seul usage, rejeu (même après la purge du `jti`) : famille révoquée |
| `NoHttpSessionTest` | chaque point d'accès sans `getSession` ni cookie `JSESSIONID` (liste comparée par réflexion aux méthodes de ressource) ; `NoHttpSessionFilter` |
| `RecordKeyRotationTest` | événement `KEY_ROTATION` (acteur, ressource, motif) ; audit impossible : exception ; copie du magasin vérifiée ; options et fichier du mot de passe |
| `MigrateKeyStoreTest` | magasin ancien format : 503 ; migration (clé symétrique et clé HMAC, un `KEY_ROTATION` par clé, clés de signature et du TOTP inchangées) ; 303 puis 200 ; seconde exécution : fichier identique, aucun événement ; audit impossible : magasin inchangé ; seule la clé manquante ajoutée |
| `WebXmlTest` | filtre de rôles RESTEasy ; filtre sans session sur `/*`, configuration de session minimale |
| `EndToEndTest` | chaîne complète et tous les refus génériques (redirection avec `error`, `state` fixe : réponses identiques) ; compte inconnu et mauvais mot de passe : un Argon2id chacun, temps médians < 1,5 ; 130 caractères et 1 Mio refusés sans Argon2id ; « password » et « 123456 » envoyés directement (client contourné) refusés |
| `AllowedOriginsTest` | `dev.properties` et `prod.properties` (MIT_DOMAIN remplacé) : `medimage.iam.allowed-origins` vaut exactement `https://www.<domaine>` ; www permise ; admin, domaine nu, api, iam, `http://www` et un suffixe étranger refusés par le contrôle d'origine ; `iam-properties.cli` remplace une valeur déjà présente |
| `RedirectSafetyTest` | `redirect_uri` à un caractère près, avec fragment, autre casse, port, chemin en plus, autre encodage, requête ajoutée, identifiants, http : 400 JSON sans redirection ni code (identifiants justes) ; `state` avec `&`, `=`, `#` ou retour à la ligne : refusé, jamais repris, seuls `error` et `iss` ; fonction unique : valeurs hostiles encodées, un paramètre chacune, sans fragment ; requête enregistrée gardée ; nom inconnu refusé |
| `AuthorizeErrorRedirectTest` | refus de `/oauth/authorize` : redirection vers la `redirect_uri` enregistrée (y compris la seconde) avec `error=access_denied`, le `state` et `iss`, sans code ni cache ; `client_id` ou `redirect_uri` non enregistrés : JSON sans redirection ; `state` mal formé jamais repris ; mot de passe faux, TOTP faux, compte inconnu, tenant inconnu, tenant suspendu : même réponse, un Argon2id chacun |
| `BypassAttemptsTest` | une méthode par alerte CodeQL `java/user-controlled-bypass` de la PR #27 : paramètres absents, vides, en double, autre casse, compte inconnu ou en attente, second facteur absent, code, verifier, `redirect_uri`, client et cookie modifiés : aucun code ni jeton ; TOTP non consommé par une requête invalide ; code et jeton consommés par un essai faux |
| `TenantIsolationTest` | tenant absent, inconnu, suspendu, plateforme, « default » ou mal formé : même refus qu'un mauvais mot de passe (statut, en-têtes dont `Location`), un Argon2id, aucun code ; compte de A déclarant B refusé ; même identifiant dans deux tenants, chacun son `tid` ; jeton de A sur une ressource de B : 404 ; déconnexion et rejeu de famille dans A sans effet sur B ; tenant suspendu : rafraîchissement refusé |
| `PostgresRepositoriesTest` (groupe `postgres`) | dépôts Jakarta Data sur PostgreSQL 18 réel, avec les comptes de chaque rôle : isolation des tenants (même identifiant dans deux tenants, compte de A introuvable depuis B, sécurité au niveau des lignes seule avec le rôle d'iam), droits, anti-rejeu TOTP concurrent, usage unique d'un `jti` (8 inscriptions simultanées, une seule réussie), compteurs de ralentissement atomiques (8 échecs simultanés, compte et adresse, deux magasins), purge, révocation, audit chaîné ; parcours `/oauth` puis `/logout` vu par api |
| `PostgresInterchangeabilityTest` (groupe `postgres`) | deux assemblages complets sur la même base (deux unités de persistance) et le même PKCS#12 (deux lecteurs) : code, rafraîchissement, rejeu et compteurs partagés |
| `SchemaValidationTest` (groupe `postgres`) | unités `iam` et `revocation` validées contre le schéma SQL (`validate`) ; une entité fautive fait échouer la validation |
| `PersistenceXmlTest` | `persistence.xml` d'iam et d'api : unités, JTA, sources JNDI, réglages identiques à `IamPersistence` ; toute `@Entity` du code de production est déclarée |
| `NoDatabaseAtStartupTest` | base absente : unités construites sans connexion, puis magasin, audit et révocation refusent |
| `IamArchitectureTest`, `IamArchitectureRuleSelfTest` | règles ArchUnit 1, 6, 7, 8, 13, 14, 15 (aucune session HTTP) et 16 (vérificateur de jetons par tenant) d'iam |
| `CreateAccountTest` | outil de création : `--tenant` inconnu ou suspendu refusé (rien écrit) ; `--create-tenant` crée un tenant actif et le compte dedans (10 codes de secours) ; nom de tenant déjà pris refusé (code 3, rien écrit) ; plateforme refusée ; options exclusives et canoniques ; sans terminal interactif : refus ; `--db-password-file` : fichier vide, illisible ou lisible par le groupe ou les autres refusé, mot de passe jamais dans le message ; sur PostgreSQL (groupe `postgres`, rôle `iam_admin`) : registre réel, plateforme active refusée, nom en double refusé, droits suffisants |
| `AccountResourceTest`, `ActivationResourceTest`, `ActivationCodeTest` | comptes : rôles, ré-authentification, audit avant changement, refus ; activation : usage unique, expiration, refus identiques, sessions fermées, aucun secret au journal |
| `AccountContractTest` | ressources et contrat de la PWA : mêmes opérations, chemins, rôles, ré-authentification et champs |
| `DatabaseRolesTest` (groupe `postgres`) | base préparée comme en prod (owner, `roles.conf`, `PUBLIC` révoqué, Flyway) : les comptes de l'application ne peuvent faire aucun DDL, ni désactiver ou contourner la sécurité au niveau des lignes ; aucun n'a `BYPASSRLS` ni `SUPERUSER` |
| `FlywayMigrationsTest` (groupe `postgres`) | base vide : toutes les migrations appliquées par l'API Flyway avec la configuration commune ; second `migrate` sans effet ; `validate` et `info` au vert ; `clean` refusé ; migration modifiée après coup : `validate` et `migrate` en échec |

`mvn -B -f middleware/pom.xml -pl iam -am test -Dgroups=postgres` : Testcontainers (`postgres:18`), ou la grappe de
`MEDIMAGE_TEST_PG_URL` ; sans l'un ni l'autre, les tests sont sautés avec un message (et le job CI échoue).
Le schéma de chaque test est appliqué par l'API Flyway (`PostgresSupport`), avec le compte propriétaire, comme en prod.
SQL : `PGHOST=… PGUSER=postgres middleware/iam/db/test/run.sh` (Flyway jusqu'à chaque version, puis les tests `001` à
`006`).

## Limites

- **Pas de page de connexion.** La PWA saisit le mot de passe, puis le poste vers `/oauth/authorize`.
- **Pseudonymes de `login_throttle`.** C'est une pseudonymisation, pas une anonymisation. La purge limite la durée (1 h d'inactivité). La clé `mit-throttle-hmac` n'est pas renouvelée :
  la changer remettrait les compteurs à zéro.
- **Un seul magasin de clés** pour tous les établissements.
- **Alerte à tort.** Une personne qui se trompe 5 fois puis réussit lève `SUCCESS_AFTER_FAILURES` : un appel suffit à la lever.
- **Prouvé sur un vrai WildFly** par le banc : connexion, TOTP, codes de secours, comptes, activation, déconnexion, rôles changés. **Prouvé
  hors serveur seulement** : deux instances d'iam ensemble, la minuterie de purge.
