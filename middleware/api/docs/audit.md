# medimage-audit

> Ancien `README.md` du module Maven `medimage-audit`, devenu le package `tn.medimagetrust.audit` du module `api` (voir [`../../README.md`](../../README.md)). Les commandes se lancent depuis la racine du dépôt.


Journal d'audit chaîné, ancrage signé et alertes A1–A7. Dépend uniquement de `medimage-crypto`
(SHA-256, JCS, Ed25519). Exigences : SEC07, SEC09, SEC-R04, SEC02 (A1B), MT10/11/15/16/28.

## Utilisation (module `web`)

```java
AuditLog log = new AuditLog(store, new AlertEngine(), alertSink);          // écriture
log.append(new AuditEvent(Instant.now(), EventType.COPY_ISSUED, actorId, "emission:" + uuid,
                          Result.SUCCESS, correlationId));                  // lève AuditException => refuser l'opération

// Service d'audit (tâches planifiées, identité de service distincte)
new AnchorService(store, anchorsMain, anchorsCopy, logKeys, alertSink, clock).anchorToday();   // 1 fois par jour
new AuditVerifier(store, anchorsMain, anchorsCopy, logKeys, alertSink, clock).verify();        // 1 fois par jour + à la demande
verifier.checkFreshness();                                                                      // toutes les heures (SEC-R04)
new RetentionService(store, purgeStore, anchorsMain, verifier, clock).purgeExpired();           // mensuel
```

Règle de journalisation : `actor`, `resource`, `correlationId` sont des **identifiants opaques** :
`[A-Za-z0-9._:-]{1,64}` pour l'acteur et la ressource (pas de `@` : jamais une adresse), `[A-Za-z0-9-]{1,64}` pour la
corrélation. Ce sont les listes de core (`common.audit.AuditEvent`, la ressource y est limitée à 40 caractères pour le
préfixe `TYPE:`) et du `CHECK` SQL ; `AuditIdentifiersSyncTest` prouve l'égalité. Passer l'identifiant du compte, jamais le nom saisi, un nom de fichier ou un attribut DICOM
(l'événement est rejeté à la construction).

## Format

```
canonique   = JCS({actor, corr, digest, resource, result, seq, ts(ms), type})
entry_hash  = SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ prev_hash ‖ canonique)      prev_hash(1) = 32 octets à 0
ancrage     = "MIT-LOG-v1" ‖ 0x00 ‖ 0x01 ‖ kid(2) ‖ jour(4) ‖ lastSeq(8) ‖ headHash(32) ‖ Ed25519(64)   (122 octets)
```

## Dans api (phase 4b)

| Élément | Classe | Rôle |
|---|---|---|
| Stockage de la chaîne | `api.data.AuditRepository`, schéma [`audit-schema.md`](audit-schema.md) | ajout sous verrou, lecture par pages, `INSERT` et `SELECT` seulement |
| Clé d'ancrage | graine K_log = HKDF(KEK, « MIT-LOG-v1 », kid), puis Ed25519 | KEK dans un credential store Elytron ([`stockage.md`](stockage.md)) |
| Deux volumes | `api.journal.AnchorVolumes` | `<données>/anchors/<tenant>` ; copie : `medimage.anchors.copy.path`, sinon `<données>/anchors-copy/<tenant>` ; 700 et 600 |
| Vérification, ancrage | `api.journal.JournalService` | à la demande (`POST /journal/verification`, une à la fois, sinon 503) et chaque jour |
| Tâches quotidiennes | `api.journal.DailyChecks` | passage toutes les heures ; chaque contrôle une fois par jour (UTC), d'après le journal lui-même |
| Outil | `ApiAdmin`, `journal-verify` | toutes les chaînes, code 3 en cas d'anomalie |

Ordre de chaque jour : vérifier, puis ancrer. **Une chaîne en anomalie n'est jamais ancrée** : l'ancrage ne doit pas valider une chaîne
modifiée. Puis chaque original est relu, un par un, et comparé à son empreinte (`INTEGRITY_FAILURE`, alerte A6).

| Alerte | Cause |
|---|---|
| A7 | chaîne rompue, ancrage faux, absent d'un volume ou des deux (`ANCHOR_MISSING`) |
| `ANCHOR_FAILURE` | ancrage du jour impossible |
| `VERIFICATION_STALE` | plus de 26 heures sans vérification réussie ou non |
| A6 | original altéré ou illisible |

Chacune est levée une fois par jour au plus et par règle. L'inscription `CHAIN_ANCHORED` au journal rend visible un ancrage effacé des
deux volumes.

**Chaîne historique** (tenant par défaut, constat 55 de `docs/revue-coherence.md`) : les entrées d'avant V2 partent d'une genèse à zéro.
La base rend cette genèse pour ce seul tenant (`audit_chain_genesis()`) ; les entrées ne sont ni réécrites ni recalculées, et la chaîne
entière se vérifie et s'ancre comme les autres. Test : `OversightPostgresTest.legacyChain`.

**Chaînes sans KEK** (plateforme, laboratoire ou établissement non déclaré) : vérifiées chaque jour, mais **non ancrées**, faute de clé pour
signer.

## Limites assumées

* Suppression des **dernières** lignes après le dernier ancrage : non détectable par la chaîne ; fenêtre bornée à un jour.
* Un attaquant qui obtient K_log **et** l'accès aux deux volumes peut forger un historique : K_log doit rester hors de portée
  de l'administrateur (SEC10).
* Les deux volumes sont sur le même disque tant que `medimage.anchors.copy.path` n'est pas réglé (`docs/mise-en-production.md`).
* La clé K_log est dérivée d'une KEK présente sur le même serveur : la prise du compte `deploy` donne la base **et** la clé. La trace qui
  reste est l'empreinte de tête écrite chaque jour dans le journal du serveur, si elle est recopiée ailleurs.
* Une chaîne sans KEK n'est protégée que par la base : sa réécriture complète n'est pas détectable.
