# Middleware MedImage-Trust (3 modules Maven)

Référence : dossier **v2.4**, [`docs/MedImage-Trust_v2.4_complet.pdf`](../docs/MedImage-Trust_v2.4_complet.pdf).
Le PDF v2.3 est obsolète.

## Arbre

```
middleware/
├── pom.xml          parent  tn.medimage:medimage-middleware:0.1.0-SNAPSHOT (packaging pom ; modules core, api, iam)
├── core/            jar     tn.medimage:medimage-core   ← ce qui est commun aux deux WAR
│   └── src/main/java/tn/medimagetrust/common/web/      NoStore, NoStoreFilter
├── api/             war     tn.medimage:medimage-api    → api-1.0.war   ← TOUT le code développé
│   ├── src/main/java/tn/medimagetrust/
│   │   ├── crypto/          Nour     SHA-256, HMAC, HKDF, AES-GCM, Ed25519, JCS : seul package qui manipule des clés
│   │   ├── embedding/       Amel     RONI (profil 4, par blocs), partitions W/S/F, QIM sur DCT pour F au pas Δ(B), LSB pour S et W, contrôle final
│   │   ├── dicom/           Amel     lecture sûre (dcm4che, échec fermé, délai de 30 s), écriture de la copie reconstruite
│   │   ├── stego/           Amel     jeton S : référence de dossier chiffrée (crypto.sealTokenS) dans la partition S
│   │   ├── fingerprint/     Nourhen  code de Tardos : génération, insertion, analyse des fuites
│   │   ├── watermark/       Nour     preuve W : charge MIT-W-v1 de 208 octets signée Ed25519, vérification en échec fermé
│   │   ├── audit/           Nourhen  journal d'audit chaîné, ancrage quotidien signé, alertes A1 à A7, rétention
│   │   └── api/rest/        Nour     RestApplication (@ApplicationPath("/api")), HealthResource
│   ├── src/test/java/tn/medimagetrust/…   tous les tests, mêmes packages ; ArchitectureTest (ArchUnit)
│   └── docs/        crypto.md, embedding.md, dicom.md, stego.md, fingerprint.md, watermark.md, audit.md
└── iam/             war     tn.medimage:medimage-iam    → iam-1.0.war
    └── src/main/java/tn/medimagetrust/iam/              IamApplication (@ApplicationPath("/iam")), HealthResource
```

Responsables d'après la répartition du dossier (§10.1 : stéganographie et contrôle DICOM pour Amel).

## Rôle des trois modules

| Module | Packaging | Rôle |
|---|---|---|
| `core` | jar | Code commun aux deux WAR, embarqué dans leur `WEB-INF/lib` : aujourd'hui le filtre `@NoStore` (`Cache-Control: no-store`). |
| `api` | war (`api-1.0.war`) | Tout le code développé : les cinq anciens modules devenus packages, `dicom` et `stego`, et l'API REST `/api`. |
| `iam` | war (`iam-1.0.war`) | Identités et accès. Squelette : seule la sonde `GET /iam/health` existe ; l'authentification viendra dans une étape dédiée. |

### Règle : ce qui est partagé par iam et api va dans core

Si iam a besoin plus tard de code d'api (par exemple crypto ou audit), ce code est **déplacé dans core** à ce
moment-là, parce qu'un WAR ne peut pas dépendre d'un autre WAR. On ne le copie jamais. Les règles ArchUnit d'iam
(`IamArchitectureTest`) refusent toute dépendance d'iam vers les packages d'api.

## Dépendances entre packages (gardées par ArchUnit)

Maven ne sépare plus les packages d'api : ce sont les tests d'architecture
(`api/src/test/java/tn/medimagetrust/ArchitectureTest.java`, ArchUnit 1.5.1) qui gardent les frontières des anciens
modules. Une violation rend la CI rouge.

```
api.rest           ──► tous les packages et core (rien ne dépend de api.rest)
fingerprint        ──► crypto, embedding
watermark          ──► crypto, embedding
stego              ──► crypto, embedding
dicom              ──► embedding        + org.dcm4che3 (seul package autorisé à utiliser dcm4che)
audit              ──► crypto
embedding          ──► (aucun)
crypto             ──► (aucun)
common.web (core)  ──► (aucun)
```

`dicom` émet ses événements de sécurité par l'interface `DicomAuditSink`, que la couche REST relie au journal
d'audit : c'est ce qui lui permet de ne dépendre que d'`embedding`.

| # | Règle | Module |
|---|---|---|
| 1 | Refus par défaut : toute méthode publique d'une classe `@Path`, ou annotée `@GET/@POST/@PUT/@DELETE/@PATCH`, porte `@RolesAllowed`, `@PermitAll` ou `@DenyAll` (sur elle ou sa classe). Vérifiée aussi sur une ressource de test volontairement non annotée (`ArchitectureRuleSelfTest`) | api, iam |
| 2 | `embedding` ne dépend d'aucun autre package du projet (il ne connaît aucune clé) | api |
| 3 | `crypto` ne dépend d'aucun autre package du projet | api |
| 4 | `audit` ne dépend que de `crypto` | api |
| 5 | `fingerprint` et `watermark` ne dépendent que de `crypto` et d'`embedding`, pas l'un de l'autre | api |
| 6 | Seul `api.rest` peut dépendre de tous les packages ; rien ne dépend de `api.rest` ni de `iam` ; `common` (core) ne dépend d'aucun package métier ; `iam` ne dépend pas d'api | api, iam |
| 7 | Aucun `System.out`, `System.err` ni `printStackTrace()` en production | api, iam |
| 8 | `java.util.Random` (et ses sous-classes autres que `SecureRandom`) interdit dans tout le code de production (`tn.medimagetrust..`, core compris) | api, iam |
| 9 | Aucun cycle entre les packages `tn.medimagetrust.*` | api |
| 10 | `dicom` ne dépend que d'`embedding` | api |
| 11 | `stego` ne dépend que de `crypto` et d'`embedding` (ni `watermark`, ni `fingerprint` : le kid et la version du jeton S sont fournis par l'appelant) | api |
| 12 | Seul `dicom` utilise `org.dcm4che3` : tout fichier DICOM passe par la lecture sûre | api |

Les règles 1, 10, 11 et 12 sont aussi vérifiées sur des classes de test qui les violent volontairement
(`ArchitectureRuleSelfTest`).

Le simulateur de collusions (`CollusionSimulator`, `SimulationReport`, `SimulationMain`) est dans les **sources de
test** d'api : outil de CI, absent du WAR, ce qui garde les règles 7 et 8 sans exception.

## Commandes

Prérequis : JDK 25 (`JAVA_HOME` doit pointer vers lui) et Maven 3.9. Depuis la racine du dépôt :

```
mvn -B -f middleware/pom.xml clean verify                                  # tout : tests, ArchUnit, deux WAR
mvn -B -f middleware/pom.xml -pl api test -Dtest='tn.medimagetrust.embedding.**'   # un package
mvn -B -f middleware/pom.xml -pl api test -Dgroups=SEC-M01                 # tests liés à une exigence (tags JUnit)
mvn -B -f middleware/pom.xml -pl api test "-Dgroups=memory" "-DargLine=-Xmx300m"   # budget mémoire 36 Mpx
MEDIMAGE_CORPUS_DIR=~/medimage-corpus mvn -B -f middleware/pom.xml -pl api -am verify -Dgroups=corpus   # corpus réel (docs/CORPUS.md)
mvn -B -f middleware/pom.xml -pl api test -Dtest='tn.medimagetrust.Architecture*'  # règles d'architecture
mvn -B -f middleware/pom.xml -DskipTests package                           # api-1.0.war et iam-1.0.war
mvn -B -f middleware/pom.xml -pl api -am test-compile exec:java "-Dexec.args=3000 target/reports"   # simulation SEC-D04 (réacteur, sans install)
```

Les tests `memory` et `corpus` sont exclus par défaut ; un profil activé par `-Dgroups` lève cette exclusion. Les
tests `corpus` sont ignorés si `MEDIMAGE_CORPUS_DIR` est absent ; le corpus se télécharge par
`scripts/corpus/fetch-corpus.sh` (aucun fichier `.dcm` dans le dépôt).

## Les deux WAR

Le script fourni `add-api.cli` déploie `${api.name}-${api.version}.war` :

| WAR | `api.name` | `api.version` | Fichier | Contexte REST |
|---|---|---|---|---|
| api | `api` | `1.0` | `api/target/api-1.0.war` | `/api` |
| iam | `iam` | `1.0` | `iam/target/iam-1.0.war` | `/iam` |

Ces valeurs sont à reprendre dans les futurs fichiers `.properties` de dev et de prod. Les deux WAR embarquent
`WEB-INF/lib/medimage-core-0.1.0-SNAPSHOT.jar`.

## Versions gérées par le parent

| Élément | Version |
|---|---|
| `tn.medimage:medimage-core` | `${project.version}` (0.1.0-SNAPSHOT) |
| `org.junit.jupiter:junit-jupiter` | 5.11.4 (`test`) |
| `jakarta.platform:jakarta.jakartaee-api` | 11.0.0 (`provided`) |
| `com.tngtech.archunit:archunit-junit5` | 1.5.1 (`test`) |
| `org.dcm4che:dcm4che-core` | 5.35.2, dépôt `https://www.dcm4che.org/maven2/` limité au groupe `org.dcm4che` (voir [`api/docs/dicom.md`](api/docs/dicom.md)) |
| `org.slf4j:slf4j-api` | 2.0.18 (`provided`, fourni par WildFly ; exclu de dcm4che-core) |
| `maven-surefire-plugin` | 3.5.2 |
| `maven-war-plugin` | 3.4.0 |
| `exec-maven-plugin` | 3.5.0 |

## Documentation des packages

- [`api/docs/crypto.md`](api/docs/crypto.md) : hiérarchie des clés (KEK seule), formats HKDF et AAD, API.
- [`api/docs/embedding.md`](api/docs/embedding.md) : profil 4 (RONI par blocs, argument de stabilité du masque, remplissage), Δ(B), mode signé, condensats, `FBlockChannel`, bilan mémoire, décisions de conception, limites connues.
- [`api/docs/dicom.md`](api/docs/dicom.md) : lecture sûre (ordre des contrôles, motifs de rejet), écriture de la copie, décisions de conception, écarts avec le dossier v2.6.
- [`api/docs/stego.md`](api/docs/stego.md) : format 2 du jeton S (aucun octet en clair), indistinguabilité, extraction en échec fermé, écart avec le dossier v2.6.
- [`api/docs/fingerprint.md`](api/docs/fingerprint.md) : code de Tardos v2.4 sur `FBlockChannel`, simulation SEC-D04.
- [`api/docs/watermark.md`](api/docs/watermark.md) : charge W de 208 octets, cohérence avec embedding, écarts.
- [`api/docs/audit.md`](api/docs/audit.md) : journal chaîné, ancrage, infrastructure à fournir.

## Comment crypto et fingerprint travaillent ensemble

- `CryptoPrf` (package fingerprint) adapte `CryptoService` : `hmac` → `kfHmac(kid)` ; `commit128` →
  `computeFCommit(kid, ...)`. L'engagement `fCommit` n'a donc qu'une implémentation, celle de crypto.
- Le kid est un entier sur 16 bits (`tn.medimagetrust.crypto.Kid`), le même que dans W, S et les ancrages du journal.
- `FingerprintService.forKid(crypto, kid)` crée un service lié à un kid. Le kid de l'émission doit être enregistré
  avec l'émission (registre SEC06) : pour analyser une ancienne copie après rotation, il faut recréer le service avec
  ce kid.

## Écarts connus avec la v2.4

| Sujet | État actuel | Attendu par la v2.4 | Suite |
|---|---|---|---|
| Watermark ↔ registre | B_eff, clé publique du kid et version du jeton S sont fournis par l'appelant ; le registre réel n'est pas encore branché | lecture du registre à l'étape d'intégration (prompt 14) | Nour, Amel |
| Vérification de W | clé dérivée de la KEK locale, pas le registre des clés publiques | registre des clés publiques (§4.2, SEC-K05) | Nour |
| Production des clés | `ElytronKeyProvider` (credential store WildFly) pas encore écrit | KEK seule dans Elytron (§8.2, §8.6) | api, côté REST |
| Découverte de `NoStoreFilter` | vérifiée sans serveur (`NoStoreFilterPackagingTest`) ; contrôlée sur serveur par le test de fumée de `scripts/deploy.sh` (job CD dev), **pas encore exécuté** | en-tête `Cache-Control: no-store` sur `/api/health` et `/iam/health` | premier passage du job CD dev |
| Test de fumée `/api/whoami` | endpoint absent : `deploy.sh` et `LoadBench` émettent l'avertissement « endpoint whoami absent (prompt 12) » sur un 404, sans échec (`TODO(prompt-12)`) | `401` en `application/problem+json`, sans trace, contrôle strict | prompt 12 |
| iam | squelette : seule la sonde `/iam/health` | authentification, autorisation (SEC03) | prompt dédié |

Écarts propres à embedding (B = 16 hors plage, bruit et JPEG Q75 sous 95 % des bits, SEC-M03 c) : voir
[`api/docs/embedding.md`](api/docs/embedding.md), section « Limites connues ».

Déjà corrigés : jeton S (AAD et sous-clé par émission), dérivation de toutes les clés depuis la seule KEK, kid sur
16 bits (crypto) ; code F en DCT/QIM sur `FBlockChannel` au lieu du LSB v2.3 (fingerprint) ; budget mémoire à 36 Mpx,
pas QIM proportionnel à la profondeur Δ(B) et copie en entier signé 16 bits sur fond nul ou saturé (embedding) ; pipeline CI/CD complet, déclenché sur toutes les branches (prompt 08, [`docs/ci-cd.md`](../docs/ci-cd.md)).

## Points tranchés en équipe

| Point | Décision | Source |
|---|---|---|
| Insertion | DCT/QIM pour F, puis LSB pour S et W (implémenté dans `embedding`) | v2.4 §4.1 |
| AAD du jeton S | `MIT-S-v1 ‖ version ‖ emissionId ‖ issuerId ‖ kid` (`CryptoService.sealTokenS`, format 2 : S sans octet en clair, voir `api/docs/stego.md`) | v2.4 §8.2, écart à reporter dans la v2.7 |
| Révocation d'une clé de signature | refus de toutes les copies signées par un kid révoqué, même antérieures à la révocation : la date de W est écrite par le signataire et une clé révoquée est présumée compromise ; acceptation des copies antérieures (date d'émission du registre) et émission de `KEY_REGISTRY_CHANGE` au prompt 14 (voir `api/docs/watermark.md`) | v2.6 §8.4 (V4), écart à reporter dans la v2.7 |
| Format de W | charge binaire fixe `MIT-W-v1` de 208 octets, signature Ed25519 sur `MIT-W-v1 ‖ 0x00 ‖ octets 0 à 143` | v2.4 §8.3 |
| Rôles dans `ATTRIBUTION.md` | Nour watermarking, Nourhen fingerprinting, Amel stéganographie | v2.4 §10.1 |
| Structure Maven | trois modules : core, api, iam ; frontières entre packages gardées par ArchUnit | décision d'architecture |
