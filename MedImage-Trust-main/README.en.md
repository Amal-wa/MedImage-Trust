# MedImage-Trust

[Français](README.md) · **English**

[![CI](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/ci.yml)
[![CD](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/cd.yml/badge.svg?branch=main)](https://github.com/Amal-wa/MedImage-Trust/actions/workflows/cd.yml)

MedImage-Trust is a prototype for hospitals and laboratories that exchange medical images (DICOM): every copy sent
carries marks that help check where it comes from, whether it was changed, and who received it.

The other documents are in French.

## The problem and the answer

A medical image leaves the hospital. Three questions remain:

- does it really come from this hospital, unchanged?
- which patient record does it belong to, if its header is lost?
- if it leaks, which copy leaked?

MedImage-Trust keeps the original encrypted and untouched. For each transfer, it builds a copy for one recipient and
writes three marks in it. They only go into the image background, outside the area used for diagnosis. A person
approves this area before anything is sent.

## The workflow

![Approval screen: synthetic image with the proposed marking area highlighted, a statement to tick, and the Approve and Refuse buttons](docs/images/pwa-validation-roni.png)

1. **Import.** The DICOM file is checked, then encrypted.
2. **Marking area.** The system proposes an area. A person approves or refuses it.
3. **Sending.** A marked copy is built, read back, then delivered to the recipient.
4. **Receiving.** Only the recipient can view and download the copy.
5. **Verification.** The copy is compared with its signed proof and with the register.

![Verification screen: file fingerprint confirmed and the verdict "conforme" (valid)](docs/images/pwa-verification.png)

Screenshots of the demo version: simulated server, synthetic data. The interface is in French.

## Architecture

```mermaid
flowchart LR
    ci["CI<br/>tests and checks"] --> cd["CD<br/>trial, approval"]
    user(["Browser"]) --> pwa["PWA<br/>React, TypeScript"]
    subgraph srv["Server: WildFly 42, TLS 1.3"]
        pwa -- "sign-in" --> iam["iam<br/>accounts and tokens"]
        pwa -- "PASETO token" --> api["api<br/>images and marks"]
        iam --> db[("PostgreSQL 18<br/>isolation per institution")]
        api --> db
        api --> files[("Encrypted files<br/>AES-256-GCM")]
    end
    cd -- "delivery" --> api
    cd --> iam
    cd --> pwa
```

`api` and `iam` are two Java 25 / Jakarta EE 11 applications, on two separate hosts. Details:
[middleware](middleware/README.md), [PWA](frontend/README.md), [scripts](scripts/README.md).

## The three marks

| Mark | Purpose | Technique | What it detects | What it does not prove |
|---|---|---|---|---|
| **Fragile** ([W](middleware/api/docs/watermark.md)) | origin and integrity | 208-byte proof signed with Ed25519, least significant bits | a change in the diagnostic area, the mask or the secret mark | that the DICOM header is correct; who the author is, as a person |
| **Secret** ([S](middleware/api/docs/stego.md)) | find the patient record | reference encrypted with AES-256-GCM, least significant bits | nothing by itself: it gives an opaque reference to an authorised person | anonymity: the copy is still linked to a record |
| **Robust** ([F](middleware/api/docs/fingerprint.md)) | guide the investigation after a leak | Tardos code, written in the frequencies (DCT) | the likely recipients, even after resizing to 75% or a windowed JPEG Q75 ([benchmark](docs/ci-cd.md#banc-de-robustesse)) | guilt: the result is statistical |

## Security choices

| Choice | Evidence |
|---|---|
| OAuth 2.1 sign-in with PKCE | [`EndToEndTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/rest/EndToEndTest.java), [scenarios on a real server](frontend/e2e-iam/connexion-iam.spec.ts) |
| Signed PASETO tokens, valid for 5 minutes at most | [`AccessTokenVerifier`](middleware/core/src/main/java/tn/medimagetrust/common/token/AccessTokenVerifier.java), [official test vectors](middleware/core/src/test/java/tn/medimagetrust/common/token/PasetoV4VectorsTest.java) |
| Passwords hashed with Argon2id, TOTP second factor for everyone | [`PasswordHasherTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/password/PasswordHasherTest.java), [`TotpTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/mfa/TotpTest.java) |
| One institution cannot see another's data: application filter and database rules (RLS) | [`TenantIsolationTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/rest/TenantIsolationTest.java), [`DatabaseRolesTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/it/DatabaseRolesTest.java) |
| Account and roles read again on every request: a removed right stops working at once | [`ActivationResourceTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/rest/ActivationResourceTest.java), [access matrix](middleware/api/src/test/java/tn/medimagetrust/api/rest/AccessMatrixTest.java) |
| Encrypted files, one master key per institution | [`EncryptedFileStoreTest`](middleware/api/src/test/java/tn/medimagetrust/api/storage/EncryptedFileStoreTest.java), [`TenantKeyProvider`](middleware/api/src/main/java/tn/medimagetrust/api/keys/TenantKeyProvider.java) |
| Chained audit log, its head signed and anchored outside the database every day | [`OversightPostgresTest`](middleware/api/src/test/java/tn/medimagetrust/api/journal/OversightPostgresTest.java) |
| Repeated attempts, suspicious sign-in and account changes: the security officer is alerted | [`SignInAlertsPostgresTest`](middleware/iam/src/test/java/tn/medimagetrust/iam/it/SignInAlertsPostgresTest.java) |
| Per-account limits and import quota, counted in the database under a row lock | [`UsageLimitsPostgresTest`](middleware/api/src/test/java/tn/medimagetrust/api/rest/UsageLimitsPostgresTest.java) |
| TLS 1.3 only | [`tls.cli`](scripts/wildfly/tls.cli), checked at each deployment by [`deploy.sh`](scripts/deploy.sh) |

## Delivery

1. **Checks** on every pull request: tests, static analysis, secrets, dependencies, robustness of the marks.
2. **Trial** on a fresh WildFly, with a load test and a scan of the served pages.
3. **Approval** by a person before production.
4. **Delivery by version**: the tested files are delivered as they are, with their checksums.
5. **Automatic rollback** of the code if the smoke test fails. The database keeps its migrations.

Details: [CI/CD pipeline](docs/ci-cd.md). The server is stopped when it is not needed: the site is not always online.

## Run it locally

The commands are the same on Windows (PowerShell) and Linux.

**The PWA with a simulated server.** You need Node 24.15 or later.

```shell
git clone https://github.com/Amal-wa/MedImage-Trust.git
cd MedImage-Trust/frontend
npm ci --ignore-scripts
npm run dev:mock
```

Open http://localhost:5174. The [demo accounts](frontend/README.md#comptes-de-démonstration) are fictional.

**The server: build and tests.** You need JDK 25 (`JAVA_HOME`) and Maven 3.9. From the root of the repository:

```shell
mvn -B -f middleware/pom.xml clean verify
```

**Everything together**, with a real server and a real database, in Docker:
[end-to-end bench](scripts/README.md#banc-de-bout-en-bout).

## Limits

- An attribution is never proof. It is a statistical clue that an investigation must confirm.
- The robust mark does not survive every image transformation ([robustness bench](docs/ci-cd.md#banc-de-robustesse)).
- The research export removes identifiers from the header, but no DICOM PS3.15 conformance is claimed.
- Text burned into the image and not declared is not detected. A person must state that there is none.
- Copying keys and backups off the server is a manual task.
- This is not a certified medical device.
- Synthetic images or [public collections](docs/CORPUS.md) only. No patient data.

What is done, partial or missing: [progress report](docs/etat-avancement.md).

## Documents

| Need | Document |
|---|---|
| Choose a document | [docs/README.md](docs/README.md) |
| Understand progress and differences | [progress](docs/etat-avancement.md), [differences from the specification](docs/ecarts-specification.md) |
| Develop | [middleware](middleware/README.md), [PWA](frontend/README.md) |
| Deliver and operate | [CI/CD](docs/ci-cd.md), [production setup](docs/mise-en-production.md) |
| Read the specification | [version 2.6 (PDF)](docs/MedImage-Trust_v2.6_complet.pdf) |

Authors, sources and use of AI: [ATTRIBUTION.md](ATTRIBUTION.md).
