# Diagrammes UML (sources PlantUML)

Sources éditables des diagrammes de la Partie D du [dossier v2.6](../MedImage-Trust_v2.6_complet.pdf) (annexes A, B, D et E).
Le dossier annonce un répertoire `diagrams/` (annexe E, page 71) : le dépôt a retenu `docs/uml/`.

Chaque fichier retranscrit **une figure du dossier telle qu'elle est publiée**, avec en tête la page d'origine. Les diagrammes
ne sont pas corrigés pour suivre le code : les différences sont listées plus bas.

## Fichiers

| Fichier | Figure | Page | Contenu |
|---|---|---|---|
| `annexe-a1-cas-utilisation-vue-globale.puml` | A1 | 60 | Cas d'utilisation fonctionnels, vue globale (CU01 à CU06, CU08 à CU10, CU15 à CU17) |
| `annexe-a2-preparation-copie.puml` | A2 | 61 | Préparation d'une copie, détail de CU03 et CU04 (CU07, CU11 à CU14, CU18) |
| `annexe-b1-socle-commun.puml` | B1 | 62 | Authentification, import, administration, journaux |
| `annexe-b2-steganographie.puml` | B2 | 63 | Axe stéganographie : lien patient et copies sortantes |
| `annexe-b3-watermarking.puml` | B3 | 63 | Axe watermarking : intégrité de la ROI et provenance |
| `annexe-b4-fingerprinting.puml` | B4 | 64 | Axe fingerprinting : attribution des fuites |
| `annexe-b5-integrite-diagnostique.puml` | B5 | 64 | Intégrité diagnostique, identifiants incrustés, ressources |
| `annexe-b6-cles-journaux-chaine.puml` | B6 | 65 | Clés, journaux, chaîne d'approvisionnement |
| `annexe-d1-activite-import.puml` | D.1 | 68 | Activité A : import d'une image DICOM |
| `annexe-d2-activite-emission.puml` | D.2 | 69 | Activité B : émission d'une copie vers un destinataire |
| `annexe-e1-sequence-emission-clinique.puml` | E.1 | 70 | Séquence : émission en flux clinique (CU03 / CU11) |
| `annexe-e2-sequence-verification.puml` | E.2 | 70 | Séquence : vérification de la ROI et de la provenance (CU06) |
| `annexe-e3-sequence-extraction.puml` | E.3 | 71 | Séquence : extraction du lien patient (CU05) |
| `annexe-e4-sequence-analyse.puml` | E.4 | 71 | Séquence : analyse d'une copie suspecte (CU08) |

Couverture : A1 et A2 ensemble portent CU01 à CU18 ; B1 à B6 portent CA01 à CA23 et CUS01 à CUS22, chacun au moins une fois.

Rendu : `java -jar plantuml.jar docs/uml/*.puml` (PlantUML n'est pas fourni par le dépôt). Les fichiers sont en UTF-8.

## Écarts entre les diagrammes et le code

Relevés en comparant les figures au code de `middleware/` (état de la branche de départ) et à la matrice d'autorisation
(annexe G, page 72). Le code n'a pas été modifié. Les lignes marquées « déjà noté » figurent aussi dans
[ecarts-specification.md](../ecarts-specification.md).

### Matrice d'autorisation (annexe G) et code

La matrice du code est `middleware/api/src/main/java/tn/medimagetrust/api/rest/AccessMatrix.java`
(voir [droits.md](../../middleware/api/docs/droits.md)). Pour chaque ligne de l'annexe G, les rôles du code sont les mêmes.

| # | Dossier | Code | Remarque |
|---|---|---|---|
| G1 | « Toute ligne ajoutée à l'API doit y figurer » | Opérations absentes de l'annexe G : `GET /whoami`, `GET /destinataires`, `GET /protocoles`, `GET /emissions/{emissionId}`, `GET /verifications/{id}`, `GET /analyses/{id}`, `GET /health` (publique) | Lectures annexes d'opérations existantes. L'annexe G n'a pas été complétée |
| G2 | Resp. sécurité : alertes et journaux en « lecture seule » | `POST /journal/verification` (vérification de la chaîne) ouvert au responsable sécurité | Aucune écriture dans le journal, mais c'est une opération `POST` absente de la matrice du dossier |
| G3 | Colonne « Service » (exécute, déchiffre…) | Rôle `service` : 404 partout sauf `whoami` | La colonne décrit le traitement interne, pas un rôle d'appel : pas de contradiction, mais les deux sens de « service » diffèrent |
| G4 | « oui, habilité » (CU04, CU05) | Rôle `clinicien` **et** habilitation nominative (table `capability`) | Conforme ; l'habilitation n'apparaît pas dans les diagrammes A1 et E.3 |
| G5 | CU09 « Gérer comptes, rôles, paramètres » | Paramètres dans api (`/admin/parametres`) ; comptes dans iam (`/admin/comptes`) | Même rôle ; deux applications |

### Diagrammes de cas d'utilisation (annexes A et B) et matrice

| # | Figure | Dossier | Remarque |
|---|---|---|---|
| A1 | A1 | Spécialiste relié à CU03, chercheur relié à CU04 | L'annexe G leur refuse CU03 et CU04. La note de la figure précise qu'ils n'y participent **que comme destinataires** ; dans le code, c'est `/reception` (CU15). Lien à lire comme « destinataire », pas comme droit d'émettre |
| A2 | A1 | CU16 seulement inclus par CU02 | L'annexe G et le code ouvrent aussi CU16 au spécialiste (`POST /images/{imageId}/decision-roni`) : cohérent, la figure ne le montre pas directement |
| A3 | A2 | Aucun acteur relié à CU03 autre que le clinicien | Conforme au code (`POST /emissions` : clinicien seul) |

### Diagrammes d'activité (annexe D)

| # | Figure | Dossier | Code | Statut |
|---|---|---|---|---|
| D1 | D.1 | Défi ALTCHA avant l'envoi du fichier | Pas de preuve de travail (`middleware/api/docs/limites.md`, `docs/etat-avancement.md`, SEC08 partiel) | Écart ouvert |
| D2 | D.1 | RONI « profil v2 : blocs 8 × 8, garde de 4 niveaux » | `EmbeddingProfile.PROFILE_VERSION = 4` : zone choisie par blocs avec bandes de stabilité | Déjà noté |
| D3 | D.1 | Proposition de RONI calculée après l'archivage | Analyse pendant l'import | Déjà noté |
| D4 | D.1 | Seuil « RONI ≥ 290 blocs » | `EmbeddingProfile.MIN_RONI_BLOCKS = 290` | Conforme |
| D5 | D.2 | Mode dégradé : copie émise avec avertissement en flux clinique | Interdit par défaut ; l'établissement l'autorise, le destinataire peut le refuser (`DEGRADED_FORBIDDEN`) | Déjà noté |
| D6 | D.2, E.1 | Contrôle final : écarts bornés « 1 / 12 » | W et S : 1 ; F : borne égale au pas, proportionnel à la profondeur effective | Déjà noté |
| D7 | D.2 | Nettoyage de l'en-tête « profil inspiré PS3.15 » | Liste d'attributs autorisés, tout le reste supprimé | Déjà noté (formulation différente) |
| D8 | D.2 | Copie régénérée, en-tête identique hors nouveau SOP Instance UID | En-tête dérivé : nouvel identifiant, référence à la source, type d'image « dérivé » | Déjà noté |
| D9 | D.2 | PSNR ≥ 40 dB | `EmbeddingProfile.MIN_PSNR_DB = 40.0` | Conforme |

### Diagrammes de séquence (annexe E)

| # | Figure | Dossier | Code | Statut |
|---|---|---|---|---|
| E1 | E.1 | `POST /emissions (cookie + CSRF)` | Jeton PASETO `v4.public` en `Authorization: Bearer`, lié au cookie d'empreinte anti-vol (`AuthenticationFilter`) ; aucun jeton CSRF dans api | Écart ouvert (diagramme à mettre à jour) |
| E2 | E.1, E.3 | Participant `authz` séparé | Filtres de `core` et `api.rest.AccessMatrixFilter`, puis recherche dans le tenant (404) | Différence de découpage, pas de comportement |
| E3 | E.1 | `clé = HKDF(K_store, fileId)` | `CryptoService` : `HKDF(K_store, "MIT-FILE-v1" ‖ 0x00 ‖ fileId)` | Conforme (étiquette de domaine en plus) |
| E4 | E.1 | Pas de ré-authentification | `POST /emissions` exige une authentification de moins de 5 minutes (`@RequireRecentAuth`, SEC02) | Écart ouvert (absent du diagramme) |
| E5 | E.2 | « PK_I valide à la date d'émission ? » | Refus de toute copie d'une clé révoquée, sauf si le registre prouve l'émission avant la révocation | Déjà noté |
| E6 | E.3 | `POST /extractions (copie + justification)` | `POST /extractions-lien`, corps = copie DICOM seule ; aucun champ de justification | Écart ouvert |
| E7 | E.3 | « autorisation au cas par cas » | Habilitation nominative permanente (`capability`) + ré-authentification de moins de 5 minutes | Écart ouvert |
| E8 | E.3 | Refus : « erreur générique » | 404 identique à une ressource inexistante (annexe G) | Conforme à l'annexe G ; la figure est moins précise |
| E9 | E.4 | `POST /analyses` réservé au responsable sécurité | Idem, avec ré-authentification (`@RequireRecentAuth`) | Conforme ; ré-authentification absente de la figure |

## Ce qui n'a pas été vérifié

- Le rendu des fichiers par PlantUML : l'outil n'est pas installé sur le poste où les sources ont été écrites.
- La position exacte des éléments : seules les relations (acteurs, `include`, `extend`, `mitigates`, `threatens`) et les
  libellés ont été repris ; la mise en page est laissée à PlantUML.
