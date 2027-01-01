# Prompt Claude Code 17 — Sources PlantUML de la Partie D et gabarits GitHub

## Pourquoi
Le dossier v2.6 annonce, pour le sprint 0, les sources PlantUML éditables de tous les diagrammes de la Partie D (annexe E, page 71) et quatre formulaires d'issues (annexe F). Les figures du PDF sont des images : sans source, un diagramme ne peut pas être corrigé ni comparé au code. Le dépôt a retenu `docs/uml/` au lieu du `diagrams/` du dossier.

Les diagrammes retranscrivent les figures **telles qu'elles sont publiées** ; les différences avec le code sont listées dans `docs/uml/README.md`, sans modifier le code.

## Prompt

Tu travailles sur le dépôt MedImage-Trust (Jakarta EE 11 / WildFly 42 / Java 25, PWA React).
Référence : le dossier de spécification v2.6 (docs/MedImage-Trust_v2.6_complet.pdf), Partie D (annexes).

ÉTAT DE DÉPART : crée la branche `chore/diagrammes-gabarits` depuis `main` à jour.

RÈGLES IMPÉRATIVES
1. Ni `git commit` ni `git push`. Laisse les modifications dans l'arbre de travail ; je relis et je commite moi-même.
2. Ne lis aucun fichier hors du dépôt courant.
3. Aucune modification dans middleware/ ni dans frontend/src. Aucun test supprimé ou affaibli.
4. Aucune donnée réelle de patient et aucun secret : exemples synthétiques uniquement (SEC-P02).
5. Textes, commentaires et titres de diagrammes en français.

TÂCHE 1 : DIAGRAMMES (Partie D du dossier)
- Crée les sources PlantUML (.puml) dans docs/uml/. Ne crée pas de dossier diagrams/ : le dépôt a retenu docs/uml/.
- Reprends les diagrammes de l'annexe A (cas d'utilisation fonctionnels, CU01 à CU18), de l'annexe B (cas d'abus et cas d'utilisation de sécurité, CA01 à CA23, CUS01 à CUS22, en six diagrammes), de l'annexe D (activités : import, émission) et de l'annexe E (séquences : émission clinique, vérification, extraction, analyse).
- Les figures du PDF sont des images : ouvre les pages 60 à 72 pour les voir. Le texte extrait ne suffit pas.
- Un fichier par diagramme, nom explicite (ex. annexe-a-cas-utilisation.puml), avec en tête la page du dossier d'origine.
- Vérifie la cohérence avec le code et avec la matrice d'autorisation (annexe G, page 72). Ne corrige pas le code : liste les écarts dans docs/uml/README.md.

TÂCHE 2 : GABARITS GITHUB (annexe F)
- Crée .github/ISSUE_TEMPLATE/ avec quatre formulaires YAML : abuse-story.yml, security-story.yml, security-requirement.yml, medical-risk.yml.
- Le formulaire abuse-story est donné aux pages 71 et 72 du dossier : reprends-le comme base.
- Crée .github/PULL_REQUEST_TEMPLATE.md avec : identifiant SEC ou CA concerné, test T-SEC ajouté, case « tests/traceability.csv à jour », case « aucun secret ni donnée réelle ».
- Ne modifie pas .github/workflows/.

VÉRIFICATIONS
- `python3 scripts/ci/traceability.py check` doit passer. N'invente aucun identifiant absent de tests/traceability.csv.
- Vérifie la syntaxe YAML des quatre formulaires. Si le parseur n'est pas disponible, dis-le.
- Si gitleaks est installé : `gitleaks detect --source . --config .gitleaks.toml`. Sinon, dis-le.

LIVRABLE (ta réponse finale)
- La liste exacte des fichiers créés ou modifiés.
- Ce qui n'a pas pu être vérifié, et pourquoi.
- Les écarts diagrammes/code trouvés.
- Un fichier docs/prompts/NN_diagrammes-gabarits.md contenant ce texte, et la ligne correspondante pour le tableau de docs/prompts/README.md (NN = premier numéro libre).
