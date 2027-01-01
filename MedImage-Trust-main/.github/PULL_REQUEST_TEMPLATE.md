<!--
Modèle de pull request (dossier v2.6, §6.4 et §10). Cible : main.
Aucune donnée réelle de patient ni aucun secret dans la description, le code, les tests ou les captures (SEC-P02).
-->

## Objet

<!-- Ce que change la pull request, en une ou deux phrases. -->

## Exigence ou cas d'abus concerné

- Identifiant SEC ou CA : <!-- ex. SEC03, SEC-D02, CA02 ; seulement des identifiants présents dans tests/traceability.csv ou le dossier -->
- Issue liée : <!-- #numéro (abuse-story, security-story, security-requirement ou medical-risk) -->

## Test T-SEC ajouté

- Test : <!-- ex. T-SEC03 : java:api.rest.AccessMatrixTest#... ; « aucun » avec la raison -->
- Ce qu'il prouve : <!-- l'abus échoue / l'exigence est tenue -->

## Écart avec le dossier

<!-- « Aucun », ou la ligne ajoutée dans docs/ecarts-specification.md. -->

## Vérifications

- [ ] `tests/traceability.csv` à jour (`python3 scripts/ci/traceability.py check` passe)
- [ ] Aucun secret ni donnée réelle (patient, compte, clé, jeton, journal de production) ; `gitleaks` passe
- [ ] Tests passants en local ; aucun test supprimé ou affaibli
- [ ] Relecture demandée à un autre membre de l'équipe
