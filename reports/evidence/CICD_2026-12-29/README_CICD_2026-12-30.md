# CICD — preuves du 2026-12-29 (collecte 2026-12-30)

Ce dossier contient les preuves CI/CD collectées le 2026-12-30. Les captures GitHub ont été
prises sur la session GitHub authentifiée du navigateur, puis les zones sensibles (avatar,
valeurs des variables) ont été masquées par rectangle noir avant enregistrement.

## 1. Run vert `evaluate` 52581571676

- URL exacte : https://github.com/HamzaYazidi27/hybrid-detection-validation/actions/runs/52581571676
- Workflow : `evaluate` (`.github/workflows/evaluate.yml`), événement `workflow_dispatch`, run #6
- Commit : `180ab7b85c4b0277e8eab8a1dbe8a8be170da44f` (`main`)
- Statut : **success** ; créé `2026-12-29T18:04:40Z`, mis à jour `2026-12-29T18:08:56Z`
- Job : `OIDC evaluation and sanitized coverage report` — succès (4 min 12 s)
- Artefact : `hdv-coverage-report` (id GitHub 18170638069, 2352 octets, non expiré)
- Capture : `gh_run_52581571676_sanitized.png`

## 2. Dernier run vert `validate.yml`

- URL exacte : https://github.com/HamzaYazidi27/hybrid-detection-validation/actions/runs/52581564975
- Workflow : `validate`, événement `push`, run #18
- Titre : `Phase 5: allow masking secrets in evaluate workflow tests`
- Commit : `180ab7b85c4b0277e8eab8a1dbe8a8be170da44f` (`main`)
- Statut : **success** ; créé `2026-12-29T18:04:38Z`
- Jobs visibles : `Lint, schemas, content and unit tests (Python 3.12)` et `Secret scanning (gitleaks)`
- Capture : `gh_run_latest_validate_52581564975_sanitized.png`

## 3. Contenu de l'artefact `hdv-coverage-report`

Fichiers extraits tels quels de l'artefact ZIP du run 52581571676 (0 identifiant trouvé lors du
scan GUID/e-mail ; aucune modification) :

- `report.md` (sha256 `d9227e7759d7bbf2150ddd1797c31805124b6d640ba027cb8ee8c3bd23dff378`)
- `report.html` (sha256 `a9cca7fad62078710a643fc8ac0d429c446f458d73cf4dfbf286c1f2a2da2b82`)
- `attack-layer.json` (sha256 `04e3fb25bdfdcdf211795bc8a12d24aa839f2a890e4d24930fc525049b49c051`)

**Constat important sur l'artefact** : le rapport dit `No validation runs persisted.` et toutes
les détections sont `unvalidated` avec un score ATT&CK de 0. C'est le comportement attendu du
workflow `evaluate.yml` : il crée une base SQLite vide et temporaire (`RUNNER_TEMP/hdv-ci.sqlite3`)
et génère le rapport de couverture sans importer la base locale des runs validés. Cet artefact
prouve donc que la chaîne CI/OIDC et la génération/sanitisation du rapport fonctionnent, mais il
ne reflète pas l'état `validated` des runs 2026-12-29 (voir `../Validation_2026-12-29/`).

## 4. Environnement GitHub `hdv-evaluate` et variables

- Page environnements : https://github.com/HamzaYazidi27/hybrid-detection-validation/settings/environments
- Capture du haut de la page `Configure hdv-evaluate` :
  `gh_env_hdv-evaluate_top_sanitized.png` (avatar masqué ; noms des secrets visibles)
- Capture de la section secrets de l'environnement :
  `gh_env_hdv-evaluate_secrets_sanitized.png` (5 noms de secrets visibles, valeurs non affichées
  par GitHub ; la page indique `This environment has no variables.`)
- Capture des variables de dépôt (car l'environnement n'en contient aucune) :
  `gh_repo_variables_sanitized.png` — noms visibles, **valeurs masquées par rectangle noir**,
  avatar masqué.
- Page des variables de dépôt :
  https://github.com/HamzaYazidi27/hybrid-detection-validation/settings/variables/actions

Secrets d'environnement `hdv-evaluate` (noms seulement, valeurs non lisibles via l'UI/API) :
`HDV_AZURE_CLIENT_ID`, `HDV_AZURE_RESOURCE_GROUP`, `HDV_AZURE_SUBSCRIPTION_ID`,
`HDV_AZURE_TENANT_ID`, `HDV_AZURE_WORKSPACE_NAME`.

Variables de dépôt (noms seulement ; valeurs masquées dans la capture) :
`AZURE_CLIENT_ID`, `AZURE_RESOURCE_GROUP`, `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`,
`AZURE_WORKSPACE_NAME`. Elles sont datées `2026-12-29` et consommées par `evaluate.yml` via
`vars.AZURE_*` ; les secrets d'environnement `HDV_AZURE_*` sont utilisés par l'étape de masquage
`::add-mask::`.

## 5. App registration `hdv-gh-evaluate`, federated credential et rôles

Voir `app_registration_et_roles_2026-12-30.md` dans ce dossier. Les captures d'écran du portail
Entra/Azure n'ont pas pu être refaites : la session navigateur du portail lab a expiré
(`AADSTS50132` / `login_required`) et aucune saisie d'identifiant n'a été tentée. Les valeurs
ci-dessous proviennent d'appels API lecture seule (Microsoft Graph et ARM) du 2026-12-30 ; tous
les IDs (app/client/object/tenant/subscription/workspace) sont omis.
