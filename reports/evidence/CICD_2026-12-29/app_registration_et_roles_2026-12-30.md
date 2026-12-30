# App registration `hdv-gh-evaluate`, federated credential et rôles workspace

Collecte lecture seule du 2026-12-30 via Microsoft Graph et Azure Resource Manager (tokens locaux
`az`, jamais écrits dans un fichier). **Aucune capture d'écran du portail n'a pu être refaite** :
la session navigateur du portail Azure/Entra du lab avait expiré
(`AADSTS50132: ... session is not valid` puis `login_required: AADSTS50058`). Aucun identifiant
n'a été saisi et la session n'a pas été reconnectée. Les faits ci-dessous remplacent les captures
demandées ; aucun ID (app/client/object/tenant/subscription/workspace) n'est inclus.

## 1. App registration / service principal

| Champ | Valeur observée |
|---|---|
| Display name | `hdv-gh-evaluate` |
| Type de principal | `Application` (service principal) |
| Sign-in audience | `AzureADMyOrg` |
| Création application | `2026-12-29T17:25:49Z` |
| Création service principal | `2026-12-29T17:25:55Z` |
| App ID / Object ID / Tenant ID | omis (non publics) |

## 2. Federated credentials (vue « Federated credentials »)

Une seule fédération d'identité de charge de travail est configurée :

| Champ | Valeur observée |
|---|---|
| Nom | `gh-hdv-evaluate` |
| Issuer | `https://token.actions.githubusercontent.com` |
| Subject | `repo:HamzaYazidi27@117764730/hybrid-detection-validation@1453978408:environment:hdv-evaluate` |
| Audience | `api://AzureADTokenExchange` |
| Description | vide |

Le subject est lié à l'environnement GitHub protégé `hdv-evaluate` du dépôt
`HamzaYazidi27/hybrid-detection-validation`. Aucun secret client n'est stocké dans le dépôt
(workflow `evaluate.yml` : `azure/login@...` avec `client-id`, `tenant-id`, `subscription-id`
issus de `vars.*` et `id-token: write` au niveau du job uniquement).

## 3. Rôles au scope du workspace `law-hdv-lab-fr`

Assignations lues via ARM (les IDs de rôle, principal et scope sont omis) :

| Rôle | Type de principal | Nom du principal | Scope | Créé le (UTC) |
|---|---|---|---|---|
| `Log Analytics Reader` | ServicePrincipal | `hdv-gh-evaluate` | workspace `law-hdv-lab-fr` | `2026-12-29T17:26:16.2418774Z` |
| `Microsoft Sentinel Reader` | ServicePrincipal | `hdv-gh-evaluate` | workspace `law-hdv-lab-fr` | `2026-12-29T17:26:26.3548107Z` |
| `User Access Administrator` | ServicePrincipal | `MTP Unified RBAC` | workspace `law-hdv-lab-fr` | `2026-12-22T16:28:10.2674924Z` |
| `Owner` | User (compte lab, UPN omis) | compte lab | abonnement lab | `2026-12-12T22:17:37.5122800Z` |

Les deux rôles attendus pour `hdv-gh-evaluate` (`Log Analytics Reader` et
`Microsoft Sentinel Reader`) sont bien présents au scope du workspace, en lecture seule. Le rôle
`Owner` est un rôle d'administration du compte utilisateur sur l'abonnement du lab (hors SP CI).

## 4. Écart à signaler

- Les captures d'écran demandées (app registration volet Federated credentials + rôles) sont
  **manquantes** pour cause de session portail expirée. Les données ci-dessus sont des preuves API
  lecture seule, pas des captures d'interface.
- Un autre run `evaluate` planifié (#7, `52761857367`, `schedule`, `2026-12-30T13:40:20Z`) est
  également vert sur `main` ; il n'était pas demandé et n'est pas inclus comme capture.
