# Entra ID — synchronisation et Diagnostic settings (collecte 2026-12-30)

Source : Microsoft Graph et ARM en lecture seule le 2026-12-30, complété par des comptages KQL
dans `law-hdv-lab-fr`. **Aucun tenant ID, domain ID, UPN/e-mail, object ID ni mot de passe n'est
reproduit.** Données sanitisées : `entra_diagnostic_settings_2026-12-30.json`.

**Captures d'écran du portail manquantes** : la session navigateur du portail lab avait expiré
(`AADSTS50132` / `login_required`) ; aucune credentials n'a été saisie ni la session reconnectée.
Les faits ci-dessous sont des preuves API/KQL, pas des captures d'interface.

## 1. Synchronisation Entra Connect / SYNC01

Requête Microsoft Graph `organization` (lecture seule) :

| Champ | Valeur observée |
|---|---|
| `onPremisesSyncEnabled` | `true` |
| `onPremisesLastSyncDateTime` | `2026-12-28T01:58:01Z` |
| `tenantType` | `AAD` |
| Tenant ID / domaines | omis |

- La synchronisation hybride est active et le dernier cycle de synchronisation remonte à
  `2026-12-28T01:58:01Z`.
- Aucun accès en lecture au serveur SYNC01 (pas de PowerShell AD/ADSync depuis macOS) : le statut
  détaillé du connecteur et l'historique des cycles ne sont pas disponibles dans cette collecte ;
  seule la date de dernier sync exposée par Graph est citée.
- `docs/hybrid-identity.md` du dépôt décrit uniquement la **conception** (« Nothing here has been
  installed. ») et ne couvre pas l'état déployé de la synchronisation ; il ne remplace donc pas
  cette preuve.

## 2. Diagnostic settings Entra ID

Paramètre : `diag-entra-hdv-lab` (destination Log Analytics `law-hdv-lab-fr`,
`workspaceId` remplacé par `[REDACTED]` dans le JSON).

Catégories **activées** :

- `AuditLogs`
- `SignInLogs`
- `NonInteractiveUserSignInLogs`
- `ServicePrincipalSignInLogs`
- `ManagedIdentitySignInLogs`
- `ProvisioningLogs`
- `MicrosoftGraphActivityLogs`

Toutes les autres catégories sont désactivées (liste complète dans
`entra_diagnostic_settings_2026-12-30.json`).

## 3. Événements effectivement livrés dans Log Analytics

Comptages KQL des 7 derniers jours (collecte 2026-12-30) :

| Table | Lignes |
|---|---:|
| `SigninLogs` | 19 |
| `AADNonInteractiveUserSignInLogs` | 213 |
| `AADServicePrincipalSignInLogs` | 19 |
| `AADManagedIdentitySignInLogs` | 14 |
| `AuditLogs` | 14 |
| `MicrosoftGraphActivityLogs` | 2234 |

**Écart avec l'hypothèse attendue** : contrairement à l'idée « aucun événement livré en offre
Free », les tables Entra ID contiennent bien des lignes livrées dans le workspace (au moins
`SigninLogs`, `AuditLogs`, `AAD*SignInLogs`, `MicrosoftGraphActivityLogs`). Le constat est
rapporté tel qu'observé ; le tier exact de licence n'a pas été vérifié via Graph/ARM. Aucune
mutation n'a été faite sur les Diagnostic settings.

## 4. Écarts / limites

- Pas de PNG des pages Entra (session portail expirée) ; preuve API/KQL sanitisée fournie.
- Statut détaillé SYNC01 non accessible depuis le poste Mac.
- Les comptages `MicrosoftGraphActivityLogs` proviennent de `Usage`/types récents et non de
  `entra_table_counts`.
