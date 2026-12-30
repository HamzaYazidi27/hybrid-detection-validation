# Règles déployées DET-AD-002 / DET-AD-003 vs YAML du dépôt

Source : ARM `Microsoft.SecurityInsights/alertRules` lu en lecture seule le 2026-12-30, exporté
sanitisé dans `rules_deployed_DET-AD-002_DET-AD-003_sanitized.json`. Comparé à
`detections/DET-AD-002.yml` et `detections/DET-AD-003.yml` du commit `180ab7b`.
Pas de capture d'écran portail (session expirée) ; l'export JSON contient la requête exacte, les
fréquences, les entity mappings et custom details déployés.

## DET-AD-002 — règle `e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7`

| Champ | YAML repo | Déployé Sentinel | Écart |
|---|---|---|---|
| Titre | Kerberos service ticket requested with RC4 encryption (possible Kerberoasting) | identique | non |
| Sévérité | Medium | Medium | non |
| Activée | — | `true` | — |
| Fréquence / période | PT5M / PT10M | PT5M / PT10M | non |
| Trigger | GreaterThan 0 | GreaterThan 0 | non |
| Tactiques | CredentialAccess | CredentialAccess | non |
| Techniques | `T1558.003` | `T1558` | **OUI** (technique parente au lieu de la sous-technique) |
| Requête KQL | (voir YAML) | identique après `strip()` | non |
| Entity mapping | Account.Name←TargetUserName, IP.Address←IpAddress, Host.HostName←Computer | identique | non |
| Custom details | RequestCount, Services | identique | non |
| Description | 3 phrases | identique | non |
| Incident | create, grouping PT1H AllEntities | create, grouping PT1H AllEntities, reopenClosedIncident=false | non (défaut) |
| Grouping alertes | — | `SingleAlert`, suppression `false`, `suppressionDuration PT1H` | défaut plateforme |
| `alertDetailsOverride` | absent | `null` | non |
| Dernière modification | — | `2026-12-28T01:45:24.9903791Z` | — |

**Verdict DET-AD-002** : fonctionnellement conforme au YAML (requête, fréquence, entités,
regroupement, description). Seul écart notable : `techniques = ["T1558"]` côté Sentinel au lieu de
`T1558.003` dans le YAML.

## DET-AD-003 — règle `0fe06a29-b784-4b77-ae4d-d4a51a15f937`

| Champ | YAML repo | Déployé Sentinel | Écart |
|---|---|---|---|
| Titre | Member added to a privileged AD group | `HDV - Member added to a privileged AD group` | **OUI** (préfixe `HDV - `) |
| Sévérité | High | High | non |
| Activée | — | `true` | — |
| Fréquence / période | PT5M / PT15M | PT5M / PT15M | non |
| Trigger | GreaterThan 0 | GreaterThan 0 | non |
| Tactiques | Persistence, PrivilegeEscalation | Persistence, PrivilegeEscalation | non |
| Techniques | `T1098` | `T1098` | non |
| Requête KQL | (voir YAML) | identique après `strip()` | non |
| Entity mapping | Account (ActorName, ActorDomain, ActorSid), Host (Computer) | identique | non |
| Custom details | EventID, SourceTable, GroupName, GroupSid, MemberName, MemberSid | identique | non |
| Description | 3 phrases | version courte : « Detects a member being added to a monitored privileged Active Directory security group (4728, 4732, 4756). Group names come from the HDV_PrivilegedADGroups watchlist. » | **OUI** (tronquée) |
| `alertDetailsOverride` | absent | présent : titre `HDV privileged AD group membership change: {{GroupName}}` et description `Member added to privileged AD group {{GroupName}} on {{Computer}} (event {{EventID}}).` | **OUI** (formatage du titre/description d'alerte) |
| Incident | create, grouping PT1H AllEntities | create, grouping PT1H AllEntities, reopenClosedIncident=false | non (défaut) |
| Grouping alertes | — | `SingleAlert`, suppression `false`, `suppressionDuration PT1H` | défaut plateforme |
| Dernière modification | — | `2026-12-28T00:30:20.0298897Z` | — |

**Verdict DET-AD-003** : la logique de détection (requête, fréquence, période, entités, custom
details, regroupement) est identique au YAML. Trois écarts de présentation/métadonnées :
1. nom affiché préfixé `HDV - ` ;
2. description raccourcie / reformulée ;
3. `alertDetailsOverride` ajouté côté déployé, ce qui produit le titre d'alerte
   `HDV privileged AD group membership change: HDV-Groupe-Surveille` observé dans l'incident #13.

## Requêtes déployées (extraits exacts)

DET-AD-002 :

```kql
HDV_NormalizeWindowsEvent()
| where EventID == 4769
| extend TicketEncryptionType = tolower(tostring(TicketEncryptionType))
| where TicketEncryptionType in ("0x17", "0x18")
| where isnotempty(ServiceName)
| where ServiceName !endswith "$" and ServiceName !~ "krbtgt"
| where TargetUserName !endswith "$"
| summarize RequestCount = count(), Services = make_set(ServiceName, 50),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by TargetUserName, IpAddress, Computer
```

DET-AD-003 :

```kql
let PrivilegedGroups = _GetWatchlist("HDV_PrivilegedADGroups")
    | project GroupName = tolower(tostring(GroupName));
HDV_NormalizeWindowsEvent()
| where EventID in (4728, 4732, 4756)
| where isnotempty(TargetUserName)
| where tolower(TargetUserName) in (PrivilegedGroups)
| extend ActorName = SubjectUserName,
    ActorDomain = SubjectDomainName,
    ActorSid = SubjectUserSid,
    GroupName = TargetUserName,
    GroupSid = TargetSid
| project TimeGenerated, Computer, EventID, SourceTable, ActorName, ActorDomain, ActorSid,
    GroupName, GroupSid, MemberName, MemberSid
```

Aucune mutation n'a été effectuée sur les règles pour cette comparaison.
