# Distribution des EventID — fenêtres des runs du 2026-12-29

- Source : Log Analytics `law-hdv-lab-fr` (lecture seule, API query). Requêtes exécutées le **2026-12-30 vers 15:16Z** ; les fenêtres de run sont celles des rapports historiques du 2026-12-29.
- Filtre : table `Event`, `Computer has "DC01"` (les événements sont collectés sur DC01, transférés par WEC22).
- Sanitisation : aucun identifiant de plateforme, UPN, SID ni GUID dans ces résultats agrégés.

### Run `20261229T164150Z-42c076` — SCN-AD-002 (16:29:45Z → 16:42:00Z)

Requête (fenêtre `2026-12-29T16:29:45Z` → `2026-12-29T16:42:00Z`) :

```kql
Event
| where TimeGenerated between (datetime(2026-12-29T16:29:45Z) .. datetime(2026-12-29T16:42:00Z))
| where Computer has "DC01"
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID
| order by EventID asc
```

| EventID | Count | First | Last |
|---|---|---|---|
| 4624 | 29 | 2026-12-29T16:30:41.3623138Z | 2026-12-29T16:41:19.1080486Z |
| 4729 | 1 | 2026-12-29T16:29:53.2282756Z | 2026-12-29T16:29:53.2282756Z |
| 4769 | 1 | 2026-12-29T16:29:47.8554592Z | 2026-12-29T16:29:47.8554592Z |

**Lecture** : 4769 = 1 ligne (16:29:47.8554592Z) ; 4624 = 29 lignes de fond (LogonType 3) ; 4729 = 1 ligne (cleanup du run SCN-AD-003 voisin à 16:29:53Z) ; **4662 = 0 ligne**.

### Run `20261229T164214Z-3b9e48` — SCN-AD-003 (16:29:48Z → 17:00:02Z) [INCONCLUSIVE, L1_TIMEOUT]

Requête (fenêtre `2026-12-29T16:29:48Z` → `2026-12-29T17:00:02Z`) :

```kql
Event
| where TimeGenerated between (datetime(2026-12-29T16:29:48Z) .. datetime(2026-12-29T17:00:02Z))
| where Computer has "DC01"
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID
| order by EventID asc
```

| EventID | Count | First | Last |
|---|---|---|---|
| 4624 | 78 | 2026-12-29T16:30:41.3623138Z | 2026-12-29T16:59:38.6867821Z |
| 4729 | 1 | 2026-12-29T16:29:53.2282756Z | 2026-12-29T16:29:53.2282756Z |

**Lecture** : 4624 = 78 lignes ; 4729 = 1 ligne à 16:29:53.2282756Z (cleanup ingéré) ; **4728 = 0 ligne** → aucun événement 4728 dans la fenêtre du premier run ; L1/L2/L3 restent vides et le verdict historique est INCONCLUSIVE / L1_TIMEOUT.

### Run `20261229T171035Z-5b1168` — SCN-AD-003 (17:06:20Z → 17:18:13Z) [PASS]

Requête (fenêtre `2026-12-29T17:06:20Z` → `2026-12-29T17:18:13Z`) :

```kql
Event
| where TimeGenerated between (datetime(2026-12-29T17:06:20Z) .. datetime(2026-12-29T17:18:13Z))
| where Computer has "DC01"
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID
| order by EventID asc
```

| EventID | Count | First | Last |
|---|---|---|---|
| 4624 | 35 | 2026-12-29T17:06:46.9956143Z | 2026-12-29T17:17:36.4129786Z |
| 4728 | 1 | 2026-12-29T17:06:24.7703469Z | 2026-12-29T17:06:24.7703469Z |
| 4729 | 1 | 2026-12-29T17:06:27.924173Z | 2026-12-29T17:06:27.924173Z |

**Lecture** : 4728 = 1 ligne à 17:06:24.7703469Z ; 4729 = 1 ligne à 17:06:27.924173Z ; 4624 = 35 lignes de fond ; détection DET-AD-003 validée.

### Preuve d'absence — distribution avant 16:36Z (16:00:00Z → 16:36:00Z)

Requête (fenêtre `2026-12-29T16:00:00Z` → `2026-12-29T16:36:00Z`) :

```kql
Event
| where TimeGenerated between (datetime(2026-12-29T16:00:00Z) .. datetime(2026-12-29T16:36:00Z))
| where Computer has "DC01"
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID
| order by EventID asc
```

| EventID | Count | First | Last |
|---|---|---|---|
| 4624 | 102 | 2026-12-29T16:00:41.1427946Z | 2026-12-29T16:35:19.0914836Z |
| 4662 | 1 | 2026-12-29T16:27:18.7177984Z | 2026-12-29T16:27:18.7177984Z |
| 4720 | 1 | 2026-12-29T16:29:34.0041145Z | 2026-12-29T16:29:34.0041145Z |
| 4722 | 1 | 2026-12-29T16:29:34.0950627Z | 2026-12-29T16:29:34.0950627Z |
| 4729 | 1 | 2026-12-29T16:29:53.2282756Z | 2026-12-29T16:29:53.2282756Z |
| 4769 | 1 | 2026-12-29T16:29:47.8554592Z | 2026-12-29T16:29:47.8554592Z |

**Lecture** : la ligne 4728 est **absente** (0 événement) avant 16:36Z. On y voit le 4729 de cleanup à 16:29:53Z, mais pas le 4728 d'ajout de 16:29Z.

### Preuve d'absence — distribution après 16:36Z (16:36:00Z → 18:30:00Z)

Requête (fenêtre `2026-12-29T16:36:00Z` → `2026-12-29T18:30:00Z`) :

```kql
Event
| where TimeGenerated between (datetime(2026-12-29T16:36:00Z) .. datetime(2026-12-29T18:30:00Z))
| where Computer has "DC01"
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID
| order by EventID asc
```

| EventID | Count | First | Last |
|---|---|---|---|
| 4624 | 234 | 2026-12-29T16:36:19.0895232Z | 2026-12-29T18:13:05.9260494Z |
| 4662 | 1 | 2026-12-29T17:28:55.6738215Z | 2026-12-29T17:28:55.6738215Z |
| 4728 | 1 | 2026-12-29T17:06:24.7703469Z | 2026-12-29T17:06:24.7703469Z |
| 4729 | 1 | 2026-12-29T17:06:27.924173Z | 2026-12-29T17:06:27.924173Z |

**Lecture** : un seul 4728 apparaît, à **17:06:24.7703469Z** (celui du run 5b1168) ; aucun 4728 à 16:29Z n'est ingéré même après 16:36Z. Le 4729 présent à 16:29:53Z n'a pas de 4728 correspondant.

### Vue d'ensemble 16:00Z → 18:30Z

Requête (fenêtre `2026-12-29T16:00:00Z` → `2026-12-29T18:30:00Z`) :

```kql
Event
| where TimeGenerated between (datetime(2026-12-29T16:00:00Z) .. datetime(2026-12-29T18:30:00Z))
| where Computer has "DC01"
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID
| order by EventID asc
```

| EventID | Count | First | Last |
|---|---|---|---|
| 4624 | 336 | 2026-12-29T16:00:41.1427946Z | 2026-12-29T18:13:05.9260494Z |
| 4662 | 2 | 2026-12-29T16:27:18.7177984Z | 2026-12-29T17:28:55.6738215Z |
| 4720 | 1 | 2026-12-29T16:29:34.0041145Z | 2026-12-29T16:29:34.0041145Z |
| 4722 | 1 | 2026-12-29T16:29:34.0950627Z | 2026-12-29T16:29:34.0950627Z |
| 4728 | 1 | 2026-12-29T17:06:24.7703469Z | 2026-12-29T17:06:24.7703469Z |
| 4729 | 2 | 2026-12-29T16:29:53.2282756Z | 2026-12-29T17:06:27.924173Z |
| 4769 | 1 | 2026-12-29T16:29:47.8554592Z | 2026-12-29T16:29:47.8554592Z |
