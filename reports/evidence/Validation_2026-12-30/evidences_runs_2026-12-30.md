# Preuves de validation — run SCN-AD-001 du 2026-12-30 (sanitisé)

- Source : base SQLite `results/hdv.sqlite3` (originale non modifiée), rapports `reports/output/run-20261230T171838Z-8b4660.md|.html` copiés après sanitation, sorties texte du run, et lectures **lecture seule** Log Analytics / Sentinel (`SecurityAlert`, `SecurityIncident`, `Event`).
- Sanitisation : SID, GUID techniques secondaires (corrélation, LogonGuid, sourceHealthServiceId, VendorOriginalId, identifiants internes) et URLs masqués ; IDs de run, de règle `DET-AD-001` et d'alerte conservés ; aucun tenant ID, subscription ID, workspace ID, app/client ID, object ID, UPN, e-mail, secret ni IP publique.
- Contrôle automatisé des fuites sur les fichiers de ce dossier : **0** identifiant interdit, **0** SID numérique, **0** e-mail, **0** IP publique (voir détail dans le README de commit).
- **Verdict réel : INCONCLUSIVE (`ADAPTER_ERROR`)** — le scénario SCN-AD-001 n'est **pas** validé (`DET-AD-001` reste `unvalidated`). Les preuves ci-dessous montrent néanmoins que la télémétrie, les alertes et l'incident DET-AD-001 ont bien été produits.

## Tableau récapitulatif

| Champ | Valeur observée |
|---|---|
| Run id | `20261230T171838Z-8b4660` |
| Scénario | `SCN-AD-001` (DCSync) |
| Détection | `DET-AD-001` |
| Hôte scénario | WEC22 → DC01 (`DC01.ad.hdv.test`) |
| Operator | hamza |
| Started (UTC) | `2026-12-30T16:48:38+00:00` |
| Finished (UTC) | `2026-12-30T17:28:34.506626+00:00` |
| Exécution scénario | `Invoke-LabDcsync.ps1 -ReplicationAccount hdv-repl`, exit `0`, `aces_granted=3` |
| Cleanup | `Remove-LabReplicationRights.ps1 -ReplicationAccount hdv-repl`, exit `0`, `removed=3; remaining=0` |
| Sweep / ACL | sweep `{"found":0,"removed":0}` (x2) ; ACL racine domaine vérifiée propre à `16:50:15Z` |
| Status | `EVALUATED` |
| Verdict global | **`INCONCLUSIVE`** |
| Raison primaire | **`ADAPTER_ERROR`** : `ingestion cap query failed: AdapterError: transport error: <urlopen error [Errno 61] Connection refused>` |
| L1 télémétrie brute | `matched=True`, `rows=161` (fenêtre `16:48:38Z → 17:27:24.528144Z`) |
| L2 requête de règle | `matched=False`, `rows=0` (rejeu `ago(20m)` hors fenêtre, voir ci-dessous) |
| L3 alertes corrélées | `matched=True`, `rows=2` alertes `High` |
| Incident Sentinel | **#16** `DCSync replication by a non-DC principal or unattributed connector`, High, New (créé `16:55:48.8066667Z`) |
| Incident check (stocké) | `INCONCLUSIVE` / `L3_ALERT_MISSING` (évaluation avortée avant le contrôle ; l'incident #16 existe bien) |
| Cleanup | `SUCCEEDED` |
| `lab_state` après run | `CLEAN` |
| Maturité après run | `DET-AD-002=validated` ; `DET-AD-003=validated` ; **`DET-AD-001=unvalidated`** |
| Code de sortie `hdv record` | `1` (PASS uniquement si exit 0) |

## Détail du run

### Exécution et nettoyage (sorties réelles)

```text
dcsync=true; replication_account=hdv-repl; domain=ad.hdv.test; domain_controller=DC01.ad.hdv.test; method=get-adreplaccount; aces_granted=3; started_utc=2026-12-30T16:48:38Z; finished_utc=2026-12-30T16:48:42Z
```

```text
removed=3; remaining=0; replication_account=hdv-repl; domain=ad.hdv.test; started_utc=2026-12-30T16:49:50Z; finished_utc=2026-12-30T16:49:50Z
```

- Les 3 ACE de réplication temporaires ont été posées sur la racine du domaine puis retirées (`removed=3; remaining=0`).
- Le sweep après cleanup retourne `{"found":0,"removed":0}` (mode `-WhatIf` puis réel) et l'ACL racine du domaine ne contient plus de règle de réplication pour `hdv-repl` à `16:50:15Z`.
- `hdv-repl` reste présent dans `CN=Users,DC=ad,DC=hdv,DC=test` : c'est le delta de baseline déclaré dans `lab.local.yml` (compte non privilégié, groupe primaire Domain Users uniquement).

### L1 — télémétrie brute (matched=True, 161 lignes)

La requête L1 (`Event | where TimeGenerated between (...) | where EventID in (4662, 4624)`) retourne **161 lignes** sur la fenêtre `2026-12-30T16:48:38Z → 2026-12-30T17:27:24.528144Z`.

Événements clés DCSync (5 lignes, `evenements_cles_DET-AD-001_sanitized.json`) :

| Heure (UTC) | EventID | Compte | Détail |
|---|---|---|---|
| `16:48:41.8230558Z` | 4624 | `hdv-repl` | LogonType `3`, domaine `AD.HDV.TEST`, IP source `172.27.60.31`, LogonId `0xf10a1f`, Kerberos/Kerberos |
| `16:48:41.9508472Z` | 4662 | `hdv-repl` | `ObjectType` domainDNS, `AccessMask 0x100`, `%%7688` + `{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}` |
| `16:48:41.9510323Z` | 4662 | `hdv-repl` | `ObjectType` domainDNS, `AccessMask 0x100`, `%%7688` + `{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}` |
| `16:48:41.9511189Z` | 4662 | `hdv-repl` | `ObjectType` domainDNS, `AccessMask 0x100`, `%%7688` + `{89e95b76-444d-4c62-991a-0facbeda640c}` |
| `16:48:41.9511605Z` | 4662 | `hdv-repl` | `ObjectType` domainDNS, `AccessMask 0x100`, `%%7688` + `{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}` |

Toutes les lignes 4662 portent `SubjectUserName=hdv-repl`, `SubjectDomainName=HDV`, `SubjectLogonId=0xf10a1f`, `ObjectServer=DS`.

### L2 — requête de règle (matched=False, 0 ligne au rejeu)

Le rejeu de la requête de la règle DET-AD-001 lors de l'évaluation retourne **0 ligne**. Cause : la requête de la règle filtre `TimeGenerated > ago(20m)`, alors que l'évaluation a été lancée à `17:18:38Z`, soit ~30 min après l'activité DCSync de `16:48:41Z`. Les événements étaient donc hors de la fenêtre glissante de 20 min au moment du rejeu L2.

La règle elle-même s'est bien déclenchée en continu juste après l'activité (voir L3 : alertes produites à `16:55:41Z` et `17:05:44Z`, avec `query_now` respectivement `16:50:36Z` et `17:00:36Z`). Ce décalage est un point de méthode : pour un prochain run SCN-AD-001, lancer `hdv record` dans les 20 minutes suivant `finished_at` (sinon L2 ne peut pas matcher, même sans erreur d'adaptateur).

### L3 — alertes corrélées (matched=True, 2 alertes)

| SystemAlertId | Sévérité | TimeGenerated | ProcessingEndTime | Query now | Résultats |
|---|---|---|---|---|---|
| `7378bb70-f822-cb49-d0be-c19a4dd0dcbb` | High | `2026-12-30T16:55:41.1806288Z` | `16:55:39.0080457Z` | `16:50:36.2871932Z` | 2 |
| `eba4fc2a-6ddf-d19b-eaf2-231e21861152` | High | `2026-12-30T17:05:44.3169762Z` | `17:05:43.9220192Z` | `17:00:36.2871932Z` | 2 |

Les deux alertes sont `High`, tactique `CredentialAccess`, technique `T1003`, avec pour custom details :
`Classification=dcsync`, `RequestsSecrets=True`, `Severity=High`, `Source=172.27.60.31` ; entités `account: hdv-repl` et `host: DC01.ad.hdv.test`.

### Incident #16

- **Incident #16** créé à `2026-12-30T16:55:48.8066667Z`, dernière modification `17:06:04.0328638Z`.
- Titre : `DCSync replication by a non-DC principal or unattributed connector`, sévérité **High**, statut `New`, provider `Microsoft XDR`.
- Règle : `DET-AD-001` (`d8f7e449-3397-47bf-9f47-bc8ceb660ccf`) ; 2 alertes rattachées (`7378bb70…`, `eba4fc2a…`).
- Le champ `Classification` de l'incident est vide ; la classification `dcsync` est portée par les custom details des alertes.
- Détail complet dans `incident_16_DET-AD-001_2026-12-30.md` et `alertes_incidents_sanitized.json`.

### Échec de l'évaluation et incident check

- À `17:28:34Z` (avant la deadline de 45 min `17:33:42Z`), la requête de contrôle du plafond d'ingestion échoue sur une erreur de transport transitoire : `AdapterError: transport error: <urlopen error [Errno 61] Connection refused>`.
- Le verdict enregistré est `INCONCLUSIVE` / `ADAPTER_ERROR`, `evidence_complete=0`; le statut global reste `EVALUATED` et `cleanup=SUCCEEDED`.
- La ligne d'incident check stockée est `INCONCLUSIVE` / `L3_ALERT_MISSING` (« no correlated alert available to check incident containment ») : l'évaluation s'est arrêtée avant le contrôle d'incident. Le contrôle lecture seule ultérieur confirme que l'incident #16 et ses 2 alertes existent bien.
- Contrôle complémentaire lecture seule sur `4768`/`4769` pour `hdv-repl` entre `16:45Z` et `17:05Z` : **0 ligne** retournée (le xPath DCR collecté pour 4769 cible `TicketEncryptionType 0x17` ; les tickets AES de ce run ne sont pas dans ce filtre). Ce point n'empêche pas L1/L3 ni l'incident #16.

### Bruit hors scénario

- **Incident #15** (`HDV account lifecycle event on DC01`, Medium, `New`, créé `16:38:57.4033333Z`, 3 alertes, règle historique `f6324e69-f93b-45fb-b068-929fdad295a6`) correspond à la création de `hdv-repl` et à des événements de cycle de vie de compte. Il provient de la règle historique six-ID, pas de `DET-AD-001`, et est hors scénario.

## Captures jointes

| Fichier | Contenu | Nature |
|---|---|---|
| `capture_1_Defender_DET-AD-001_reconstitution_sanitized.png` | Carte incident #16 / alerte DET-AD-001 (High, classification `dcsync`, compte `hdv-repl`, hôte `DC01.ad.hdv.test`, source `172.27.60.31`, 2 alertes) | **Reconstitution documentaire** à partir des données Sentinel réelles (lecture seule), explicitement libellée « pas une capture du portail Defender » (aucune session portail authentifiée disponible) |
| `capture_2_hdv_record_SCN-AD-001_sanitized.png` | Rendu de la sortie réelle de `hdv record SCN-AD-001 ... --approve` (statut, verdict, cleanup, lab_state, ligne DET-AD-001, chemins relatifs) | Rendu texte fidèle de `record_output_2026-12-30_sanitized.txt` |

Aucune capture non sanitisée ni identifiant interdit n'est inclus dans ces PNG.

## Fichiers de ce dossier

- `run-20261230T171838Z-8b4660_sanitized.md` / `.html` — copie sanitisée des rapports générés par `hdv record`.
- `record_output_2026-12-30_sanitized.txt` — lignes finales réelles de `hdv record` (chemins locaux remplacés par `reports/output/…`).
- `scenario_stdout_2026-12-30.txt` — stdout du script `Invoke-LabDcsync.ps1`.
- `cleanup_stdout_2026-12-30.txt` — stdout de `Remove-LabReplicationRights.ps1`.
- `alertes_incidents_sanitized.json` — alertes DET-AD-001 et incidents #15/#16 sanitisés.
- `evenements_cles_DET-AD-001_sanitized.json` — 5 événements clés (1× 4624 + 4× 4662) sanitisés.
- `incident_16_DET-AD-001_2026-12-30.md` — fiche détaillée de l'incident #16.
- `capture_1_Defender_DET-AD-001_reconstitution_sanitized.png` — capture de reconstitution (voir ci-dessus).
- `capture_2_hdv_record_SCN-AD-001_sanitized.png` — capture de la sortie `hdv record`.
