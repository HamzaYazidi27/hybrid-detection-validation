# Preuves de validation — runs du 2026-12-29 (sanitisé)

- Source : base SQLite `results/hdv.sqlite3` (originaux non modifiés) et rapports `reports/output/run-*.md|.html` recopiés dans ce dossier après sanitation.
- Sanitisation : UPN, SID, GUID techniques secondaires (corrélation, logon GUID, sourceHealthServiceId, VendorOriginalId) masqués dans les copies ; IDs de run, de règle DET-AD-002/003 et d'alerte conservés ; aucun tenant ID, subscription ID, workspace ID, app/client ID, object ID, e-mail, secret ni IP publique.
- `leaks` = nombre d'identifiants de plateforme interdits ou d'UPN/SID restant dans les fichiers déposés (contrôle automatisé : **0**).

## Tableau récapitulatif

| Run id | Scénario | Détection | Hôte | Operator | Started (UTC) | Finished (UTC) | Exit codes add / cleanup | Sweep | Verdict | Incident(s) | Alerte(s) | Incident createdAt (UTC) | lab_state | Maturity après run | leaks |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `20261229T164150Z-42c076` | `SCN-AD-002` | `DET-AD-002` | DC01 (collecte WEC22) | hamza | 2026-12-29T16:29:45+00:00 | 2026-12-29T16:42:00.595587+00:00 | 0 / N/A (`NOT_REQUIRED`) | N/A (aucun changement de groupe) | **PASS** | #11 (vérifié) + #9 (2e incident pour le même 4769) | `dc10d999-38bf-3da4-8c13-1e7a4d717c3f` (#11) ; `8ecb9928-2a28-4a18-2fe8-e3f2a7361581` (#9) | #9 : 2026-12-29T16:35:42.8133333Z ; #11 : 2026-12-29T16:40:55.7633333Z | `CLEAN` | `DET-AD-002=validated` ; `DET-AD-003=unvalidated` | 0 |
| `20261229T164214Z-3b9e48` | `SCN-AD-003` | `DET-AD-003` | DC01 (collecte WEC22) | hamza | 2026-12-29T16:29:48+00:00 | 2026-12-29T17:00:02.979835+00:00 | 0 / 0 | DC01, exit 0, `{"found":0,"removed":0}` | **INCONCLUSIVE** (`L1_TIMEOUT`) | aucun (incident check `L3_ALERT_MISSING`) | aucune | — | `CLEAN` | `DET-AD-002=validated` ; `DET-AD-003=unvalidated` | 0 |
| `20261229T171035Z-5b1168` | `SCN-AD-003` | `DET-AD-003` | DC01 (collecte WEC22) | hamza | 2026-12-29T17:06:20+00:00 | 2026-12-29T17:18:13.985103+00:00 | 0 / 0 | DC01, exit 0, `{"found":0,"removed":0}` | **PASS** | #13 (DET-AD-003, vérifié) ; #12 (règle legacy, même 4728) | `51082f75-9100-7f92-4b6f-d7f6a8c1a385` ; `5755412f-cfe0-0b5f-c903-b84ab876725d` ; `3f48c832-d2af-0f8d-af2f-6ed549a45620` (toutes dans #13) | #13 : 2026-12-29T17:15:47.2166667Z (3 alertes créées à 17:15:35Z, 17:20:36Z, 17:25:35Z ; dernière modif. 17:26:02Z) | `CLEAN` | `DET-AD-002=validated` ; `DET-AD-003=validated` | 0 |

## Détail par run

### `run-20261229T164150Z-42c076` — SCN-AD-002 (PASS)
- Script : `scenarios/scripts/ad/Request-LabRc4ServiceTicket.ps1 -ServiceAccount svc-hdv-spn` ; exit 0 ; add 16:29:47Z.
- L1 : 1 ligne Event 4769 à 2026-12-29T16:29:47.8554592Z (TicketEncryptionType `0x17`, service `svc-hdv-spn`).
- L2 : 1 ligne ; L3 : 2 alertes corrélées dans la fenêtre d'évaluation (`dc10d999…` et `8ecb9928…`).
- Incident check : PASS, alerte `dc10d999-38bf-3da4-8c13-1e7a4d717c3f` contenue dans l'incident #11.
- Anomalie documentée : un seul événement 4769 a produit deux alertes/incidents distincts (#9 et #11) car la règle DET-AD-002 (fréquence PT5M, période PT10M) a matché le même événement sur deux exécutions consécutives, sans fusion par regroupement d'incidents.
- Cleanup : `NOT_REQUIRED` ; lab_state : `CLEAN`.

### `run-20261229T164214Z-3b9e48` — SCN-AD-003 (INCONCLUSIVE, preuve de l'incident d'ingestion)
- Script add : `Add-LabGroupMember.ps1 -GroupName HDV-Groupe-Surveille -MemberSamAccountName hdv-labuser`, exit 0 (16:29:50Z).
- Cleanup : `Remove-LabGroupMember.ps1` exit 0 (16:29:53Z) ; sweep DC01 exit 0 `{"found":0,"removed":0}`.
- L1 4728 = 0 ligne dans la fenêtre 16:29:48Z → 16:59:53.866030Z ; L2 = 0 ; L3 = 0 ; incident check INCONCLUSIVE `L3_ALERT_MISSING`.
- Fait observé : le 4729 de cleanup (16:29:53.2282756Z) a bien été ingéré, mais le 4728 d'ajout de 16:29Z n'est jamais apparu dans Log Analytics (DCR sans erreur retournée ; données non retrouvées). D'où `L1_TIMEOUT` après 30 minutes.
- Maturité : `DET-AD-003` reste `unvalidated` (un INCONCLUSIVE ne compte pas).

### `run-20261229T171035Z-5b1168` — SCN-AD-003 (PASS, run de confirmation)
- Script add : `Add-LabGroupMember.ps1`, exit 0 (stdout started/finished 17:06:24Z) ; cleanup : `Remove-LabGroupMember.ps1`, exit 0 (17:06:27Z) ; sweep DC01 exit 0 `{"found":0,"removed":0}`.
- L1 : 1 ligne Event 4728 à 2026-12-29T17:06:24.7703469Z ; L2 : 1 ligne ; L3 : 1 alerte `51082f75-9100-7f92-4b6f-d7f6a8c1a385` lors de l'évaluation (17:18Z), puis 2 alertes supplémentaires créées à 17:20:36Z et 17:25:35Z (même événement, fenêtre PT15M/fréquence PT5M), regroupées dans l'incident #13.
- Incident check : PASS, alerte `51082f75-9100-7f92-4b6f-d7f6a8c1a385` contenue dans l'incident #13.
- Fait annexe : la règle legacy « HDV - Account lifecycle event on DC01 » a aussi créé l'incident #12 (3 alertes) pour le même 4728/4729 ; il est hors périmètre DET-AD-003.
- Cleanup : `SUCCEEDED` ; lab_state : `CLEAN`.

## Fichiers de ce dossier

- `run-20261229T164150Z-42c076.md` / `.html` — copie sanitisée du rapport original.
- `run-20261229T164214Z-3b9e48.md` / `.html` — copie sanitisée du rapport original.
- `run-20261229T171035Z-5b1168.md` / `.html` — copie sanitisée du rapport original.
- `attack-layer_20261229T164150Z-42c076.json` — couche ATT&CK reconstituée juste après ce run (DET-AD-002 validated, DET-AD-003 unvalidated).
- `attack-layer_20261229T164214Z-3b9e48.json` — couche ATT&CK juste après ce run (mêmes maturités ; INCONCLUSIVE ignoré).
- `attack-layer_20261229T171035Z-5b1168.json` — couche ATT&CK finale (DET-AD-002 et DET-AD-003 validated).
- `evaluate_run-*.md` — résultats d'évaluation stockés (L1/L2/L3, cleanup, lab_state, maturité, incident) + rejeu de contrôle isolé du 2026-12-30.
- `evaluate_replay_stdout_2026-12-30.txt` — sortie brute (chemins temporaires uniquement) des 3 rejeux `hdv evaluate --run-id ...` sur copies temporaires.

## Écart de rejeu à connaître (2026-12-30)

Le rejeu de `hdv evaluate --run-id 20261229T164214Z-3b9e48` sur une copie isolée le 2026-12-30 retourne **PASS** et non INCONCLUSIVE : l'évaluateur calcule `window_end = max(now, started)` et élargit donc la fenêtre jusqu'au 2026-12-30, incluant le 4728 survenu plus tard à 17:06:24Z. Le verdict historique stocké (**INCONCLUSIVE / L1_TIMEOUT**) reste la preuve du run ; ne pas utiliser le rejeu pour remplacer ce verdict. Aucune base ni rapport original n'a été modifié.
