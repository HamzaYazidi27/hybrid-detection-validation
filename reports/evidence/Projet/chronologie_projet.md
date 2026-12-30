# Chronologie du projet HDV — jalons datés

Toutes les dates/heures sont en UTC. Sources : historique Git du dépôt, métadonnées ARM/Graph
lu en lecture seule, et rapports de run `reports/evidence/Validation_2026-12-29/`. Les mentions
« Phase » correspondent au découpage du projet ; seuls les jalons observés sont listés.

| Date (UTC) | Jalon | Détail / preuve |
|---|---|---|
| 2026-11-11 15:18 | Phase 0 — cadrage et dépôt initial | Commit `6263d86` : architecture, ADRs, threat model, schémas de contenu, validateur et CI. |
| 2026-11-11 15:32 | Phase 0 rev 3 | Commit `7297dad` : attribution ATT&CK, ADR-0009, manageability lab. |
| 2026-11-12 16:27 | Module 2.1 — identité hybride | Commit `334ed38` : intégration identité hybride avec garde-fous sécurité. |
| 2026-11-12 17:36 | CI initiale | Commit `cdb0937` : correction ShellCheck SC2016. |
| 2026-11-14 20:44 | Runbook de construction du lab | Commit `cab41ee` : runbook lab, profil hôte 16 Go, amendement egress TCP 80. |
| 2026-12-12 22:17 | Préparation abonnement/tenant lab | Attribution du rôle `Owner` au compte lab sur l'abonnement (lecture ARM). |
| 2026-12-22 16:27 | Workspace Log Analytics | Création de `law-hdv-lab-fr` (France Central). |
| 2026-12-22 18:03 | Azure Arc — WEC22 | Enrôlement de la machine Arc `WEC22` dans `rg-hdv-lab`. |
| 2026-12-22 18:25 | DCR et association WEC22 | Création de `dcr-wec22-forwarded-4728` et de l'association WEC22–DCR (collecte WEF/AMA). |
| 2026-12-24 19:34 | Azure Monitor Agent (AMA) | Installation de l'extension `AzureMonitorWindowsAgent` sur WEC22 (provisioning `Succeeded`). |
| 2026-12-25 | Audit final et premières preuves | Dossier `reports/evidence/Final_State_2026-12-25/` : état lab/Azure documenté et sanitisé. |
| 2026-12-28 00:30 | Règle DET-AD-003 mise à jour | Dernière modification déployée `0fe06a29-b784-4b77-ae4d-d4a51a15f937`. |
| 2026-12-28 01:15 | Extension DCR 4769 | Modification du DCR (ajout du xPath `4769 TicketEncryptionType 0x17`). |
| 2026-12-28 01:45 | Règle DET-AD-002 mise à jour | Dernière modification déployée `e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7`. |
| 2026-12-28 01:58 | Dernier cycle de synchronisation Entra | `onPremisesLastSyncDateTime` (Graph). |
| 2026-12-28 | Cahier des charges v2.0 | Document `Cahier_des_charges_HDV_v2.docx` (version compacte sanitisée dans ce dossier). |
| 2026-12-29 15:05 | Phase 3–4 — contenu et moteur | Commit `579505a` : contenu de détection, moteur de validation, scénarios AD. |
| 2026-12-29 16:29:45 → 16:42:00 | Validation SCN-AD-002 (run `42c076`) | **PASS** DET-AD-002 ; incidents #9 (16:35:42Z) et #11 (16:40:55Z) ; alertes `8ecb9928…` et `dc10d999…`. |
| 2026-12-29 16:29:48 → 17:00:02 | Validation SCN-AD-003 1er run (`3b9e48`) | **INCONCLUSIVE** (`L1_TIMEOUT`) : 4728 de 16:29Z jamais ingéré ; aucune alerte/incident. Conservé comme preuve de l'incident d'ingestion. |
| 2026-12-29 17:06:20 → 17:18:13 | Validation SCN-AD-003 (run `5b1168`) | **PASS** DET-AD-003 ; incident #13 créé `17:15:47Z` ; alerte principale `51082f75…` (+ 2 alertes regroupées). |
| 2026-12-29 17:25:49 | App registration CI `hdv-gh-evaluate` | Création application et service principal (federated credential `gh-hdv-evaluate`). |
| 2026-12-29 17:26 | Rôles workspace du SP CI | `Log Analytics Reader` (17:26:16Z) et `Microsoft Sentinel Reader` (17:26:26Z). |
| 2026-12-29 17:32 → 18:04 | Phase 5 — CI/CD OIDC | Commits `bf6bc19`, `a3f1f65`, `6232aec`, `18b2542`, `180ab7b` : workflow `evaluate.yml`, tests, masquage des identifiants. |
| 2026-12-29 18:04 → 18:08 | Runs CI verts sur `180ab7b` | `validate.yml` #18 (18:04:38Z) et `evaluate.yml` #6 (18:04:40Z → 18:08:56Z) ; artefact `hdv-coverage-report`. |
| 2026-12-30 | Collecte et dépôt des preuves | Lecture seule Azure/Graph/KQL, captures GitHub masquées, sanitisation, rédaction `reports/evidence/`, dépôt Git. |

## Notes pour le Gantt (chapitre 1)

- Les phases de développement (novembre → 29 décembre) et la campagne de validation (29 décembre)
  sont séparées par la mise en place de l'infrastructure Azure le 22 décembre et des règles le
  28 décembre.
- Les trois runs de validation ont eu lieu le même jour (29 décembre) : SCN-AD-002 et le premier
  essai SCN-AD-003 ont démarré à ~16:29Z ; après constat de l'absence d'ingestion du 4728,
  SCN-AD-003 a été rejoué à 17:06Z avec succès.
- La Phase 5 CI/CD a été finalisée le 29 décembre entre 17:32Z et 18:08Z, après les validations.
- La collecte de preuves et le dépôt final sont datés du 30 décembre.
