# Sentinel — preuves du 2026-12-29 (collecte 2026-12-30)

**Captures d'écran du portail Sentinel manquantes.** La session navigateur du portail Azure/Defender
du lab avait expiré le 2026-12-30 (`AADSTS50132: session is not valid`, puis
`login_required: AADSTS50058`). Aucune credentials n'a été saisie et la session n'a pas été
reconnectée. Les pages Defender `/incidents` et `/casesv2` étaient par ailleurs inaccessibles ou
en erreur. Toutes les preuves de ce dossier sont donc issues d'appels **lecture seule** à Log
Analytics / ARM / Microsoft Graph, sanitisées (aucun tenant ID, subscription ID, workspace ID,
UPN/e-mail, SID ni IP publique).

## Fichiers

| Fichier | Contenu |
|---|---|
| `rules_deployed_DET-AD-002_DET-AD-003_sanitized.json` | Règles déployées lues via ARM : requête, fréquence, période, entités, custom details, regroupement, `alertDetailsOverride`, techniques, dates de modification. `resource_id` supprimé, aucun ID de workspace/tenant. |
| `regles_deployees_vs_yaml_2026-12-30.md` | Comparaison détaillée règles déployées vs `detections/DET-AD-002.yml` et `detections/DET-AD-003.yml`. |
| `incidents_et_alertes_sanitized.json` | Incidents #9–#13 et alertes associées (IDs d'alerte et de règle conservés ; préfixe workspace de `AlertType` remplacé par `[WORKSPACE_PREFIX_REDACTED]` ; UPN/SID masqués). |
| `incident_13_2026-12-30.md` | Incident #13 DET-AD-003 (alerte principale `51082f75-9100-7f92-4b6f-d7f6a8c1a385`). |
| `incident_11_2026-12-30.md` | Incident #11 DET-AD-002 (alerte `dc10d999-38bf-3da4-8c13-1e7a4d717c3f`). |
| `incident_9_2026-12-30.md` | Incident #9 DET-AD-002 (alerte `8ecb9928-2a28-4a18-2fe8-e3f2a7361581`). |
| `incidents_9_11_anomalie_2026-12-30.md` | Anomalie : deux incidents (#9 et #11) pour un seul événement 4769. |
| `incidents_liste_2026-12-30.md` | Liste des incidents #9 à #13 observés sur la fenêtre du 2026-12-29. |

## Résumé des incidents (fenêtre 2026-12-29T16:00Z → 2026-12-30T15:17Z)

| # | Titre | Sévérité | Statut | Créé (UTC) | Dernière activité (UTC) | Règle | Alertes |
|---|---|---|---|---|---|---|---|
| 9 | Kerberos service ticket requested with RC4 encryption (possible Kerberoasting) | Medium | New | 2026-12-29T16:35:42.8133333Z | 16:30:36Z | DET-AD-002 `e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7` | `8ecb9928-2a28-4a18-2fe8-e3f2a7361581` |
| 10 | HDV account lifecycle event on DC01 (règle historique six-ID) | Medium | New | 2026-12-29T16:39:02.7266667Z | 16:29:53Z | historique `f6324e69-f93b-45fb-b068-929fdad295a6` | 3 alertes |
| 11 | Kerberos service ticket requested with RC4 encryption (possible Kerberoasting) | Medium | New | 2026-12-29T16:40:55.7633333Z | 16:35:36Z | DET-AD-002 `e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7` | `dc10d999-38bf-3da4-8c13-1e7a4d717c3f` |
| 12 | HDV account lifecycle event on DC01 (règle historique six-ID) | Medium | New | 2026-12-29T17:13:50.3066667Z | 17:06:27Z | historique `f6324e69-f93b-45fb-b068-929fdad295a6` | 3 alertes |
| 13 | HDV privileged AD group membership change: HDV-Groupe-Surveille | High | New | 2026-12-29T17:15:47.2166667Z | 17:06:24Z | DET-AD-003 `0fe06a29-b784-4b77-ae4d-d4a51a15f937` | `51082f75-9100-7f92-4b6f-d7f6a8c1a385`, `3f48c832-d2af-0f8d-af2f-6ed549a45620`, `5755412f-cfe0-0b5f-c903-b84ab876725d` |

Chaque incident listé est au statut `New`, non clos, sans classification. Les incidents #10 et #12
proviennent de la règle historique « HDV account lifecycle event on DC01 » (déjà déployée avant
la Phase 3) et sont mentionnés pour exhaustivité ; ils ne sont pas l'objet des scénarios
DET-AD-002/003.
