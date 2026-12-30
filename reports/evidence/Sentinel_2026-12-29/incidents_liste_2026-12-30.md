# Liste des incidents Sentinel observés (fenêtre 2026-12-29)

Source : `SecurityIncident` (dernier `arg_max(TimeGenerated)` par `IncidentNumber`) sur
`2026-12-29T16:00:00Z → 2026-12-30T15:17:41Z`, lecture seule le 2026-12-30. Détail sanitisé
complet : `incidents_et_alertes_sanitized.json`. Pas de capture d'écran portail (session expirée).

| # | Titre | Sévérité | Statut | Créé (UTC) | Modifié (UTC) | Première activité (UTC) | Dernière activité (UTC) | Règle | Alertes |
|---|---|---|---|---|---|---|---|---|---|
| 9 | Kerberos service ticket requested with RC4 encryption (possible Kerberoasting) | Medium | New | 2026-12-29T16:35:42.8133333Z | 2026-12-29T16:35:42.8133333Z | 2026-12-29T16:20:36Z | 2026-12-29T16:30:36Z | DET-AD-002 `e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7` | `8ecb9928-2a28-4a18-2fe8-e3f2a7361581` |
| 10 | HDV account lifecycle event on DC01 | Medium | New | 2026-12-29T16:39:02.7266667Z | 2026-12-29T16:49:04.6648279Z | 2026-12-29T16:29:34Z | 2026-12-29T16:29:53Z | historique `f6324e69-f93b-45fb-b068-929fdad295a6` | `0a961baa-0498-d689-e941-366dd6b50e52`, `6b985669-7606-e8d0-bd60-9236a3cc307e`, `5a810a53-d0fe-0227-5a87-e5abc573f7b9` |
| 11 | Kerberos service ticket requested with RC4 encryption (possible Kerberoasting) | Medium | New | 2026-12-29T16:40:55.7633333Z | 2026-12-29T16:40:55.7633333Z | 2026-12-29T16:25:36Z | 2026-12-29T16:35:36Z | DET-AD-002 `e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7` | `dc10d999-38bf-3da4-8c13-1e7a4d717c3f` |
| 12 | HDV account lifecycle event on DC01 | Medium | New | 2026-12-29T17:13:50.3066667Z | 2026-12-29T17:24:16.4117255Z | 2026-12-29T17:06:24Z | 2026-12-29T17:06:27Z | historique `f6324e69-f93b-45fb-b068-929fdad295a6` | `dec3748a-5714-fc3c-0084-38a88eebe322`, `a0ddd140-5ae5-e4fe-12ab-6dfdec6cb1af`, `44e7d82b-a74b-eb97-4e83-ca3d13d823c2` |
| 13 | HDV privileged AD group membership change: HDV-Groupe-Surveille | High | New | 2026-12-29T17:15:47.2166667Z | 2026-12-29T17:26:02.9625419Z | 2026-12-29T17:06:24Z | 2026-12-29T17:06:24Z | DET-AD-003 `0fe06a29-b784-4b77-ae4d-d4a51a15f937` | `51082f75-9100-7f92-4b6f-d7f6a8c1a385`, `3f48c832-d2af-0f8d-af2f-6ed549a45620`, `5755412f-cfe0-0b5f-c903-b84ab876725d` |

Tous les incidents sont `ProviderName = Microsoft XDR` et `Status = New` (aucun n'est clos ni
classifié).

- #9, #11 : DET-AD-002 (deux incidents pour un seul 4769 — voir
  `incidents_9_11_anomalie_2026-12-30.md`).
- #13 : DET-AD-003 (trois alertes regroupées en un incident).
- #10, #12 : règle historique « HDV account lifecycle event on DC01 » (six-ID), hors périmètre
  DET-AD-002/003 mais présents dans la fenêtre de validation.
