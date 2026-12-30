# Projet — chronologie, répartition, cahier des charges

- `chronologie_projet.md` : jalons datés pour le Gantt du chapitre 1 (lab VMware, Azure
  Arc/AMA/DCR, règles Sentinel, validation 002/003, Phase 5 CI/CD, collecte des preuves).
- `repartition_taches.md` : répartition utilisateur / assistant par domaine.
- `Cahier_des_charges_HDV_v2_sanitized.docx` : copie compacte (< 1 Mo) du cahier des charges
  v2.0. L'original est `/Users/user/Documents/ChatGPT/PFA/output/Cahier_des_charges_HDV_v2.docx`
  (1 839 239 octets, hors dépôt). La copie du dépôt reprend le contenu texte et les deux schémas
  du document avec les images recompressées en JPEG (les identifiants/emails/SIDs/GUIDs/IPs ont
  été recherchés : aucun trouvé dans le document ni dans les schémas). Aucun identifiant
  tenant/abonnement/workspace n'est présent.

## Remarque sur le cahier des charges

Le cahier des charges v2.0 (daté du 28 décembre 2026) décrit l'état **planifié** du lab. Deux
points sont à mettre en regard des observations du 2026-12-29/30 :

- Le schéma indique que l'offre gratuite Entra n'exporte pas `AuditLogs` vers Log Analytics
  (`LIC-001 FAIL`). Or les comptages KQL du 2026-12-30 montrent des lignes `AuditLogs` (14),
  `SigninLogs` (19) et d'autres tables Entra livrées dans `law-hdv-lab-fr` (voir
  `../Azure_2026-12-29/entra_sync_et_diagnostic_2026-12-30.md`).
- Le schéma présente le regroupement d'alertes en incidents comme acquis (`AllEntities PT1H`) ;
  l'observation du 2026-12-29 montre que DET-AD-003 a bien regroupé 3 alertes en un incident #13,
  mais que DET-AD-002 a créé deux incidents #9 et #11 pour un seul événement 4769 (voir
  `../Sentinel_2026-12-29/incidents_9_11_anomalie_2026-12-30.md`).
