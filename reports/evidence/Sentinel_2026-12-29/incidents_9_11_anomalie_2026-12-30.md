# Anomalie : deux incidents Sentinel (#9 et #11) pour un seul 4769

Constat observé le 2026-12-30 dans Log Analytics sur les incidents du 2026-12-29. Aucune
modification de règle n'a été faite.

## Fait observé

- Un seul événement 4769 `TicketEncryptionType 0x17` a été généré et ingéré pour SCN-AD-002 :
  `TimeGenerated = 2026-12-29T16:29:47.8554592Z`, hôte `DC01`, service `svc-hdv-spn`
  (voir `../KQL_2026-12-29/`).
- La règle DET-AD-002 est planifiée toutes les 5 min avec un période de recherche de 10 min
  (`queryFrequency PT5M`, `queryPeriod PT10M`). Deux exécutions consécutives ont donc vu le même
  événement :
  1. exécution `query_now 16:30:36.2767251Z`, fenêtre `[16:20:36Z, 16:30:36Z]` → alerte
     `8ecb9928-2a28-4a18-2fe8-e3f2a7361581` (`TimeGenerated 16:35:38.9680091Z`) → **incident #9**,
     créé `16:35:42.8133333Z` ;
  2. exécution `query_now 16:35:36.2767251Z`, fenêtre `[16:25:36Z, 16:35:36Z]` → alerte
     `dc10d999-38bf-3da4-8c13-1e7a4d717c3f` (`TimeGenerated 16:40:40.921513Z`) → **incident #11**,
     créé `16:40:55.7633333Z`.
- Les deux alertes portent les mêmes entités (`Administrator` / `[REDACTED_UPN]`, `::1`,
  `DC01.ad.hdv.test`) et le même custom detail (`RequestCount=1`, `Services=["svc-hdv-spn"]`).
- Malgré une configuration d'incident `grouping.enabled=true`, `lookbackDuration=PT1H`,
  `matchingMethod=AllEntities`, Sentinel a créé **deux incidents distincts (#9 et #11)** au lieu
  de fusionner la seconde alerte dans le premier.

## Comparaison avec DET-AD-003 (#13)

- Le 4728 du run SCN-AD-003 (`17:06:24.7703469Z`) a lui aussi été vu par trois exécutions
  successives (période 15 min, fréquence 5 min), produisant trois alertes
  (`51082f75…`, `3f48c832…`, `5755412f…`) **regroupées dans un seul incident #13**.
- Le comportement de regroupement diffère donc entre les deux règles alors que la configuration
  de regroupement déclarée est la même (`PT1H`, `AllEntities`, `SingleAlert`).

## Interprétation prudente

- Cause racine non déterminée : anomalie de regroupement côté plateforme Sentinel ou effet de
  bord du chevauchement des fenêtres de recherche (10 min pour une fréquence de 5 min).
- Aucun changement n'a été apporté à la règle DET-AD-002, à son mapping d'entités ou à son
  groupement pour « corriger » ce comportement.
- Impact pour la validation : SCN-AD-002 reste PASS (détection DET-AD-002 déclenchée, alerte et
  incident présents), mais le nombre d'incidents observés pour un unique 4769 est de 2 (#9 et #11)
  et non de 1. Ce fait est documenté tel quel.
