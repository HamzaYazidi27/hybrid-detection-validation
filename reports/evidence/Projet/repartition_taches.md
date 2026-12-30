# Répartition des tâches — assistant (Qoder) / utilisateur (Hamza)

Ce document décrit la répartition effective du travail pour le PFA HDV. Les secrets, mots de
passe, codes MFA et tokens n'ont jamais été partagés avec l'assistant ni écrits dans des
fichiers/preuves.

## Synthèse par domaine

| Domaine | Utilisateur (Hamza) | Assistant (Qoder) |
|---|---|---|
| Cadrage, architecture, cahier des charges | Choix du sujet, validation des décisions, rédaction/possession du cahier des charges v2.0 | Proposition d'architecture, ADRs, schémas, relecture et documents de conception |
| Réseau et isolation (VMware, FW01, VMnet10, segments lab) | Mise en place et administration des VM/VMware, pare-feu FW01, réseau hôte-only, exécution des commandes dans les VM Windows | Conception du plan d'adressage et des règles d'isolation, rédaction des runbooks et scripts de vérification ; aucun accès direct aux VM on-prem |
| Active Directory / Entra ID (DC01, SYNC01, GPO/WEF, Entra Connect) | Opérations d'administration AD/Entra, saisie des credentials/MFA dans les interfaces, synchronisation et vérifications côté Windows | Conception des contrôles et garde-fous, rédaction des documents/GPO, lectures Microsoft Graph en lecture seule (sync, rôles, app registration) sans jamais manipuler de mot de passe |
| Azure (RG, Log Analytics, DCR, Arc/AMA, Sentinel, Diagnostic settings) | Propriétaire de l'abonnement/tenant lab, approbations et saisie des credentials dans le portail, arbitrage des mutations selon la règle snapshot/rollback | Spécifications KQL, DCR, règles Sentinel et watchlists ; contrôles et collectes en lecture seule (ARM/Log Analytics/Graph) ; aucune mutation Azure/Entra lors de la collecte de preuves |
| Scripts et outillage | Exécution des scripts/invocations côté Windows/VM, revue et commits Git (auteur Git Hamza) | Développement du validateur Python (`validator/hdv`), des scripts de scénarios, des schémas, des tests et des outils de sanitisation |
| CI/CD (GitHub Actions, OIDC) | Création de l'app registration `hdv-gh-evaluate`, de la federated credential, des rôles RBAC workspace, des variables/secrets GitHub et du dépôt public ; déclenchement/approbation des runs | Rédaction des workflows `validate.yml` et `evaluate.yml`, des tests de politique CI et du mécanisme de masquage ; lecture des runs/artefacts et captures masquées |
| Validation des détections (SCN-AD-002/003) | Supervision de la campagne, validation des verdicts, décision de conserver le run INCONCLUSIVE et de rejouer SCN-AD-003 | Préflight/record/cleanup/evaluate via le CLI `hdv`, collecte KQL, analyse des incidents/alertes Sentinel et rédaction des preuves |
| Preuves, sanitisation et dépôt | Demande et cadrage des preuves, accès GitHub/Azure déjà en place, arbitrage final | Collecte, masquage des captures, sanitisation des JSON/Markdown, vérification des identifiants, dépôt sous `reports/evidence/` et push sur `main` sans `--force` |

## Ce que l'assistant n'a pas fait

- Aucune saisie de mot de passe, aucun secret, token, code MFA ou credential dans le chat, des
  fichiers ou des captures ; les connexions interactives ont été faites par l'opérateur.
- Aucune modification Azure, Entra, AD ou du lab le 2026-12-30 (journée de collecte) : uniquement
  des lectures ARM/Graph/Log Analytics/KQL.
- Aucune modification des règles Sentinel, du DCR, des watchlists, des GPO ou de `.github/` lors
  de l'ajout des preuves.
- Aucun `git push --force`, aucun commit en dehors de `reports/evidence/`.
- Aucune exécution de PowerShell AD/ADSync depuis macOS.

## Ce qui relève uniquement de l'utilisateur

- La détention des accès (tenant lab, abonnement Azure, dépôt GitHub public, serveur SYNC01/VM
  Windows) et l'acceptation des risques/mutations.
- Les décisions de validation finales, le contenu du cahier des charges et la demande de dépôt
  des preuves.
- Les opérations interactives dans VMware/Windows et les navigateurs nécessitant une
  authentification.
