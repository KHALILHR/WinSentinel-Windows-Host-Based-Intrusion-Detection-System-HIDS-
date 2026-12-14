# Procédure SOC — alertes WinSentinel

Procédure de l’analyste pour traiter une alerte ou une note de WinSentinel, selon les phases de NIST SP 800-61 : détection et analyse ; confinement, éradication et récupération ; post-incident. Elle vaut pour le laboratoire du projet (VM Windows 10, programme de démonstration bénin), mais est écrite comme pour un poste réel. Heures en UTC.

## 1. Déclencheurs et priorité

| Constat | Sens | Priorité | Délai de prise en charge (labo) |
|---|---|---|---|
| **R3** (haute, événement 103) | Le programme exécuté depuis un dossier temporaire est celui qui vient de s’inscrire au démarrage | P1 | Immédiat |
| **R1** (moyenne, 101) | Exécutable non signé lancé depuis `%TEMP%` ou `%APPDATA%` | P2 | Dans l’heure |
| **R2** (moyenne, 102) | Valeur Run ajoutée ou modifiée | P2 | Dans l’heure |
| **Note** (Information, 110 ou 111) | Signature indéterminée ou invalide dans un dossier surveillé : R1 ne conclut pas | P3, P2 si le fichier reste illisible | Dans la journée |
| Panne d’une sortie (120, `output_error`) ou code de sortie 4 | Des enregistrements manquent dans un journal | P2 : la chaîne de preuve est incomplète | Dans l’heure |

Avant tout : vérifier `source`. Un enregistrement `"source": "replay"`, ou `[rejeu]` à la console, vient d’un scénario synthétique. Ce n’est pas un incident.

## 2. Préserver les preuves (avant toute action sur le poste)

Dans cet ordre, sans rien supprimer ni arrêter :

1. **Journaux de l’agent** :
   - copier le fichier `.jsonl` et calculer son empreinte (`Get-FileHash`) ;
   - exporter les événements WinSentinel : `wevtutil epl Application <fichier>.evtx "/q:*[System[Provider[@Name='WinSentinel']]]"` ;
   - noter l’identifiant de session et les identifiants d’alerte.
2. **Processus** (R1, R3) :
   - noter le PID, le parent, l’heure de création et la ligne de commande (`Get-CimInstance Win32_Process -Filter "ProcessId=<PID>"`) ;
   - relever la liste des processus (`WinSentinel.exe --inventory --modules`) et, si l’outillage le permet, une image mémoire du processus.
3. **Fichier** :
   - SHA-256 (`WinSentinel.exe --file <chemin>`, et `Get-FileHash`) et signature (`Get-AuthenticodeSignature`) ;
   - copie dans un dossier de preuve en lecture seule, sans l’exécuter.
4. **Persistance** (R2, R3) :
   - `reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" run-hkcu.reg` (et HKLM, vue 32 bits) ;
   - relever `WinSentinel.exe --run-keys`.
5. **Traçabilité** :
   - tenir un manifeste SHA-256 de toutes les preuves ;
   - consigner l’heure UTC, l’auteur et la commande de chaque prélèvement.

## 3. Vérifications avant de conclure

| Question | Comment | Si oui |
|---|---|---|
| Le fichier est-il en réalité signé (catalogue de paquet MSIX, signature non vérifiable hors ligne) ? | `Get-AuthenticodeSignature`, `signtool verify /pa /v` si disponible ; observation O1 de la recette | Faux positif probable ; documenter |
| L’empreinte est-elle connue ? | Comparer à la liste interne (logiciels déployés). Rechercher l’**empreinte** dans un service de réputation depuis le poste d’analyse, sans jamais y envoyer le fichier | Malveillant connu : passer au confinement. Légitime connu : classer |
| Le parent et la ligne de commande sont-ils attendus (installeur, mise à jour, navigateur) ? | Preuve R1 (`ppid`), `Win32_Process` | Installation légitime probable ; vérifier l’éditeur |
| La valeur Run désigne-t-elle un programme signé hors des dossiers temporaires ? | Champ `target` de la R2, signature de la cible | Probable logiciel légitime (exemple : `MicrosoftEdgeAutoLaunch_…`, anomalie A5) ; confirmer avec l’utilisateur ou l’inventaire logiciel |
| La cible est-elle ambiguë (`cmd /c`, `rundll32`, variable) ? | `target.status` = `ambiguous`, `reason` | Analyser la commande à la main : R3 ne peut pas l’avoir rapprochée |
| La note vient-elle d’un fichier verrouillé ? | `signature.call` = `CreateFileW`, code 32 | Retenter la vérification plus tard ; un programme qui verrouille son propre fichier est suspect |
| D’autres persistances existent-elles ? | `RunOnce`, services, tâches planifiées (non couverts par WinSentinel) : `Get-ScheduledTask`, `Get-CimInstance Win32_Service`, Autoruns | Élargir l’analyse |

Conclusion attendue, consignée avec les identifiants d’alerte : **vrai positif**, **faux positif** (avec la raison) ou **indéterminé** (avec ce qui manque).

## 4. Confinement

Confiner si l’une de ces conditions est remplie :
- **R3 réelle** (`source` = `live`), sauf si les vérifications du § 3 établissent un logiciel légitime ;
- **R1** dont l’empreinte est inconnue ou malveillante, avec une activité réseau, une élévation ou d’autres fichiers déposés ;
- **R2** dont la cible est dans un dossier temporaire ou utilisateur, non signée ;
- **note** pour un fichier qui reste illisible et dont le processus est inconnu.

Actions, une fois les preuves du § 2 prises :
1. Isoler le poste du réseau. Dans la VM : déconnecter la carte réseau dans VMware ; sur un poste réel : isolement par l’EDR ou le commutateur.
2. Suspendre ou arrêter le processus (`Stop-Process -Id <PID>`) après l’image mémoire.
3. Empêcher la relance : désactiver la persistance après son export (`reg export` déjà fait), bloquer l’empreinte (AppLocker ou WDAC) si l’outillage le permet.
4. Prévenir le responsable et l’utilisateur ; consigner l’heure de chaque action.

## 5. Éradication

1. Supprimer la valeur Run malveillante (`Remove-ItemProperty`), seulement après l’export.
2. Mettre le fichier en quarantaine : déplacement vers un dossier de preuve protégé, après hachage. Ne pas le supprimer avant la fin de l’analyse.
3. Rechercher les autres traces : mêmes empreintes ailleurs (`Get-ChildItem -Recurse | Get-FileHash`), autres persistances (§ 3), comptes créés, tâches planifiées.
4. Analyser l’échantillon dans un environnement isolé si nécessaire.

## 6. Vérifications après éradication et remise en service

1. `WinSentinel.exe --run-keys` : état identique à la référence connue, sans la valeur supprimée. Une différence inexpliquée bloque la remise en service.
2. Surveillance de contrôle d’au moins 30 minutes (une journée sur un poste réel) :
   `WinSentinel.exe --monitor --json controle.jsonl --eventlog`
   - aucune nouvelle R1, R2 ni R3 liée à l’incident ;
   - aucune ligne `SORTIE EN ERREUR`, code de sortie 0.
3. Le fichier en quarantaine n’est plus présent dans les dossiers surveillés ; aucun processus ne porte son empreinte (`--inventory`).
4. Réseau rétabli seulement après ces contrôles, avec l’accord du responsable.
5. Retour à la normale consigné : heure, contrôles faits, identifiants des sessions de contrôle.

## 7. Post-incident

- Rapport : chronologie (identifiants et heures des alertes), preuves avec leur manifeste, conclusion, actions et durées.
- Leçons :
  - ajuster la fenêtre de R3 ou les dossiers surveillés ;
  - ajouter une liste d’exceptions pour les logiciels légitimes qui s’inscrivent au démarrage (cas A5) ;
  - couvrir `RunOnce`, les services et les tâches planifiées (étape 7).
- Conserver les preuves selon la politique en vigueur.

## 8. Aide-mémoire des commandes

```powershell
# Retrouver une alerte par son identifiant dans le journal Windows et dans le JSON
Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='WinSentinel']] and EventData[Data='WS-…-0003']]" | Format-List TimeCreated, Id, LevelDisplayName, Message
Get-Content .\alertes.jsonl -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.alert_id -eq 'WS-…-0003' }
# Alertes liées d'une R3
(Get-Content .\alertes.jsonl -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.rule_id -eq 'R3' }).related_alerts
# Export des preuves
wevtutil epl Application winsentinel.evtx "/q:*[System[Provider[@Name='WinSentinel']]]"
.\WinSentinel.exe --export alertes.jsonl --output alertes.json
Get-FileHash .\* | Format-Table Hash, Path -AutoSize
```
