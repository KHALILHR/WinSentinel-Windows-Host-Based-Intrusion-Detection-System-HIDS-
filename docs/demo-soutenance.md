# Démonstration de soutenance — WinSentinel

Déroulé d’environ 10 minutes, dans la VM, en PowerShell **non élevé**, depuis `C:\Users\user\Desktop\WinSentinel`. Il suit le plan (étape 8) : un processus dans l’inventaire, les deux observations du scénario rejoué, la corrélation R3, puis la même alerte dans les deux journaux.

> Chaque commande ci-dessous a été exécutée dans la VM lors de la recette de v0.5.0 (E5-5, E5-7, E5-9, 29/11/2026). Les sorties attendues sont celles de `TESTS/EVIDENCE/ETAPE 5/PREVU/`.

## 0. Préparation (avant la séance)

1. Fermer toute fenêtre `WinSentinelDemo.exe` encore ouverte et toute console qui garderait la démo ouverte en lecture : un verrou transforme la R1 en note (E5-8).
2. Vérifier le binaire et la source du journal Windows :
   ```powershell
   cd "$env:USERPROFILE\Desktop\WinSentinel"
   (Get-FileHash .\WinSentinel.exe).Hash        # 4FB51A87FE5AEEE652303C3DC760E017C226A83F4DBD0F552C0FB664E88470BC
   .\WinSentinel.exe --version                   # WinSentinel 0.5.0 (Release, x64, compilé le Nov 29 2026 à 20:50:12)
   Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\WinSentinel' -ErrorAction SilentlyContinue | Select-Object EventMessageFile
   ```
   Si la source n’est pas inscrite : dans un PowerShell élevé, `New-EventLog -LogName Application -Source WinSentinel -MessageResourceFile "$env:USERPROFILE\Desktop\WinSentinel\WinSentinel.exe"`.
3. Supprimer le journal de démonstration d’une répétition précédente, pour partir d’un fichier vide : `Remove-Item .\demo.jsonl -ErrorAction SilentlyContinue`.
4. Agrandir la police de la console ; ouvrir l’Observateur d’événements sur *Journaux Windows › Application*.

## 1. Inventaire : un processus familier (1 min 30)

```powershell
Start-Process notepad; Start-Sleep 1
$p = Get-Process notepad | Select-Object -First 1
.\WinSentinel.exe --inventory --pid $p.Id
$p | Select-Object Id, Path, StartTime
```

À montrer : même PID et même chemin que PowerShell, heure de création, SHA-256, `Signature : VALIDE (catalogue)`. Message à faire passer : l’empreinte et la signature ont chacune leur statut, et une erreur est affichée avec la fonction Windows et son code, jamais masquée.

## 2. Scénario rejoué : deux observations, puis la corrélation (3 min)

```powershell
.\WinSentinel.exe --replay DATA\det-01-scenario.jsonl --json demo.jsonl --eventlog
```

À montrer, dans l’ordre de la sortie :
1. En-tête : provenance « rejeu de données synthétiques » ; dossiers surveillés ; fenêtre de 120 s ; journaux actifs.
2. **Observation 1, R1** (09:00:10) : la démo, non signée (`ABSENTE [WinVerifyTrust, code 0x800B0100]`), lancée depuis `%TEMP%`, avec PID, parent, heure de création et SHA-256.
3. **Observation 2, R2** (09:00:15) : valeur Run `WinSentinelDemo` ajoutée ; cible déterminée = le même exécutable ; dernier état valide.
4. **R3 haute** : même chemin normalisé, écart de 5 s, renvoi aux identifiants de la R1 et de la R2.
5. Bilan : `Alertes : R1 1, R2 1, R3 1` et `Journaux : JSON 5 enregistrements écrits, 0 perdu ; journal Windows 5 événements publiés, 0 perdu.`

Pourquoi R3 est haute : chaque observation seule a une explication bénigne possible (programme portable, logiciel qui s’inscrit au démarrage). Ensemble, elles décrivent un programme non signé qui s’installe pour survivre au redémarrage (Kill Chain : exécution puis installation ; ATT&CK T1204.002 et T1547.001).

Variante, si une question porte sur la fenêtre : `--window 4` supprime la R3, l’écart étant de 5 s.

## 3. La même alerte dans les deux journaux (3 min)

```powershell
$r3 = Get-Content .\demo.jsonl -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.rule_id -eq 'R3' } | Select-Object -Last 1
$r3 | Select-Object alert_id, timestamp_utc, severity, related_alerts
"<QueryList><Query Id=`"0`" Path=`"Application`"><Select Path=`"Application`">*[System[Provider[@Name='WinSentinel']] and EventData[Data='$($r3.alert_id)']]</Select></Query></QueryList>" | Set-Clipboard
```

Dans l’Observateur : *Filtrer le journal actuel…* › onglet **XML** › *Modifier la requête manuellement* › coller › OK.

À montrer :
- un seul événement : source `WinSentinel`, ID 103, niveau *Erreur* ;
- texte `Alerte WS-…-0003 : R3, sévérité haute (rejeu)` ;
- en bas, l’enregistrement JSON complet, identique à la ligne du fichier.

Correspondance des niveaux : moyenne → Avertissement, haute → Erreur, note → Information.

## 4. Option : la même corrélation en réel (2 min)

Clé d’essai sans effet au démarrage ; aucune vraie clé Run n’est modifiée.

```powershell
$k = 'HKCU:\Software\WinSentinel.Essai'
$m = Start-Process .\WinSentinel.exe -ArgumentList '--monitor --key HKCU\Software\WinSentinel.Essai --interval 2 --duration 30 --json demo.jsonl --eventlog' -PassThru
Start-Sleep 4
$demo = Start-Process "$env:TEMP\WinSentinelDemo\WinSentinelDemo.exe" -PassThru
Start-Sleep 6
New-Item $k | Out-Null
New-ItemProperty $k -Name WinSentinelDemo -PropertyType String -Value "`"$env:TEMP\WinSentinelDemo\WinSentinelDemo.exe`"" | Out-Null
Start-Sleep 6
Remove-Item $k -Recurse
$m.WaitForExit(); Stop-Process -Id $demo.Id
```

À montrer, dans la fenêtre de l’agent : `[réel]` R1, R2 sur la clé d’essai, puis R3 à environ 6 s d’écart. C’est la même logique qu’en rejeu, sur des observations réelles (essai E4-7 de la recette).

## 5. Export et clôture (30 s)

```powershell
.\WinSentinel.exe --export demo.jsonl --output demo.json
```

Le tableau JSON est relu strictement ; un second export vers le même fichier est refusé (code 3), pour ne jamais écraser une preuve.

## 6. Questions probables

| Question | Réponse courte | Référence |
|---|---|---|
| L’agent peut-il modifier le système ? | Non : quatre fonctions du registre importées, toutes de lecture, clés ouvertes avec `KEY_QUERY_VALUE` ; il écrit seulement ses propres journaux | `docs/journalisation.md` § 8 |
| Et un malveillant qui verrouille son fichier ? | Signature indéterminée : note, pas de R1, limite assumée et journalisée | `docs/moteur-detection.md` § 7 |
| Un processus très bref ? | Sondage toutes les 5 s : il peut échapper à R1 ; ETW exigerait l’élévation | `docs/rapport.md` § 8 |
| Un logiciel légitime qui s’inscrit au démarrage ? | R2 moyenne, triée par l’analyste (exemple d’Edge, A5) ; pas de liste d’exceptions | `docs/procedure-soc.md` § 3 |
| Que faire d’une R3 réelle ? | Préserver les preuves, vérifier, confiner, éradiquer, contrôler | `docs/procedure-soc.md` |
