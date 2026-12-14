# WinSentinel — Windows Host-Based Intrusion Detection System (HIDS)

A lightweight Windows security agent built with C++17 and native WinAPI, featuring process monitoring, SHA-256 hashing, Authenticode verification, persistence detection, alert correlation, a graphical dashboard, and dual logging through JSON Lines and Windows Event Log.

Agent Windows en C++17, projet 1 du module CyberOps (TEK-UP). Il inventorie les processus, identifie leurs fichiers (SHA-256, signature Authenticode), surveille les clés Run, applique trois règles de détection et journalise ses alertes en JSON et dans le journal des événements Windows. Il est en **lecture seule** pour tout ce qu’il observe.

**Réalisé par** HNICH Khalil et BEN KHAMMOU Houssem (ING-5 SSIR-B, TEK-UP, 2026-2027). **Encadrant académique** : M. Oussema Bakali.

| Document | Contenu |
|---|---|
| `report/WinSentinel-rapport.pdf` | Rapport final (PDF) |
| `docs/rapport.md` | Rapport d’analyse : scénario, règles, chronologie, preuves, limites, recette |
| `docs/procedure-soc.md` | Procédure de réponse pour l’analyste |
| `docs/demo-soutenance.md` | Déroulé de la démonstration |
| `docs/moteur-detection.md` | Règles R1, R2, R3 : conditions exactes, choix, limites |
| `docs/journalisation.md` | Journal JSON, journal Windows, export, pannes de sortie |
| `docs/surveillance-run.md`, `docs/verification-signature.md` | Clés Run ; empreinte et signature |
| `docs/interface-graphique.md` | Interface graphique `WinSentinelGui.exe` : onglets, architecture, différences avec la console |
| `TESTS/RECETTE.md` | Tableau de recette, anomalies et observations |

## Compilation (hôte)

Prérequis : Visual Studio 2019 Build Tools 16.11 (MSVC v142), SDK Windows 10.0.19041 (`mc.exe` et `rc.exe` compris). Options : `/std:c++17 /W4 /permissive- /sdl /utf-8`, CRT statique, x64.

```powershell
$msbuild = "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
& $msbuild WinSentinel\WinSentinel.vcxproj             -p:Configuration=Release -p:Platform=x64 -m:1
& $msbuild WinSentinel.Tests\WinSentinel.Tests.vcxproj -p:Configuration=Release -p:Platform=x64 -m:1
& $msbuild WinSentinel.Gui\WinSentinel.Gui.vcxproj     -p:Configuration=Release -p:Platform=x64 -m:1
.\bin\x64\Release\WinSentinel.Tests.exe               # 1 175 vérifications, 0 échec attendu
```

- Compiler ces deux projets plutôt que la solution : recompiler `WinSentinel.Demo` change l’empreinte de la démo, citée dans les procédures.
- Analyse statique : ajouter `-p:RunCodeAnalysis=true` (et non `EnablePREfast`), puis vérifier que `/analyze` figure sur les lignes de commande du compilateur.
- En `Debug`, une erreur passagère C1090 (PDB) peut survenir : relancer, au besoin avec `-t:Build` au lieu de `-t:Rebuild`.

Résultat : `bin\x64\Release\WinSentinel.exe`, sans dépendance hors Windows (`KERNEL32`, `ADVAPI32`, `bcrypt`, `WINTRUST`). Les textes du journal Windows sont compilés dans l’exécutable (`WinSentinel/Messages.mc`).

| Projet | Rôle |
|---|---|
| `WinSentinel.Core` | Logique sans WinAPI : règles, comparaison des clés Run, chemins, rejeu, enregistrements JSON et événements |
| `WinSentinel` | Agent : collecteurs WinAPI, console, sorties |
| `WinSentinel.Gui` | Interface graphique Win32 (`WinSentinelGui.exe`) : mêmes collecteurs, règles et journaux que l’agent |
| `WinSentinel.Tests` | Tests de l’hôte (l’agent n’y est pas exécuté) |
| `WinSentinel.Demo` | Programme bénin non signé, pour les essais |
| `third_party/nlohmann` | nlohmann/json 3.11.3, licence MIT |

## Lancement (VM de test uniquement)

Transférer `WinSentinel.exe`, `WinSentinelDemo.exe` et `TESTS\DATA\` dans la VM, puis fermer le partage de transfert. Lancer l’agent sans élévation.

```text
WinSentinel.exe --inventory [--modules] [--pid <PID>]
WinSentinel.exe --file <chemin>
WinSentinel.exe --run-keys [--key <clé>]
WinSentinel.exe --services | --tasks
WinSentinel.exe --monitor [--interval <s>] [--duration <s>] [--window <s>] [--key <clé>] [--json <journal.jsonl>] [--eventlog]
WinSentinel.exe --replay <fichier.jsonl> [--window <s>] [--json <journal.jsonl>] [--eventlog]
WinSentinel.exe --export <journal.jsonl> --output <tableau.json>
WinSentinel.exe --help | --version
```

Exemples :

```powershell
.\WinSentinel.exe --inventory --pid 5904                                   # un processus, avec SHA-256 et signature
.\WinSentinel.exe --replay DATA\det-01-scenario.jsonl --json alertes.jsonl --eventlog   # scénario R1, R2, R3 rejoué
.\WinSentinel.exe --monitor --duration 60 --json alertes.jsonl --eventlog  # surveillance réelle d'une minute
.\WinSentinel.exe --export alertes.jsonl --output alertes.json             # tableau JSON pour le rendu
```

**Interface graphique** : `WinSentinelGui.exe`, à placer à côté de `WinSentinel.exe` et du dossier `DATA\`, lancé lui aussi sans élévation. Onglets Processus, Fichier, Clés Run, Services, Tâches planifiées, Surveillance, Rejeu et Journal ; mêmes lectures, mêmes règles et mêmes journaux que les commandes ci-dessus. Options : `[--page <onglet>] [--file <chemin>] [--replay <scénario.jsonl>] [--journal <journal.jsonl>]`. Détail : `docs/interface-graphique.md`.

```powershell
.\WinSentinelGui.exe                                          # onglet Processus, inventaire lancé à l'ouverture
.\WinSentinelGui.exe --replay DATA\det-01-scenario.jsonl      # scénario R1, R2, R3 rejoué dans l'interface
.\WinSentinelGui.exe --journal alertes.jsonl                  # journal relu strictement, recherche d'une alerte
```

**Journal Windows** : inscrire la source une fois, en PowerShell élevé, avec le chemin réel de l’exécutable :

```powershell
New-EventLog -LogName Application -Source WinSentinel -MessageResourceFile "C:\Users\user\Desktop\WinSentinel\WinSentinel.exe"
```

Sans inscription, les événements sont quand même enregistrés, mais l’Observateur n’affiche pas leur texte. Recherche d’une alerte par son identifiant : `docs/journalisation.md` § 4.

| Code de sortie | Signification |
|---|---|
| 0 | Succès |
| 1 | Fichier de rejeu refusé, fichier ou journal illisible |
| 2 | Ligne de commande invalide |
| 3 | Journal demandé impossible à ouvrir, ou fichier d’export existant |
| 4 | Enregistrement perdu par un journal pendant la session |

## Règles de détection

| Règle | Condition | Sévérité |
|---|---|---|
| R1 | Processus dont le fichier est explicitement non signé, sous `%TEMP%` ou `%APPDATA%` | Moyenne |
| R2 | Valeur Run ou RunOnce ajoutée ou modifiée depuis le dernier état valide | Moyenne |
| R3 | R1 et R2 désignent le même exécutable à 120 s au plus (`--window`) | Haute |

Une signature indéterminée ou invalide sous ces dossiers donne une **note**, sans alerte. Détail : `docs/moteur-detection.md`.

## Données et exemples

- `TESTS/DATA/run-*.jsonl`, `det-*.jsonl` : scénarios synthétiques (clés Run, processus). Aucun essai n’écrit dans une vraie clé Run.
- `TESTS/DATA/attendu/` : sortie console exacte de chaque rejeu ; `TESTS/DATA/attendu-json/` : journal JSON de chaque rejeu. Exemple de journal : `TESTS/DATA/attendu-json/det-01-scenario.jsonl` (début de session, R1, R2, R3, fin de session).

## État (03/12/2026)

Interface graphique `WinSentinelGui.exe` ajoutée (étape 9) et **validée dans la VM le 03/12/2026**, essais E9-0 à E9-11 (`TESTS/RECETTE.md`) :
- les onglets donnent les mêmes résultats que l’agent 0.7.0 et que PowerShell ;
- surveillance réelle R1, R2, R3 sur la clé d’essai ;
- journaux conformes, et export identique à celui de l’agent ;
- arrêt et fermeture pendant une surveillance.

Côté hôte : compilée sans avertissement ni remarque de l’analyse statique, 1 175 vérifications. `WinSentinel.exe` v0.7.0 est inchangé (`58D6D022…F059`).

v0.7.0 : clés `RunOnce`, services et tâches planifiées (étape 7, validée dans la VM). Étapes 0 à 6 validées dans la VM (v0.5.0 : journaux JSON et Windows, export, pannes au démarrage ; T1 à T7 dans `TESTS/RECETTE.md`). Rapport final : `report/WinSentinel-rapport.pdf`.
