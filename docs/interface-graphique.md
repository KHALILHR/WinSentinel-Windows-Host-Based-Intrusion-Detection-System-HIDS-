# Interface graphique — WinSentinelGui.exe

L’interface graphique donne accès, dans une seule fenêtre, à toutes les fonctions de l’agent : inventaire des processus, analyse d’un fichier, clés Run et RunOnce, services, tâches planifiées, surveillance avec les règles R1, R2 et R3, rejeu de scénarios synthétiques, lecture et export des journaux. Elle s’adresse à l’analyste et sert à la démonstration ; l’agent en console (`WinSentinel.exe`) reste l’outil de référence de la recette.

## 1. Architecture

```mermaid
flowchart LR
    subgraph Gui[WinSentinelGui.exe]
        P[Pages et tableaux<br/>WinSentinel.Gui] --> S[Session.cpp<br/>surveillance et rejeu]
        P --> V[ViewModel.cpp<br/>lignes, teintes, détails]
    end
    S --> C[Collecteurs de l'agent<br/>WinSentinel/*.cpp]
    S --> K[WinSentinel.Core<br/>règles, suivi, journaux]
    P --> C
    V --> K
    K --> J[Journal JSON]
    K --> E[Journal Windows]
```

- **Même code que l’agent.** Le projet `WinSentinel.Gui` compile les collecteurs de `WinSentinel/` (processus, fichiers, registre, services et tâches, journaux, textes de la console) à partir des mêmes sources, comme `WinSentinel.Tests`, et se lie à `WinSentinel.Core` (règles, suivi des clés, journal, export). Il n’y a ni copie ni variante des règles.
- **Agent inchangé.** Aucun fichier du projet `WinSentinel` n’a été modifié : `WinSentinel.exe` v0.7.0 garde son empreinte `58D6D022…F059`, celle testée dans la VM.
- **Surveillance et rejeu** (`WinSentinel.Gui/Session.cpp`). Le déroulement de `--monitor` et `--replay` (`WinSentinel/MonitorCommands.cpp`) est repris pas à pas : contexte de détection, ouverture des journaux (refus de démarrer si un journal demandé ne s’ouvre pas), début de session, cycle « processus puis clés puis services et tâches », échéances calculées depuis le départ, bilan et fin de session. Le texte de la console de l’agent est produit par les mêmes fonctions (`Report.cpp`) et affiché dans la zone du bas. Ces fonctions de l’agent étant internes à `MonitorCommands.cpp`, toute évolution de la surveillance doit être reportée dans `Session.cpp` (commentaire en tête du fichier).
- **Fils d’exécution.** Les lectures longues (inventaire, analyse, services, tâches, journal) et les sessions tournent sur un autre fil ; le résultat revient à la fenêtre par message. L’interface reste utilisable pendant une surveillance.
- **Affichage sans WinAPI** (`WinSentinel.Gui/ViewModel.cpp`). Les lignes des tableaux, leurs couleurs et les panneaux de détail sont calculés par des fonctions pures, vérifiées sur l’hôte par `WinSentinel.Tests` (104 vérifications).

## 2. Onglets

| Onglet | Équivalent console | Contenu |
|---|---|---|
| Processus | `--inventory [--modules]` | PID, PPID, nom, statut de lecture, signature, création (UTC), SHA-256, chemin ; détail avec les codes d’erreur et les modules (case « Modules chargés »). Bilan dans la barre d’état. L’inventaire est lancé au premier affichage de l’onglet. |
| Fichier | `--file <chemin>` | Analyse sans exécution (saisie, « Parcourir… » ou fichier déposé sur la fenêtre) ; historique des analyses ; le détail donne les commandes `Get-FileHash` et `Get-AuthenticodeSignature` de vérification. |
| Clés Run | `--run-keys` | Six clés (Run et RunOnce ; HKCU, HKLM 64 et 32 bits), une ligne par valeur, données brutes ; colonne « Cible » : programme déduit de la donnée, celui que R3 rapproche (`RunTarget.h`). |
| Services | `--services` | Nom, nom affiché, état, démarrage et compte, binaire. |
| Tâches planifiées | `--tasks` | Chemin de la tâche, état, activation, actions. |
| Surveillance | `--monitor` | Intervalle, durée (vide : jusqu’à l’arrêt), fenêtre R3, clé d’essai facultative, journal JSON et journal Windows ; alertes en direct, preuves de l’alerte choisie, texte de la console, compteurs. |
| Rejeu | `--replay <fichier>` | Même présentation, pour un scénario synthétique (`DATA\det-01-scenario.jsonl` proposé s’il est à côté de l’exécutable). |
| Journal | `--export` | Lecture d’un journal JSON Lines, verdict de la relecture stricte, recherche par identifiant (filtre), enregistrement complet de la ligne choisie, export en tableau JSON. |

**Couleurs.** Rouge foncé et gras : alerte haute (R3). Orange : alerte moyenne (R1, R2) ou signature absente. Rouge clair : signature invalide, lecture en erreur, ligne de journal illisible. Bleu : note, signature indéterminée, cible Run ambiguë. Gris : rien à juger (accès refusé, clé absente, début et fin de session).

**Tableaux.** Clic sur un en-tête : tri (numérique pour PID et lignes) ; filtre : chaque mot doit figurer dans une cellule, sans tenir compte de la casse (« É » et « é » sont confondus, « e » et « é » ne le sont pas) ; Ctrl+C ou clic droit : copie des lignes sélectionnées en texte séparé par des tabulations ; le détail de la ligne se copie par le menu du clic droit.

**Raccourcis.** F5 : actualiser l’onglet ; Ctrl+Tab et Ctrl+Maj+Tab : onglet suivant ou précédent ; Ctrl+1 à Ctrl+8 : onglet ; Entrée dans une zone de saisie : action principale (Analyser, Démarrer, Rejouer, charger le journal). « À propos de WinSentinel… » est dans le menu système de la fenêtre.

## 3. Lecture seule et écritures

L’interface hérite des garanties de l’agent : mêmes droits de lecture (`KEY_QUERY_VALUE`, `SC_MANAGER_ENUMERATE_SERVICE`, `SERVICE_QUERY_CONFIG`, lectures COM du Planificateur), aucun privilège activé, manifeste `asInvoker`. Ses seules écritures sont celles que l’analyste demande :

- le journal JSON coché, ouvert en **ajout seul** (`FILE_APPEND_DATA`), refusé s’il n’est pas un journal WinSentinel ou s’il est déjà ouvert par une autre instance ;
- le journal Windows coché (source `WinSentinel` du journal Application) ;
- l’export, créé avec `CREATE_NEW` : un fichier existant n’est jamais écrasé.

Le choix d’un journal par « Parcourir… » ne demande pas de confirmation si le fichier existe : les enregistrements s’ajoutent à la fin. Dans les journaux, le champ `agent.build` d’un début de session lancé par l’interface se termine par `, interface graphique` ; `agent.version` est celle des sources de l’agent (0.7.0). Le texte des événements Windows vient du fichier de messages inscrit : l’interface contient la même table de messages que l’agent, et une source inscrite avec `WinSentinel.exe` n’est pas signalée comme une anomalie.

## 4. Différences avec la console

| Point | Console | Interface |
|---|---|---|
| Arrêt de la surveillance | Ctrl+C | Bouton « Arrêter », ou fermeture de la fenêtre après confirmation. Dans les deux cas : fin du cycle en cours, bilan, fin de session. Le journal note `"ending": "ctrl_c"` (arrêt demandé par l’analyste), seule valeur admise par la relecture stricte pour ce cas ; la console de l’interface affiche « Arrêt demandé (bouton Arrêter). ». |
| Codes de sortie | Code du processus (0, 1, 3, 4) | Compteurs en rouge et message : « journal demandé impossible à ouvrir » (3), « au moins un enregistrement perdu » (4), « fichier refusé ou illisible » (1). |
| Clé d’essai | `--key` | Champ « Clé d’essai » de l’onglet Surveillance (mêmes règles : R2 porte sur cette clé, services et tâches ne sont pas relus). |
| Inventaire ciblé | `--pid <PID>` | Filtre du tableau (le cliché reste complet). |
| Détail d’une alerte | Bloc de texte | Même bloc, suivi de l’enregistrement JSON produit par la même sérialisation (`AlertRecord`, `NoteRecord`). C’est un aperçu : l’heure `recorded_utc` du journal peut différer d’une milliseconde ; le fichier reste la référence. |
| Texte affiché | Sortie complète | Zone de texte limitée à environ un million de caractères ; au-delà, le début est retiré de l’affichage, jamais des journaux. |
| Cellules | — | Une cellule de plus de 259 caractères est tronquée (« … ») dans le tableau seulement ; le détail garde le texte entier. |

## 5. Ligne de commande

```text
WinSentinelGui.exe [--page <onglet>] [--file <chemin>] [--replay <scénario.jsonl>] [--journal <journal.jsonl>]
```

Onglets : `processus`, `fichier`, `run`, `services`, `taches`, `surveillance`, `rejeu`, `journal`. `--replay` lance le rejeu sans journal ; `--journal` charge le journal. Seul l’onglet Processus lit la machine dès son affichage : `--page journal` ou `--replay` ne déclenchent aucune collecte, ce qui a permis de vérifier l’affichage sur l’hôte sans y exécuter de collecte live (consigne 4 de `plan.md`).

## 6. Compilation et vérifications sur l’hôte

```powershell
& $msbuild WinSentinel.Gui\WinSentinel.Gui.vcxproj -p:Configuration=Release -p:Platform=x64 -m:1
```

Résultat : `bin\x64\Release\WinSentinelGui.exe`, CRT statique, dépendances fournies par Windows : `KERNEL32`, `USER32`, `GDI32`, `COMDLG32`, `ADVAPI32`, `SHELL32`, `ole32`, `OLEAUT32`, `COMCTL32` (version 6, par le manifeste), `UxTheme`, `bcrypt`, `WINTRUST`. Mise à l’échelle par écran (PerMonitorV2).

Vérifié le 03/12/2026 : compilation `Release|x64` sans avertissement ; analyse statique (`-p:RunCodeAnalysis=true`, `/analyze` présent sur les lignes du compilateur) sans remarque après correction de deux avertissements (dépassement arithmétique dans un raccourci clavier ; faux positif C26454 de la macro `TCN_SELCHANGE`, neutralisé sur sa ligne) ; `WinSentinel.Tests.exe` : 1 175 vérifications, 0 échec ; affichage contrôlé sur l’hôte par capture d’écran, en rejeu de `det-01` (R1, R2, R3 dans cet ordre, rouge pour R3) et en lecture du journal de référence `attendu-json/det-01-scenario.jsonl` (verdict « conforme », 5 enregistrements). Les 14 scénarios de `TESTS/DATA` ont été rejoués dans l’interface : le texte de sa zone console, lu par `WM_GETTEXT`, est identique caractère pour caractère aux sorties de référence `TESTS/DATA/attendu/*.txt`, après les deux lignes d’en-tête et une fois le préfixe aléatoire des identifiants ramené à `WS-TEST`.

Validé dans la VM le 03/12/2026 (`TESTS/PROCEDURE-ETAPE9.md`, résultats dans `TESTS/RECETTE.md`, E9-0 à E9-11), en session non élevée :
- **Onglets qui lisent la machine** : mêmes valeurs que l’agent 0.7.0 et que PowerShell (Bloc-notes et ses modules, clés Run, services, tâches).
- **Rejeu avec les deux journaux** : sortie identique à celle de l’agent, hors en-tête.
- **Export** : identique octet pour octet à celui de l’agent.
- **Surveillance réelle** avec la clé d’essai : R1, puis R2 et R3 à 6 s d’écart ; les trois alertes se retrouvent dans les deux journaux.
- **Arrêt par le bouton et fermeture pendant une surveillance** : deux sessions closes par `ctrl_c`, journal conforme.

Une partie des essais a été pilotée par vmrun : l’interface y est commandée par messages Windows (`TESTS/VM/Etape9-Gui.ps1`).

## 7. Limites

- La surveillance de l’interface reprend le déroulement de l’agent sans partager son code d’orchestration : la recette de l’étape 9 compare les deux sur les mêmes essais.
- Une seule surveillance et un seul rejeu à la fois par fenêtre ; deux instances ne peuvent pas écrire dans le même journal JSON (verrou d’écriture de l’agent).
- La fermeture pendant une surveillance attend la fin du cycle en cours (quelques secondes au plus : relecture des services et des tâches).
- Les dialogues d’ouverture et d’enregistrement sont ceux de Windows : ils peuvent afficher des emplacements réseau ou OneDrive, que l’interface ne lit pas d’elle-même.
