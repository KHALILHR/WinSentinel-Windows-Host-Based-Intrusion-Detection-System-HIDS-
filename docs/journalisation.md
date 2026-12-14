# Journalisation : journal JSON et journal Windows

Étape 5 du plan, **implémentée en v0.5.0**, vérifiée sur l’hôte puis **validée dans la VM le 29/11/2026** (essais E5-0 à E5-12 de `TESTS/PROCEDURE-ETAPE5.md`, résultats dans `TESTS/RECETTE.md`). Ce document décrit l’architecture, le format JSON, la publication dans le journal Windows, le comportement en cas d’échec d’une sortie, l’export, la stratégie de test et les limites. Les choix C1 à C4 (§ 7) ont été validés le 29/11/2026, avant l’implémentation.

## 1. Exigences

| Source | Exigence |
|---|---|
| Fiche, p. 4 | Journalisation en JSON et dans le journal des événements Windows, avec sévérité |
| Fiche, p. 5 | Un journal JSON horodaté et des preuves consultables dans l’Observateur d’événements |
| Plan, étape 5 | Structure `Alert` (`alert_id`, `timestamp_utc`, `rule_id`, `severity`, `message`, `source`, `evidence`, alertes liées pour R3) ; sérialisation éprouvée qui préserve l’Unicode et échappe chemins et guillemets ; JSON Lines `.jsonl` et export `.json` en tableau ; même `alert_id` dans le journal Windows ; configuration du fournisseur, correspondance des niveaux, procédure de recherche ; test avec un parseur ; diagnostic clair quand une sortie échoue |
| Plan, validation | Retrouver la même alerte dans le JSON et dans l’Observateur d’événements en recherchant son identifiant |
| Plan, étape 8 | Montrer la R3 du scénario rejoué, puis la retrouver dans les deux journaux |
| Consignes | Lecture seule des sources observées ; agent exécuté dans la VM seulement ; mêmes règles et même format d’alerte en surveillance et en rejeu, avec la provenance |

## 2. Architecture

```mermaid
flowchart LR
    DE[DetectionEngine — étape 4] --> F[Constats : alertes et notes]
    F --> C[Console — Report.cpp]
    F --> J[Journal : répartition, pannes, comptes]
    J --> S1[JsonFileSink : fichier .jsonl]
    J --> S2[EventLogSink : journal Application]
    subgraph Core [WinSentinel.Core — sans WinAPI]
      AJ[AlertJson : constat → ligne JSON]
      ER[EventRecord : constat → identifiant, niveau, chaînes]
      J
      JF[JournalFile : relecture stricte, export]
    end
```

- **Cœur sans WinAPI** : les enregistrements JSON, les événements et la répartition entre sorties sont des fonctions pures, testées sur l’hôte avec des sorties simulées et des journaux de référence.
- **Sorties indépendantes** : la console, le fichier JSON et le journal Windows reçoivent chaque constat. L’échec d’une sortie n’interrompt ni la détection ni les autres sorties (§ 6).
- **Même chemin en surveillance et en rejeu** : `--replay` écrit les mêmes enregistrements, avec `"source": "replay"`, le fichier et la ligne de l’état rejoué.
- **Sans option de journal, l’affichage est celui de v0.4.0**, à une exception voulue : l’identifiant des notes (choix C3). Les sorties de référence `det-03` et `det-08` de `TESTS/DATA/attendu/` ont été régénérées pour cette seule ligne.

| Fichier | Rôle |
|---|---|
| `WinSentinel.Core/AlertJson.*` | Alertes, notes, début et fin de session, pannes de sortie → une ligne JSON (nlohmann/json 3.11.3, `ordered_json` : ordre des champs fixe) |
| `WinSentinel.Core/EventRecord.*` | Identifiant, niveau et chaînes d’insertion de chaque événement ; troncature ; analyse de l’inscription de la source |
| `WinSentinel.Core/Journal.*` | Répartition entre les sorties, pannes signalées une fois, rétablissements, rapports croisés, comptes, bilan |
| `WinSentinel.Core/JournalFile.*` | Relecture stricte d’un journal et tableau JSON de l’export |
| `WinSentinel.Core/Text.*` | `WideToUtf8` : conversion UTF-16 → UTF-8, demi-substitut remplacé et signalé |
| `WinSentinel/JournalOutputs.*` | `JsonFileSink` (`CreateFileW`, `WriteFile`), `EventLogSink` (`RegisterEventSourceW`, `ReportEventW`), lecture de l’inscription, lecture bornée et création sans écrasement de fichiers |
| `WinSentinel/Messages.mc` | Textes français des événements, compilés par `mc.exe -cp utf-8` (SDK 10.0.19041) en table de messages incluse dans `WinSentinel.exe` |
| `WinSentinel/MonitorCommands.*` | Ouverture des sorties, publication de chaque constat, `--export` |
| `WinSentinel/LiveContext.*` | Machine, compte et chemin de l’exécutable, cités au début de session |

## 3. Journal JSON

**Format** : JSON Lines. Un objet par ligne, UTF-8 sans BOM, fin de ligne `\n`. Chaque enregistrement est écrit par `WriteFile` dès qu’il est produit. Il est alors dans le cache de Windows : un arrêt de l’agent, même brutal, ne le perd pas. Seul un arrêt de la machine avant l’écriture sur disque peut le perdre ; le journal Windows le conserve aussi. Le fichier est ouvert avec `FILE_APPEND_DATA` sans `FILE_WRITE_DATA` : Windows écrit toujours à la fin, les lignes présentes ne peuvent être ni modifiées ni tronquées. Plusieurs sessions peuvent se suivre dans un même fichier, chacune avec son identifiant. Le fichier reste lisible pendant l’écriture, mais une deuxième instance de l’agent ne peut pas l’ouvrir en écriture.

**À l’ouverture** : un fichier non vide doit commencer par `{"type":"`, sinon l’agent refuse d’y ajouter quoi que ce soit, pour ne pas abîmer un fichier étranger désigné par erreur. Si sa dernière ligne est incomplète (écriture interrompue), l’enregistrement suivant commence par une fin de ligne : la ligne abîmée reste isolée, et l’export la signale.

**Types d’enregistrement** :

| `type` | Contenu | Champs propres |
|---|---|---|
| `session_start` | Début de session | `started_utc`, `source`, `agent` (`version`, `build`, `host`, `user`), `command` (`monitor`, `replay`), `interval_seconds` et `duration_seconds` (surveillance), `window_seconds`, `keys` et `test_key` (surveillance), `watched_folders`, `outputs` (`json`, `eventlog`), `replay.states` (rejeu) |
| `alert` | Alerte R1, R2 ou R3 | `alert_id`, `timestamp_utc`, `rule_id`, `severity`, `message`, `source`, `related_alerts`, `evidence` |
| `note` | Note sans alerte | `note_id`, `timestamp_utc`, `kind`, `severity` (`information`), `message`, `source`, `evidence.process` |
| `output_error` | Panne d’une sortie | `timestamp_utc`, `output` (`json`, `eventlog`), `error_code`, `failed_call` |
| `output_restored` | Rétablissement | `timestamp_utc`, `output`, `lost` (enregistrements perdus pendant la panne) |
| `session_end` | Fin et bilan | `ended_utc`, `ending` (`duration`, `ctrl_c`, `interrupted`, `complete`), `totals`, `outputs` (écrits et perdus, avant cet enregistrement) |

Tous portent ensuite `session` (préfixe des identifiants), `replay` en rejeu (`file`, et `line` pour un constat), `recorded_utc` (heure réelle d’écriture), et `text_replaced: true` si un demi-substitut a été remplacé.

Exemple : la R3 de `det-01` (`TESTS/DATA/attendu-json/det-01-scenario.jsonl`, préfixe `WS-TEST`), sur plusieurs lignes pour la lecture ; dans le fichier, elle tient sur une seule.

```json
{
  "type": "alert", "alert_id": "WS-TEST-0003", "timestamp_utc": "2026-11-30T09:00:15.000Z",
  "rule_id": "R3", "severity": "high", "message": "Même exécutable lancé depuis %TEMP% et inscrit au démarrage",
  "source": "replay", "related_alerts": ["WS-TEST-0001", "WS-TEST-0002"],
  "evidence": {
    "correlation": {
      "path": "C:\\Users\\user\\AppData\\Local\\Temp\\WinSentinelDemo\\WinSentinelDemo.exe",
      "gap_ms": 5000, "window_seconds": 120, "pid": 4242,
      "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "value_name": "WinSentinelDemo",
      "process_alert": {"alert_id": "WS-TEST-0001", "timestamp_utc": "2026-11-30T09:00:10.000Z"},
      "run_alert": {"alert_id": "WS-TEST-0002", "timestamp_utc": "2026-11-30T09:00:15.000Z"}
    }
  },
  "session": "WS-TEST", "replay": {"file": "det-01-scenario.jsonl", "line": 4},
  "recorded_utc": "2026-11-29T12:00:00.000Z"
}
```

| Champ | Contenu |
|---|---|
| `alert_id`, `note_id` | Identifiants de la console : `WS-AAAAMMJJTHHMMSSZ-XXXX-NNNN` pour les alertes (étape 4), `WS-AAAAMMJJTHHMMSSZ-XXXX-N0001` pour les notes, numérotées à part |
| `timestamp_utc` | Heure de l’observation qui remplit la condition, ISO 8601 en millisecondes. En rejeu, heure synthétique du scénario |
| `recorded_utc` | Heure réelle d’écriture. En rejeu, elle sépare la chronologie synthétique de celle de la démonstration |
| `rule_id`, `severity` | `R1`, `R2`, `R3` ; `medium`, `high` (`information` pour une note). Valeurs fixes, en anglais comme les noms de champs du plan ; le texte destiné à l’analyste (`message`) reste en français |
| `source` | `live` ou `replay` |
| `evidence.process` (R1, notes) | Mêmes noms que les fichiers de rejeu : `pid`, `ppid`, `name`, `created_at`, `image_path` (tel que lu), `normalized_path`, `folder` (`label`, `path`), `sha256` (ou `null`), `hash_read` (`status`, `error_code`, `failed_call`), `signature` (`status`, `source`, `code` en `0x…`, `call`) |
| `evidence.run_value` (R2) | `change` (`added`, `modified`), `key`, `value_name`, `before` (ou `null`) et `after` (`type`, `data`), `previous_valid_at`, `target` (`status` : `determined`, `ambiguous`, `none` ; `path` ou `reason`) |
| `evidence.correlation` (R3) | Chemin normalisé commun, écart `gap_ms` (millisecondes, entier), `window_seconds`, PID, clé et valeur, les deux alertes avec identifiant et heure ; `related_alerts` au premier niveau |

**Données du registre** : brutes, dans la représentation de l’étape 3 et des fichiers de rejeu : `REG_SZ` et `REG_EXPAND_SZ` en texte non développé, autres types en octets hexadécimaux. Un journal et un fichier de rejeu décrivent ainsi une valeur de la même façon.

**Texte** : les chaînes UTF-16 sont converties en UTF-8 sans perte (`WideToUtf8`). nlohmann/json échappe guillemets, barres obliques inverses et caractères de contrôle. Les caractères trompeurs (`U+202E`…) restent tels quels : le JSON garde la donnée exacte, seule la console les affiche en `<U+XXXX>`. Un nom de fichier NTFS peut contenir un demi-substitut isolé, impossible à coder en UTF-8 : il est remplacé par `U+FFFD`, et l’enregistrement porte `"text_replaced": true`.

**Export en tableau** : `WinSentinel.exe --export <journal.jsonl> --output <tableau.json>`. L’agent lit le journal (256 Mio au plus, sans gêner un agent qui y écrit), le relit ligne à ligne et le refuse en entier à la première ligne invalide, avec son numéro : BOM en tête (fichier réenregistré, par exemple par `Out-File` de PowerShell 5.1), ligne vide, ligne sans fin de ligne (écriture interrompue), UTF-8 invalide, JSON invalide, champ répété, type inconnu, champ obligatoire absent ou mal typé, date invalide. Il écrit ensuite un tableau JSON indenté dans un fichier **nouveau** (`CREATE_NEW`) : un fichier existant n’est jamais écrasé. Si l’écriture échoue, le fichier incomplet qu’il vient de créer est supprimé. Un tableau ne s’écrit pas bien au fil de l’eau (crochet final à réécrire, fichier invalide en cas d’arrêt brutal), d’où le journal `.jsonl` pendant la surveillance et l’export à la demande.

## 4. Journal Windows

**Fournisseur** (choix C1) : source `WinSentinel` du journal `Application`, avec une table de messages compilée dans `WinSentinel.exe`. L’agent ne fait qu’écrire des événements (`RegisterEventSourceW`, `ReportEventW`). L’inscription de la source se fait une fois, par l’analyste, dans une fenêtre PowerShell élevée :

```powershell
New-EventLog -LogName Application -Source WinSentinel -MessageResourceFile "C:\Users\user\Desktop\WinSentinel\WinSentinel.exe"
# Retrait : Remove-EventLog -Source WinSentinel
```

L’agent reste ainsi sans aucune fonction d’écriture du registre. Il lit seulement l’inscription, avec le collecteur de registre de l’étape 3 (`KEY_QUERY_VALUE`) : clé `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\WinSentinel`, valeur `EventMessageFile`. Les variables y sont développées et plusieurs fichiers séparés par « ; » sont admis. L’en-tête de la surveillance ou du rejeu en donne le résultat :

| Inscription | En-tête |
|---|---|
| `EventMessageFile` désigne cet exécutable | `Journal Windows : journal Application, source « WinSentinel ». Textes lus dans <chemin>.` |
| Autre fichier | Avertissement : l’Observateur affichera les textes de ce fichier |
| Sans `EventMessageFile` | Avertissement : seules les chaînes s’afficheront |
| Clé absente | Avertissement : événements enregistrés, texte introuvable dans l’Observateur |
| Lecture impossible | Diagnostic `[RegOpenKeyExW, erreur N]` ; publication maintenue |

Sans inscription, Windows enregistre quand même l’événement dans `Application` sous le nom de source `WinSentinel`, mais l’Observateur affiche « La description de l’ID d’événement … est introuvable », suivie des chaînes : la donnée est conservée, pas le texte.

**Événements et niveaux** :

| ID | Événement | Niveau | Chaînes d’insertion |
|---|---|---|---|
| 100 | Début de session | Information | `%1` session, `%2` provenance, `%3` version, `%4` paramètres et dossiers, `%5` JSON |
| 101 | Alerte R1 (moyenne) | Avertissement | `%1` identifiant, `%2` règle, `%3` sévérité, `%4` provenance, `%5` heure de l’observation, `%6` message, `%7` JSON |
| 102 | Alerte R2 (moyenne) | Avertissement | idem |
| 103 | Alerte R3 (haute) | Erreur | idem |
| 110 | Note : signature indéterminée | Information | `%1` identifiant, `%2` provenance, `%3` heure, `%4` message, `%5` JSON |
| 111 | Note : signature invalide | Information | idem |
| 120 | Journal JSON en erreur | Erreur | `%1` session, `%2` fichier, `%3` diagnostic, `%4` JSON |
| 121 | Journal JSON rétabli | Information | `%1` session, `%2` fichier, `%3` pertes, `%4` JSON |
| 199 | Fin de session et bilan | Information | `%1` session, `%2` motif, `%3` bilan, `%4` JSON |

Le journal classique n’offre que trois niveaux utiles (Erreur, Avertissement, Information) ; « Critique » n’existe que pour les fournisseurs à manifeste. D’où : moyenne → Avertissement, haute → Erreur. La dernière chaîne de chaque événement est l’enregistrement JSON complet, identique à la ligne du fichier : un événement suffit à reconstituer l’alerte, même si le fichier JSON est perdu. Une panne du journal Windows n’a pas d’événement, elle est consignée dans le fichier JSON (`output_error`).

Texte affiché pour l’ID 103 (table de messages, vérifiée par `FormatMessageW` dans les tests de l’hôte) :

```text
Alerte WS-20261129T175303Z-DD8F-0003 : R3, sévérité haute (rejeu)
Même exécutable lancé depuis %TEMP% et inscrit au démarrage
Observation : 2026-11-30T09:00:15.000Z

Enregistrement JSON :
{"type":"alert","alert_id":"WS-20261129T175303Z-DD8F-0003",…}
```

**Rechercher une alerte par son identifiant** : l’identifiant est une chaîne d’insertion à part entière, il se recherche exactement.

- Observateur d’événements › *Journaux Windows › Application* › *Filtrer le journal actuel…* › onglet **XML** › *Modifier la requête manuellement* :
  `<QueryList><Query Id="0" Path="Application"><Select Path="Application">*[System[Provider[@Name='WinSentinel']] and EventData[Data='WS-…-0003']]</Select></Query></QueryList>` ;
- ou filtrer sur la source `WinSentinel` et utiliser *Rechercher…* avec l’identifiant ;
- PowerShell : `Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='WinSentinel']] and EventData[Data='WS-…-0003']]"`.

**Limites** : une chaîne d’insertion est tronquée à 16 000 caractères, avec la mention `(tronqué : enregistrement complet dans le journal JSON)`. Windows en admet 31 839 par chaîne, mais limite aussi la taille totale d’un événement. L’heure de l’événement (`TimeCreated`) est l’heure réelle d’écriture ; en rejeu, l’heure synthétique est dans la chaîne d’heure et dans le JSON. La table de messages est lue dans `WinSentinel.exe` à l’affichage : si l’exécutable est déplacé sans nouvelle inscription, le texte disparaît, pas les données. Une donnée qui contient `%%n` peut être remplacée par l’Observateur par un texte de paramètre : cas théorique, les données de l’agent n’en contiennent pas en pratique.

## 5. Options et codes de sortie

| Option | Effet |
|---|---|
| `--json <journal.jsonl>` | Ajoute les enregistrements au fichier, créé s’il n’existe pas ; le dossier doit exister |
| `--eventlog` | Publie dans le journal Windows Application |
| `--export <journal.jsonl> --output <tableau.json>` | Export en tableau, sans écraser |

`--json` et `--eventlog` sont admis avec `--monitor` et `--replay`, séparément ou ensemble (choix C2). L’en-tête annonce les sorties actives ; le bilan final les compte, par exemple : `Journaux : JSON 5 enregistrements écrits, 0 perdu ; journal Windows 5 événements publiés, 0 perdu.`

| Code | Signification |
|---|---|
| 0 | Succès |
| 1 | Fichier de rejeu refusé, journal à exporter illisible ou refusé |
| 2 | Ligne de commande invalide |
| 3 | Journal demandé impossible à ouvrir (rien n’est surveillé ni rejoué), ou fichier d’export existant ou impossible à créer |
| 4 | Au moins un enregistrement perdu par un journal pendant la session |

## 6. Échec d’une sortie

Choix C4, sur le modèle des erreurs de lecture du registre de l’étape 3 :

- **Au démarrage**, une sortie demandée mais impossible à ouvrir empêche de démarrer, sinon l’analyste croirait garder des preuves qui n’existent pas. Le message nomme la sortie, rien n’est surveillé ni rejoué, code **3** :
  ```text
  Journal JSON indisponible : C:\Users\user\Desktop\WinSentinel\absent\journal.jsonl
  [CreateFileW, erreur 3]
  Rien n'a été surveillé ni rejoué.
  ```
  Causes couvertes : dossier absent (3), accès refusé (5 : fichier en lecture seule, dossier), fichier ouvert en écriture par une autre instance (32), fichier étranger ; pour le journal Windows, échec de `RegisterEventSourceW`. Une source non inscrite n’est qu’un avertissement, puisque l’événement est quand même enregistré.
- **En cours de route**, l’échec d’une écriture est signalé une fois sur la console. La détection et les autres sorties continuent, et chaque enregistrement suivant est retenté. Au premier succès :
  ```text
  2026-11-29T12:00:00.000Z  [réel]   SORTIE EN ERREUR   Journal JSON  [WriteFile, erreur 112]
          Enregistrement perdu ; les suivants seront retentés, la détection continue.
  …
  2026-11-29T12:00:05.000Z  [réel]   SORTIE RÉTABLIE    Journal JSON : 2 enregistrements perdus pendant la panne.
  ```
  La panne du fichier est consignée dans le journal Windows (événements 120 et 121). Celle du journal Windows l’est dans le fichier (`output_error`, `output_restored`). Le rétablissement est aussi écrit dans la sortie rétablie, pour marquer la lacune. Une écriture interrompue au milieu d’une ligne fait repartir l’enregistrement suivant à la ligne.
- **À la fin**, l’enregistrement `session_end` et la ligne `Journaux :` comptent les enregistrements écrits et perdus par sortie. Le code de sortie vaut **4** si au moins un a été perdu.

## 7. Choix validés (29/11/2026)

| N° | Choix |
|---|---|
| C1 | Source classique du journal `Application`, table de messages compilée dans `WinSentinel.exe`, inscription par `New-EventLog` dans la procédure, une fois, en session élevée. Identifiant recherché exactement, agent sans écriture du registre |
| C2 | Journaux activés par les options explicites `--json` et `--eventlog`, en surveillance comme en rejeu |
| C3 | Notes écrites dans les deux journaux (Information), avec leur propre identifiant `…-N0001`, affiché aussi sur la console |
| C4 | Refus au démarrage (code 3) ; en cours de route, signalement unique, reprise, comptage des pertes, code 4 |

## 8. Lecture seule et écritures de l’agent

En v0.5.0, l’agent écrit seulement : dans le fichier désigné par `--json` (en ajout), dans le fichier créé par `--export` (jamais par-dessus un fichier existant, supprimé seulement s’il vient d’être créé et que l’écriture échoue), et dans le journal Application. Il n’écrit toujours ni dans les clés Run, ni ailleurs dans le registre, ni dans les fichiers observés.

`dumpbin /imports` (binaire `4FB51A87…70BC`) : fonctions du registre toujours limitées à `RegOpenKeyExW`, `RegQueryInfoKeyW`, `RegEnumValueW`, `RegCloseKey`. Ajouts : `RegisterEventSourceW`, `ReportEventW`, `DeregisterEventSource`, `GetUserNameW` (`ADVAPI32.dll`), `GetComputerNameExW`, `GetModuleFileNameW`, `DeleteFileW` (`KERNEL32.dll`). `WriteFile` était déjà importé par la bibliothèque C ; le code de l’agent l’appelle désormais pour ses propres fichiers.

## 9. Stratégie de test

**Hôte** — L’agent n’y est pas exécuté, et aucun test n’écrit dans le journal Windows de l’hôte : la répartition est testée avec des sorties simulées, et le vrai `ReportEventW` n’est appelé que dans la VM. Le détail des cas est dans `TESTS/RECETTE.md` (H5-1 à H5-14, M5-1 à M5-6).

- Sérialisation de chaque type d’enregistrement : champs, ordre, valeurs, échappement, `U+202E`, paires de substituts, demi-substitut et `text_replaced`.
- Événements : identifiants, niveaux, chaînes, troncature ; table de messages mise en forme par `FormatMessageW` sur les ressources du binaire de test.
- Inscription de la source : absente, illisible, sans fichier de messages, autre fichier, variable développée, plusieurs fichiers.
- Répartition : panne et rétablissement de chaque sortie, rapports croisés, pannes simultanées, comptes, bilan.
- Journaux de référence : les 14 rejeux avec les deux sorties simulées, comparés à `TESTS/DATA/attendu-json/` ; affichage identique avec et sans journaux ; un événement par enregistrement ; chaque journal accepté par l’export. Les 14 fichiers ont aussi été relus par le module `json` de Python (UTF-8 strict, champs répétés refusés).
- Fichier JSON réel : création, ajout, lecture pendant l’écriture, deuxième écrivain refusé (32), dossier absent (3), lecture seule et dossier (5), fichier étranger intact, dernière ligne incomplète, vrai échec de `WriteFile` sur un tube fermé.
- Export : tableau identique au journal, journal vide, treize refus avec leur message exact, refus d’écraser, lecture bornée.
- Mutations, analyse statique réelle, `/W4`, imports.

**VM** — `TESTS/PROCEDURE-ETAPE5.md`, essais E5-0 à E5-12 : partage fermé, empreintes, observation O1, source non inscrite, inscription, R3 rejouée puis réelle retrouvée par son identifiant dans les deux journaux, conformité JSON des 14 rejeux, note, export, pannes au démarrage, non-régression, clés Run, export des événements et encodage des preuves. Tous validés le 29/11/2026 ; la panne en cours de session (120, 121, code 4) n’est vérifiée que sur l’hôte.

## 10. Limites

- **Inscription manuelle** : sans `New-EventLog`, les événements sont enregistrés sans texte lisible ; déplacer l’exécutable exige une nouvelle inscription.
- **Durabilité** : un enregistrement écrit est dans le cache de Windows ; un arrêt brutal de la machine juste après peut le perdre du fichier. Le journal Windows en garde une copie.
- **Panne en cours de route** non provoquée dans la VM : elle est couverte par les tests de l’hôte (tube fermé, sorties simulées).
- **Journal Windows en panne** : la panne ne peut pas s’y consigner ; elle va dans le fichier JSON et sur la console.
- **Taille** : chaîne d’insertion tronquée au-delà de 16 000 caractères ; journal exporté de 256 Mio au plus.
- **Pas d’horodatage signé** ni de chaînage des enregistrements : le journal ne prouve pas à lui seul qu’il n’a pas été modifié après coup. Les empreintes de la procédure (manifeste) servent à cela pendant la recette.
