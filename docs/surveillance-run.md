# Surveillance des clés Run

Étape 3 du plan. Ce document décrit les clés lues, la manière de comparer deux états, le format des fichiers de rejeu et les limites de la surveillance. Le code se trouve dans `WinSentinel/RegistryCollector.cpp` (lecture du registre), `WinSentinel.Core/RunKeys.cpp` (comparaison et suivi, sans WinAPI), `WinSentinel.Core/ReplayFile.cpp` (fichiers de rejeu) `WinSentinel/MonitorCommands.cpp` (commandes) et `WinSentinel/Report.cpp` (affichage, depuis la v0.4.0). La détection qui s’appuie sur ces changements (règles R2 et R3) est décrite dans `docs/moteur-detection.md`.

## Périmètre

| Clé affichée | Ouverture | Ce qu’elle couvre |
|---|---|---|
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | `HKEY_CURRENT_USER`, sans vue particulière | Programmes lancés à l’ouverture de session du **compte qui exécute l’agent** |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` | `HKEY_LOCAL_MACHINE`, `KEY_WOW64_64KEY` | Programmes lancés pour tous les utilisateurs (vue 64 bits) |
| `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` | même sous-clé, `KEY_WOW64_32KEY` | Entrées écrites par les programmes 32 bits (vue redirigée) |

Les droits par défaut permettent à un compte standard de lire ces trois clés. L’agent n’active aucun privilège.

**Non couvert à cette étape** : `RunOnce`, les services et les tâches planifiées (étape 7) ; la ruche `HKCU` des autres comptes (`HKEY_USERS\<SID>`) ; les autres emplacements de démarrage (`Policies\Explorer\Run`, `Winlogon`, dossiers Démarrage).

## Lecture seule

- Chaque clé est ouverte avec le seul droit `KEY_QUERY_VALUE`. L’agent appelle uniquement `RegOpenKeyExW`, `RegQueryInfoKeyW`, `RegEnumValueW` et `RegCloseKey`. Ce sont les seules fonctions du registre importées par `WinSentinel.exe` v0.3.0 (`dumpbin /imports`). L’agent ne contient aucune fonction d’écriture et ne charge aucune fonction dynamiquement (`GetProcAddress`).
- Test sur l’hôte : une clé de test dont la liste d’accès n’accorde que la lecture (`D:P(A;;KR;;;WD)`) reste lisible par le collecteur. Une variante du collecteur qui demandait en plus `KEY_SET_VALUE` a fait échouer ce test (vérifié le 29/11/2026), puis le code a été rétabli.
- Les tests de l’hôte n’utilisent qu’une clé créée pour l’occasion (`HKCU\Software\WinSentinel.Tests.<PID>`), supprimée à la fin. Les clés Run réelles ne sont lues que dans la VM.

## Données lues

| Type | Représentation |
|---|---|
| `REG_SZ`, `REG_EXPAND_SZ` | Texte tel qu’il est stocké, sans les zéros terminaux. Les variables (`%TEMP%`…) ne sont **pas** développées : c’est ce texte que Windows lira au démarrage. |
| Texte de longueur impaire (mal formé) | `hex:` suivi des octets |
| Autres types (`REG_DWORD`, `REG_BINARY`…) | Octets en hexadécimal majuscule, dans l’ordre du stockage |

Un zéro au milieu d’un texte est conservé. À l’affichage, il apparaît sous la forme `<U+0000>`. De même, les caractères de contrôle, les espaces de largeur nulle et les marques de direction (par exemple `<U+202E>`, utilisée pour maquiller un nom de fichier) sont rendus visibles. La notation `<U+XXXX>` ne peut pas se confondre avec un chemin, car `<` et `>` y sont interdits. Ce traitement s’applique depuis la v0.3.0 aux chemins et aux noms affichés par l’inventaire.

Si la clé change pendant l’énumération (date de dernière écriture différente avant et après), la lecture est recommencée. Après trois tentatives, la clé est en erreur avec `[RegEnumValueW, erreur 1237]` (`ERROR_RETRY`).

## États d’une clé

| État | Condition | Conséquence |
|---|---|---|
| `PRÉSENTE` | Clé ouverte, valeurs lues | État valide, comparé au précédent |
| `ABSENTE` | `RegOpenKeyExW` renvoie `ERROR_FILE_NOT_FOUND` (2) | État valide **sans valeur** : ses valeurs précédentes apparaissent supprimées |
| `ERREUR` | Toute autre erreur (accès refusé…) | **Aucune conclusion**. La référence est conservée, et la lecture valide suivante lui est comparée |

## Comparaison de deux états

- Les noms de valeurs sont comparés sans tenir compte de la casse, comme dans le registre. La casse est repliée pour l’ASCII, Latin-1 et Latin étendu A. Ailleurs, une différence de casse produit une suppression et un ajout : un signalement en trop, jamais un changement manqué.
- Le type et les données sont comparés à l’identique. Un changement de type seul (`REG_SZ` vers `REG_EXPAND_SZ`) est une modification, car Windows interprétera la commande autrement.
- Le premier état valide de chaque clé sert de **référence** et ne produit aucun changement. Chaque état valide suivant est comparé au précédent, puis le remplace.
- Une erreur est signalée une fois, à son apparition ou si son code change. Le retour à une lecture valide est signalé (`LECTURE RÉTABLIE`), puis les changements survenus pendant l’erreur sont calculés par rapport au dernier état valide.
- Une clé absente d’un état de rejeu n’a pas été observée : rien n’est conclu pour elle.
- Chaque changement conserve la clé, le nom de la valeur, les données avant et après, l’heure de la lecture qui le révèle et celle de la référence. Le changement a eu lieu entre ces deux heures.

## Commandes

```text
WinSentinel.exe --run-keys [--key <clé>]
WinSentinel.exe --monitor [--interval <s>] [--duration <s>] [--window <s>] [--key <clé>] [--json <journal.jsonl>] [--eventlog]
WinSentinel.exe --replay <fichier.jsonl> [--window <s>] [--json <journal.jsonl>] [--eventlog]
```

- `--run-keys` lit une fois les trois clés. Code de sortie 1 si une clé est en erreur (une clé absente n’est pas une erreur).
- `--monitor` fait une lecture de référence, puis une lecture par intervalle (5 s par défaut, de 1 à 3 600 s). Il s’arrête à la fin de `--duration` (au plus 7 jours) ou sur Ctrl+C, puis affiche un bilan. Les échéances sont calculées depuis le départ : 30 s à 5 s d’intervalle donnent 6 lectures après la référence. Depuis la v0.4.0, chaque lecture commence par un cliché des processus, examiné par le moteur de détection.
- `--key HKCU\…` remplace les trois clés par une clé d’essai. Elle sert à tester la surveillance réelle sur une clé sans effet au démarrage, sans écrire dans une clé Run.
- `--replay` rejoue un fichier d’états avec le même `RunKeyTracker`, le même moteur de détection et le même affichage. Seule l’étiquette de provenance change : `[réel]` pour une lecture du registre, `[rejeu]` pour un fichier. Code de sortie 1 si le fichier est refusé : rien n’est alors rejoué.
- `--json` et `--eventlog` (v0.5.0) écrivent les alertes et notes dans un journal JSON Lines et dans le journal Windows : `docs/journalisation.md`. Les changements Run sans alerte (référence, suppression, erreur de lecture) restent sur la console.
- Dans les listes de valeurs, un nom plus large que sa colonne (30 caractères) occupe sa propre ligne ; le type et les données suivent, alignés, à la ligne suivante (observation O4, corrigée en v0.5.0).

Exemple de sortie :

```text
2026-11-30T09:05:00.000Z  [rejeu]  AJOUT              HKCU\Software\Microsoft\Windows\CurrentVersion\Run
        Valeur    : WinSentinelDemo
        Après     : REG_SZ  "C:\Users\user\AppData\Local\Temp\WinSentinelDemo\WinSentinelDemo.exe"
        Dernier état valide : 2026-11-30T09:00:00.000Z
```

Dans une ligne de changement, `Dernier état valide :` donne l’heure de la **lecture valide précédente**, à laquelle l’état est comparé. Ce n’est la ligne `RÉFÉRENCE` initiale que pour le premier changement qui la suit directement. La v0.3.0 écrivait `Référence :`, ce qui prêtait à confusion. Par exemple, en E3-5 : `RÉFÉRENCE` à 15:35:50.333Z, puis un `AJOUT` comparé à la lecture de 15:35:54.321Z (observation O2 de la recette, corrigée en v0.4.0).

## Observé dans la VM (29/11/2026, v0.3.0)

Essais E3-0 à E3-7b de `TESTS/RECETTE.md`, sans élévation sauf E3-7b.

- **Lecture réelle** (E3-2) : trois clés présentes, avec 2, 2 et 0 valeurs (HKCU : `OneDrive`, `Microsoft Edge Update` ; HKLM : `SecurityHealth`, `VMware User Process`). Noms, types et données sont ceux que montre PowerShell, `%windir%` non développé.
- **Surveillance sans changement** (E3-3) : 30 s à 5 s d’intervalle, 7 lectures, aucun signalement.
- **Changement réel** (E3-5) : sur la clé d’essai, avec une lecture toutes les 2 s, un ajout, une modification (`REG_SZ` → `REG_EXPAND_SZ`) et une suppression sont détectés chacun une fois. La suppression de la clé, vide à ce moment, ne produit rien. Les lectures sont espacées de 2 s à ±16 ms près, la résolution de l’horloge des attentes.
- **Lecture seule** (E3-6) : les clés Run sont identiques en début et en fin de session.

## Observé dans la VM (29/11/2026, v0.4.0)

- **Libellé `Dernier état valide`** (O2) : en surveillance réelle de la clé d’essai, l’`AJOUT` vu à 18:43:44.302Z porte `Dernier état valide : 2026-11-29T18:43:42.302Z`, la lecture précédente (E4-7). Les rejeux de l’étape 3 donnent les mêmes événements qu’en v0.3.0, avec ce libellé (E4-6).
- **Changement réel par un tiers** (anomalie A5 de la recette) : la valeur `MicrosoftEdgeAutoLaunch_8714F0D917266FE3AFB7F8BB98EEBC18` est apparue sous HKCU entre deux essais, hors de toute surveillance, écrite par un programme externe attribué à Microsoft Edge par déduction, sans preuve directe. La valeur apparaît comme référence à l’essai suivant (E4-5), puis dans la comparaison de fin de session (E4-8 : 4 valeurs avant, 5 après, les 4 premières inchangées). Les clés Run d’une machine réelle changent aussi sans attaque : un contrôle « clés inchangées » se compare à l’état du début de la même session.

## Sondage plutôt que notification

La surveillance relit les clés à intervalle fixe. Trois lectures toutes les 5 s ont un coût négligeable, et le comportement est déterministe et simple à tester. `RegNotifyChangeKeyValue` signalerait un changement sans délai, mais exigerait le droit `KEY_NOTIFY` et un fil d’attente par clé, et une relecture resterait nécessaire pour savoir ce qui a changé. Elle sera envisagée si le délai de 5 s s’avère gênant.

## Fichiers de rejeu

Format JSON Lines : un état par ligne, en UTF-8 (BOM toléré), lignes vides ignorées. Depuis la v0.4.0, un fichier peut aussi contenir une ligne `context` et des clichés de processus (`processes`), décrits dans `docs/moteur-detection.md` ; les fichiers de l’étape 3 restent valides. Les exemples synthétiques sont dans `TESTS/DATA/` (voir `TESTS/DATA/README.md`).

```json
{"observed_at":"2026-11-30T09:00:00.000Z","description":"Référence","keys":[
  {"key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","status":"present","values":[
    {"name":"OneDrive","type":"REG_SZ","data":"\"C:\\Users\\user\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background"}]},
  {"key":"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run","status":"absent"},
  {"key":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run","status":"error","error_code":5,"failed_call":"RegOpenKeyExW"}]}
```

L’exemple est présenté sur plusieurs lignes pour la lisibilité. Dans un fichier, chaque état tient sur une seule ligne.

| Champ | Règle |
|---|---|
| `observed_at` | Obligatoire. ISO 8601 UTC (`Z`), fraction de 0 à 7 chiffres. Les dates ne doivent pas reculer d’une ligne à l’autre |
| `description` | Facultatif, affiché avec l’état |
| `keys` | Tableau non vide. Une clé ne figure qu’une fois par état (casse ignorée) |
| `status` | `present` (avec `values`, facultatif), `absent` (aucun autre champ), `error` (`error_code` entier obligatoire, `failed_call` facultatif) |
| `values[]` | `name` (vide pour la valeur par défaut), `type` (`REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_QWORD`, `REG_MULTI_SZ`…) et `data` (texte, ou hexadécimal pour les types non textuels). Pas de doublon de nom |

Tout champ inconnu, tout champ JSON répété dans un objet ou tout écart à ces règles fait refuser le fichier entier. Le message indique la ligne, puis la clé et la valeur en cause, par exemple : `ligne 2, clé 1, valeur 1 : type inconnu « REG_XYZ »`. Un fichier en UTF-16 (sortie par défaut d’`Out-File` sous Windows PowerShell 5.1) est refusé avec un message explicite. Les fichiers sont limités à 16 Mio.

Un fichier de rejeu n’est pas authentifié : n’importe qui peut en écrire un. L’étiquette `[rejeu]` empêche de confondre son contenu avec une observation de la machine.

## Limites connues

- **Changements entre deux lectures.** Une valeur ajoutée puis supprimée entre deux lectures échappe à la surveillance. Une technique connue consiste à écrire la valeur Run à l’arrêt de la machine et à l’effacer après le démarrage : la valeur n’existe alors que machine éteinte, et un sondage ne la voit jamais.
- **État initial non jugé.** La première lecture sert de référence. Une valeur malveillante déjà présente au démarrage de l’agent n’est pas un changement : l’analyste doit relire la liste affichée par `--run-keys` ou par la référence de `--monitor`. La règle R2 de l’étape 4 ne vise que les ajouts et modifications.
- **Pendant une erreur.** Un ajout suivi d’une suppression pendant une période d’erreur reste invisible. Seul l’état final est comparé.
- **Heure du changement.** L’heure affichée est celle de la lecture. Le changement a eu lieu entre la référence et cette lecture.
- **Comptes couverts.** Seule la ruche `HKCU` du compte qui exécute l’agent est lue.
- **Données non interprétées.** La commande est conservée telle quelle. Le développement des variables et l’extraction du chemin de l’exécutable seront faits pour la corrélation R3 (étape 4, voir `docs/moteur-detection.md`).
