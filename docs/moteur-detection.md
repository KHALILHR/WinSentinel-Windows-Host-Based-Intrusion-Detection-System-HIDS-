# Moteur de détection

Étape 4 du plan, **implémentée en v0.4.0, validée le 29/11/2026** sur l’hôte et dans la VM (`TESTS/PROCEDURE-ETAPE4.md`, résultats dans `TESTS/RECETTE.md` et au § 8). Ce document décrit les trois règles, leurs conditions exactes, les choix techniques, les résultats attendus, la stratégie de test et les limites. Les choix marqués « validé » l’ont été le 29/11/2026, avant l’implémentation.

## 1. Exigences

Fiche du professeur : « au moins trois règles documentées et testées », dont la détection d’un exécutable non signé lancé depuis `%TEMP%` ou `%AppData%`. Plan, étape 4 :

| ID | Condition | Sévérité | Preuve |
|---|---|---|---|
| R1 | Processus issu d’un fichier **explicitement non signé** sous `%TEMP%` ou `%AppData%` | Moyenne | PID, chemin, SHA-256 si disponible, état de signature, heure d’observation |
| R2 | Valeur `Run` **ajoutée ou modifiée** depuis le dernier état valide | Moyenne | Clé, nom de la valeur, changement, heure d’observation |
| R3 | R1 et R2 désignent **le même exécutable** dans une fenêtre configurable (120 s par défaut) | Haute | Identifiants des deux alertes, chemin normalisé, les deux horodatages |

## 2. Architecture

```mermaid
flowchart LR
    subgraph Agent [WinSentinel.exe — WinAPI]
      PW[ProcessWatcher : cliché, chemin, SHA-256, signature]
      RC[Clés Run : lecture seule]
      LC[Environnement, noms longs]
      RP[Fichier de rejeu .jsonl]
    end
    subgraph Core [WinSentinel.Core — C++ standard]
      RT[RunKeyTracker — étape 3]
      DE[DetectionEngine : R1, R2, R3, notes]
    end
    PW --> DE
    RC --> RT --> DE
    RP --> RT
    RP --> DE
    LC --> DE
    DE --> OUT[Report : texte console ; JSON et journal Windows à l’étape 5]
```

- **Moteur sans WinAPI** (`WinSentinel.Core`). Il reçoit des observations datées et un contexte : dossiers surveillés, variables d’environnement, fenêtre, préfixe des identifiants, résolveur de noms longs. Il renvoie des constats, alertes ou notes. Il ne lit jamais l’horloge : le même scénario donne le même résultat sur l’hôte et dans la VM.
- **Mêmes règles, même affichage** en surveillance et en rejeu ; seule la provenance change (`[réel]`, `[rejeu]`). Un mode ne mélange jamais les deux sources : une R3 ne relie que des observations de même provenance.
- **Affichage testable** : le texte de la sortie est produit par des fonctions pures (`WinSentinel/Report.cpp`). Les tests de l’hôte comparent la sortie complète de `--replay` aux fichiers de `TESTS/DATA/attendu/` sans exécuter l’agent.
- **Lecture seule** : aucune fonction d’écriture du registre, des fichiers ou de l’environnement dans le code de l’agent. Appels ajoutés : `GetEnvironmentStringsW`, `FreeEnvironmentStringsW`, `GetLongPathNameW` (`KERNEL32.dll`) et `BCryptGenRandom` (`bcrypt.dll`, déjà lié).

| Fichier | Rôle |
|---|---|
| `WinSentinel.Core/WindowsPath.*` | Normalisation lexicale des chemins, clé de comparaison sans casse, « sous ce dossier », extension |
| `WinSentinel.Core/RunTarget.*` | Variables d’environnement, développement, programme lancé par une valeur Run (déterminé ou ambigu, avec la raison) |
| `WinSentinel.Core/Alert.*` | `Alert` (champs de l’étape 5), preuves de R1, R2 et R3, `Note`, sévérités |
| `WinSentinel.Core/DetectionEngine.*` | Règles, anti-doublons, fenêtre de R3 ; `ReplaySession` (suivi Run et moteur, utilisé par `--replay` et les tests) |
| `WinSentinel.Core/ReplayFile.*` | Lignes `context` et `processes` en plus des états de clés de l’étape 3 |
| `WinSentinel.Core/CommandLine.*` | Option `--window` |
| `WinSentinel/ProcessCollector.*` | `ProcessWatcher` : un cliché par cycle, lecture complète des seules nouvelles instances |
| `WinSentinel/LiveContext.*` | Environnement du processus, noms longs, étiquette aléatoire des identifiants |
| `WinSentinel/Report.*` | Texte des événements, alertes, notes, bilans et de la sortie de `--replay` |
| `WinSentinel/MonitorCommands.*` | `--run-keys`, `--monitor`, `--replay` (remplace `RunKeyCommands.*` de v0.3.0) |

```cpp
class DetectionEngine {
public:
    DetectionEngine(DetectionContext context, Origin origin);
    std::vector<Finding> OnProcesses(std::uint64_t observedAt, const std::vector<ProcessObservation>& processes);
    std::vector<Finding> OnRunKeyEvent(const RunKeyEvent& event);
};
```

## 3. Règles

### R1 — Exécutable non signé dans un dossier surveillé

Une R1 est émise quand le chemin de l’image est connu, qu’il se trouve **sous** un dossier surveillé (à toute profondeur, sur une limite de répertoire) et que la signature est `ABSENTE`.

| Signature | Dans un dossier surveillé | Résultat |
|---|---|---|
| `ABSENTE` | oui | **R1** |
| `VALIDE` (intégrée ou catalogue) | oui | rien |
| `INDÉTERMINÉE` (fichier verrouillé, chaîne incomplète…) | oui | **note** « signature indéterminée », avec la fonction et le code ; ni R1 ni R3 (validé) |
| `INVALIDE` | oui | **note** « signature invalide » ; ni R1 ni R3 (validé) |
| `NON VÉRIFIÉE` (chemin inconnu : accès refusé) | inconnu | rien |
| quelconque | non | rien |

- **Dossiers surveillés** (validé) : `%TEMP%`, `%TMP%` s’il diffère, et `%APPDATA%` (`AppData\Roaming`), lus dans l’environnement du compte qui exécute l’agent, convertis en noms longs, normalisés. Dans la VM : `C:\Users\user\AppData\Local\Temp` et `C:\Users\user\AppData\Roaming`. `%LOCALAPPDATA%` hors `Temp` n’est pas surveillé.
- **Processus déjà présents au démarrage** : examinés dès le premier cycle. R1 juge une observation, pas un changement.
- **Processus disparu** : un `DISPARU` dont le chemin et la signature ont été lus déclenche R1. Un `PID RÉUTILISÉ` n’a pas de données : rien.
- **Doublons** : une instance est identifiée par son PID, son heure de création et son chemin. Chaque instance n’est évaluée qu’une fois. Un PID réutilisé par un nouveau processus forme une nouvelle instance. Une instance absente d’un cliché est terminée et oubliée.
- **Heure** : celle du cliché où l’instance est vue pour la première fois. L’heure de création figure dans la preuve.
- **Preuve** : PID, PID parent, nom, heure de création, chemin lu et chemin normalisé s’il diffère, dossier surveillé, SHA-256 (ou « indisponible » avec la cause), signature avec la fonction et le code.

### R2 — Valeur Run ajoutée ou modifiée

- Une R2 par événement `AJOUT` ou `MODIFICATION` du `RunKeyTracker` de l’étape 3. Celui-ci compare chaque état valide au précédent, signale une erreur une seule fois et, après une erreur, compare au dernier état valide. Il n’y a donc pas de doublon entre deux cycles. Une valeur modifiée puis rétablie produit deux R2 : deux changements observés.
- **Pas de R2** pour la référence initiale, une `SUPPRESSION`, une `LECTURE EN ERREUR` ou une `LECTURE RÉTABLIE`.
- **Preuve** : clé, valeur, type et données avant et après, dernier état valide (le changement a eu lieu depuis), heure de la lecture, cible analysée (§ 4.2).
- Avec `--key`, la clé d’essai remplace les clés Run ; R2 porte sur elle et son message le dit : `Valeur ajoutée dans la clé d'essai, surveillée à la place des clés Run`.

### R3 — Même exécutable, dans la fenêtre

- **Condition** : une R1 et une R2 dont la cible est déterminée désignent le même fichier (égalité des clés de chemin), et l’écart entre les **heures des deux alertes** est inférieur ou égal à la fenêtre (validé ; 120 s par défaut, `--window` de 1 à 3 600 s).
- **Deux ordres** : le moteur garde pendant la fenêtre les R1 et les R2 à cible déterminée ; chaque nouvelle alerte est comparée à celles de l’autre règle.
- **Une R3 par couple** (R1, R2). Un ajout puis une modification vers le même exécutable donnent deux R3 ; deux instances du même exécutable aussi.
- **Heure** : celle de la seconde alerte. **Preuve** : identifiants et heures des deux alertes, écart, fenêtre, chemin normalisé (celui du processus), PID, clé et valeur. `related_alerts` contient les deux identifiants.
- **Ordre d’affichage** : dans un cycle, les processus sont examinés avant les clés. Le scénario de validation affiche donc R1, R2, puis R3.

## 4. Choix techniques

### 4.1 Chemins

Normalisation **lexicale**, sans accès au disque :

1. `/` devient `\` ; séparateurs répétés fusionnés ; lettre de lecteur en majuscule.
2. Préfixes `\\?\` et `\??\` retirés (`\\?\UNC\srv\part` → `\\srv\part`). Windows ne normalise pas un chemin `\\?\` : le reste est conservé tel quel.
3. `.` retiré ; `..` remonte d’un niveau sans dépasser la racine (`C:\` ou `\\serveur\partage`).
4. Points et espaces finaux de chaque composant retirés, comme le fait Win32 (`essai.exe.` → `essai.exe`).
5. Clé de comparaison : casse repliée comme pour les noms du registre (ASCII, Latin-1, Latin étendu A).

« Sous un dossier » : la clé du chemin commence par celle du dossier **et le caractère suivant est `\`**. `…\Local\Temp2\x.exe` n’est donc pas sous `…\Local\Temp`.

En surveillance, `GetLongPathNameW` convertit en noms longs les dossiers surveillés, les chemins des processus à signature non valide et les cibles Run déterminées, quand le fichier existe. En rejeu, aucune conversion : le fichier fait foi.

### 4.2 Cible d’une valeur Run

La donnée est analysée comme du texte, sans rien ouvrir ni exécuter, et reste telle quelle dans la preuve. Une cible n’est **déterminée** que si chaque étape réussit ; sinon elle est **ambiguë**, avec sa raison, et jamais rapprochée.

1. Type `REG_SZ` ou `REG_EXPAND_SZ` ; sinon, pas de cible. Une donnée contenant un caractère nul est ambiguë.
2. `REG_EXPAND_SZ` : `%NOM%` remplacé par la variable (nom sans casse ; inconnue : ambiguë). `REG_SZ` contenant un motif `%NOM%` : ambiguë.
3. Entre guillemets : le programme va jusqu’au guillemet fermant (absent : ambiguë).
4. Sans guillemets : le premier élément, jusqu’au premier espace ou tabulation. C’est le premier candidat que `CreateProcess` essaie, et il ne peut égaler le chemin d’un processus R1 que si ce fichier existe.
5. Chemin absolu (`X:\…`, UNC) **avec extension** ; sinon Windows chercherait dans plusieurs dossiers ou essaierait plusieurs noms.
6. Normalisation du § 4.1.

| Donnée (type) | Verdict |
|---|---|
| `"C:\Users\user\AppData\Local\Temp\WinSentinelDemo\WinSentinelDemo.exe" --silencieux` (SZ) | déterminée |
| `C:\Users\user\AppData\Roaming\x.exe -autorun` (SZ) | déterminée : `…\Roaming\x.exe` |
| `%TEMP%\WinSentinelDemo\WinSentinelDemo.exe` (EXPAND_SZ) | déterminée après développement |
| `"…\WinSentinelDemo.exe."`, `…\Temp\Autre\..\WinSentinelDemo\WinSentinelDemo.exe` | déterminées : point final et `..` normalisés |
| `%TEMP%\x.exe` (SZ) | ambiguë : variable dans un `REG_SZ` |
| `%INCONNUE%\x.exe` (EXPAND_SZ) | ambiguë : variable inconnue |
| `C:\Users\user\AppData\Local\Temp\Mon dossier\x.exe` (SZ) | ambiguë : sans guillemets, premier élément sans extension |
| `"C:\Temp\x.exe` (SZ) | ambiguë : guillemet non fermé |
| `demo.exe /run`, `cmd.exe /c …` (SZ) | ambiguë : chemin relatif |
| `"C:\Temp\x"` (SZ) | ambiguë : sans extension |
| `C:\Windows\System32\cmd.exe /c "C:\…\Temp\x.exe"` (SZ) | déterminée : `cmd.exe`. Le programme passé en argument n’est pas analysé (limite) |

### 4.3 Environnement

- **Surveillance** : variables du processus de l’agent ; l’en-tête affiche les dossiers retenus. Une valeur HKLM est développée avec les variables du compte courant, comme Windows le fera à l’ouverture de session de ce compte.
- **Rejeu** : la ligne `context` facultative fournit les variables ; les dossiers en sont déduits par la même fonction (`WatchedFoldersFrom`). Sans contexte, R1 est inactive et l’en-tête l’annonce. Le résultat d’un rejeu ne dépend jamais de la machine.

### 4.4 Surveillance en direct

- Chaque cycle prend un cliché des processus, l’évalue, puis lit les clés Run.
- `ProcessWatcher` reconnaît une instance déjà vue (même PID, même heure de création) et reprend son observation, sans nouveau calcul d’empreinte ni de signature. Seules les nouvelles instances sont lues en entier.
- Un cliché impossible ou partiel n’est pas évalué : les processus manquants passeraient pour terminés et seraient signalés une seconde fois. L’erreur est affichée une fois, comme pour les clés.
- Si l’horloge système recule, l’heure transmise au moteur reste au moins égale à la précédente.

### 4.5 Identifiants

`alert_id` = préfixe de l’exécution + numéro sur 4 chiffres : `WS-20261130T090000Z-7C1E-0003`. Le préfixe combine l’heure de départ (UTC) et 16 bits aléatoires (`BCryptGenRandom`). Deux exécutions n’ont donc jamais les mêmes identifiants, ce que l’étape 5 exige pour retrouver une alerte dans le journal Windows. Les tests fixent le préfixe à `WS-TEST`.

Depuis v0.5.0 (choix C3 de `docs/journalisation.md`), chaque note a aussi un identifiant, numéroté à part : `WS-20261130T090000Z-7C1E-N0001`. La numérotation des alertes ne change pas. Le même identifiant figure sur la console, dans le journal JSON et dans le journal Windows.

### 4.6 Format de rejeu étendu

Les fichiers de l’étape 3 restent valides et produisent les mêmes événements. Chaque ligne contient exactement un de ces trois objets :

```json
{"context":{"environment":{"TEMP":"C:\\Users\\user\\AppData\\Local\\Temp","APPDATA":"C:\\Users\\user\\AppData\\Roaming"}}}
{"observed_at":"…","description":"…","keys":[…]}
{"observed_at":"2026-11-30T09:00:10.000Z","description":"…","processes":[
  {"pid":4242,"ppid":2404,"name":"WinSentinelDemo.exe","created_at":"2026-11-30T09:00:08.000Z",
   "image_path":"C:\\Users\\user\\AppData\\Local\\Temp\\WinSentinelDemo\\WinSentinelDemo.exe",
   "sha256":"BD4A12028A73C9712F1C4426605C7158E5FFBA02D24EC7659F46118234C18CB9",
   "signature":{"status":"unsigned","code":"0x800B0100","call":"WinVerifyTrust"}},
  {"pid":3010,"name":"svchost.exe","read":{"status":"access_denied","error_code":5,"failed_call":"OpenProcess"}}]}
```

| Élément | Règle |
|---|---|
| `context` | Au plus une fois, en première ligne ; seul champ : `environment`, objet de variables textuelles (noms sans `=` ni `%`, pas de doublon sans casse) |
| `keys` / `processes` | Exactement un des deux par ligne. `processes` est un cliché **complet** : un processus absent est terminé ; un tableau vide est admis |
| `pid`, `name` | Obligatoires ; `pid` entier de 0 à 4294967295, unique dans le cliché ; `name` non vide |
| `ppid`, `created_at` | Facultatifs ; `created_at` ISO 8601 UTC, pas après `observed_at` |
| `image_path` et `signature` | Toujours ensemble (l’agent vérifie la signature de tout chemin lu) ; interdits avec `read.status` `access_denied`, `pid_reused` ou `not_applicable` |
| `signature` | `status` : `valid`, `unsigned`, `invalid` ou `undetermined` ; `source` (`embedded`, `catalog`) seulement avec `valid` ou `invalid` ; `code` sous la forme `0x800B0100` ; `call` |
| `sha256` | Facultatif, 64 chiffres hexadécimaux (normalisés en majuscules) ; exige `image_path`. Omis : empreinte « non demandée » à l’affichage |
| `read` | Facultatif : `status` (`ok`, `access_denied`, `exited`, `pid_reused`, `not_applicable`, `failed`), `error_code`, `failed_call` |

Comme à l’étape 3 : champ inconnu ou répété refusé, dates non décroissantes sur l’ensemble des lignes, message qui désigne la ligne et l’élément (`ligne 3, processus 2 : PID en double « 4242 »`).

### 4.7 Affichage

Extrait de `det-01-scenario.jsonl` (sortie complète dans `TESTS/DATA/attendu/det-01-scenario.txt`) :

```text
2026-11-30T09:00:10.000Z  [rejeu]  ALERTE R1  moyenne  WS-TEST-0001
        Exécutable non signé sous %TEMP%
        Processus : WinSentinelDemo.exe, PID 4242 (parent 2404), créé à 2026-11-30T09:00:08.000Z
        Chemin    : C:\Users\user\AppData\Local\Temp\WinSentinelDemo\WinSentinelDemo.exe
        Dossier   : %TEMP% (C:\Users\user\AppData\Local\Temp)
        SHA-256   : BD4A12028A73C9712F1C4426605C7158E5FFBA02D24EC7659F46118234C18CB9
        Signature : ABSENTE  [WinVerifyTrust, code 0x800B0100]
…
2026-11-30T09:00:15.000Z  [rejeu]  ALERTE R3  haute    WS-TEST-0003
        Même exécutable lancé depuis %TEMP% et inscrit au démarrage
        Chemin    : C:\Users\user\AppData\Local\Temp\WinSentinelDemo\WinSentinelDemo.exe
        Processus : PID 4242 ; valeur « WinSentinelDemo » de HKCU\Software\Microsoft\Windows\CurrentVersion\Run
        Alertes   : WS-TEST-0001 (R1, 2026-11-30T09:00:10.000Z) et WS-TEST-0002 (R2, 2026-11-30T09:00:15.000Z)
        Écart     : 5 s, fenêtre de 120 s
```

Une note commence par `NOTE, sans alerte` et, depuis v0.5.0, son identifiant (`NOTE, sans alerte  WS-TEST-N0001`), suivie du motif et de la même preuve de processus. Le bilan ajoute une ligne `Alertes : R1 n, R2 n, R3 n ; n note(s) ; n instance(s) de processus examinée(s).` Codes de sortie : 0 pour la surveillance et pour un rejeu accepté, 1 pour un fichier refusé, 2 pour une ligne de commande invalide ; v0.5.0 ajoute 3 et 4 pour les journaux (`docs/journalisation.md`).

Corrections issues de la recette de l’étape 3 : les lignes de changement, d’erreur et de rétablissement disent `Dernier état valide` au lieu de « référence » (O2) ; `--replay` affiche la version avant de lire le fichier, même s’il est refusé (O3).

## 5. Résultats attendus

Les huit scénarios synthétiques `det-01` à `det-08` et leurs constats attendus sont décrits dans `TESTS/DATA/README.md`. Ils couvrent la validation du plan : R1, R2, R3 dans cet ordre (`det-01`), chemins différents (`det-02`), signature indéterminée (`det-03`), délai dépassé (`det-04`). S’y ajoutent l’ordre inverse (`det-05`), les doublons et le PID réutilisé (`det-06`), les cibles Run (`det-07`) et les limites de dossier (`det-08`). La sortie exacte de chaque rejeu est dans `TESTS/DATA/attendu/`.

## 6. Stratégie de test

- **Hôte** (`TESTS/RECETTE.md`, H4-1 à H4-15) : tests unitaires des chemins, des cibles, des variables, de chaque règle et du format de rejeu ; scénarios complets ; sortie de `--replay` comparée caractère pour caractère aux fichiers de référence ; fonctions de surveillance réelle exercées sur l’environnement du processus de test. L’agent lui-même n’est pas exécuté sur l’hôte.
- **Sensibilité** (M4-1 à M4-4) : quatre défauts introduits un à un (limite de répertoire, signature indéterminée, borne de la fenêtre, anti-doublon), tous détectés.
- **Analyse statique** réelle (`/p:RunCodeAnalysis=true`) et `/W4`, sans remarque.
- **VM** (`TESTS/PROCEDURE-ETAPE4.md`, E4-0 à E4-10) : R1 réelle sur la démo, cas signé, signature indéterminée, dossier trompeur, rejeux comparés automatiquement aux références, corrélation réelle sur la clé d’essai, clés Run inchangées, non-régression, encodage des preuves.

## 7. Limites

- **Sondage** : un processus plus bref que l’intervalle (5 s par défaut) peut échapper à R1. E1-7 montre des processus d’environ une seconde. Une détection par événements (ETW, WMI) exigerait l’élévation et sort du périmètre.
- **Fichier jugé à la première observation** : un fichier remplacé ensuite, ou un code injecté dans un processus signé, n’est pas rejugé. Un fichier verrouillé à la première observation reste une note, même s’il est libéré plus tard.
- **R1 stricte** : une signature indéterminée ou invalide ne donne qu’une note. Un programme malveillant qui verrouille son propre fichier, ou un binaire signé altéré, échappe donc à R1 et à R3 ; la note le signale à l’analyste.
- **Comptes** : seuls les dossiers du compte qui exécute l’agent sont surveillés. En session élevée, les processus des autres comptes sont examinés, mais leurs dossiers temporaires ne sont pas surveillés. `%LOCALAPPDATA%` hors `Temp` n’est pas couvert.
- **Casse** : le repli ne couvre pas les alphabets non latins ; une différence de casse y empêche un rapprochement, sans jamais en créer de faux.
- **Cibles Run** : seul le programme lancé est rapproché, pas un programme passé en argument (`cmd /c`, `powershell -File`, `rundll32`). Une donnée avec caractère nul, une variable dans un `REG_SZ` ou un chemin sans guillemets contenant un espace restent ambiguës. Les noms courts 8.3 ne sont pas résolus en rejeu.
- **Fenêtre R3** : elle porte sur les heures des alertes. Un processus vu longtemps avant l’écriture de la valeur Run donne R1 et R2, sans R3.
- **R2 sans liste d’exceptions** : tout ajout ou modification d’une valeur Run donne une R2 moyenne, y compris par un logiciel légitime. La VM en a donné un exemple (§ 8) : une valeur `MicrosoftEdgeAutoLaunch_…`, attribuée à Microsoft Edge par déduction, est apparue pendant la session. L’analyste trie avec la cible affichée (`C:\Program Files (x86)\…\msedge.exe`, hors des dossiers surveillés, sans R1 ni R3).
- **Héritées de l’étape 3** : état Run initial non jugé ; changement ajouté puis retiré entre deux lectures invisible ; fichiers de rejeu non authentifiés (l’étiquette `[rejeu]` évite la confusion).

## 8. Observé dans la VM (29/11/2026, v0.4.0)

Windows 10 Pro 22H2, session non élevée, binaire `9CB845C2…CF85A9B`. Détail et preuves : `TESTS/RECETTE.md`, E4-0 à E4-10.

- **R1 réelle** (E4-2) : la démo lancée depuis `%TEMP%` donne une R1 au premier cycle, avec le PID, le parent et l’heure de création de `Get-Process` à la milliseconde, le SHA-256 et `ABSENTE [WinVerifyTrust, code 0x800B0100]`. Elle reste présente pendant les 4 lectures : une seule R1. Les autres instances (91 au total) ne donnent rien.
- **Faux positifs évités** : copie signée de `cmd.exe` sous `%TEMP%` (E4-3) ; démo non signée sous `…\Local\Temp2` (E4-5) ; `WinSentinel.exe`, non signé, sur le Bureau ; `StoreDesktopExtension.exe`, `ABSENTE` mais sous `C:\Program Files\WindowsApps` ; exécutables sous `%LOCALAPPDATA%` (OneDrive, EdgeUpdate). Sur les cinq surveillances réelles (88 à 95 instances examinées chacune), aucune alerte ni note en dehors des cas provoqués.
- **Signature indéterminée** (E4-4) : démo verrouillée → une note `[CreateFileW, code 32]`, aucune R1.
- **Corrélation réelle** (E4-7, clé d’essai) : R1 à 18:43:38.301Z, deux secondes après le lancement ; R2 à 18:43:44.302Z, cible entre guillemets déterminée ; R3 haute au même cycle, `Écart : 6 s`, avec les deux identifiants. Suppression sans alerte. Une seule R1 en 13 lectures.
- **Rejeux** (E4-6) : les 14 sorties sont identiques aux références, dans la VM comme sur l’hôte. `--window 4` supprime la seule R3 de `det-01` (écart de 5 s).
- **Changement Run réel hors surveillance** : la valeur `MicrosoftEdgeAutoLaunch_8714F0D917266FE3AFB7F8BB98EEBC18` est apparue entre deux essais (anomalie A5), écrite par un programme externe que l’on attribue à Microsoft Edge par déduction, sans preuve directe. Aucune surveillance ne tournait : la valeur figure seulement dans la référence de l’essai suivant, comme prévu (l’état initial n’est pas jugé).
