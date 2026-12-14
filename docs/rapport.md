# Rapport d’analyse — WinSentinel

Projet 1 du module CyberOps, TEK-UP University. État au 29/11/2026 : étapes 0 à 6 validées dans la VM, avec la version finale v0.5.0. Version LaTeX : `docs/latex/rapport.tex`. Les résultats cités viennent de `TESTS/RECETTE.md`, où chaque essai renvoie à sa preuve. Les heures sont en UTC.

## 1. Contexte et objectifs

Un analyste SOC doit pouvoir repérer sur un poste Windows un programme non signé lancé depuis un dossier temporaire et inscrit au démarrage, puis prouver ce qu’il avance. La fiche du projet demande un agent C++ qui :
- inventorie les processus et leurs modules (Toolhelp32, PSAPI) ;
- identifie les fichiers par SHA-256 (CNG) et signature (`WinVerifyTrust`) ;
- surveille la clé Run ;
- applique au moins trois règles documentées et testées, dont l’exécutable non signé lancé depuis `%TEMP%` ou `%AppData%` ;
- journalise en JSON et dans le journal des événements Windows ;
- s’accompagne d’un rapport et d’une procédure de réponse.

WinSentinel répond à ce périmètre minimal. Depuis v0.6.0 et v0.7.0, il lit aussi les clés `RunOnce`, les services et les tâches planifiées (étape 7, validée dans la VM : E7-0 à E7-9).

## 2. Environnement de laboratoire

| Élément | Valeur |
|---|---|
| Hôte | Windows 11 Pro, Visual Studio 2019 Build Tools 16.11, SDK 10.0.19041. Développement et compilation seulement : l’agent n’y est jamais exécuté |
| VM | VMware Workstation, Windows 10 Pro 22H2 (build 19045.2486) x64, VMware Tools |
| Compte de test | `user`, administrateur local ; essais sans élévation (jeton filtré par l’UAC, niveau moyen), sauf quelques essais signalés comme tels |
| Isolement | Dossiers partagés désactivés avant chaque série d’essais (E0-4, E3-0, E4-0). La configuration de la VM montre une carte réseau NAT (relevé du 29/11/2026) |
| Programme de démonstration | `WinSentinelDemo.exe`, bénin, non signé : affiche un texte et attend une touche (SHA-256 `BD4A1202…C18CB9`) |
| Persistance | Jamais écrite dans une vraie clé Run : états synthétiques rejoués, ou clé d’essai `HKCU\Software\WinSentinel.Essai`, que Windows ne lit pas au démarrage |

## 3. Architecture et choix techniques

```mermaid
flowchart LR
    P[Processus : Toolhelp32, PSAPI] --> E[Moteur de détection R1 R2 R3]
    F[SHA-256 CNG, WinVerifyTrust et catalogues] --> E
    R[Clés Run : lecture seule] --> T[Suivi des états Run] --> E
    X[Fichiers de rejeu synthétiques] --> T
    X --> E
    E --> C[Console]
    E --> J[Journal JSON Lines]
    E --> W[Journal Windows Application]
```

- **Cœur sans WinAPI** (`WinSentinel.Core`) : les règles, la comparaison des états Run, la normalisation des chemins et la sérialisation des journaux ne dépendent pas de Windows. Elles sont testées sur l’hôte (1 041 vérifications) avec des données synthétiques.
- **Mêmes règles en surveillance et en rejeu** : la provenance est toujours indiquée (`[réel]` ou `[rejeu]`, `"source": "live"` ou `"replay"`). Une corrélation ne relie jamais une observation réelle à une observation rejouée.
- **Lecture seule** : les clés sont ouvertes avec le seul droit `KEY_QUERY_VALUE`. Le binaire n’importe que quatre fonctions du registre, toutes de lecture (`dumpbin /imports`, à chaque version). L’agent n’écrit que dans ses propres sorties : le journal JSON en ajout, l’export, le journal Windows. L’inscription de la source du journal Windows est faite par l’analyste.
- **Prudence des conclusions** : une signature n’est « absente » que si la signature intégrée et les catalogues ont été consultés sans erreur. Une lecture en erreur ne conclut rien. Une lecture du registre en erreur ne produit jamais de fausse suppression.
- **Sondage** des processus et des clés toutes les 5 s, plutôt qu’ETW ou WMI, qui exigeraient l’élévation.

## 4. Règles de détection

| Règle | Condition exacte | Sévérité | Preuve conservée |
|---|---|---|---|
| R1 | Instance de processus (PID et heure de création) dont le fichier image est **explicitement non signé** et se trouve sous `%TEMP%`, `%TMP%` ou `%APPDATA%`, à n’importe quelle profondeur, avec une comparaison sans casse et sur des limites de répertoire (`Temp2` n’est pas sous `Temp`) | Moyenne | PID, parent, nom, heure de création, chemin lu et normalisé, dossier, SHA-256, signature et code |
| R2 | Valeur `Run` ajoutée ou modifiée depuis le dernier état valide de la clé | Moyenne | Clé, valeur, données avant et après, dernier état valide, programme lancé (cible déterminée ou raison de l’ambiguïté) |
| R3 | Une R1 et une R2 désignent le même exécutable, cible déterminée et chemins identiques après normalisation, à 120 s au plus l’une de l’autre, dans les deux ordres | Haute | Identifiants et heures des deux alertes, chemin commun, écart, fenêtre |

Une signature indéterminée (fichier verrouillé, chaîne incomplète) ou invalide dans ces dossiers donne une **note**, journalisée sans alerte. Chaque instance n’est évaluée qu’une fois : pas de doublon d’un cycle à l’autre, et un PID réutilisé forme une nouvelle instance. Conditions complètes et choix : `docs/moteur-detection.md`.

## 5. Scénarios et chronologie

### 5.1 Scénario réel sur la clé d’essai (E4-7, v0.4.0)

Surveillance des processus et de la clé d’essai toutes les 2 s pendant 30 s. La démo est lancée depuis `%TEMP%`, puis une valeur désignant la démo est écrite dans la clé d’essai, puis la clé est supprimée.

| Heure | Observation | Conclusion |
|---|---|---|
| 18:43:32.611 | Référence : `HKCU\Software\WinSentinel.Essai` absente | État initial, non jugé |
| 18:43:36.308 | Création de `WinSentinelDemo.exe`, PID 2900, parent 4184 | — |
| 18:43:38.301 | Cycle suivant : fichier sous `%TEMP%`, signature `ABSENTE [WinVerifyTrust, 0x800B0100]`, SHA-256 `BD4A1202…` | **R1** `WS-20261129T184332Z-0640-0001` |
| 18:43:44.302 | Valeur `WinSentinelDemo` ajoutée, `REG_SZ "…\Temp\WinSentinelDemo\WinSentinelDemo.exe"`, dernier état valide 18:43:42.302 | **R2** `…-0002`, cible déterminée |
| 18:43:44.302 | Même exécutable que la R1, écart de 6 s, fenêtre de 120 s | **R3** haute `…-0003`, renvoi à `…-0001` et `…-0002` |
| 18:43:50.303 | Valeur supprimée | Changement consigné, sans alerte |

La démo, présente pendant 13 lectures, n’a donné qu’une R1. Bilan : 16 lectures, 1 ajout, 1 suppression, R1 1, R2 1, R3 1.

Rejoué avec v0.5.0 et les deux journaux (E5-7, session `WS-20261129T215815Z-FE13`) : R1 à 21:58:21.212 (démo PID 6836), R2 et R3 à 21:58:27.215, écart 6,002 s. Les trois alertes sont retrouvées par leur identifiant dans `e5-7-journal.jsonl` et dans le journal Application (événements 101, 102, 103 : Avertissement, Avertissement, Erreur), avec le même JSON et la même heure.

### 5.2 Scénario rejoué `det-01` (E4-6, données synthétiques)

| Heure (scénario) | Observation | Conclusion |
|---|---|---|
| 09:00:00 | Référence des trois clés Run (OneDrive, SecurityHealth, VMware User Process) | État initial |
| 09:00:10 | Démo, PID 4242, créée à 09:00:08, non signée, sous `%TEMP%` | **R1** |
| 09:00:15 | Valeur Run `WinSentinelDemo` ajoutée sous HKCU, cible = la démo | **R2** |
| 09:00:15 | Même exécutable, écart de 5 s | **R3** haute |

Les variantes ne gardent que les alertes dont les conditions sont remplies : chemins différents (`det-02`) et délai de 121 s (`det-04`), pas de R3 ; signature indéterminée (`det-03`), note sans R1 ni R3. La sortie de ces rejeux dans la VM est identique, caractère pour caractère, aux sorties de référence calculées sur l’hôte (14 fichiers, E4-6).

### 5.3 Cas sans alerte (faux positifs évités)

Copie signée de `cmd.exe` sous `%TEMP%` (E4-3), démo non signée sous `…\Local\Temp2` (E4-5), `WinSentinel.exe` non signé sur le Bureau, `StoreDesktopExtension.exe` (`ABSENTE` mais hors des dossiers surveillés), exécutables sous `%LOCALAPPDATA%` : aucune alerte sur cinq surveillances réelles de 88 à 95 instances chacune.

## 6. Preuves

| Preuve | Où |
|---|---|
| Sortie console de chaque essai, avec le code de sortie, en UTF-8 | `TESTS/EVIDENCE/ETAPE n/PREVU/` |
| Captures d’écran | `TESTS/EVIDENCE/ETAPE n/CAPTURE` ou `captures/` |
| Manifeste SHA-256 des preuves (étape 4 : 37 fichiers vérifiés sur l’hôte) | `e4-10-manifeste-sha256.txt` |
| Empreinte de chaque binaire testé | `TESTS/RECETTE.md`, « Binaires testés » |
| Journal JSON : un objet par alerte, note et session, même identifiant qu’à la console | `TESTS/DATA/attendu-json/` (référence) ; journaux de la VM : `TESTS/EVIDENCE/ETAPE 5/PREVU/e5-5-journal.jsonl` (rejeu), `e5-7-journal.jsonl` (réel), `e5-8-journal.jsonl` (note) |
| Journal Windows : source `WinSentinel`, événements 101 à 103 (alertes), 110 et 111 (notes), 100 et 199 (session) | `TESTS/EVIDENCE/ETAPE 5/PREVU/e5-12-evenements.evtx` : 18 événements de 4 sessions |
| Manifeste SHA-256 des preuves de l’étape 5 (95 fichiers, recalculé sur l’hôte) | `e5-12-manifeste-sha256.txt` |

Une alerte se retrouve par son identifiant (`WS-AAAAMMJJTHHMMSSZ-XXXX-NNNN`) dans la console, le fichier JSON et l’Observateur d’événements (`docs/journalisation.md` § 4). La dernière chaîne de chaque événement est l’enregistrement JSON complet.

## 7. Résultats de recette

| Étape | Hôte | VM |
|---|---|---|
| 0 — Environnement | Compilation sans avertissement | Validée (Windows 10 22H2, partage désactivé) |
| 1 — Processus et modules | 27 vérifications | Validée (v0.1.0) ; `DISPARU` vérifié en E1-7 |
| 2 — SHA-256 et signature | 111 vérifications | Validée (v0.2.0, v0.2.1) |
| 3 — Clés Run | 403 vérifications | Validée (v0.3.0) |
| 4 — Moteur de détection | 770 vérifications, 4 mutations détectées | Validée (v0.4.0), réserves E4-0 et E4-8 |
| 5 — Journaux | 1 041 vérifications, 6 mutations détectées, analyse statique sans remarque | Validée (v0.5.0), réserves sur les preuves d’E5-0, E5-4, E5-7 |
| 6 — Parcours minimal | — | Validée : T1 à T7 |
| 7 — RunOnce, services, tâches | 1 071 vérifications | Validée (v0.6.0, v0.7.0 : E7-0 à E7-9) |

Anomalies et observations principales (détail dans la recette) :
- **A1** : statut `ÉCHEC` des processus noyau, corrigé en v0.2.1.
- **A3** : fichier verrouillé, traité par une note (v0.4.0).
- **A4** : l’analyse statique des premières versions n’était pas réellement lancée ; refaite.
- **A5** : une valeur Run `MicrosoftEdgeAutoLaunch_…` est apparue pendant la session de l’étape 4. Elle est attribuée à Microsoft Edge par déduction, sans preuve directe, et E4-8 reste en écart.
- **O1** : `StoreDesktopExtension.exe` `ABSENTE` ; l’agent concorde avec `Get-AuthenticodeSignature` (`NotSigned`, E5-2). Close.
- **O2, O3, O4** : affichage, corrigés.
- **O5** : le bilan de l’export ne nomme pas la fin de session ; affichage seulement, non corrigé.

## 8. Limites

- **Sondage** : un processus plus bref que l’intervalle (5 s) peut échapper à R1 ; un ajout puis une suppression entre deux lectures de la clé Run échappe à R2.
- **R1 stricte** : un malveillant qui verrouille son fichier, ou un binaire signé altéré, ne donne qu’une note.
- **Fichier jugé une fois**, à la première observation de l’instance.
- **Périmètre** : dossiers du compte qui exécute l’agent, HKCU de ce compte et HKLM ; les changements de services et de tâches planifiées (v0.7.0) sont affichés à la console mais pas journalisés. Un programme passé en argument (`cmd /c`, `rundll32`) n’est pas rapproché par R3.
- **R2 sans liste d’exceptions** : un logiciel légitime qui s’inscrit au démarrage donne une R2 (cas d’Edge, A5).
- **Journaux** : inscription manuelle de la source ; pas de signature ni de chaînage des enregistrements ; la preuve d’intégrité repose sur le manifeste des empreintes.

## 9. Correspondances

**Cyber Kill Chain (Lockheed Martin)** et **MITRE ATT&CK** :

| Phase | Ce que voit WinSentinel | Règle | Technique ATT&CK |
|---|---|---|---|
| Livraison | Non observée (messagerie, web) ; seul son résultat est visible : un exécutable déposé dans un dossier temporaire | — | — |
| Exploitation / exécution | Exécution d’un fichier non signé depuis `%TEMP%` ou `%APPDATA%` | R1 | T1204.002 (exécution par l’utilisateur d’un fichier malveillant) |
| Installation | Inscription au démarrage par une valeur Run | R2 | T1547.001 (clés Run du registre) |
| Installation confirmée | Le programme exécuté est celui qui s’inscrit au démarrage | R3 | T1204.002 et T1547.001 |
| Commande et contrôle, actions sur l’objectif | Non couvertes (pas de collecte réseau) | — | — |

**Cadre de réponse** : NIST SP 800-61 (préparation ; détection et analyse ; confinement, éradication et récupération ; activités post-incident). Si le module utilise un autre cadre, la correspondance est à reprendre.

| Phase | Apport de WinSentinel |
|---|---|
| Préparation | Référence des clés Run, inscription de la source du journal Windows, procédures d’essai, VM isolée |
| Détection et analyse | R1, R2, R3 et notes ; preuves dans la console, le JSON et le journal Windows ; tri selon `docs/procedure-soc.md` |
| Confinement, éradication, récupération | Procédure SOC : conditions de confinement, suppression de la persistance après export, contrôle par une nouvelle surveillance |
| Post-incident | Rapport, manifeste des preuves, ajustement des règles (fenêtre, dossiers, exceptions) |

## 10. Suite

1. Répéter la démonstration (`docs/demo-soutenance.md`).
2. Publier les changements de services et de tâches dans les journaux JSON et Windows.
3. Corriger le libellé du bilan de l’export (O5).
