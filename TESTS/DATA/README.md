# Données synthétiques — clés Run et détection

Scénarios **synthétiques** au format JSON Lines décrit dans `docs/surveillance-run.md` (états des clés Run) et `docs/moteur-detection.md` (ligne `context` et clichés de processus). Ils servent aux cas de persistance : aucun essai n’écrit dans une clé Run réelle. La commande `WinSentinel.exe --replay <fichier>` les rejoue avec le même suivi et les mêmes règles que la surveillance, et marque chaque observation `[rejeu]`.

L’état Run de référence imite une VM Windows 10 : `OneDrive` sous HKCU ; `SecurityHealth` (`REG_EXPAND_SZ`) et `VMware User Process` sous HKLM ; vue 32 bits vide. « Contoso » est un éditeur fictif. La démo est placée là où l’étape 2 l’a lancée : `C:\Users\user\AppData\Local\Temp\WinSentinelDemo\WinSentinelDemo.exe`, avec son empreinte réelle `BD4A1202…C18CB9`. Les autres empreintes sont omises (« non demandée » à l’affichage) plutôt qu’inventées.

## Étape 3 — clés Run (`run-*`)

| Fichier | États | Événements attendus | Alertes (depuis v0.4.0) |
|---|---|---|---|
| `run-01-identique.jsonl` | 2 | 3 références, puis « Aucun changement » | aucune |
| `run-02-ajout.jsonl` | 2 | 1 `AJOUT` : `WinSentinelDemo`, `REG_SZ "C:\Users\user\AppData\Local\Temp\WinSentinelDemo\WinSentinelDemo.exe"` | 1 R2 |
| `run-03-modification.jsonl` | 2 | 1 `MODIFICATION` : `Mise à jour Contoso`, avant `"C:\Program Files\Contoso\updater.exe" /silent`, après `"C:\Users\user\AppData\Roaming\Contoso\updater.exe" /silent` | 1 R2 |
| `run-04-suppression.jsonl` | 2 | 1 `SUPPRESSION` : `Mise à jour Contoso` | aucune (une suppression ne relève pas de R2) |
| `run-05-erreur.jsonl` | 6 | HKCU illisible aux états 2-3 et 5 : 2 `LECTURE EN ERREUR` (pas de répétition à l’état 3), 2 `LECTURE RÉTABLIE`, aucune suppression inventée, puis 1 `AJOUT` à l’état 6, comparé à l’état 4 | 1 R2 |
| `run-06-scenario.jsonl` | 6 | Vue 32 bits `ABSENTE` ; 1 `AJOUT` (état 3), 1 `MODIFICATION` (état 5, argument `--silencieux` ajouté), 1 `SUPPRESSION` (état 6) ; états 2 et 4 sans changement | 2 R2 |
| `run-07-invalide.jsonl` | — | Fichier refusé : `ligne 2 : JSON invalide à l’octet 2 de la ligne`, code de sortie 1, aucun état rejoué | — |

Ces fichiers n’ont pas de ligne `context` : R1 y est inactive et la sortie l’annonce.

## Étape 4 — détection (`det-*`)

Chaque fichier commence par la même ligne `context` : `TEMP` et `TMP` = `C:\Users\user\AppData\Local\Temp`, `APPDATA` = `C:\Users\user\AppData\Roaming`, plus `LOCALAPPDATA`, `USERPROFILE`, `SystemRoot` et `windir`. Les dossiers surveillés sont donc `%TEMP%` et `%APPDATA%`. Heures relatives à 09:00:00 le 30/11/2026.

| Fichier | Contenu | Constats attendus, dans l’ordre |
|---|---|---|
| `det-01-scenario.jsonl` | Référence Run ; 09:00:10 démo non signée sous `%TEMP%` ; 09:00:15 valeur Run vers la démo | **R1, R2, R3** (écart 5 s) |
| `det-02-chemins-differents.jsonl` | Démo sous `%TEMP%` ; valeur Run vers `%APPDATA%\Contoso\updater.exe` | R1, R2 ; pas de R3 |
| `det-03-signature-indeterminee.jsonl` | Démo verrouillée : signature `undetermined` `[CreateFileW, code 32]` ; valeur Run vers la démo | note, R2 ; ni R1 ni R3 |
| `det-04-delai-depasse.jsonl` | R1 à 09:00:10 ; valeur Run à 09:02:11 (121 s) | R1, R2 ; pas de R3 |
| `det-05-ordre-inverse.jsonl` | Valeur Run à 09:00:10 ; démo observée à 09:01:00 | R2, R1, **R3** (écart 50 s) |
| `det-06-doublons.jsonl` | Même processus dans deux clichés ; PID 4242 réutilisé (nouvelle heure de création) ; `WinSentinelDemo.exe` aussi sous `%APPDATA%` (PID 5150) ; valeur Run vers celle-ci, puis modifiée 160 s plus tard | R1, R1, R1 (une par instance), R2, R3 (PID 5150 seulement), R2 sans R3 |
| `det-07-cibles.jsonl` | Démo en cours ; onze valeurs Run : guillemets avec argument, `%TEMP%` en `REG_EXPAND_SZ`, point final, `..`, casse ; sans guillemets avec espace, `%TEMP%` en `REG_SZ`, variable inconnue, nom relatif, guillemet ouvert ; `cmd.exe /c` | R1 ; 11 R2 ; 5 R3 (les cinq premières cibles) ; 5 cibles ambiguës ; `cmd.exe` déterminée mais distincte |
| `det-08-dossiers.jsonl` | Un cliché : non signés sous `Temp\Mon dossier`, `Temp2`, `TempFiles`, `TEMP` en majuscules, `%APPDATA%`, `AppData\Local\Programs`, `C:\Tools` ; `cmd.exe` signé sous `%TEMP%` ; fichier à signature invalide sous `%TEMP%` ; processus inaccessible | R1 (PID 3001, 3004, 3005), une note « signature invalide » (PID 3009) ; rien d’autre |

## Sorties de référence (`attendu/`)

`attendu/<fichier>.txt` contient la sortie exacte de `--replay` pour chaque fichier valide, après les deux premières lignes (version et chemin du fichier), avec le préfixe d’identifiants `WS-TEST`. Les tests de l’hôte (`TestReplayReports`) vérifient que l’agent produit ce texte à l’identique. Dans la VM, la procédure remplace le préfixe réel (`WS-AAAAMMJJTHHMMSSZ-XXXX`) par `WS-TEST` et compare automatiquement.

Depuis v0.5.0, les notes ont un identifiant (`NOTE, sans alerte  WS-TEST-N0001`, choix C3 de `docs/journalisation.md`) : `det-03` et `det-08` ont été régénérés pour cette seule ligne ; les 12 autres sorties n’ont pas changé.

## Journaux de référence (`attendu-json/`)

`attendu-json/<fichier>.jsonl` contient le journal JSON Lines que produit `--replay <fichier> --json … --eventlog`, avec des valeurs fixes pour ce qui dépend de la machine et de l’heure réelle : préfixe `WS-TEST`, heure d’écriture `2026-11-29T12:00:00.000Z`, machine `VM-TEST`, compte `user`, compilation `Release, x64, test`, fichier rejoué cité par son seul nom. Chaque journal compte un début de session, les alertes et notes du rejeu dans l’ordre, puis une fin de session : 72 enregistrements en tout, relus aussi par le module `json` de Python (UTF-8 strict, champs répétés refusés). Les tests de l’hôte (`TestReplayJournals`) vérifient le journal à l’identique. Dans la VM, la procédure E5-6 compare les lignes d’alerte et de note après avoir remplacé le préfixe réel, l’heure d’écriture et le chemin complet du fichier rejoué.

Après un changement voulu de l’affichage ou du journal, les références se régénèrent sur l’hôte sans exécuter l’agent : définir la variable `WINSENTINEL_TESTS_DUMP` (dossier de sortie), lancer `WinSentinel.Tests.exe`, relire chaque fichier produit (`.txt` et `.jsonl`), le recopier dans `attendu/` ou `attendu-json/`, et mettre à jour les empreintes de la procédure de recette en cours.

## Empreintes SHA-256

```text
D2360B154E1EC2ACF2B14D9F8904938058832B30FA76C21F12FCDF1246B24C49  run-01-identique.jsonl
8FC874BDC93933C447DA8ECF036E38602B079E85A4A9133C46D609E4449439EC  run-02-ajout.jsonl
CC05F3E107C5F156CD651DED5EAC6B13E0BE85AE7424B838FD1D072E7C1A813B  run-03-modification.jsonl
262CA56D569E5BF4E6B6A7275BF8B0AC2995DE88B914F112CEF04100C49DF276  run-04-suppression.jsonl
23D2F9285E494F2290ADA4296A20F2BE55A1542A1A201C933C484D67E9025447  run-05-erreur.jsonl
E9D814A64F107CFFECC3DA6A13D342F1DAEE5AD107547B9E318831955F0893FC  run-06-scenario.jsonl
A7EAEF0162EA22758332A73CD4BCB67A26F97D60A5A25A66B0B186344A79B218  run-07-invalide.jsonl
E7469355BD5B6048A816C3EA9ADA91EA339791BED38BF93FF5AFD4DED20019E7  det-01-scenario.jsonl
75F2519BD5BF4CA90658D5BDA5470E81A75D1DEBF5C093384C0EFECAEFF36C38  det-02-chemins-differents.jsonl
84725AC791C0CD841ED0FA2687BF6A2C87A083A5F104600AE4F61B98B95E9D4B  det-03-signature-indeterminee.jsonl
CB858282D6E87678CFDAB9BB358E383662AE16844AD055D89195F0F2DCE7905D  det-04-delai-depasse.jsonl
7CBD825257E9299841182C2D8539B68F04A6B8C40F651EE6A108B9BC6DF8DDA6  det-05-ordre-inverse.jsonl
1AA92AC39ECBB06111C811E94A5ED394A2AFDC982F617495BA8A96973A837BFE  det-06-doublons.jsonl
4A131B75FD766BA2D25638387645302D450C3E373B00C9F60DDA29F13BAC7B84  det-07-cibles.jsonl
2926C05C3952F8CF072E7660D0000D33D2510B2B8FAF10346675FD383677AB3A  det-08-dossiers.jsonl
```

Les empreintes des sorties et journaux de référence figurent dans `TESTS/PROCEDURE-ETAPE5.md` (E5-1). Ne pas réenregistrer ces fichiers avec Windows PowerShell 5.1 (`Out-File`, `Set-Content`) : l’encodage changerait (UTF-16 ou ANSI) et les empreintes aussi.
