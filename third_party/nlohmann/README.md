# nlohmann/json 3.11.3

Bibliothèque JSON en un seul en-tête, utilisée pour lire les fichiers de rejeu (étape 3) et, à l’étape 5, pour écrire le journal d’alertes JSON.

| Élément | Valeur |
|---|---|
| Version | 3.11.3, figée (pas de mise à jour automatique) |
| Source | `https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp` |
| SHA-256 de `json.hpp` | `9BEA4C8066EF4A1C206B2BE5A36302F8926F7FDC6087AF5D20B417D0CF103EA6` |
| Licence | MIT, texte dans `LICENSE.MIT` (SHA-256 `86B998C792894CCB911A1CB7994F7A9652894E7A094C0B5E45BE2F553F45CF14`) |
| Récupéré le | 29/11/2026 |

Contrôle d’origine : la pièce jointe de la version 3.11.3 et le fichier `single_include/nlohmann/json.hpp` de l’étiquette `v3.11.3` ont la même empreinte, identique à celle que publient les notes de version. Le fichier n’a pas été modifié.

Seul `WinSentinel.Core/ReplayFile.cpp` inclut cet en-tête. Il est compilé dans l’exécutable : rien à transférer en plus dans la VM.

Vérifier l’empreinte après une copie :

```powershell
Get-FileHash third_party\nlohmann\json.hpp
```
