# Identification des fichiers : SHA-256 et signature Authenticode

Étape 2 du plan. Ce document décrit ce que l’agent vérifie, comment il conclut et ce qu’il ne peut pas garantir. Le code se trouve dans `WinSentinel/FileInspector.cpp` (appels Windows) et `WinSentinel.Core/TrustResult.cpp` (interprétation des codes, testée sur l’hôte).

## Déroulement

1. **Ouverture unique du fichier** avec `CreateFileW`, en lecture, en partageant seulement la lecture et la suppression. Tant que l’agent tient le fichier, Windows refuse toute écriture : l’empreinte et la signature portent donc sur le même contenu. Un chemin de 260 caractères ou plus reçoit le préfixe `\\?\`, pour qu’un chemin long ne suffise pas à échapper à l’analyse. Si le handle ne désigne pas un fichier sur disque (canal nommé, périphérique), l’analyse s’arrête.
2. **SHA-256 avec Windows CNG** (`BCryptOpenAlgorithmProvider`, `BCryptHashData` par blocs de 64 Kio, `BCryptFinishHash`). L’empreinte s’écrit en 64 caractères hexadécimaux majuscules, comme avec `Get-FileHash`.
3. **Signature intégrée** : `WinVerifyTrust` avec l’action `WINTRUST_ACTION_GENERIC_VERIFY_V2`, sans interface (`WTD_UI_NONE`, aucune fenêtre parente), sans contrôle de révocation et sans requête réseau (`WTD_CACHE_ONLY_URL_RETRIEVAL`).
4. **Catalogues système**, uniquement en l’absence de signature intégrée. Beaucoup de fichiers de Windows, dont `notepad.exe`, ne portent aucune signature intégrée : ils sont référencés dans un catalogue signé (`%SystemRoot%\System32\CatRoot`). L’agent calcule l’empreinte d’Authenticode du fichier (`CryptCATAdminCalcHashFromFileHandle2`), en SHA-256 puis en SHA-1 pour les anciens catalogues. Il cherche ensuite un catalogue qui la référence (`CryptCATAdminEnumCatalogFromHash`) et vérifie ce catalogue avec `WinVerifyTrust`.

## Correspondance des statuts

| Statut affiché | Condition | Codes typiques conservés |
|---|---|---|
| `VALIDE (signature intégrée)` ou `VALIDE (catalogue)` | `WinVerifyTrust` renvoie 0 | — |
| `ABSENTE` | `TRUST_E_NOSIGNATURE`, confirmé par `GetLastError()`, et aucun catalogue ne référence le fichier | `0x800B0100` |
| `INVALIDE` | La signature existe mais Windows la rejette | `0x80096010` contenu modifié · `0x800B0101` certificat expiré sans horodatage · `0x800B010C` révoqué · `0x800B0109` racine non approuvée · `0x800B0111` défiance explicite · `0x80096004`, `0x80096002`, `0x800B0004`, `0x800B010D`, `0x800B0110` |
| `INDÉTERMINÉE` | Le contrôle n’a pas pu conclure | `2` fichier absent · `5` accès refusé · `32` fichier verrouillé · `0x800B010A` chaîne incomplète · `0x800B010E` révocation impossible · `0x80092026` stratégie locale · échec d’une fonction de catalogue |
| `NON VÉRIFIÉE` | L’agent ne connaît pas le chemin du fichier (processus inaccessible, PID réutilisé) | — |

L’agent affiche toujours la fonction et le code en cause, par exemple `[WinVerifyTrust, code 0x800B0100]` ou `[CreateFileW, code 32]`.

**Règle de prudence** : `ABSENTE` n’est retenu que si la recherche de signature intégrée et la recherche de catalogue ont abouti toutes les deux, sans trouver de signature. Une erreur, même pendant la recherche de catalogue, donne `INDÉTERMINÉE`. Ainsi, la règle R1 de l’étape 4, qui vise les fichiers explicitement non signés, ne se déclenchera pas sur une simple panne de vérification.

## Comparaison avec `Get-AuthenticodeSignature`

PowerShell et l’agent ne consultent pas les deux sources dans le même ordre. PowerShell cherche d’abord un catalogue, puis la signature intégrée si aucun catalogue valide n’est trouvé. L’agent fait l’inverse. Un fichier à la fois signé et catalogué, ce qui est le cas de nombreux fichiers de Windows, apparaît donc `Catalog` dans PowerShell et `VALIDE (signature intégrée)` dans l’agent. Les deux verdicts concordent ; seule la source affichée diffère.

Observé dans la VM le 29/11/2026 (essais E2-4 et E2-6) : PowerShell indique `Valid` et `Catalog` pour `kernel32.dll` et `ntoskrnl.exe`, l’agent `VALIDE (signature intégrée)` pour `ntoskrnl.exe`. Pour savoir si un fichier porte une signature intégrée, on lit la taille de la table des certificats dans l’en-tête PE (34 624 octets pour `kernel32.dll` sur l’hôte, 0 pour `notepad.exe`). Une autre méthode consiste à modifier un octet d’une copie : la copie n’est plus référencée par le catalogue, PowerShell lit alors la signature intégrée et répond `HashMismatch`. L’agent répond `INVALIDE` (`0x80096010`).

## Limites connues

- **Révocation non contrôlée.** Une VM isolée ne peut pas joindre les listes de révocation, et ce contrôle rendrait presque tous les résultats indéterminés. Un certificat révoqué après coup reste donc `VALIDE`.
- **Pas de téléchargement de certificats.** Si un certificat intermédiaire absent du cache est nécessaire, le résultat est `INDÉTERMINÉE` (`0x800B010A`). Hors ligne, Windows ne peut pas non plus télécharger une racine manquante. Une signature tierce légitime peut alors apparaître `INVALIDE` avec le code `0x800B0109`. Ce code doit être lu comme « racine non approuvée sur cette machine » et vérifié avec `Get-AuthenticodeSignature` ou `certutil`.
- **Catalogues installés seulement.** L’agent ne consulte que la base des catalogues du système (sous-système `DRIVER_ACTION_VERIFY`). Un fichier couvert par un catalogue non installé apparaît `ABSENTE`.
- **Applications empaquetées (MSIX, Microsoft Store).** Leur intégrité repose d’abord sur la signature du paquet. Un exécutable de paquet sans signature Authenticode propre peut apparaître `ABSENTE`. Observé dans la VM le 29/11/2026 : `StoreDesktopExtension.exe`, sous `C:\Program Files\WindowsApps\`, apparaît `ABSENTE [WinVerifyTrust, code 0x800B0100]`, de nouveau en E4-9. Ce dossier est hors du périmètre de la règle R1 (`%TEMP%`, `%AppData%`) : aucune alerte en surveillance. La comparaison avec `Get-AuthenticodeSignature` reste à faire (observation O1 de la recette).
- **Disque et mémoire.** L’empreinte et la signature décrivent le fichier présent sur le disque au moment de l’analyse, pas l’image chargée en mémoire. Un fichier remplacé après le lancement, ou un code injecté dans un processus signé, échappe à ce contrôle.
- **Validité dans le temps.** La validité d’un certificat s’évalue à la date d’horodatage de la signature, ou à défaut à l’heure du système. Une VM dont l’horloge est fausse peut donc voir une signature non horodatée passer `INVALIDE` (`0x800B0101`).
- **Pas de réputation.** `VALIDE` atteste l’origine et l’intégrité du fichier, pas son innocuité. L’éditeur signataire n’est pas encore relevé.
- **Fichier verrouillé.** Un processus peut ouvrir l’exécutable d’un processus en cours sans partage (essai E2-8). L’agent ne peut alors ni le hacher ni vérifier sa signature : il conclut `INDÉTERMINÉE` (erreur 32), jamais `ABSENTE`. Un programme malveillant qui verrouille son propre fichier échappe donc à la règle R1, qui vise les fichiers explicitement non signés. Depuis la v0.4.0, le moteur de détection signale ce cas par une note « signature indéterminée », sans alerte, quand le fichier se trouve sous `%TEMP%` ou `%APPDATA%` (voir `docs/moteur-detection.md`). Vérifié dans la VM (E4-4) : la démo verrouillée sous `%TEMP%` donne une note `INDÉTERMINÉE [CreateFileW, code 32]` et aucune R1.
- **Droits ordinaires.** Sans chemin, il n’y a ni empreinte ni signature. Sans élévation, la majorité des processus de la VM refusent l’accès au compte de test : 57 sur 90 avec la v0.2.1 (E2-11), seuls les 32 autres sont hachés. En session élevée, aucun processus ne refuse l’accès : 83 processus sur 87 sont hachés (E2-12). Les 4 autres n’ont pas de fichier image (PID 0, System, Registry, Memory Compression) et apparaissent `SANS OBJET` depuis la v0.2.1 (anomalie A1 de la recette). Mêmes constats avec la v0.3.0 : 52 refus sur 86 processus sans élévation (E3-7a), 87 processus hachés sur 91 en session élevée (E3-7b).
