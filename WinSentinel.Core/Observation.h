#pragma once
// Modèle des observations produites par les collecteurs.
// C++ standard uniquement : le moteur de règles et les tests n'ont pas besoin de WinAPI.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Résultat d'une lecture faite avec les droits du compte courant.
enum class ReadStatus {
    NotRequested,   // lecture non demandée (ex. modules sans --modules)
    Ok,             // lecture complète
    AccessDenied,   // Windows refuse l'accès (ERROR_ACCESS_DENIED)
    Exited,         // le processus a disparu entre le cliché et la lecture
    PidReused,      // le PID désigne désormais un processus créé après le cliché
    NotApplicable,  // pseudo-processus sans handle (PID 0) ou processus noyau sans fichier image (System…)
    Failed,         // autre échec : voir errorCode et failedCall
};

struct ReadResult {
    ReadStatus status = ReadStatus::NotRequested;
    std::uint32_t errorCode = 0;  // code Win32 (GetLastError) conservé pour le diagnostic
    std::wstring failedCall;      // fonction Windows en échec, vide si sans objet
};

struct ModuleInfo {
    std::wstring name;
    std::wstring path;
};

// Conclusion de la vérification Authenticode.
enum class SignatureStatus {
    NotChecked,    // aucun fichier à vérifier (chemin inconnu)
    Valid,         // signature intégrée ou catalogue, valide et approuvée
    Unsigned,      // ni signature intégrée, ni catalogue référençant le fichier
    Invalid,       // signature présente mais rejetée (contenu modifié, certificat révoqué, expiré, non approuvé…)
    Undetermined,  // le contrôle n'a pas pu conclure (fichier illisible, chaîne incomplète hors ligne…)
};

enum class SignatureSource { None, Embedded, Catalog };

struct SignatureCheck {
    SignatureStatus status = SignatureStatus::NotChecked;
    SignatureSource source = SignatureSource::None;
    std::uint32_t code = 0;  // code de WinVerifyTrust (HRESULT) ou de la fonction en échec
    std::wstring call;       // fonction qui a produit le code
};

// Identité d'un fichier : l'empreinte et la signature ont chacune leur propre statut.
struct FileIdentity {
    ReadResult hashRead;                 // ouverture et lecture du fichier pour le SHA-256
    std::optional<std::wstring> sha256;  // 64 caractères hexadécimaux en majuscules, comme Get-FileHash
    SignatureCheck signature;
};

// Un processus vu dans le cliché Toolhelp32, complété par ce que Windows autorise à lire.
struct ProcessObservation {
    std::uint32_t pid = 0;
    std::uint32_t parentPid = 0;
    std::wstring name;                          // nom de l'image selon le cliché
    std::optional<std::uint64_t> creationTime;  // FILETIME UTC ; le couple (pid, creationTime) identifie le processus
    std::optional<std::wstring> imagePath;      // chemin Win32 complet
    FileIdentity image;                         // SHA-256 et signature du fichier imagePath
    ReadResult processRead;                     // ouverture, heure de création et chemin
    ReadResult modulesRead;                     // énumération PSAPI des modules
    std::vector<ModuleInfo> modules;
    std::uint32_t unreadableModules = 0;        // modules listés dont le chemin n'a pas pu être lu
};

struct ProcessInventory {
    std::uint64_t snapshotTime = 0;  // FILETIME UTC relevé juste après le cliché
    ReadResult snapshot;             // création et parcours du cliché
    std::vector<ProcessObservation> processes;
};
