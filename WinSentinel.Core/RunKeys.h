#pragma once
// Clés Run : états observés, comparaison de deux états et suivi du dernier état valide de chaque clé.
// C++ standard uniquement : les mêmes fonctions traitent la surveillance réelle et le rejeu.

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

struct RegistryValue {
    std::wstring name;       // vide pour la valeur par défaut de la clé
    std::uint32_t type = 0;  // REG_SZ, REG_EXPAND_SZ… (voir RegistryData.h)
    std::wstring data;       // représentation produite par DecodeRegistryData
};

enum class KeyStatus {
    Present,  // clé ouverte et valeurs lues
    Absent,   // la clé n'existe pas : état valide, sans valeur
    Error,    // lecture impossible : aucune conclusion sur le contenu
};

struct KeySnapshot {
    std::wstring key;               // chemin affiché, ex. HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    KeyStatus status = KeyStatus::Error;
    std::uint32_t errorCode = 0;    // code Win32 de l'échec (Error) ou de l'ouverture refusée (Absent)
    std::wstring failedCall;        // fonction Windows en cause, vide si sans objet
    std::uint64_t observedAt = 0;   // FILETIME UTC de la lecture
    std::vector<RegistryValue> values;
};

// Provenance d'un état : lecture du registre de la machine ou fichier de rejeu (données synthétiques).
enum class Origin { Live, Replay };

enum class RunKeyEventKind {
    Reference,     // premier état valide de la clé : il sert de référence, aucun changement n'en est déduit
    Added,
    Modified,      // données ou type différents
    Removed,
    ReadError,     // lecture en erreur : la référence est conservée et rien n'est conclu
    ReadRestored,  // première lecture valide après une erreur ; les changements éventuels suivent
};

struct RunKeyEvent {
    RunKeyEventKind kind = RunKeyEventKind::Reference;
    std::wstring key;
    std::uint64_t observedAt = 0;              // lecture qui révèle l'événement
    std::optional<std::uint64_t> referenceAt;  // état valide auquel la lecture est comparée
    std::wstring valueName;                    // Added, Modified, Removed
    std::optional<RegistryValue> before;       // Modified, Removed
    std::optional<RegistryValue> after;        // Added, Modified
    KeyStatus keyStatus = KeyStatus::Error;    // Reference : état de la clé
    std::vector<RegistryValue> values;         // Reference : valeurs de la clé
    std::uint32_t errorCode = 0;               // ReadError
    std::wstring failedCall;                   // ReadError
};

// Compare deux états valides (présente ou absente) d'une même clé. Les noms de valeurs sont comparés
// sans tenir compte de la casse, comme dans le registre ; le type et les données, à l'identique.
// Ordre : ajouts et modifications dans l'ordre de `after`, puis suppressions dans l'ordre de `before`.
std::vector<RunKeyEvent> DiffKey(const KeySnapshot& before, const KeySnapshot& after);

// Suit chaque clé d'un état à l'autre. Le premier état valide d'une clé sert de référence ; chaque
// état valide suivant est comparé au précédent, puis le remplace. Une lecture en erreur ne remplace
// jamais la référence : la lecture valide suivante est comparée au dernier état valide.
class RunKeyTracker {
public:
    // Traite un état complet. Une clé absente de `snapshot` n'a pas été observée : rien n'est conclu pour elle.
    // Une erreur n'est signalée qu'à son apparition ou si son code change, pas à chaque lecture.
    std::vector<RunKeyEvent> Update(const std::vector<KeySnapshot>& snapshot);

private:
    struct Track {
        std::optional<KeySnapshot> reference;  // dernier état valide
        bool inError = false;
        std::uint32_t errorCode = 0;
        std::wstring failedCall;
    };

    Track& TrackFor(const std::wstring& key);

    std::vector<std::pair<std::wstring, Track>> tracks_;  // trois clés au plus en surveillance : recherche linéaire
};
