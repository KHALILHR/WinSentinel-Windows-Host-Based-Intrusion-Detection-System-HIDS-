#pragma once
// Fichiers de rejeu au format JSON Lines (UTF-8) : une ligne « context » facultative, puis des états des
// clés Run (étape 3) et des clichés de processus (étape 4), dans l'ordre du temps.
// Format décrit dans docs/surveillance-run.md et docs/moteur-detection.md ; exemples dans TESTS/DATA/.

#include "Observation.h"
#include "RunKeys.h"
#include "RunTarget.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

enum class ReplayKind {
    Keys,       // « keys » : état des clés Run
    Processes,  // « processes » : cliché complet des processus
};

struct ReplayState {
    std::size_t line = 0;          // ligne du fichier, pour relier la sortie aux données
    std::uint64_t observedAt = 0;  // FILETIME UTC indiqué par le fichier
    std::wstring description;      // facultative
    ReplayKind kind = ReplayKind::Keys;
    std::vector<KeySnapshot> keys;
    std::vector<ProcessObservation> processes;
};

struct ReplayParseResult {
    bool ok = false;
    std::optional<Environment> environment;  // variables de la ligne « context », si elle existe
    std::size_t contextLine = 0;
    std::vector<ReplayState> states;
    std::wstring error;  // « ligne N : … » lorsque ok vaut false
};

// Taille maximale d'un fichier de rejeu : protège l'agent d'un fichier démesuré.
constexpr std::size_t kMaxReplayBytes = 16 * 1024 * 1024;

// Analyse le contenu complet d'un fichier. Le fichier est refusé en entier à la première erreur :
// aucun état n'est rejoué à partir d'un fichier partiellement valide.
ReplayParseResult ParseReplay(std::string_view content);

// Lit puis analyse un fichier de rejeu.
ReplayParseResult LoadReplayFile(const std::wstring& path);
