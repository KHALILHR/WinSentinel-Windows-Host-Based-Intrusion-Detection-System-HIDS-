#pragma once
// Enregistrements du journal JSON (étape 5) : une ligne JSON par alerte, note, début et fin de session ou
// changement d'état d'une sortie. Sans WinAPI : les tests comparent ces lignes à des sorties de référence.
// Format décrit dans docs/journalisation.md.

#include "Alert.h"
#include "DetectionEngine.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Ce qui relie un enregistrement à sa session et, en rejeu, à la ligne du fichier rejoué.
struct RecordContext {
    std::wstring session;          // préfixe des identifiants : WS-AAAAMMJJTHHMMSSZ-XXXX
    std::uint64_t recordedAt = 0;  // heure réelle d'écriture (FILETIME UTC)
    std::wstring replayFile;       // rejeu : fichier rejoué ; vide en surveillance
    std::size_t replayLine = 0;    // rejeu : ligne de l'état qui a produit le constat (0 : sans objet)
};

struct SessionStartInfo {
    Origin origin = Origin::Live;
    std::uint64_t startedAt = 0;
    std::wstring version;  // « 0.5.0 »
    std::wstring build;    // « Release, x64, compilé le Nov 29 2026 à 18:10:49 »
    std::wstring host;
    std::wstring user;
    std::optional<std::uint32_t> intervalSeconds;  // surveillance
    std::optional<std::uint32_t> durationSeconds;  // surveillance, absent : jusqu'à Ctrl+C
    std::uint32_t windowSeconds = 120;
    std::vector<std::wstring> keys;                // surveillance : clés lues
    bool testKey = false;
    std::vector<WatchedFolder> folders;
    std::wstring jsonPath;                         // vide sans --json
    bool eventLog = false;
    std::size_t replayStates = 0;                  // rejeu
};

struct SessionTotals {
    std::size_t reads = 0;  // lectures en surveillance, états en rejeu
    std::size_t added = 0;
    std::size_t modified = 0;
    std::size_t removed = 0;
    std::size_t readErrors = 0;
    std::size_t r1 = 0;
    std::size_t r2 = 0;
    std::size_t r3 = 0;
    std::size_t notes = 0;
    std::size_t instances = 0;
};

enum class OutputKind { Json, EventLog };

// Enregistrements écrits et perdus par une sortie.
struct OutputCount {
    bool active = false;
    std::size_t written = 0;
    std::size_t lost = 0;
};

// Fin de session : `ending` vaut duration, ctrl_c, interrupted (surveillance) ou complete (rejeu).
struct SessionEndInfo {
    std::uint64_t endedAt = 0;
    std::string ending;
    SessionTotals totals;
    OutputCount json;      // compte arrêté avant l'écriture de cet enregistrement
    OutputCount eventLog;
};

const char* OutputName(OutputKind output);  // « json », « eventlog »

std::string AlertRecord(const Alert& alert, const RecordContext& context);
std::string NoteRecord(const Note& note, const RecordContext& context);
std::string SessionStartRecord(const SessionStartInfo& info, const RecordContext& context);
std::string SessionEndRecord(const SessionEndInfo& info, const RecordContext& context);
std::string OutputErrorRecord(OutputKind output, std::uint32_t code, const std::wstring& call, const RecordContext& context);
std::string OutputRestoredRecord(OutputKind output, std::size_t lost, const RecordContext& context);
