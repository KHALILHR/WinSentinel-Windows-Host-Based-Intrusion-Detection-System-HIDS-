#pragma once

#include "RegistryData.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

enum class Command { Help, Version, Inventory, File, RunKeys, Services, Tasks, Monitor, Replay, Export };

// Bornes de la surveillance, en secondes.
constexpr std::uint32_t kDefaultIntervalSeconds = 5;
constexpr std::uint32_t kMaxIntervalSeconds = 3'600;
constexpr std::uint32_t kMaxDurationSeconds = 7 * 24 * 3'600;

// Fenêtre de corrélation de la règle R3, en secondes.
constexpr std::uint32_t kDefaultWindowSeconds = 120;
constexpr std::uint32_t kMaxWindowSeconds = 3'600;

struct Options {
    Command command = Command::Help;
    bool includeModules = false;
    std::optional<std::uint32_t> pid;
    std::wstring filePath;                         // fichier à analyser avec --file
    std::wstring replayPath;                       // fichier d'états avec --replay
    std::optional<KeyPath> key;                    // --key : clé lue à la place des trois clés Run
    std::optional<std::uint32_t> intervalSeconds;  // --interval ; kDefaultIntervalSeconds sinon
    std::optional<std::uint32_t> durationSeconds;  // --duration ; sans valeur, jusqu'à Ctrl+C
    std::optional<std::uint32_t> windowSeconds;    // --window ; kDefaultWindowSeconds sinon
    std::wstring jsonPath;                         // --json : journal JSON Lines, en ajout
    bool eventLog = false;                         // --eventlog : journal Windows Application
    std::wstring exportPath;                       // --export : journal à exporter en tableau
    std::wstring outputPath;                       // --output : tableau JSON produit par --export
};

struct ParseResult {
    bool ok = false;
    Options options;
    std::wstring error;  // message lisible lorsque ok vaut false
};

// Analyse les arguments, sans le nom du programme. Sans argument, la commande est Help.
ParseResult ParseCommandLine(const std::vector<std::wstring>& args);
