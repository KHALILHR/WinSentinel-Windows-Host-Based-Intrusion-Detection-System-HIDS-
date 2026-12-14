#include "CommandLine.h"

#include <limits>
#include <utility>

namespace {

// Accepte uniquement des chiffres décimaux, sans signe, dans la plage d'un DWORD.
std::optional<std::uint32_t> ParseDecimal(const std::wstring& text)
{
    if (text.empty() || text.size() > 10) {
        return std::nullopt;
    }
    std::uint64_t value = 0;
    for (const wchar_t c : text) {
        if (c < L'0' || c > L'9') {
            return std::nullopt;
        }
        value = value * 10 + static_cast<std::uint64_t>(c - L'0');
    }
    if (value > std::numeric_limits<std::uint32_t>::max()) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(value);
}

ParseResult Fail(std::wstring message)
{
    ParseResult result;
    result.error = std::move(message);
    return result;
}

// Lit une durée en secondes, de 1 à `maximum`.
std::optional<std::uint32_t> ParseSeconds(const std::wstring& text, std::uint32_t maximum)
{
    const std::optional<std::uint32_t> value = ParseDecimal(text);
    if (!value || *value == 0 || *value > maximum) {
        return std::nullopt;
    }
    return value;
}

}  // namespace

ParseResult ParseCommandLine(const std::vector<std::wstring>& args)
{
    ParseResult result;
    Options& options = result.options;
    std::optional<Command> command;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::wstring& arg = args[i];
        const bool hasValue = i + 1 < args.size() && !args[i + 1].empty();
        std::optional<Command> requested;

        if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
            requested = Command::Help;
        } else if (arg == L"--version") {
            requested = Command::Version;
        } else if (arg == L"--inventory") {
            requested = Command::Inventory;
        } else if (arg == L"--run-keys") {
            requested = Command::RunKeys;
        } else if (arg == L"--services") {
            requested = Command::Services;
        } else if (arg == L"--tasks") {
            requested = Command::Tasks;
        } else if (arg == L"--monitor") {
            requested = Command::Monitor;
        } else if (arg == L"--file") {
            if (!hasValue) {
                return Fail(L"--file attend le chemin d'un fichier.");
            }
            requested = Command::File;
            options.filePath = args[++i];
        } else if (arg == L"--replay") {
            if (!hasValue) {
                return Fail(L"--replay attend le chemin d'un fichier d'états (.jsonl).");
            }
            requested = Command::Replay;
            options.replayPath = args[++i];
        } else if (arg == L"--export") {
            if (!hasValue) {
                return Fail(L"--export attend le chemin d'un journal JSON (.jsonl).");
            }
            requested = Command::Export;
            options.exportPath = args[++i];
        } else if (arg == L"--json" || arg == L"--output") {
            std::wstring& target = arg == L"--json" ? options.jsonPath : options.outputPath;
            if (!hasValue) {
                return Fail(arg == L"--json" ? L"--json attend le chemin du journal JSON (.jsonl)."
                                             : L"--output attend le chemin du tableau JSON à créer.");
            }
            if (!target.empty()) {
                return Fail(arg + L" est indiqué plusieurs fois.");
            }
            target = args[++i];
        } else if (arg == L"--eventlog") {
            options.eventLog = true;
        } else if (arg == L"--modules") {
            options.includeModules = true;
        } else if (arg == L"--pid") {
            if (i + 1 >= args.size()) {
                return Fail(L"--pid attend un numéro de processus.");
            }
            if (options.pid) {
                return Fail(L"--pid est indiqué plusieurs fois.");
            }
            options.pid = ParseDecimal(args[++i]);
            if (!options.pid) {
                return Fail(L"PID invalide : " + args[i]);
            }
        } else if (arg == L"--interval" || arg == L"--duration" || arg == L"--window") {
            std::optional<std::uint32_t>& target = arg == L"--interval"   ? options.intervalSeconds
                                                   : arg == L"--duration" ? options.durationSeconds
                                                                          : options.windowSeconds;
            if (!hasValue) {
                return Fail(arg + L" attend un nombre de secondes.");
            }
            if (target) {
                return Fail(arg + L" est indiqué plusieurs fois.");
            }
            const std::uint32_t maximum = arg == L"--interval"   ? kMaxIntervalSeconds
                                          : arg == L"--duration" ? kMaxDurationSeconds
                                                                 : kMaxWindowSeconds;
            target = ParseSeconds(args[++i], maximum);
            if (!target) {
                return Fail(arg + L" : nombre de secondes invalide (" + args[i] + L"), de 1 à " +
                            std::to_wstring(maximum) + L" attendu.");
            }
        } else if (arg == L"--key") {
            if (!hasValue) {
                return Fail(L"--key attend le chemin d'une clé, par exemple HKCU\\Software\\WinSentinel.Essai.");
            }
            if (options.key) {
                return Fail(L"--key est indiqué plusieurs fois.");
            }
            options.key = ParseKeyPath(args[++i]);
            if (!options.key) {
                return Fail(L"Chemin de clé invalide : " + args[i] + L" (HKCU\\… ou HKLM\\… attendu).");
            }
        } else {
            return Fail(L"Option inconnue : " + arg);
        }

        if (requested) {
            if (command) {
                return Fail(L"Une seule commande à la fois : --inventory, --file, --run-keys, --services, --tasks, --monitor, "
                            L"--replay, --export, --help ou --version.");
            }
            command = requested;
        }
    }

    options.command = command.value_or(Command::Help);
    if ((options.includeModules || options.pid) && options.command != Command::Inventory) {
        return Fail(L"--modules et --pid s'utilisent avec --inventory.");
    }
    if ((options.intervalSeconds || options.durationSeconds) && options.command != Command::Monitor) {
        return Fail(L"--interval et --duration s'utilisent avec --monitor.");
    }
    if (options.windowSeconds && options.command != Command::Monitor && options.command != Command::Replay) {
        return Fail(L"--window s'utilise avec --monitor ou --replay.");
    }
    if (options.key && options.command != Command::RunKeys && options.command != Command::Monitor) {
        return Fail(L"--key s'utilise avec --run-keys ou --monitor.");
    }
    if ((!options.jsonPath.empty() || options.eventLog) && options.command != Command::Monitor &&
        options.command != Command::Replay) {
        return Fail(L"--json et --eventlog s'utilisent avec --monitor ou --replay.");
    }
    if (!options.outputPath.empty() && options.command != Command::Export) {
        return Fail(L"--output s'utilise avec --export.");
    }
    if (options.command == Command::Export && options.outputPath.empty()) {
        return Fail(L"--export attend aussi --output <tableau.json>.");
    }
    result.ok = true;
    return result;
}
