// WinSentinel — agent de surveillance Windows (C++17).
// Étape 1 : inventaire ponctuel des processus et de leurs modules.
// Étape 2 : SHA-256 (CNG) et signature Authenticode (WinVerifyTrust) des fichiers exécutables.
// Étape 3 : clés Run en lecture seule, surveillance par sondage et rejeu d'états synthétiques.
// Étape 4 : moteur de détection (règles R1, R2 et R3) en surveillance et en rejeu.
// Étape 5 : journal JSON Lines, journal Windows Application et export du journal en tableau JSON.

#include "CommandLine.h"
#include "Console.h"
#include "FileInspector.h"
#include "MonitorCommands.h"
#include "ProcessCollector.h"
#include "Text.h"
#include "TimeFormat.h"

#include <fcntl.h>
#include <io.h>

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

namespace {

constexpr ReadStatus kReportedStatuses[] = {
    ReadStatus::Ok,        ReadStatus::AccessDenied,  ReadStatus::Exited,
    ReadStatus::PidReused, ReadStatus::NotApplicable, ReadStatus::Failed,
};

constexpr SignatureStatus kReportedSignatures[] = {
    SignatureStatus::Valid,        SignatureStatus::Unsigned,   SignatureStatus::Invalid,
    SignatureStatus::Undetermined, SignatureStatus::NotChecked,
};

void PrintHelp()
{
    PrintVersion();
    std::wprintf(L"\n"
                 L"Usage :\n"
                 L"  WinSentinel.exe --inventory [--modules] [--pid <PID>]\n"
                 L"  WinSentinel.exe --file <chemin>\n"
                 L"  WinSentinel.exe --run-keys [--key <clé>]\n"
                 L"  WinSentinel.exe --services | --tasks\n"
                 L"  WinSentinel.exe --monitor [--interval <s>] [--duration <s>] [--window <s>] [--key <clé>]\n"
                 L"                            [--json <journal.jsonl>] [--eventlog]\n"
                 L"  WinSentinel.exe --replay <fichier.jsonl> [--window <s>] [--json <journal.jsonl>] [--eventlog]\n"
                 L"  WinSentinel.exe --export <journal.jsonl> --output <tableau.json>\n"
                 L"  WinSentinel.exe --help | --version\n"
                 L"\n"
                 L"  --inventory        Inventaire ponctuel des processus (Toolhelp32), en lecture seule,\n"
                 L"                     avec le SHA-256 et la signature du fichier de chaque processus.\n"
                 L"  --modules          Ajoute les modules chargés de chaque processus (PSAPI).\n"
                 L"  --pid <PID>        Limite l'inventaire au processus indiqué.\n"
                 L"  --file <chemin>    Calcule le SHA-256 et vérifie la signature d'un fichier, sans l'exécuter.\n"
                 L"  --run-keys         Lit en lecture seule les clés Run et RunOnce : HKCU, HKLM (64 et 32 bits).\n"
                 L"  --services         Inventaire en lecture seule des services Windows : binaire, démarrage, compte.\n"
                 L"  --tasks            Inventaire en lecture seule des tâches planifiées : chemin, état, actions.\n"
                 L"  --monitor          Lit les processus, les clés, les services et les tâches à intervalle régulier,\n"
                 L"                     applique R1, R2 et R3 et signale les changements de services et de tâches.\n"
                 L"  --interval <s>     Intervalle de la surveillance, de 1 à 3600 s (5 s par défaut).\n"
                 L"  --duration <s>     Durée de la surveillance ; sans cette option, jusqu'à Ctrl+C.\n"
                 L"  --window <s>       Fenêtre de corrélation de R3, de 1 à 3600 s (120 s par défaut).\n"
                 L"  --key <clé>        Lit cette clé (HKCU\\... ou HKLM\\...) à la place des clés Run ;\n"
                 L"                     avec --monitor, la règle R2 porte alors sur cette clé.\n"
                 L"  --replay <fichier> Rejoue un scénario synthétique (JSON Lines) avec le même suivi et les mêmes règles.\n"
                 L"  --json <journal>   Ajoute alertes, notes et sessions au journal JSON Lines indiqué (créé si absent).\n"
                 L"  --eventlog         Publie aussi dans le journal Windows Application, source WinSentinel.\n"
                 L"  --export <journal> Relit strictement un journal JSON Lines et l'écrit en tableau JSON dans le\n"
                 L"  --output <fichier> fichier indiqué par --output, qui ne doit pas exister.\n"
                 L"\n"
                 L"Codes de sortie : 0 succès ; 1 fichier refusé ou illisible ; 2 ligne de commande invalide ;\n"
                 L"3 journal ou export impossible à ouvrir ou à créer ; 4 enregistrement perdu par un journal.\n");
}

void PrintProcess(const ProcessObservation& process, bool includeModules)
{
    const std::wstring created = process.creationTime ? FormatFileTimeUtc(*process.creationTime) : L"-";
    const std::wstring path = process.imagePath ? EscapeForDisplay(*process.imagePath) : L"-";
    std::wprintf(L"%-7u %-7u %-24ls %-14ls %-28ls %ls%ls\n",
                 process.pid, process.parentPid, created.c_str(), StatusLabel(process.processRead.status),
                 EscapeForDisplay(process.name).c_str(), path.c_str(), Diagnostic(process.processRead).c_str());

    if (process.imagePath) {
        std::wprintf(L"        SHA-256   : %ls\n", HashText(process.image).c_str());
        std::wprintf(L"        Signature : %ls\n", SignatureText(process.image.signature).c_str());
    }

    if (!includeModules) {
        return;
    }
    std::wprintf(L"        modules : %ls", StatusLabel(process.modulesRead.status));
    if (process.modulesRead.status == ReadStatus::Ok) {
        std::wprintf(L", %zu lus, %u illisibles", process.modules.size(), process.unreadableModules);
    }
    std::wprintf(L"%ls\n", Diagnostic(process.modulesRead).c_str());
    for (const ModuleInfo& module : process.modules) {
        std::wprintf(L"          %-32ls %ls\n", EscapeForDisplay(module.name).c_str(),
                     EscapeForDisplay(module.path).c_str());
    }
}

template <typename StatusOf>
void PrintStatusCounts(const std::vector<ProcessObservation>& processes, StatusOf statusOf)
{
    for (const ReadStatus status : kReportedStatuses) {
        const auto count = std::count_if(processes.begin(), processes.end(),
                                         [&](const ProcessObservation& p) { return statusOf(p) == status; });
        if (count > 0) {
            std::wprintf(L"  %ls : %td", StatusLabel(status), count);
        }
    }
    std::wprintf(L"\n");
}

void PrintSummary(const ProcessInventory& inventory, bool includeModules)
{
    std::wprintf(L"\nProcessus (%zu) :", inventory.processes.size());
    PrintStatusCounts(inventory.processes, [](const ProcessObservation& p) { return p.processRead.status; });

    const auto withPath = std::count_if(inventory.processes.begin(), inventory.processes.end(),
                                        [](const ProcessObservation& p) { return p.imagePath.has_value(); });
    const auto hashed = std::count_if(inventory.processes.begin(), inventory.processes.end(),
                                      [](const ProcessObservation& p) { return p.image.sha256.has_value(); });
    std::wprintf(L"SHA-256 : %td calculés, %td indisponibles, %td sans chemin\n",
                 hashed, withPath - hashed, static_cast<std::ptrdiff_t>(inventory.processes.size()) - withPath);
    std::wprintf(L"Signatures :");
    for (const SignatureStatus status : kReportedSignatures) {
        const auto count = std::count_if(inventory.processes.begin(), inventory.processes.end(),
                                         [&](const ProcessObservation& p) { return p.image.signature.status == status; });
        if (count > 0) {
            std::wprintf(L"  %ls : %td", SignatureLabel(status), count);
        }
    }
    std::wprintf(L"\n");

    if (includeModules) {
        std::size_t moduleCount = 0;
        for (const ProcessObservation& process : inventory.processes) {
            moduleCount += process.modules.size();
        }
        std::wprintf(L"Modules (%zu lus) :", moduleCount);
        PrintStatusCounts(inventory.processes, [](const ProcessObservation& p) { return p.modulesRead.status; });
    }
}

int RunInventory(const Options& options)
{
    const ProcessInventory inventory = CollectProcessInventory(options.includeModules, options.pid);
    if (inventory.snapshot.status != ReadStatus::Ok && inventory.processes.empty()) {
        std::fwprintf(stderr, L"Échec du cliché des processus%ls\n", Diagnostic(inventory.snapshot).c_str());
        return 1;
    }
    if (options.pid && inventory.processes.empty()) {
        std::fwprintf(stderr, L"Aucun processus avec le PID %u dans le cliché.\n", *options.pid);
        return 1;
    }

    PrintVersion();
    std::wprintf(L"Inventaire des processus en lecture seule, avec les droits du compte courant.\n");
    std::wprintf(L"Cliché Toolhelp32 : %ls\n\n", FormatFileTimeUtc(inventory.snapshotTime).c_str());
    std::wprintf(L"%-7ls %-7ls %-24ls %-14ls %-28ls %ls\n",
                 L"PID", L"PPID", L"Création (UTC)", L"Statut", L"Nom", L"Chemin");
    for (const ProcessObservation& process : inventory.processes) {
        PrintProcess(process, options.includeModules);
    }
    PrintSummary(inventory, options.includeModules);

    if (inventory.snapshot.status != ReadStatus::Ok) {
        std::fwprintf(stderr, L"Parcours du cliché interrompu, inventaire partiel%ls\n",
                      Diagnostic(inventory.snapshot).c_str());
        return 1;
    }
    return 0;
}

// Analyse un fichier sans l'exécuter. Code de sortie 1 si le fichier n'a pas pu être lu.
int RunFileCheck(const Options& options)
{
    const std::wstring path = ResolveFullPath(options.filePath);
    const FileIdentity identity = InspectFile(path);

    PrintVersion();
    std::wprintf(L"Fichier   : %ls\n", EscapeForDisplay(path).c_str());
    std::wprintf(L"SHA-256   : %ls\n", HashText(identity).c_str());
    std::wprintf(L"Signature : %ls\n", SignatureText(identity.signature).c_str());
    return identity.sha256 ? 0 : 1;
}

}  // namespace

int wmain(int argc, wchar_t* argv[])
{
    // Sortie Unicode : la console affiche les chemins accentués ; redirigée vers un fichier, elle est en UTF-8.
    // Un échec laisse la sortie en mode texte ANSI : l'affichage continue, sans garantie pour les accents.
    (void)_setmode(_fileno(stdout), _O_U8TEXT);
    (void)_setmode(_fileno(stderr), _O_U8TEXT);

    std::vector<std::wstring> args;
    for (int i = 1; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }
    const ParseResult parsed = ParseCommandLine(args);
    if (!parsed.ok) {
        std::fwprintf(stderr, L"%ls\nVoir WinSentinel.exe --help\n", parsed.error.c_str());
        return 2;
    }

    switch (parsed.options.command) {
    case Command::Help:
        PrintHelp();
        return 0;
    case Command::Version:
        PrintVersion();
        return 0;
    case Command::Inventory:
        return RunInventory(parsed.options);
    case Command::File:
        return RunFileCheck(parsed.options);
    case Command::RunKeys:
        return RunRunKeys(parsed.options);
    case Command::Services:
        return RunStartupInventory(StartupSource::Service);
    case Command::Tasks:
        return RunStartupInventory(StartupSource::Task);
    case Command::Monitor:
        return RunMonitor(parsed.options);
    case Command::Replay:
        return RunReplay(parsed.options);
    case Command::Export:
        return RunExport(parsed.options);
    }
    return 2;
}
