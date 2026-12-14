#include "MonitorCommands.h"

#include "AlertJson.h"
#include "Console.h"
#include "DetectionEngine.h"
#include "FileInspector.h"
#include "Journal.h"
#include "JournalFile.h"
#include "JournalOutputs.h"
#include "LiveContext.h"
#include "ProcessCollector.h"
#include "RegistryCollector.h"
#include "ReplayFile.h"
#include "Report.h"
#include "RunKeys.h"
#include "StartupCollector.h"
#include "StartupItems.h"
#include "Text.h"
#include "TimeFormat.h"
#include "Win32Util.h"

#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace {

void Print(const std::wstring& text)
{
    std::fputws(text.c_str(), stdout);
}

std::vector<WatchedKey> TargetsFor(const Options& options)
{
    if (options.key) {
        return {ToWatchedKey(*options.key)};
    }
    return DefaultRunKeys();
}

// État du cliché des processus d'un cycle à l'autre, pour signaler une erreur une seule fois.
struct SnapshotHealth {
    bool inError = false;
    std::uint32_t errorCode = 0;
    std::wstring failedCall;
};

// Un cliché impossible ou partiel n'est pas évalué : les processus manquants passeraient pour terminés,
// puis seraient signalés une seconde fois au cliché suivant.
bool CheckSnapshot(const ProcessInventory& inventory, SnapshotHealth& health, ReportTotals& totals)
{
    const std::wstring head = FormatFileTimeUtc(inventory.snapshotTime) + L"  " + OriginTag(Origin::Live) + L"  ";
    const ReadResult& read = inventory.snapshot;
    if (read.status != ReadStatus::Ok) {
        if (!health.inError || health.errorCode != read.errorCode || health.failedCall != read.failedCall) {
            Print(head + L"LECTURE EN ERREUR  processus" + Diagnostic(read) + L"\n        Cliché " +
                  (inventory.processes.empty() ? L"impossible" : L"partiel") +
                  L", non évalué : les règles portent sur le prochain cliché complet.\n");
            ++totals.errors;
        }
        health = {true, read.errorCode, read.failedCall};
        return false;
    }
    if (health.inError) {
        Print(head + L"LECTURE RÉTABLIE   processus\n");
        health.inError = false;
    }
    return true;
}

HANDLE g_stopEvent = nullptr;

// Ctrl+C ou Ctrl+Pause : termine le cycle en cours puis affiche le bilan, au lieu d'interrompre la sortie.
BOOL WINAPI OnConsoleControl(DWORD type)
{
    if ((type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) && g_stopEvent != nullptr) {
        SetEvent(g_stopEvent);
        return TRUE;
    }
    return FALSE;
}

// Sorties demandées par --json et --eventlog (étape 5).
struct Outputs {
    std::unique_ptr<JsonFileSink> json;
    std::unique_ptr<EventLogSink> eventLog;
    std::wstring jsonPath;  // chemin complet
    RegistrationCheck registration;
};

// Choix C4 : une sortie demandée mais impossible à ouvrir empêche de démarrer, sinon l'analyste croirait
// garder des preuves qui n'existent pas. Le diagnostic nomme la sortie ; l'appelant renvoie le code 3.
bool OpenOutputs(const Options& options, Outputs& outputs)
{
    if (!options.jsonPath.empty()) {
        outputs.jsonPath = ResolveFullPath(options.jsonPath);
        FileFailure failure;
        outputs.json = OpenJsonFile(outputs.jsonPath, failure);
        if (!outputs.json) {
            std::fwprintf(stderr, L"Journal JSON indisponible : %ls\n%ls\nRien n'a été surveillé ni rejoué.\n",
                          EscapeForDisplay(outputs.jsonPath).c_str(), FailureText(failure).c_str());
            return false;
        }
    }
    if (options.eventLog) {
        FileFailure failure;
        outputs.eventLog = OpenEventLog(failure);
        if (!outputs.eventLog) {
            std::fwprintf(stderr, L"Journal Windows indisponible : source « %ls »\n%ls\nRien n'a été surveillé ni rejoué.\n",
                          kEventSourceName, FailureText(failure).c_str());
            return false;
        }
        outputs.registration = ReadEventSourceRegistration();
    }
    return true;
}

// Lignes d'en-tête qui annoncent les sorties actives et l'état de l'inscription de la source.
std::wstring OutputsHeader(const Outputs& outputs)
{
    std::wstring text;
    if (outputs.json) {
        text += L"Journal JSON : " + EscapeForDisplay(outputs.jsonPath) + L" (ajout).\n";
    }
    if (outputs.eventLog) {
        text += L"Journal Windows : journal Application, source « " + std::wstring(kEventSourceName) + L" ».";
        const RegistrationCheck& check = outputs.registration;
        switch (check.status) {
        case SourceRegistration::Registered:
            text += L" Textes lus dans " + EscapeForDisplay(check.messageFile) + L".\n";
            break;
        case SourceRegistration::OtherMessageFile:
            text += L"\n        Attention : la source est inscrite avec le fichier de messages « " +
                    EscapeForDisplay(check.messageFile) + L" », et non cet exécutable :\n"
                    L"        l'Observateur d'événements affichera les textes de ce fichier.\n";
            break;
        case SourceRegistration::NoMessageFile:
            text += L"\n        Attention : la source est inscrite sans fichier de messages : l'Observateur\n"
                    L"        d'événements n'affichera que les chaînes de chaque événement.\n";
            break;
        case SourceRegistration::NotRegistered:
            text += L"\n        Attention : source non inscrite. Les événements sont enregistrés, mais l'Observateur\n"
                    L"        d'événements n'affichera pas leur texte (inscription : New-EventLog, voir docs/journalisation.md).\n";
            break;
        case SourceRegistration::Unreadable:
            text += L"\n        Inscription de la source illisible" + KeyDiagnostic(check.errorCode, check.failedCall) +
                    L" : les événements sont publiés,\n        leur affichage n'est pas vérifié.\n";
            break;
        }
    }
    return text;
}

SessionStartInfo StartInfo(const Outputs& outputs, const DetectionContext& context, std::uint32_t windowSeconds, Origin origin)
{
    SessionStartInfo info;
    info.origin = origin;
    info.startedAt = PreciseNow();
    info.version = VersionNumber();
    info.build = BuildText();
    info.host = HostName();
    info.user = UserName();
    info.windowSeconds = windowSeconds;
    info.folders = context.folders;
    info.jsonPath = outputs.json ? outputs.jsonPath : std::wstring();
    info.eventLog = outputs.eventLog != nullptr;
    return info;
}

Journal MakeJournal(const Outputs& outputs, const DetectionContext& context, std::wstring replayFile)
{
    Journal journal(context.idPrefix, std::move(replayFile), outputs.jsonPath, PreciseNow);
    if (outputs.json) {
        journal.AddSink(*outputs.json);
    }
    if (outputs.eventLog) {
        journal.AddSink(*outputs.eventLog);
    }
    return journal;
}

// Code de sortie 4 si un enregistrement a été perdu par une sortie (choix C4).
// Fonction et code d'un inventaire impossible : code Win32 pour les services, HRESULT pour les tâches.
std::wstring InventoryFailure(const StartupInventory& inventory, StartupSource source)
{
    wchar_t code[32];
    std::swprintf(code, 32, source == StartupSource::Task ? L"code 0x%08lX" : L"erreur %lu", inventory.errorCode);
    return L"[" + inventory.failedCall + L", " + code + L"]";
}

StartupInventory CollectStartup(StartupSource source)
{
    return source == StartupSource::Service ? CollectServices() : CollectTasks();
}

const wchar_t* StartupWhat(StartupSource source)
{
    return source == StartupSource::Service ? L"Services" : L"Tâches planifiées";
}

// Suivi d'une source de l'étape 7 d'un cycle à l'autre : dernière lecture valide et panne en cours.
struct StartupWatch {
    std::optional<std::vector<StartupItem>> last;
    bool failing = false;
};

// Relit la source, affiche la référence, les changements ou la panne ; renvoie le nombre de changements.
std::size_t CheckStartup(StartupSource source, StartupWatch& watch)
{
    const StartupInventory inventory = CollectStartup(source);
    const std::wstring prefix = FormatFileTimeUtc(PreciseNow()) + L"  [réel]   ";
    if (!inventory.ok) {
        if (!watch.failing) {
            Print(prefix + L"ERREUR LECTURE     " + StartupWhat(source) + L"  " + InventoryFailure(inventory, source) + L"\n");
        }
        watch.failing = true;
        return 0;  // la dernière lecture valide reste la référence
    }
    if (watch.failing) {
        Print(prefix + L"LECTURE RÉTABLIE   " + StartupWhat(source) + L"\n");
        watch.failing = false;
    }
    std::size_t count = 0;
    if (!watch.last) {
        Print(prefix + L"RÉFÉRENCE          " + StartupWhat(source) + L" : " + std::to_wstring(inventory.items.size()) +
              L" (illisibles : " + std::to_wstring(inventory.unreadable) + L")\n");
    } else {
        for (const StartupChange& change : CompareStartupItems(*watch.last, inventory.items)) {
            const StartupItem& item = change.after ? *change.after : *change.before;
            Print(prefix + StartupChangeLabel(change) + L" " + EscapeForDisplay(item.name) + L"\n" + FormatStartupChangeDetail(change));
            ++count;
        }
    }
    watch.last = inventory.items;
    return count;
}

int ExitCode(const Journal& journal)
{
    return journal.LostAny() ? 4 : 0;
}

}  // namespace

int RunRunKeys(const Options& options)
{
    const std::vector<KeySnapshot> snapshots = ReadRegistryKeys(TargetsFor(options));

    PrintVersion();
    Print(L"Clés Run et RunOnce en lecture seule, avec les droits du compte courant.\n");
    std::size_t present = 0, absent = 0, failed = 0;
    for (const KeySnapshot& snapshot : snapshots) {
        const std::wstring diagnostic =
            snapshot.status == KeyStatus::Present ? std::wstring() : KeyDiagnostic(snapshot.errorCode, snapshot.failedCall);
        Print(L"\n" + EscapeForDisplay(snapshot.key) + L"\n  Lecture : " + FormatFileTimeUtc(snapshot.observedAt) + L"  " +
              KeyStateText(snapshot.status, snapshot.values.size()) + diagnostic + L"\n" + FormatValues(snapshot.values));
        ++(snapshot.status == KeyStatus::Present ? present : snapshot.status == KeyStatus::Absent ? absent : failed);
    }
    std::wprintf(L"\nClés : %zu présente(s), %zu absente(s), %zu en erreur.\n", present, absent, failed);
    return failed == 0 ? 0 : 1;
}

int RunStartupInventory(StartupSource source)
{
    const StartupInventory inventory = CollectStartup(source);
    const std::uint64_t at = PreciseNow();

    PrintVersion();
    Print(source == StartupSource::Service
              ? L"Services Windows (Win32) en lecture seule, avec les droits du compte courant.\n"
              : L"Tâches planifiées en lecture seule, tous les dossiers et tâches masquées compris, avec les droits du compte courant.\n");
    Print(L"Lecture : " + FormatFileTimeUtc(at) + L"\n\n");
    if (!inventory.ok) {
        Print(L"Inventaire impossible  " + InventoryFailure(inventory, source) + L"\n");
        return 1;
    }
    for (const StartupItem& item : inventory.items) {
        std::wstring line = L"  " + EscapeForDisplay(item.name);
        if (!item.label.empty() && item.label != item.name) {
            line += L" — " + EscapeForDisplay(item.label);
        }
        Print(line + L"\n        " + item.status + L" ; " + EscapeForDisplay(item.detail) + L"\n        " +
              (item.command.empty() ? std::wstring(L"(aucune commande)") : EscapeForDisplay(item.command)) + L"\n");
    }
    Print(L"\n" + std::wstring(StartupWhat(source)) + L" : " + std::to_wstring(inventory.items.size()) + L" ; illisibles : " +
          std::to_wstring(inventory.unreadable) + (source == StartupSource::Task ? L" (tâches ou dossiers)." : L".") + L"\n");
    return 0;
}

int RunMonitor(const Options& options)
{
    const std::vector<WatchedKey> targets = TargetsFor(options);
    const std::uint32_t interval = options.intervalSeconds.value_or(kDefaultIntervalSeconds);
    const std::uint32_t windowSeconds = options.windowSeconds.value_or(kDefaultWindowSeconds);

    PrintVersion();
    std::fflush(stdout);
    Outputs outputs;
    if (!OpenOutputs(options, outputs)) {
        return 3;
    }

    const UniqueHandle stop(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stop.valid()) {
        std::fwprintf(stderr, L"Surveillance impossible  [CreateEventW, erreur %lu]\n", GetLastError());
        return 1;
    }
    g_stopEvent = stop.get();
    // En cas d'échec, Ctrl+C arrête le processus sans bilan : la surveillance reste utilisable.
    (void)SetConsoleCtrlHandler(OnConsoleControl, TRUE);

    DetectionContext context;
    context.environment = ReadProcessEnvironment();
    context.folders = WatchedFoldersFrom(context.environment, ToLongPath);
    context.window = windowSeconds * kTicksPerSecond;
    context.idPrefix = AlertIdPrefix(PreciseNow(), RandomTag());
    context.longPath = ToLongPath;
    context.testKey = options.key.has_value();

    std::wprintf(L"Surveillance en lecture seule des processus et de %ls, une lecture toutes les %u s",
                 Plural(targets.size(), L"clé", L"clés").c_str(), interval);
    if (options.durationSeconds) {
        std::wprintf(L" pendant %u s.\n", *options.durationSeconds);
    } else {
        std::wprintf(L" jusqu'à Ctrl+C.\n");
    }
    if (options.key) {
        Print(L"Clé d'essai " + EscapeForDisplay(options.key->displayName) +
              L" surveillée à la place des clés Run : la règle R2 porte sur cette clé.\n");
    }
    // Étape 7 : services et tâches planifiées relus à chaque cycle, sauf avec --key (essai ciblé).
    const bool watchStartup = !options.key.has_value();
    if (watchStartup) {
        Print(L"Services et tâches planifiées : relus à chaque lecture ; ajouts, modifications et suppressions signalés.\n");
    }
    Print(FormatDetectionContext(context, windowSeconds, true));
    Print(OutputsHeader(outputs));
    Print(L"Premier cycle : référence des clés et examen de tous les processus. Ensuite, seuls les changements,\n"
          L"les erreurs, les alertes et les notes s'affichent.\n\n");

    Journal journal = MakeJournal(outputs, context, std::wstring());
    if (journal.active()) {
        SessionStartInfo start = StartInfo(outputs, context, windowSeconds, Origin::Live);
        start.intervalSeconds = interval;
        start.durationSeconds = options.durationSeconds;
        for (const WatchedKey& target : targets) {
            start.keys.push_back(target.displayName);
        }
        start.testKey = context.testKey;
        Print(journal.SessionStart(start));
    }
    const FindingHook publish = journal.active() ? FindingHook([&](const Finding& finding, std::size_t) { return journal.Publish(finding); })
                                                 : FindingHook();

    ProcessWatcher watcher;
    RunKeyTracker tracker;
    DetectionEngine engine(context, Origin::Live);
    SnapshotHealth snapshotHealth;
    ReportTotals totals;

    StartupWatch services, tasks;
    std::size_t startupChanges = 0;

    // Un cycle : les processus d'abord, puis les clés. Dans un même cycle, R1 précède donc R2.
    const auto runCycle = [&]() {
        const ProcessInventory inventory = watcher.Collect();
        if (CheckSnapshot(inventory, snapshotHealth, totals)) {
            Print(FormatFindings(engine.OnProcesses(inventory.snapshotTime, inventory.processes), totals, 0, publish));
        }
        for (const RunKeyEvent& event : tracker.Update(ReadRegistryKeys(targets))) {
            Print(FormatRunKeyEvent(event, Origin::Live, totals));
            Print(FormatFindings(engine.OnRunKeyEvent(event), totals, 0, publish));
        }
        if (watchStartup) {
            startupChanges += CheckStartup(StartupSource::Service, services);
            startupChanges += CheckStartup(StartupSource::Task, tasks);
        }
        ++totals.reads;
        std::fflush(stdout);
    };

    const ULONGLONG start = GetTickCount64();
    runCycle();

    // Échéances calculées depuis le départ : la durée d'un cycle ne décale pas les suivants.
    const wchar_t* ending = L"Fin de la durée prévue.";
    const char* endingCode = "duration";
    for (std::uint64_t cycle = 1;; ++cycle) {
        const std::uint64_t offsetSeconds = cycle * interval;
        if (options.durationSeconds && offsetSeconds > *options.durationSeconds) {
            break;
        }
        const ULONGLONG due = start + offsetSeconds * 1000;
        const ULONGLONG now = GetTickCount64();
        const DWORD wait = due > now ? static_cast<DWORD>(due - now) : 0;
        const DWORD waited = WaitForSingleObject(stop.get(), wait);
        if (waited == WAIT_OBJECT_0) {
            ending = L"Arrêt demandé (Ctrl+C).";
            endingCode = "ctrl_c";
            break;
        }
        if (waited != WAIT_TIMEOUT) {
            std::fwprintf(stderr, L"Surveillance interrompue  [WaitForSingleObject, erreur %lu]\n", GetLastError());
            ending = L"Surveillance interrompue.";
            endingCode = "interrupted";
            break;
        }
        runCycle();
    }

    (void)SetConsoleCtrlHandler(OnConsoleControl, FALSE);
    g_stopEvent = nullptr;
    std::wprintf(L"\n%ls\n", ending);
    Print(FormatTotals(totals, engine.instancesExamined(), L"lecture (référence comprise)", L"lectures (référence comprise)"));
    if (watchStartup) {
        Print(L"Services et tâches planifiées : " + Plural(startupChanges, L"changement signalé", L"changements signalés") + L".\n");
    }
    if (journal.active()) {
        SessionEndInfo end;
        end.endedAt = PreciseNow();
        end.ending = endingCode;
        end.totals = ToSessionTotals(totals, engine.instancesExamined());
        Print(journal.SessionEnd(end));
        Print(journal.Summary());
    }
    return ExitCode(journal);
}

int RunReplay(const Options& options)
{
    // Observation O3 : la version d'abord, même si le fichier est refusé, pour que la sortie conservée
    // identifie le binaire. Vidée avant un éventuel message sur la sortie d'erreur.
    PrintVersion();
    std::fflush(stdout);

    const std::wstring path = ResolveFullPath(options.replayPath);
    const ReplayParseResult parsed = LoadReplayFile(path);
    if (!parsed.ok) {
        std::fwprintf(stderr, L"Fichier de rejeu refusé : %ls\n%ls\nAucun état n'a été rejoué.\n",
                      EscapeForDisplay(path).c_str(), parsed.error.c_str());
        return 1;
    }

    const std::uint32_t windowSeconds = options.windowSeconds.value_or(kDefaultWindowSeconds);
    const DetectionContext context = ReplayContext(parsed, windowSeconds * kTicksPerSecond, AlertIdPrefix(PreciseNow(), RandomTag()));
    Print(L"Rejeu du fichier : " + EscapeForDisplay(path) + L"\n");
    std::fflush(stdout);

    Outputs outputs;
    if (!OpenOutputs(options, outputs)) {
        return 3;
    }
    Journal journal = MakeJournal(outputs, context, path);
    if (journal.active()) {
        Print(OutputsHeader(outputs));
        SessionStartInfo start = StartInfo(outputs, context, windowSeconds, Origin::Replay);
        start.replayStates = parsed.states.size();
        Print(journal.SessionStart(start));
    }
    const FindingHook publish = journal.active()
                                    ? FindingHook([&](const Finding& finding, std::size_t line) { return journal.Publish(finding, line); })
                                    : FindingHook();

    ReplayOutcome outcome;
    Print(FormatReplay(parsed, context, windowSeconds, publish, &outcome));
    if (journal.active()) {
        SessionEndInfo end;
        end.endedAt = PreciseNow();
        end.ending = "complete";
        end.totals = ToSessionTotals(outcome.totals, outcome.instancesExamined);
        Print(journal.SessionEnd(end));
        Print(journal.Summary());
    }
    return ExitCode(journal);
}

int RunExport(const Options& options)
{
    PrintVersion();
    std::fflush(stdout);

    const std::wstring input = ResolveFullPath(options.exportPath);
    const std::wstring output = ResolveFullPath(options.outputPath);
    std::string content;
    FileFailure failure;
    if (!ReadWholeFile(input, kMaxJournalBytes, content, failure)) {
        std::fwprintf(stderr, L"Journal illisible : %ls\n%ls\nAucun export.\n", EscapeForDisplay(input).c_str(),
                      FailureText(failure).c_str());
        return 1;
    }
    const JournalExport result = ExportJournal(content);
    if (!result.ok) {
        std::fwprintf(stderr, L"Journal refusé : %ls\n%ls\nAucun export.\n", EscapeForDisplay(input).c_str(), result.error.c_str());
        return 1;
    }
    if (!WriteNewFile(output, result.array, failure)) {
        const bool exists = failure.code == ERROR_FILE_EXISTS || failure.code == ERROR_ALREADY_EXISTS;
        std::fwprintf(stderr, L"Export impossible : %ls\n%ls\n", EscapeForDisplay(output).c_str(),
                      exists ? L"Le fichier existe déjà : un export n'écrase jamais un fichier." : FailureText(failure).c_str());
        return 3;
    }
    Print(L"Journal relu : " + EscapeForDisplay(input) + L"\nTableau JSON : " + EscapeForDisplay(output) + L"\n" +
          Plural(result.records, L"enregistrement", L"enregistrements") + L" : " + Plural(result.alerts, L"alerte", L"alertes") +
          L", " + Plural(result.notes, L"note", L"notes") + L", " +
          Plural(result.sessions, L"début de session", L"débuts de session") + L", " +
          Plural(result.outputEvents, L"panne ou rétablissement de sortie", L"pannes ou rétablissements de sortie") + L".\n" +
          L"Tableau écrit : " + std::to_wstring(result.array.size()) + L" octets.\n");
    return 0;
}
