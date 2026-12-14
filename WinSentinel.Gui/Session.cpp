#include "Session.h"

#include "AlertJson.h"
#include "DetectionEngine.h"
#include "Journal.h"
#include "PathUtils.h"
#include "ReplayFile.h"
#include "RunKeys.h"
#include "StartupItems.h"
#include "Text.h"
#include "TimeFormat.h"
#include "ViewModel.h"

#include "../WinSentinel/Console.h"
#include "../WinSentinel/FileInspector.h"
#include "../WinSentinel/JournalOutputs.h"
#include "../WinSentinel/LiveContext.h"
#include "../WinSentinel/ProcessCollector.h"
#include "../WinSentinel/RegistryCollector.h"
#include "../WinSentinel/StartupCollector.h"
#include "../WinSentinel/Win32Util.h"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <memory>
#include <utility>
#include <variant>
#include <vector>

// Les fonctions de ce fichier reprennent celles de WinSentinel/MonitorCommands.cpp, internes à l'agent :
// toute évolution de la surveillance ou du rejeu de l'agent doit être reportée ici.

namespace {

std::wstring VersionLine()
{
    return L"WinSentinel " + std::wstring(VersionNumber()) + L" (" + BuildText() + L"), interface graphique\n";
}

// État du cliché des processus d'un cycle à l'autre, pour signaler une erreur une seule fois.
struct SnapshotHealth {
    bool inError = false;
    std::uint32_t errorCode = 0;
    std::wstring failedCall;
};

// Un cliché impossible ou partiel n'est pas évalué : les processus manquants passeraient pour terminés,
// puis seraient signalés une seconde fois au cliché suivant.
bool CheckSnapshot(const ProcessInventory& inventory, SnapshotHealth& health, ReportTotals& totals, std::wstring& text)
{
    const std::wstring head = FormatFileTimeUtc(inventory.snapshotTime) + L"  " + OriginTag(Origin::Live) + L"  ";
    const ReadResult& read = inventory.snapshot;
    if (read.status != ReadStatus::Ok) {
        if (!health.inError || health.errorCode != read.errorCode || health.failedCall != read.failedCall) {
            text += head + L"LECTURE EN ERREUR  processus" + Diagnostic(read) + L"\n        Cliché " +
                    (inventory.processes.empty() ? L"impossible" : L"partiel") +
                    L", non évalué : les règles portent sur le prochain cliché complet.\n";
            ++totals.errors;
        }
        health = {true, read.errorCode, read.failedCall};
        return false;
    }
    if (health.inError) {
        text += head + L"LECTURE RÉTABLIE   processus\n";
        health.inError = false;
    }
    return true;
}

// Sorties demandées : journal JSON et journal Windows.
struct Outputs {
    std::unique_ptr<JsonFileSink> json;
    std::unique_ptr<EventLogSink> eventLog;
    std::wstring jsonPath;  // chemin complet
    RegistrationCheck registration;
};

// Choix C4 de l'agent : une sortie demandée mais impossible à ouvrir empêche de démarrer.
bool OpenOutputs(const std::wstring& jsonPath, bool eventLog, Outputs& outputs, std::wstring& error)
{
    if (!jsonPath.empty()) {
        outputs.jsonPath = ResolveFullPath(jsonPath);
        FileFailure failure;
        outputs.json = OpenJsonFile(outputs.jsonPath, failure);
        if (!outputs.json) {
            error = L"Journal JSON indisponible : " + EscapeForDisplay(outputs.jsonPath) + L"\n" + FailureText(failure) +
                    L"\nRien n'a été surveillé ni rejoué.\n";
            return false;
        }
    }
    if (eventLog) {
        FileFailure failure;
        outputs.eventLog = OpenEventLog(failure);
        if (!outputs.eventLog) {
            error = L"Journal Windows indisponible : source « " + std::wstring(kEventSourceName) + L" »\n" +
                    FailureText(failure) + L"\nRien n'a été surveillé ni rejoué.\n";
            return false;
        }
        outputs.registration = ReadEventSourceRegistration();
    }
    return true;
}

// En-tête des sorties actives et de l'inscription de la source. Seule différence avec l'agent : une source
// inscrite avec WinSentinel.exe n'est pas signalée, l'agent et l'interface ayant la même table de messages.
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
            if (EqualsIgnoreCase(FileNameFromPath(check.messageFile), L"WinSentinel.exe")) {
                text += L" Textes lus dans " + EscapeForDisplay(check.messageFile) +
                        L"\n        (l'agent, dont la table de messages est celle de l'interface).\n";
            } else {
                text += L"\n        Attention : la source est inscrite avec le fichier de messages « " +
                        EscapeForDisplay(check.messageFile) + L" », et non cet exécutable :\n"
                        L"        l'Observateur d'événements affichera les textes de ce fichier.\n";
            }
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
    info.build = BuildText() + L", interface graphique";  // distingue les sessions de l'interface dans les journaux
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

// Fonction et code d'un inventaire impossible : code Win32 pour les services, HRESULT pour les tâches.
std::wstring InventoryFailure(const StartupInventory& inventory, StartupSource source)
{
    wchar_t code[32];
    std::swprintf(code, 32, source == StartupSource::Task ? L"code 0x%08lX" : L"erreur %lu", inventory.errorCode);
    return L"[" + inventory.failedCall + L", " + code + L"]";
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

// Relit la source, ajoute la référence, les changements ou la panne ; renvoie le nombre de changements.
std::size_t CheckStartup(StartupSource source, StartupWatch& watch, std::wstring& text)
{
    const StartupInventory inventory = source == StartupSource::Service ? CollectServices() : CollectTasks();
    const std::wstring prefix = FormatFileTimeUtc(PreciseNow()) + L"  [réel]   ";
    if (!inventory.ok) {
        if (!watch.failing) {
            text += prefix + L"ERREUR LECTURE     " + StartupWhat(source) + L"  " + InventoryFailure(inventory, source) + L"\n";
        }
        watch.failing = true;
        return 0;  // la dernière lecture valide reste la référence
    }
    if (watch.failing) {
        text += prefix + L"LECTURE RÉTABLIE   " + StartupWhat(source) + L"\n";
        watch.failing = false;
    }
    std::size_t count = 0;
    if (!watch.last) {
        text += prefix + L"RÉFÉRENCE          " + StartupWhat(source) + L" : " + std::to_wstring(inventory.items.size()) +
                L" (illisibles : " + std::to_wstring(inventory.unreadable) + L")\n";
    } else {
        for (const StartupChange& change : CompareStartupItems(*watch.last, inventory.items)) {
            const StartupItem& item = change.after ? *change.after : *change.before;
            text += prefix + StartupChangeLabel(change) + L" " + EscapeForDisplay(item.name) + L"\n" + FormatStartupChangeDetail(change);
            ++count;
        }
    }
    watch.last = inventory.items;
    return count;
}

// Panneau de détail d'un constat : le bloc de la console, puis l'enregistrement JSON produit par la même
// sérialisation que les journaux (AlertRecord, NoteRecord).
std::wstring FindingDetail(const Finding& finding, const RecordContext& context, bool logged)
{
    ReportTotals scratch;
    std::wstring text = FormatFindings(std::vector<Finding>{finding}, scratch);
    const std::string record = std::holds_alternative<Alert>(finding) ? AlertRecord(std::get<Alert>(finding), context)
                                                                       : NoteRecord(std::get<Note>(finding), context);
    const nlohmann::ordered_json parsed = nlohmann::ordered_json::parse(record, nullptr, false);
    const std::string pretty = parsed.is_discarded() ? record : parsed.dump(2, ' ', false, nlohmann::ordered_json::error_handler_t::replace);
    text += logged ? L"\nEnregistrement JSON (aperçu de la ligne publiée dans les journaux demandés ; l'heure\n"
                     L"recorded_utc du journal peut différer d'une milliseconde) :\n"
                   : L"\nEnregistrement JSON (aperçu : aucun journal n'est demandé pour cette session) :\n";
    text += EscapeLines(Utf8ToWide(pretty).value_or(L"<UTF-8 invalide>"));
    return text;
}

}  // namespace

int RunMonitorSession(const MonitorSettings& settings, HANDLE stop, SessionObserver& observer)
{
    const std::vector<WatchedKey> targets = settings.key ? std::vector<WatchedKey>{ToWatchedKey(*settings.key)} : DefaultRunKeys();
    const std::uint32_t interval = settings.intervalSeconds;
    const std::uint32_t windowSeconds = settings.windowSeconds;

    observer.OnText(VersionLine());
    Outputs outputs;
    std::wstring error;
    if (!OpenOutputs(settings.jsonPath, settings.eventLog, outputs, error)) {
        observer.OnText(error);
        return 3;
    }

    DetectionContext context;
    context.environment = ReadProcessEnvironment();
    context.folders = WatchedFoldersFrom(context.environment, ToLongPath);
    context.window = windowSeconds * kTicksPerSecond;
    context.idPrefix = AlertIdPrefix(PreciseNow(), RandomTag());
    context.longPath = ToLongPath;
    context.testKey = settings.key.has_value();

    std::wstring text = L"Surveillance en lecture seule des processus et de " + Plural(targets.size(), L"clé", L"clés") +
                        L", une lecture toutes les " + std::to_wstring(interval) + L" s";
    text += settings.durationSeconds ? L" pendant " + std::to_wstring(*settings.durationSeconds) + L" s.\n"
                                     : std::wstring(L" jusqu'à l'arrêt (bouton Arrêter).\n");
    if (settings.key) {
        text += L"Clé d'essai " + EscapeForDisplay(settings.key->displayName) +
                L" surveillée à la place des clés Run : la règle R2 porte sur cette clé.\n";
    }
    // Étape 7 : services et tâches planifiées relus à chaque cycle, sauf avec une clé d'essai.
    const bool watchStartup = !settings.key.has_value();
    if (watchStartup) {
        text += L"Services et tâches planifiées : relus à chaque lecture ; ajouts, modifications et suppressions signalés.\n";
    }
    text += FormatDetectionContext(context, windowSeconds, true);
    text += OutputsHeader(outputs);
    text += L"Premier cycle : référence des clés et examen de tous les processus. Ensuite, seuls les changements,\n"
            L"les erreurs, les alertes et les notes s'affichent.\n\n";

    Journal journal = MakeJournal(outputs, context, std::wstring());
    if (journal.active()) {
        SessionStartInfo start = StartInfo(outputs, context, windowSeconds, Origin::Live);
        start.intervalSeconds = interval;
        start.durationSeconds = settings.durationSeconds;
        for (const WatchedKey& target : targets) {
            start.keys.push_back(target.displayName);
        }
        start.testKey = context.testKey;
        text += journal.SessionStart(start);
    }
    observer.OnText(std::move(text));

    // Sans journal, le texte renvoyé est vide : la console reste celle de l'agent sans --json ni --eventlog.
    const FindingHook publish = [&](const Finding& finding, std::size_t) {
        observer.OnFinding(finding, FindingDetail(finding, RecordContext{context.idPrefix, PreciseNow(), {}, 0}, journal.active()));
        return journal.active() ? journal.Publish(finding) : std::wstring();
    };

    ProcessWatcher watcher;
    RunKeyTracker tracker;
    DetectionEngine engine(context, Origin::Live);
    SnapshotHealth snapshotHealth;
    ReportTotals totals;
    StartupWatch services, tasks;
    std::size_t startupChanges = 0;

    // Un cycle : les processus d'abord, puis les clés. Dans un même cycle, R1 précède donc R2.
    const auto runCycle = [&]() {
        std::wstring cycle;
        const ProcessInventory inventory = watcher.Collect();
        if (CheckSnapshot(inventory, snapshotHealth, totals, cycle)) {
            cycle += FormatFindings(engine.OnProcesses(inventory.snapshotTime, inventory.processes), totals, 0, publish);
        }
        for (const RunKeyEvent& event : tracker.Update(ReadRegistryKeys(targets))) {
            cycle += FormatRunKeyEvent(event, Origin::Live, totals);
            cycle += FormatFindings(engine.OnRunKeyEvent(event), totals, 0, publish);
        }
        if (watchStartup) {
            startupChanges += CheckStartup(StartupSource::Service, services, cycle);
            startupChanges += CheckStartup(StartupSource::Task, tasks, cycle);
        }
        ++totals.reads;
        if (!cycle.empty()) {
            observer.OnText(std::move(cycle));
        }
        observer.OnProgress(SessionProgress{totals, engine.instancesExamined(), startupChanges});
    };

    const ULONGLONG start = GetTickCount64();
    runCycle();

    // Échéances calculées depuis le départ : la durée d'un cycle ne décale pas les suivants.
    std::wstring ending = L"Fin de la durée prévue.";
    const char* endingCode = "duration";
    for (std::uint64_t cycle = 1;; ++cycle) {
        const std::uint64_t offsetSeconds = cycle * interval;
        if (settings.durationSeconds && offsetSeconds > *settings.durationSeconds) {
            break;
        }
        const ULONGLONG due = start + offsetSeconds * 1000;
        const ULONGLONG now = GetTickCount64();
        const DWORD wait = due > now ? static_cast<DWORD>(due - now) : 0;
        const DWORD waited = WaitForSingleObject(stop, wait);
        if (waited == WAIT_OBJECT_0) {
            ending = L"Arrêt demandé (bouton Arrêter).";
            endingCode = "ctrl_c";
            break;
        }
        if (waited != WAIT_TIMEOUT) {
            observer.OnText(L"Surveillance interrompue  [WaitForSingleObject, erreur " + std::to_wstring(GetLastError()) + L"]\n");
            ending = L"Surveillance interrompue.";
            endingCode = "interrupted";
            break;
        }
        runCycle();
    }

    std::wstring end = L"\n" + ending + L"\n" +
                       FormatTotals(totals, engine.instancesExamined(), L"lecture (référence comprise)", L"lectures (référence comprise)");
    if (watchStartup) {
        end += L"Services et tâches planifiées : " + Plural(startupChanges, L"changement signalé", L"changements signalés") + L".\n";
    }
    if (journal.active()) {
        SessionEndInfo endInfo;
        endInfo.endedAt = PreciseNow();
        endInfo.ending = endingCode;
        endInfo.totals = ToSessionTotals(totals, engine.instancesExamined());
        end += journal.SessionEnd(endInfo);
        end += journal.Summary();
    }
    observer.OnText(std::move(end));
    return journal.LostAny() ? 4 : 0;
}

int RunReplaySession(const ReplaySettings& settings, SessionObserver& observer)
{
    observer.OnText(VersionLine());

    const std::wstring path = ResolveFullPath(settings.replayPath);
    const ReplayParseResult parsed = LoadReplayFile(path);
    if (!parsed.ok) {
        observer.OnText(L"Fichier de rejeu refusé : " + EscapeForDisplay(path) + L"\n" + parsed.error + L"\nAucun état n'a été rejoué.\n");
        return 1;
    }

    const std::uint32_t windowSeconds = settings.windowSeconds;
    const DetectionContext context = ReplayContext(parsed, windowSeconds * kTicksPerSecond, AlertIdPrefix(PreciseNow(), RandomTag()));
    std::wstring text = L"Rejeu du fichier : " + EscapeForDisplay(path) + L"\n";

    Outputs outputs;
    std::wstring error;
    if (!OpenOutputs(settings.jsonPath, settings.eventLog, outputs, error)) {
        observer.OnText(text + error);
        return 3;
    }
    Journal journal = MakeJournal(outputs, context, path);
    if (journal.active()) {
        text += OutputsHeader(outputs);
        SessionStartInfo start = StartInfo(outputs, context, windowSeconds, Origin::Replay);
        start.replayStates = parsed.states.size();
        text += journal.SessionStart(start);
    }
    observer.OnText(std::move(text));

    const FindingHook publish = [&](const Finding& finding, std::size_t line) {
        observer.OnFinding(finding, FindingDetail(finding, RecordContext{context.idPrefix, PreciseNow(), path, line}, journal.active()));
        return journal.active() ? journal.Publish(finding, line) : std::wstring();
    };

    ReplayOutcome outcome;
    std::wstring body = FormatReplay(parsed, context, windowSeconds, publish, &outcome);
    if (journal.active()) {
        SessionEndInfo end;
        end.endedAt = PreciseNow();
        end.ending = "complete";
        end.totals = ToSessionTotals(outcome.totals, outcome.instancesExamined);
        body += journal.SessionEnd(end);
        body += journal.Summary();
    }
    observer.OnText(std::move(body));
    observer.OnProgress(SessionProgress{outcome.totals, outcome.instancesExamined, 0});
    return journal.LostAny() ? 4 : 0;
}

std::wstring ExitCodeText(int code)
{
    switch (code) {
    case 0: return L"terminé";
    case 1: return L"fichier refusé ou illisible";
    case 3: return L"journal demandé impossible à ouvrir : rien n'a été surveillé ni rejoué";
    case 4: return L"au moins un enregistrement perdu par un journal";
    default: return L"code " + std::to_wstring(code);
    }
}
