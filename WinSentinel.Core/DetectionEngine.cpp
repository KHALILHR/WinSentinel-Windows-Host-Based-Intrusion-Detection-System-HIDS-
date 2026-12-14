#include "DetectionEngine.h"

#include "Text.h"
#include "TimeFormat.h"
#include "WindowsPath.h"

#include <algorithm>
#include <cwchar>
#include <iterator>
#include <utility>

namespace {

// 2026-11-30T09:00:00.000Z → 20261130T090000Z
std::wstring CompactUtc(std::uint64_t ticks)
{
    const std::wstring iso = FormatFileTimeUtc(ticks);
    std::wstring compact;
    for (const wchar_t c : iso.substr(0, 19)) {
        if (c != L'-' && c != L':') {
            compact += c;
        }
    }
    return compact + L"Z";
}

}  // namespace

std::vector<WatchedFolder> WatchedFoldersFrom(const Environment& environment, const LongPathResolver& longPath)
{
    std::vector<WatchedFolder> folders;
    for (const wchar_t* name : {L"TEMP", L"TMP", L"APPDATA"}) {
        const std::wstring* value = environment.Find(name);
        if (!value || !IsAbsoluteWindowsPath(*value)) {
            continue;
        }
        const std::wstring path = NormalizeWindowsPath(longPath ? longPath(*value) : *value);
        const std::wstring key = FoldCaseForComparison(path);
        const bool known = std::any_of(folders.begin(), folders.end(),
                                       [&](const WatchedFolder& folder) { return PathKey(folder.path) == key; });
        if (!known) {
            folders.push_back({L"%" + std::wstring(name) + L"%", path});
        }
    }
    return folders;
}

std::wstring AlertIdPrefix(std::uint64_t startTicks, std::uint16_t tag)
{
    wchar_t hex[8];
    std::swprintf(hex, std::size(hex), L"%04X", static_cast<unsigned>(tag));
    return L"WS-" + CompactUtc(startTicks) + L"-" + hex;
}

DetectionEngine::DetectionEngine(DetectionContext context, Origin origin)
    : context_(std::move(context)), origin_(origin)
{
}

std::uint64_t DetectionEngine::Advance(std::uint64_t observedAt)
{
    // Une horloge système qui recule ne doit ni réordonner les alertes ni fausser la fenêtre.
    lastTime_ = std::max(lastTime_, observedAt);
    for (std::deque<Recent>* recent : {&recentProcessAlerts_, &recentRunAlerts_}) {
        while (!recent->empty() && lastTime_ - recent->front().at > context_.window) {
            recent->pop_front();
        }
    }
    return lastTime_;
}

std::wstring DetectionEngine::NextId()
{
    wchar_t number[24];
    std::swprintf(number, std::size(number), L"%04llu", static_cast<unsigned long long>(++sequence_));
    return context_.idPrefix + L"-" + number;
}

std::wstring DetectionEngine::NextNoteId()
{
    wchar_t number[24];
    std::swprintf(number, std::size(number), L"N%04llu", static_cast<unsigned long long>(++noteSequence_));
    return context_.idPrefix + L"-" + number;
}

std::wstring DetectionEngine::LongPath(const std::wstring& path) const
{
    return context_.longPath ? context_.longPath(path) : path;
}

std::optional<ProcessEvidence> DetectionEngine::EvidenceFor(const ProcessObservation& process) const
{
    const SignatureStatus status = process.image.signature.status;
    if (!process.imagePath || status == SignatureStatus::Valid || status == SignatureStatus::NotChecked) {
        return std::nullopt;
    }
    const std::wstring normalized = NormalizeWindowsPath(LongPath(*process.imagePath));
    for (const WatchedFolder& folder : context_.folders) {
        if (IsUnderFolder(normalized, folder.path)) {
            ProcessEvidence evidence;
            evidence.pid = process.pid;
            evidence.parentPid = process.parentPid;
            evidence.name = process.name;
            evidence.creationTime = process.creationTime;
            evidence.imagePath = *process.imagePath;
            evidence.normalizedPath = normalized;
            evidence.folderLabel = folder.label;
            evidence.folderPath = folder.path;
            evidence.image = process.image;
            return evidence;
        }
    }
    return std::nullopt;
}

std::vector<Finding> DetectionEngine::OnProcesses(std::uint64_t observedAt, const std::vector<ProcessObservation>& processes)
{
    std::vector<Finding> findings;
    const std::uint64_t now = Advance(observedAt);
    std::vector<InstanceKey> current;
    current.reserve(processes.size());

    for (const ProcessObservation& process : processes) {
        InstanceKey key{process.pid, process.creationTime, process.imagePath ? PathKey(*process.imagePath) : std::wstring()};
        const bool known = std::find(seen_.begin(), seen_.end(), key) != seen_.end();
        current.push_back(std::move(key));
        if (known) {
            continue;
        }
        ++instancesExamined_;

        std::optional<ProcessEvidence> evidence = EvidenceFor(process);
        if (!evidence) {
            continue;
        }
        const SignatureStatus status = process.image.signature.status;
        if (status != SignatureStatus::Unsigned) {
            Note note;
            note.id = NextNoteId();
            note.kind = status == SignatureStatus::Invalid ? NoteKind::SignatureInvalid : NoteKind::SignatureUndetermined;
            note.timestamp = now;
            note.message = status == SignatureStatus::Invalid
                               ? L"Signature invalide sous " + evidence->folderLabel + L" : hors du champ de R1, qui vise les fichiers explicitement non signés"
                               : L"Signature indéterminée sous " + evidence->folderLabel + L" : R1 ne conclut pas sans vérification aboutie";
            note.source = origin_;
            note.process = std::move(*evidence);
            findings.emplace_back(std::move(note));
            continue;
        }

        Alert alert;
        alert.id = NextId();
        alert.timestamp = now;
        alert.rule = RuleId::R1;
        alert.severity = Severity::Medium;
        alert.message = L"Exécutable non signé sous " + evidence->folderLabel;
        alert.source = origin_;

        Recent recent;
        recent.id = alert.id;
        recent.at = now;
        recent.pathKey = FoldCaseForComparison(evidence->normalizedPath);
        recent.path = evidence->normalizedPath;
        recent.folderLabel = evidence->folderLabel;
        recent.pid = process.pid;

        alert.process = std::move(*evidence);
        findings.emplace_back(std::move(alert));
        Correlate(recent, true, now, findings);
        recentProcessAlerts_.push_back(std::move(recent));
    }
    seen_ = std::move(current);
    return findings;
}

std::vector<Finding> DetectionEngine::OnRunKeyEvent(const RunKeyEvent& event)
{
    std::vector<Finding> findings;
    if ((event.kind != RunKeyEventKind::Added && event.kind != RunKeyEventKind::Modified) || !event.after) {
        return findings;
    }
    const std::uint64_t now = Advance(event.observedAt);

    RunValueEvidence evidence;
    evidence.change = event.kind;
    evidence.key = event.key;
    evidence.valueName = event.valueName;
    evidence.before = event.before;
    evidence.after = *event.after;
    evidence.previousValidAt = event.referenceAt;
    evidence.target = AnalyzeRunTarget(event.after->type, event.after->data, context_.environment);
    const bool determined = evidence.target.status == TargetStatus::Determined;
    if (determined) {
        evidence.target.path = NormalizeWindowsPath(LongPath(evidence.target.path));
    }

    const bool added = event.kind == RunKeyEventKind::Added;
    Alert alert;
    alert.id = NextId();
    alert.timestamp = now;
    alert.rule = RuleId::R2;
    alert.severity = Severity::Medium;
    if (context_.testKey) {
        alert.message = added ? L"Valeur ajoutée dans la clé d'essai, surveillée à la place des clés Run"
                              : L"Valeur modifiée dans la clé d'essai, surveillée à la place des clés Run";
    } else {
        // Clé RunOnce (étape 7) : même règle, libellé distinct.
        const std::wstring suffix = L"\\RunOnce";
        const bool runOnce = event.key.size() >= suffix.size() &&
                             FoldCaseForComparison(event.key.substr(event.key.size() - suffix.size())) == FoldCaseForComparison(suffix);
        if (runOnce) {
            alert.message = added ? L"Valeur RunOnce ajoutée" : L"Valeur RunOnce modifiée";
        } else {
            alert.message = added ? L"Valeur Run ajoutée" : L"Valeur Run modifiée";
        }
    }
    alert.source = origin_;

    Recent recent;
    recent.id = alert.id;
    recent.at = now;
    recent.pathKey = determined ? FoldCaseForComparison(evidence.target.path) : std::wstring();
    recent.path = evidence.target.path;
    recent.key = event.key;
    recent.valueName = event.valueName;

    alert.runValue = std::move(evidence);
    findings.emplace_back(std::move(alert));
    // Une cible ambiguë n'est jamais rapprochée : elle n'entre pas dans la fenêtre de R3.
    if (determined) {
        Correlate(recent, false, now, findings);
        recentRunAlerts_.push_back(std::move(recent));
    }
    return findings;
}

void DetectionEngine::Correlate(const Recent& added, bool addedIsProcess, std::uint64_t now, std::vector<Finding>& findings)
{
    const std::deque<Recent>& others = addedIsProcess ? recentRunAlerts_ : recentProcessAlerts_;
    for (const Recent& other : others) {
        // Les observations arrivent dans l'ordre du temps : now >= other.at.
        if (other.pathKey != added.pathKey || now - other.at > context_.window) {
            continue;
        }
        const Recent& process = addedIsProcess ? added : other;
        const Recent& run = addedIsProcess ? other : added;

        Alert alert;
        alert.id = NextId();
        alert.timestamp = now;
        alert.rule = RuleId::R3;
        alert.severity = Severity::High;
        alert.message = L"Même exécutable lancé depuis " + process.folderLabel +
                        (context_.testKey ? L" et inscrit dans la clé d'essai" : L" et inscrit au démarrage");
        alert.source = origin_;

        CorrelationEvidence evidence;
        evidence.processAlertId = process.id;
        evidence.processAlertAt = process.at;
        evidence.runAlertId = run.id;
        evidence.runAlertAt = run.at;
        evidence.window = context_.window;
        evidence.path = process.path;
        evidence.pid = process.pid;
        evidence.key = run.key;
        evidence.valueName = run.valueName;
        alert.correlation = std::move(evidence);
        alert.relatedAlerts = {process.id, run.id};
        findings.emplace_back(std::move(alert));
    }
}

DetectionContext ReplayContext(const ReplayParseResult& parsed, std::uint64_t window, std::wstring idPrefix)
{
    DetectionContext context;
    if (parsed.environment) {
        context.environment = *parsed.environment;
        context.folders = WatchedFoldersFrom(context.environment, {});
    }
    context.window = window;
    context.idPrefix = std::move(idPrefix);
    return context;
}

ReplaySession::ReplaySession(DetectionContext context) : engine_(std::move(context), Origin::Replay)
{
}

ReplayStepResult ReplaySession::Apply(const ReplayState& state)
{
    ReplayStepResult result;
    if (state.kind == ReplayKind::Processes) {
        result.processFindings = engine_.OnProcesses(state.observedAt, state.processes);
        return result;
    }
    result.events = tracker_.Update(state.keys);
    for (const RunKeyEvent& event : result.events) {
        result.eventFindings.push_back(engine_.OnRunKeyEvent(event));
    }
    return result;
}
