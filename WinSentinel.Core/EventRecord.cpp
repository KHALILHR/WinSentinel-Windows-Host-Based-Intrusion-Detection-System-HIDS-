#include "EventRecord.h"

#include "RegistryData.h"
#include "Text.h"
#include "TimeFormat.h"
#include "WindowsPath.h"

#include <algorithm>
#include <cwctype>
#include <utility>

namespace {

std::wstring Count(std::size_t count, const wchar_t* singular, const wchar_t* plural)
{
    return std::to_wstring(count) + L" " + (count > 1 ? plural : singular);
}

const wchar_t* OriginText(Origin origin)
{
    return origin == Origin::Live ? L"réel" : L"rejeu";
}

// Les enregistrements sont produits par WideToUtf8 : la conversion inverse aboutit toujours.
std::wstring JsonText(const std::string& json)
{
    return Utf8ToWide(json).value_or(L"<enregistrement JSON illisible>");
}

std::wstring FoldersText(const std::vector<WatchedFolder>& folders)
{
    if (folders.empty()) {
        return L"Dossiers surveillés (R1) : aucun, R1 inactive.";
    }
    std::wstring text = L"Dossiers surveillés (R1) :";
    for (std::size_t i = 0; i < folders.size(); ++i) {
        text += (i > 0 ? L" ; " : L" ") + folders[i].label + L" = " + EscapeForDisplay(folders[i].path);
    }
    return text + L".";
}

const wchar_t* EndingText(const std::string& ending)
{
    if (ending == "duration") {
        return L"fin de la durée prévue";
    }
    if (ending == "ctrl_c") {
        return L"arrêt demandé (Ctrl+C)";
    }
    if (ending == "complete") {
        return L"rejeu terminé";
    }
    return L"surveillance interrompue";
}

EventRecord Make(std::uint16_t id, EventLevel level, std::vector<std::wstring> strings)
{
    EventRecord record;
    record.id = id;
    record.level = level;
    for (std::wstring& text : strings) {
        record.strings.push_back(LimitInsertion(std::move(text)));
    }
    return record;
}

std::wstring Trim(const std::wstring& text)
{
    std::size_t first = 0;
    std::size_t last = text.size();
    while (first < last && std::iswspace(text[first])) {
        ++first;
    }
    while (last > first && std::iswspace(text[last - 1])) {
        --last;
    }
    return text.substr(first, last - first);
}

}  // namespace

std::wstring LimitInsertion(std::wstring text)
{
    if (text.size() <= kMaxInsertionChars) {
        return text;
    }
    std::size_t cut = kMaxInsertionChars;
    if (text[cut - 1] >= 0xD800 && text[cut - 1] <= 0xDBFF) {
        --cut;  // ne pas couper une paire de substituts
    }
    text.resize(cut);
    return text + L" […] (tronqué : enregistrement complet dans le journal JSON)";
}

const wchar_t* EventLevelName(EventLevel level)
{
    switch (level) {
    case EventLevel::Information: return L"Information";
    case EventLevel::Warning: return L"Avertissement";
    case EventLevel::Error: return L"Erreur";
    }
    return L"?";
}

EventRecord AlertEvent(const Alert& alert, const std::string& json)
{
    const std::uint16_t id = alert.rule == RuleId::R1   ? eventid::kAlertR1
                             : alert.rule == RuleId::R2 ? eventid::kAlertR2
                                                        : eventid::kAlertR3;
    const EventLevel level = alert.severity == Severity::High ? EventLevel::Error : EventLevel::Warning;
    return Make(id, level,
                {alert.id, RuleName(alert.rule), SeverityName(alert.severity), OriginText(alert.source),
                 FormatFileTimeUtc(alert.timestamp), alert.message, JsonText(json)});
}

EventRecord NoteEvent(const Note& note, const std::string& json)
{
    const std::uint16_t id = note.kind == NoteKind::SignatureInvalid ? eventid::kNoteInvalid : eventid::kNoteUndetermined;
    return Make(id, EventLevel::Information,
                {note.id, OriginText(note.source), FormatFileTimeUtc(note.timestamp), note.message, JsonText(json)});
}

EventRecord SessionStartEvent(const SessionStartInfo& info, const std::wstring& session, const std::string& json)
{
    std::wstring parameters;
    if (info.origin == Origin::Live) {
        parameters = L"Surveillance réelle des processus et de " + Count(info.keys.size(), L"clé", L"clés") +
                     L", une lecture toutes les " + std::to_wstring(info.intervalSeconds.value_or(0)) + L" s" +
                     (info.durationSeconds ? L" pendant " + std::to_wstring(*info.durationSeconds) + L" s"
                                           : std::wstring(L" jusqu'à Ctrl+C")) +
                     L". Fenêtre de corrélation (R3) : " + std::to_wstring(info.windowSeconds) + L" s.";
        if (info.testKey && !info.keys.empty()) {
            parameters += L" Clé d'essai " + EscapeForDisplay(info.keys.front()) + L" surveillée à la place des clés Run.";
        }
    } else {
        parameters = L"Rejeu de données synthétiques : " + Count(info.replayStates, L"état", L"états") +
                     L". Fenêtre de corrélation (R3) : " + std::to_wstring(info.windowSeconds) + L" s.";
    }
    parameters += L"\r\n" + FoldersText(info.folders);
    return Make(eventid::kSessionStart, EventLevel::Information,
                {session, OriginText(info.origin), L"WinSentinel " + info.version + L" (" + info.build + L")", parameters,
                 JsonText(json)});
}

EventRecord SessionEndEvent(const SessionEndInfo& info, const std::wstring& session, const std::string& json)
{
    const SessionTotals& t = info.totals;
    const bool replay = info.ending == "complete";
    std::wstring summary = (replay ? Count(t.reads, L"état rejoué", L"états rejoués") : Count(t.reads, L"lecture", L"lectures")) +
                           L" ; " + Count(t.added, L"ajout", L"ajouts") + L", " +
                           Count(t.modified, L"modification", L"modifications") + L", " +
                           Count(t.removed, L"suppression", L"suppressions") + L" ; " +
                           Count(t.readErrors, L"erreur de lecture", L"erreurs de lecture") + L".\r\nAlertes : R1 " +
                           std::to_wstring(t.r1) + L", R2 " + std::to_wstring(t.r2) + L", R3 " + std::to_wstring(t.r3) +
                           L" ; " + Count(t.notes, L"note", L"notes") + L" ; " +
                           Count(t.instances, L"instance de processus examinée", L"instances de processus examinées") + L".";
    if (info.json.active || info.eventLog.active) {
        summary += L"\r\nJournaux, avant cet enregistrement :";
        if (info.json.active) {
            summary += L" JSON " + Count(info.json.written, L"enregistrement écrit", L"enregistrements écrits") + L", " +
                       Count(info.json.lost, L"perdu", L"perdus") + (info.eventLog.active ? L" ;" : L".");
        }
        if (info.eventLog.active) {
            summary += L" journal Windows " + Count(info.eventLog.written, L"événement publié", L"événements publiés") +
                       L", " + Count(info.eventLog.lost, L"perdu", L"perdus") + L".";
        }
    }
    return Make(eventid::kSessionEnd, EventLevel::Information, {session, EndingText(info.ending), summary, JsonText(json)});
}

EventRecord JsonErrorEvent(const std::wstring& session, const std::wstring& path, std::uint32_t code,
                           const std::wstring& call, const std::string& json)
{
    return Make(eventid::kJsonError, EventLevel::Error,
                {session, EscapeForDisplay(path), L"[" + call + L", erreur " + std::to_wstring(code) + L"]", JsonText(json)});
}

EventRecord JsonRestoredEvent(const std::wstring& session, const std::wstring& path, std::size_t lost, const std::string& json)
{
    return Make(eventid::kJsonRestored, EventLevel::Information,
                {session, EscapeForDisplay(path), std::to_wstring(lost), JsonText(json)});
}

RegistrationCheck CheckEventSource(const KeySnapshot& key, const std::wstring& ownPath, const Environment& environment,
                                   const LongPathResolver& longPath)
{
    RegistrationCheck check;
    if (key.status == KeyStatus::Error) {
        check.status = SourceRegistration::Unreadable;
        check.errorCode = key.errorCode;
        check.failedCall = key.failedCall;
        return check;
    }
    if (key.status == KeyStatus::Absent) {
        check.status = SourceRegistration::NotRegistered;
        return check;
    }

    const auto messageFile = std::find_if(key.values.begin(), key.values.end(), [](const RegistryValue& value) {
        return EqualsIgnoreCase(value.name, L"EventMessageFile") && IsTextType(value.type);
    });
    if (messageFile == key.values.end() || Trim(messageFile->data).empty()) {
        check.status = SourceRegistration::NoMessageFile;
        return check;
    }
    check.messageFile = messageFile->data;

    const auto keyOf = [&](const std::wstring& path) { return PathKey(longPath ? longPath(path) : path); };
    const std::wstring own = keyOf(ownPath);
    std::wstring unknown;
    const std::wstring expanded = messageFile->type == regtype::kExpandString
                                      ? ExpandVariables(messageFile->data, environment, unknown).value_or(messageFile->data)
                                      : messageFile->data;
    check.status = SourceRegistration::OtherMessageFile;
    std::size_t start = 0;
    while (start <= expanded.size()) {
        const std::size_t end = std::min(expanded.find(L';', start), expanded.size());
        const std::wstring part = Trim(expanded.substr(start, end - start));
        if (!part.empty() && keyOf(part) == own) {
            check.status = SourceRegistration::Registered;
        }
        start = end + 1;
    }
    return check;
}
