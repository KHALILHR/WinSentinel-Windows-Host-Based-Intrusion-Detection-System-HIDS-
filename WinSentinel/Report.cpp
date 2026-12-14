#include "Report.h"

#include "Console.h"
#include "RegistryData.h"
#include "Text.h"
#include "TimeFormat.h"

#include <cwchar>
#include <iterator>
#include <variant>

namespace {

// Complète `text` par des espaces jusqu'à `width` caractères, comme %-Nls.
std::wstring Pad(std::wstring text, std::size_t width)
{
    if (text.size() < width) {
        text.append(width - text.size(), L' ');
    }
    return text;
}

const wchar_t* KeyStatusLabel(KeyStatus status)
{
    switch (status) {
    case KeyStatus::Present: return L"PRÉSENTE";
    case KeyStatus::Absent: return L"ABSENTE";
    case KeyStatus::Error: return L"ERREUR";
    }
    return L"?";
}

std::wstring ValueName(const std::wstring& name)
{
    return name.empty() ? L"(par défaut)" : EscapeForDisplay(name);
}

std::wstring ValueText(const RegistryValue& value)
{
    return RegistryTypeName(value.type) + L"  " + EscapeForDisplay(value.data);
}

std::wstring TimeText(const std::optional<std::uint64_t>& ticks)
{
    return ticks ? FormatFileTimeUtc(*ticks) : L"-";
}

// Durée au millième de seconde près : « 5 s », « 4,016 s ».
std::wstring SecondsText(std::uint64_t ticks)
{
    const unsigned long long milliseconds = ticks / 10'000;
    wchar_t buffer[48];
    if (milliseconds % 1000 == 0) {
        std::swprintf(buffer, std::size(buffer), L"%llu s", milliseconds / 1000);
    } else {
        std::swprintf(buffer, std::size(buffer), L"%llu,%03llu s", milliseconds / 1000, milliseconds % 1000);
    }
    return buffer;
}

std::wstring Detail(const wchar_t* label, const std::wstring& text)
{
    return L"        " + Pad(label, 9) + L" : " + text + L"\n";
}

std::wstring FormatProcessEvidence(const ProcessEvidence& process)
{
    const std::wstring created = process.creationTime ? FormatFileTimeUtc(*process.creationTime) : L"heure inconnue";
    std::wstring text = Detail(L"Processus", EscapeForDisplay(process.name) + L", PID " + std::to_wstring(process.pid) +
                                                 L" (parent " + std::to_wstring(process.parentPid) + L"), créé à " + created);
    text += Detail(L"Chemin", EscapeForDisplay(process.imagePath));
    if (process.normalizedPath != process.imagePath) {
        text += Detail(L"Normalisé", EscapeForDisplay(process.normalizedPath));
    }
    text += Detail(L"Dossier", process.folderLabel + L" (" + EscapeForDisplay(process.folderPath) + L")");
    text += Detail(L"SHA-256", HashText(process.image));
    text += Detail(L"Signature", SignatureText(process.image.signature));
    return text;
}

std::wstring TargetText(const RunTarget& target)
{
    switch (target.status) {
    case TargetStatus::Determined: return EscapeForDisplay(target.path) + L" (déterminée)";
    case TargetStatus::Ambiguous: return L"ambiguë, non rapprochée : " + target.reason;
    case TargetStatus::None: return L"aucune (type non textuel)";
    }
    return L"?";
}

std::wstring FormatAlert(const Alert& alert)
{
    std::wstring text = FormatFileTimeUtc(alert.timestamp) + L"  " + OriginTag(alert.source) + L"  ALERTE " +
                        RuleName(alert.rule) + L"  " + Pad(SeverityName(alert.severity), 7) + L"  " + alert.id + L"\n";
    text += L"        " + alert.message + L"\n";

    if (alert.process) {
        text += FormatProcessEvidence(*alert.process);
    }
    if (alert.runValue) {
        const RunValueEvidence& value = *alert.runValue;
        text += Detail(L"Clé", EscapeForDisplay(value.key));
        text += Detail(L"Valeur", ValueName(value.valueName));
        if (value.before) {
            text += Detail(L"Avant", ValueText(*value.before));
        }
        text += Detail(L"Après", ValueText(value.after));
        text += Detail(L"Cible", TargetText(value.target));
        text += L"        Dernier état valide : " + TimeText(value.previousValidAt) + L"\n";
    }
    if (alert.correlation) {
        const CorrelationEvidence& link = *alert.correlation;
        const std::uint64_t gap = link.runAlertAt > link.processAlertAt ? link.runAlertAt - link.processAlertAt
                                                                        : link.processAlertAt - link.runAlertAt;
        text += Detail(L"Chemin", EscapeForDisplay(link.path));
        text += Detail(L"Processus", L"PID " + std::to_wstring(link.pid) + L" ; valeur « " + ValueName(link.valueName) +
                                         L" » de " + EscapeForDisplay(link.key));
        text += Detail(L"Alertes", link.processAlertId + L" (R1, " + FormatFileTimeUtc(link.processAlertAt) + L") et " +
                                       link.runAlertId + L" (R2, " + FormatFileTimeUtc(link.runAlertAt) + L")");
        text += Detail(L"Écart", SecondsText(gap) + L", fenêtre de " + SecondsText(link.window));
    }
    return text;
}

std::wstring FormatNote(const Note& note)
{
    return FormatFileTimeUtc(note.timestamp) + L"  " + OriginTag(note.source) + L"  NOTE, sans alerte  " + note.id + L"\n" +
           L"        " + note.message + L"\n" + FormatProcessEvidence(note.process);
}

}  // namespace

std::wstring Plural(std::size_t count, const wchar_t* singular, const wchar_t* plural)
{
    return std::to_wstring(count) + L" " + (count > 1 ? plural : singular);
}

const wchar_t* OriginTag(Origin origin)
{
    return origin == Origin::Live ? L"[réel] " : L"[rejeu]";
}

std::wstring KeyStateText(KeyStatus status, std::size_t valueCount)
{
    std::wstring text = KeyStatusLabel(status);
    if (status == KeyStatus::Present) {
        text += L", " + Plural(valueCount, L"valeur", L"valeurs");
    }
    return text;
}

// Fonction Windows et code, comme pour l'inventaire. Un rejeu peut ne donner que le code.
std::wstring KeyDiagnostic(std::uint32_t code, const std::wstring& call)
{
    if (call.empty()) {
        return code == 0 ? std::wstring() : L"  [erreur " + FormatCode(code) + L"]";
    }
    return L"  [" + call + L", erreur " + FormatCode(code) + L"]";
}

std::wstring FormatValues(const std::vector<RegistryValue>& values)
{
    constexpr std::size_t kNameWidth = 30;
    std::wstring text;
    for (const RegistryValue& value : values) {
        std::wstring name = ValueName(value.name);
        // Observation O4 : un nom plus large que sa colonne occupe sa propre ligne ; le type et les données
        // restent alignés à la ligne suivante.
        if (name.size() > kNameWidth) {
            text += L"        " + name + L"\n";
            name.clear();
        }
        text += L"        " + Pad(name, kNameWidth) + L" " + Pad(RegistryTypeName(value.type), 14) + L" " +
                EscapeForDisplay(value.data) + L"\n";
    }
    return text;
}

std::wstring FormatRunKeyEvent(const RunKeyEvent& event, Origin origin, ReportTotals& totals)
{
    const std::wstring head = FormatFileTimeUtc(event.observedAt) + L"  " + OriginTag(origin) + L"  ";
    const std::wstring key = EscapeForDisplay(event.key);
    const std::wstring lastValid = TimeText(event.referenceAt);

    switch (event.kind) {
    case RunKeyEventKind::Reference:
        return head + L"RÉFÉRENCE          " + key + L" : " + KeyStateText(event.keyStatus, event.values.size()) + L"\n" +
               FormatValues(event.values);
    case RunKeyEventKind::Added:
    case RunKeyEventKind::Modified:
    case RunKeyEventKind::Removed: {
        const wchar_t* label = event.kind == RunKeyEventKind::Added      ? L"AJOUT"
                               : event.kind == RunKeyEventKind::Modified ? L"MODIFICATION"
                                                                         : L"SUPPRESSION";
        std::wstring text = head + Pad(label, 18) + L" " + key + L"\n";
        text += Detail(L"Valeur", ValueName(event.valueName));
        if (event.before) {
            text += Detail(L"Avant", ValueText(*event.before));
        }
        if (event.after) {
            text += Detail(L"Après", ValueText(*event.after));
        }
        // Observation O2 : l'état de comparaison est la lecture valide précédente, pas la RÉFÉRENCE initiale.
        text += L"        Dernier état valide : " + lastValid + L"\n";
        ++(event.kind == RunKeyEventKind::Added ? totals.added
           : event.kind == RunKeyEventKind::Modified ? totals.modified : totals.removed);
        return text;
    }
    case RunKeyEventKind::ReadError:
        ++totals.errors;
        return head + L"LECTURE EN ERREUR  " + key + KeyDiagnostic(event.errorCode, event.failedCall) + L"\n" +
               (event.referenceAt ? L"        Aucune conclusion : le dernier état valide (" + lastValid + L") est conservé.\n"
                                  : std::wstring(L"        Aucune conclusion : pas encore d'état valide pour cette clé.\n"));
    case RunKeyEventKind::ReadRestored:
        return head + L"LECTURE RÉTABLIE   " + key + L"\n" +
               (event.referenceAt ? L"        Comparaison avec le dernier état valide (" + lastValid + L").\n" : std::wstring());
    }
    return {};
}

std::wstring FormatFindings(const std::vector<Finding>& findings, ReportTotals& totals)
{
    std::wstring text;
    for (const Finding& finding : findings) {
        if (const Alert* alert = std::get_if<Alert>(&finding)) {
            text += FormatAlert(*alert);
            ++(alert->rule == RuleId::R1 ? totals.r1 : alert->rule == RuleId::R2 ? totals.r2 : totals.r3);
        } else if (const Note* note = std::get_if<Note>(&finding)) {
            text += FormatNote(*note);
            ++totals.notes;
        }
    }
    return text;
}

std::wstring FormatDetectionContext(const DetectionContext& context, std::uint32_t windowSeconds, bool live)
{
    std::wstring text = L"Dossiers surveillés (R1) :";
    if (context.folders.empty()) {
        text += live ? L" aucun, R1 inactive (variables TEMP, TMP et APPDATA absentes)."
                     : L" aucun, R1 inactive (pas de ligne « context » dans le fichier).";
    } else {
        for (std::size_t i = 0; i < context.folders.size(); ++i) {
            text += (i > 0 ? L" ; " : L" ") + context.folders[i].label + L" = " + EscapeForDisplay(context.folders[i].path);
        }
    }
    return text + L"\nFenêtre de corrélation (R3) : " + std::to_wstring(windowSeconds) + L" s. Identifiants d'alerte : " +
           context.idPrefix + L"-NNNN.\n";
}

std::wstring FormatTotals(const ReportTotals& totals, std::size_t instancesExamined, const wchar_t* singular, const wchar_t* plural)
{
    return L"Bilan : " + Plural(totals.reads, singular, plural) + L" ; " + Plural(totals.added, L"ajout", L"ajouts") + L", " +
           Plural(totals.modified, L"modification", L"modifications") + L", " +
           Plural(totals.removed, L"suppression", L"suppressions") + L" ; " +
           Plural(totals.errors, L"erreur de lecture signalée", L"erreurs de lecture signalées") + L".\n" +
           L"Alertes : R1 " + std::to_wstring(totals.r1) + L", R2 " + std::to_wstring(totals.r2) + L", R3 " +
           std::to_wstring(totals.r3) + L" ; " + Plural(totals.notes, L"note", L"notes") + L" ; " +
           Plural(instancesExamined, L"instance de processus examinée", L"instances de processus examinées") + L".\n";
}

SessionTotals ToSessionTotals(const ReportTotals& totals, std::size_t instancesExamined)
{
    SessionTotals session;
    session.reads = totals.reads;
    session.added = totals.added;
    session.modified = totals.modified;
    session.removed = totals.removed;
    session.readErrors = totals.errors;
    session.r1 = totals.r1;
    session.r2 = totals.r2;
    session.r3 = totals.r3;
    session.notes = totals.notes;
    session.instances = instancesExamined;
    return session;
}

std::wstring FormatFindings(const std::vector<Finding>& findings, ReportTotals& totals, std::size_t line, const FindingHook& hook)
{
    std::wstring text;
    for (const Finding& finding : findings) {
        text += FormatFindings({finding}, totals);
        if (hook) {
            text += hook(finding, line);
        }
    }
    return text;
}

std::wstring FormatReplay(const ReplayParseResult& parsed, const DetectionContext& context, std::uint32_t windowSeconds,
                          const FindingHook& hook, ReplayOutcome* outcome)
{
    std::wstring text = Plural(parsed.states.size(), L"état", L"états") +
                        L". Provenance : rejeu de données synthétiques, et non observation de cette machine.\n";
    if (parsed.environment) {
        text += L"Contexte synthétique (ligne " + std::to_wstring(parsed.contextLine) + L") : variables d'environnement du scénario.\n";
    }
    text += FormatDetectionContext(context, windowSeconds, false) + L"\n";

    ReplaySession session(context);
    ReportTotals totals;
    for (std::size_t i = 0; i < parsed.states.size(); ++i) {
        const ReplayState& state = parsed.states[i];
        text += L"État " + std::to_wstring(i + 1) + L" (ligne " + std::to_wstring(state.line) + L") — " +
                FormatFileTimeUtc(state.observedAt) + (state.description.empty() ? L"" : L" — ") +
                EscapeForDisplay(state.description) + L"\n";
        const ReplayStepResult result = session.Apply(state);
        if (state.kind == ReplayKind::Processes) {
            text += L"        Cliché de " + Plural(state.processes.size(), L"processus", L"processus") + L".\n";
            if (result.processFindings.empty()) {
                text += L"        Aucune alerte ni note.\n";
            }
            text += FormatFindings(result.processFindings, totals, state.line, hook);
        } else {
            if (result.events.empty()) {
                text += L"        Aucun changement.\n";
            }
            for (std::size_t j = 0; j < result.events.size(); ++j) {
                text += FormatRunKeyEvent(result.events[j], Origin::Replay, totals);
                text += FormatFindings(result.eventFindings[j], totals, state.line, hook);
            }
        }
        ++totals.reads;
        text += L"\n";
    }
    if (outcome) {
        outcome->totals = totals;
        outcome->instancesExamined = session.engine().instancesExamined();
    }
    return text + FormatTotals(totals, session.engine().instancesExamined(), L"état rejoué", L"états rejoués");
}
