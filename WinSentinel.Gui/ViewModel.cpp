#include "ViewModel.h"

#include "RegistryData.h"
#include "Text.h"
#include "TimeFormat.h"

#include "../WinSentinel/Console.h"
#include "../WinSentinel/Report.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cwchar>
#include <cwctype>
#include <iterator>
#include <type_traits>
#include <variant>

namespace {

using Json = nlohmann::ordered_json;  // ordre des champs du journal conservé à l'affichage

constexpr ReadStatus kReportedStatuses[] = {
    ReadStatus::Ok,        ReadStatus::AccessDenied,  ReadStatus::Exited,
    ReadStatus::PidReused, ReadStatus::NotApplicable, ReadStatus::Failed,
};

constexpr SignatureStatus kReportedSignatures[] = {
    SignatureStatus::Valid,        SignatureStatus::Unsigned,   SignatureStatus::Invalid,
    SignatureStatus::Undetermined, SignatureStatus::NotChecked,
};

std::wstring Line(const wchar_t* label, const std::wstring& value)
{
    return std::wstring(label) + value + L"\n";
}

// Statut court pour la colonne : « VALIDE (catalogue) », « ABSENTE »… ; le code reste dans le détail.
std::wstring SignatureCell(const SignatureCheck& signature)
{
    std::wstring text = SignatureLabel(signature.status);
    if (signature.source == SignatureSource::Embedded) {
        text += L" (intégrée)";
    } else if (signature.source == SignatureSource::Catalog) {
        text += L" (catalogue)";
    }
    return text;
}

RowTone SignatureTone(SignatureStatus status)
{
    switch (status) {
    case SignatureStatus::Unsigned: return RowTone::Warning;
    case SignatureStatus::Invalid: return RowTone::Danger;
    case SignatureStatus::Undetermined: return RowTone::Info;
    case SignatureStatus::NotChecked: return RowTone::Muted;
    case SignatureStatus::Valid: return RowTone::Normal;
    }
    return RowTone::Normal;
}

std::wstring ProcessDetail(const ProcessObservation& process)
{
    std::wstring text;
    text += Line(L"Processus : ", EscapeForDisplay(process.name));
    text += Line(L"PID       : ", std::to_wstring(process.pid) + L" (parent " + std::to_wstring(process.parentPid) + L")");
    text += Line(L"Création  : ", process.creationTime ? FormatFileTimeUtc(*process.creationTime) : L"-");
    text += Line(L"Statut    : ", StatusLabel(process.processRead.status) + Diagnostic(process.processRead));
    text += Line(L"Chemin    : ", process.imagePath ? EscapeForDisplay(*process.imagePath) : L"-");
    if (process.imagePath) {
        text += Line(L"SHA-256   : ", HashText(process.image));
        text += Line(L"Signature : ", SignatureText(process.image.signature));
    }
    std::wstring modules = StatusLabel(process.modulesRead.status);
    if (process.modulesRead.status == ReadStatus::NotRequested) {
        modules += L" (cocher « Modules chargés » puis actualiser)";
    } else if (process.modulesRead.status == ReadStatus::Ok) {
        modules += L", " + std::to_wstring(process.modules.size()) + L" lus, " +
                   std::to_wstring(process.unreadableModules) + L" illisibles";
    }
    text += Line(L"Modules   : ", modules + Diagnostic(process.modulesRead));
    for (const ModuleInfo& module : process.modules) {
        std::wstring name = EscapeForDisplay(module.name);
        if (name.size() < 32) {
            name.append(32 - name.size(), L' ');
        }
        text += L"    " + name + L" " + EscapeForDisplay(module.path) + L"\n";
    }
    return text;
}

// Décodage tolérant : une séquence UTF-8 invalide devient U+FFFD au lieu de faire perdre la ligne entière.
std::wstring WideLossy(std::string_view text)
{
    if (std::optional<std::wstring> wide = Utf8ToWide(text)) {
        return *wide;
    }
    std::wstring result;
    std::size_t start = 0;
    for (std::size_t i = 0; i <= text.size(); ++i) {
        const bool end = i == text.size();
        if (end || static_cast<unsigned char>(text[i]) < 0x80) {
            if (i > start) {
                // Segment non ASCII : décodé s'il est valide, remplacé sinon.
                result += Utf8ToWide(text.substr(start, i - start)).value_or(L"�");
            }
            if (!end) {
                result += static_cast<wchar_t>(text[i]);
            }
            start = i + 1;
        }
    }
    return result;
}

std::wstring Str(const Json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string()) {
        return {};
    }
    return WideLossy(it->get_ref<const std::string&>());
}

std::wstring Num(const Json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_number_integer()) {
        return L"?";
    }
    return std::to_wstring(it->get<long long>());
}

const Json* Child(const Json& object, const char* key)
{
    const auto it = object.find(key);
    return it != object.end() && it->is_object() ? &*it : nullptr;
}

std::wstring SourceLabel(const std::wstring& source)
{
    if (source == L"live") {
        return L"réel";
    }
    if (source == L"replay") {
        return L"rejeu";
    }
    return source;
}

std::wstring SeverityLabel(const std::wstring& severity)
{
    if (severity == L"medium") {
        return L"moyenne";
    }
    if (severity == L"high") {
        return L"haute";
    }
    return severity;
}

std::wstring EndingLabel(const std::wstring& ending)
{
    if (ending == L"duration") {
        return L"durée écoulée";
    }
    if (ending == L"ctrl_c") {
        return L"arrêt demandé";
    }
    if (ending == L"interrupted") {
        return L"interrompue";
    }
    if (ending == L"complete") {
        return L"rejeu terminé";
    }
    return ending;
}

TableRow JournalRow(std::size_t lineNumber, std::string_view line)
{
    TableRow row;
    row.cells.assign(8, std::wstring());
    row.cells[0] = std::to_wstring(lineNumber);

    const Json record = Json::parse(line.begin(), line.end(), nullptr, false);
    if (line.empty() || record.is_discarded() || !record.is_object()) {
        row.cells[1] = L"illisible";
        row.cells[7] = line.empty() ? L"Ligne vide" : L"Ligne qui n'est pas un objet JSON";
        row.tone = RowTone::Danger;
        row.detail = L"Ligne " + std::to_wstring(lineNumber) + L" refusée à l'affichage.\n\n" + EscapeLines(WideLossy(line));
        return row;
    }

    const std::wstring type = Str(record, "type");
    row.cells[6] = SourceLabel(Str(record, "source"));
    if (type == L"alert") {
        const std::wstring severity = Str(record, "severity");
        row.cells[1] = L"Alerte";
        row.cells[2] = Str(record, "timestamp_utc");
        row.cells[3] = Str(record, "alert_id");
        row.cells[4] = Str(record, "rule_id");
        row.cells[5] = SeverityLabel(severity);
        row.cells[7] = Str(record, "message");
        row.tone = severity == L"high" ? RowTone::Critical : RowTone::Warning;
    } else if (type == L"note") {
        row.cells[1] = L"Note";
        row.cells[2] = Str(record, "timestamp_utc");
        row.cells[3] = Str(record, "note_id");
        row.cells[4] = L"Note";
        row.cells[5] = L"information";
        row.cells[7] = Str(record, "message");
        row.tone = RowTone::Info;
    } else if (type == L"session_start") {
        const bool replay = Str(record, "command") == L"replay";
        row.cells[1] = L"Début de session";
        row.cells[2] = Str(record, "started_utc");
        row.cells[3] = Str(record, "session");
        std::wstring message = replay ? L"Rejeu" : L"Surveillance";
        if (const Json* replayInfo = Child(record, "replay")) {
            message += L" de " + Str(*replayInfo, "file");
        }
        if (const Json* agent = Child(record, "agent")) {
            message += L" — WinSentinel " + Str(*agent, "version") + L", " + Str(*agent, "host") + L"\\" + Str(*agent, "user");
        }
        row.cells[7] = message;
        row.tone = RowTone::Muted;
    } else if (type == L"session_end") {
        row.cells[1] = L"Fin de session";
        row.cells[2] = Str(record, "ended_utc");
        row.cells[3] = Str(record, "session");
        std::wstring message = L"Fin : " + EndingLabel(Str(record, "ending"));
        if (const Json* totals = Child(record, "totals")) {
            message += L" — R1 " + Num(*totals, "r1") + L", R2 " + Num(*totals, "r2") + L", R3 " + Num(*totals, "r3") +
                       L", notes " + Num(*totals, "notes");
        }
        row.cells[7] = message;
        row.tone = RowTone::Muted;
    } else if (type == L"output_error") {
        row.cells[1] = L"Panne de sortie";
        row.cells[2] = Str(record, "timestamp_utc");
        row.cells[3] = Str(record, "session");
        row.cells[7] = Str(record, "output") + L" : " + Str(record, "failed_call") + L", code " + Num(record, "error_code");
        row.tone = RowTone::Danger;
    } else if (type == L"output_restored") {
        row.cells[1] = L"Sortie rétablie";
        row.cells[2] = Str(record, "timestamp_utc");
        row.cells[3] = Str(record, "session");
        row.cells[7] = Str(record, "output") + L" rétablie, enregistrements perdus : " + Num(record, "lost");
    } else {
        row.cells[1] = type.empty() ? L"type inconnu" : type;
        row.cells[7] = L"Enregistrement d'un type inconnu";
        row.tone = RowTone::Danger;
    }
    for (std::wstring& cell : row.cells) {
        cell = EscapeForDisplay(cell);
    }
    row.detail = L"Ligne " + std::to_wstring(lineNumber) + L" du journal :\n\n" +
                 EscapeLines(WideLossy(record.dump(2, ' ', false, Json::error_handler_t::replace)));
    return row;
}

std::vector<std::wstring> Words(std::wstring_view text)
{
    std::vector<std::wstring> words;
    std::wstring current;
    for (const wchar_t c : text) {
        if (std::iswspace(c)) {
            if (!current.empty()) {
                words.push_back(FoldCaseForComparison(current));
                current.clear();
            }
        } else {
            current += c;
        }
    }
    if (!current.empty()) {
        words.push_back(FoldCaseForComparison(current));
    }
    return words;
}

bool AllDigits(const std::wstring& text)
{
    return !text.empty() && text.size() <= 19 &&
           std::all_of(text.begin(), text.end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
}

}  // namespace

TableRow ProcessRow(const ProcessObservation& process)
{
    TableRow row;
    row.cells = {
        std::to_wstring(process.pid),
        std::to_wstring(process.parentPid),
        EscapeForDisplay(process.name),
        StatusLabel(process.processRead.status),
        process.imagePath ? SignatureCell(process.image.signature) : L"-",
        process.creationTime ? FormatFileTimeUtc(*process.creationTime) : L"-",
        process.image.sha256 ? *process.image.sha256 : (process.imagePath ? L"indisponible" : L"-"),
        process.imagePath ? EscapeForDisplay(*process.imagePath) : L"-",
    };
    const ReadStatus status = process.processRead.status;
    row.tone = (status == ReadStatus::Exited || status == ReadStatus::PidReused) ? RowTone::Muted
                                                                                 : SignatureTone(process.image.signature.status);
    row.detail = ProcessDetail(process);
    return row;
}

std::wstring InventorySummary(const ProcessInventory& inventory)
{
    const auto& processes = inventory.processes;
    std::wstring text = L"Cliché du " + FormatFileTimeUtc(inventory.snapshotTime) + L" : " +
                        Plural(processes.size(), L"processus", L"processus") + L" —";
    for (const ReadStatus status : kReportedStatuses) {
        const auto count = std::count_if(processes.begin(), processes.end(),
                                         [&](const ProcessObservation& p) { return p.processRead.status == status; });
        if (count > 0) {
            text += L" " + std::wstring(StatusLabel(status)) + L" " + std::to_wstring(count);
        }
    }
    const auto withPath = std::count_if(processes.begin(), processes.end(),
                                        [](const ProcessObservation& p) { return p.imagePath.has_value(); });
    const auto hashed = std::count_if(processes.begin(), processes.end(),
                                      [](const ProcessObservation& p) { return p.image.sha256.has_value(); });
    text += L" — SHA-256 : " + std::to_wstring(hashed) + L" calculés, " + std::to_wstring(withPath - hashed) +
            L" indisponibles — Signatures :";
    for (const SignatureStatus status : kReportedSignatures) {
        const auto count = std::count_if(processes.begin(), processes.end(),
                                         [&](const ProcessObservation& p) { return p.image.signature.status == status; });
        if (count > 0) {
            text += L" " + std::wstring(SignatureLabel(status)) + L" " + std::to_wstring(count);
        }
    }
    if (inventory.snapshot.status != ReadStatus::Ok) {
        text += L" — cliché interrompu, inventaire partiel" + Diagnostic(inventory.snapshot);
    }
    return text;
}

TableRow FileRow(const std::wstring& path, const FileIdentity& identity, std::uint64_t analyzedAt)
{
    TableRow row;
    row.cells = {FormatFileTimeUtc(analyzedAt), EscapeForDisplay(path), HashText(identity), SignatureText(identity.signature)};
    row.tone = identity.sha256 ? SignatureTone(identity.signature.status) : RowTone::Danger;
    const std::wstring quoted = PowerShellQuote(path);
    row.detail = Line(L"Fichier   : ", EscapeForDisplay(path)) + Line(L"SHA-256   : ", HashText(identity)) +
                 Line(L"Signature : ", SignatureText(identity.signature)) +
                 Line(L"Analysé   : ", FormatFileTimeUtc(analyzedAt) + L" (le fichier est lu, jamais exécuté)") +
                 L"\nVérification indépendante (PowerShell) :\n"
                 L"    Get-FileHash -Algorithm SHA256 -LiteralPath " + EscapeForDisplay(quoted) + L"\n"
                 L"    Get-AuthenticodeSignature -LiteralPath " + EscapeForDisplay(quoted) + L"\n";
    return row;
}

std::vector<TableRow> RunKeyRows(const std::vector<KeySnapshot>& keys, const Environment& environment)
{
    std::vector<TableRow> rows;
    for (const KeySnapshot& key : keys) {
        const std::wstring keyName = EscapeForDisplay(key.key);
        const std::wstring state = KeyStateText(key.status, key.values.size()) +
                                   (key.status == KeyStatus::Present ? std::wstring() : KeyDiagnostic(key.errorCode, key.failedCall));
        const std::wstring head = Line(L"Clé       : ", keyName) + Line(L"Lecture   : ", FormatFileTimeUtc(key.observedAt)) +
                                  Line(L"État      : ", state);
        if (key.values.empty()) {
            TableRow row;
            row.cells = {keyName, state, L"", L"", L"", L""};
            row.tone = key.status == KeyStatus::Error ? RowTone::Danger : RowTone::Muted;
            row.detail = head;
            rows.push_back(std::move(row));
            continue;
        }
        for (const RegistryValue& value : key.values) {
            const RunTarget target = AnalyzeRunTarget(value.type, value.data, environment);
            std::wstring targetText;
            switch (target.status) {
            case TargetStatus::None: targetText = L"- (type non textuel)"; break;
            case TargetStatus::Determined: targetText = EscapeForDisplay(target.path); break;
            case TargetStatus::Ambiguous: targetText = L"ambiguë : " + EscapeForDisplay(target.reason); break;
            }
            const std::wstring name = value.name.empty() ? L"(par défaut)" : EscapeForDisplay(value.name);
            TableRow row;
            row.cells = {keyName, state, name, RegistryTypeName(value.type), EscapeForDisplay(value.data), targetText};
            row.tone = target.status == TargetStatus::Ambiguous ? RowTone::Info : RowTone::Normal;
            row.detail = head + Line(L"Valeur    : ", name) + Line(L"Type      : ", RegistryTypeName(value.type)) +
                         Line(L"Données   : ", EscapeForDisplay(value.data)) +
                         Line(L"Cible     : ", targetText + (target.status == TargetStatus::Determined ? L" (déterminée)" : L"")) +
                         L"\nLa cible est déduite de la donnée seule, sans rien ouvrir ni exécuter ; c'est elle que la\n"
                         L"règle R3 rapproche du chemin d'un processus.\n";
            rows.push_back(std::move(row));
        }
    }
    return rows;
}

std::wstring RunKeysSummary(const std::vector<KeySnapshot>& keys)
{
    std::size_t present = 0, absent = 0, failed = 0, values = 0;
    for (const KeySnapshot& key : keys) {
        ++(key.status == KeyStatus::Present ? present : key.status == KeyStatus::Absent ? absent : failed);
        values += key.values.size();
    }
    std::wstring text = Plural(keys.size(), L"clé", L"clés") + L" : " + std::to_wstring(present) + L" présente(s), " +
                        std::to_wstring(absent) + L" absente(s), " + std::to_wstring(failed) + L" en erreur ; " +
                        Plural(values, L"valeur", L"valeurs");
    if (!keys.empty()) {
        text += L" — lecture du " + FormatFileTimeUtc(keys.front().observedAt);
    }
    return text;
}

TableRow StartupRow(const StartupItem& item)
{
    TableRow row;
    const std::wstring command = item.command.empty() ? L"(aucune commande)" : EscapeForDisplay(item.command);
    row.cells = {EscapeForDisplay(item.name), EscapeForDisplay(item.label), item.status, EscapeForDisplay(item.detail), command};
    const bool unreadable = item.detail.find(L"illisible") != std::wstring::npos ||
                            item.command.find(L"illisible") != std::wstring::npos;
    const bool disabled = item.detail == L"désactivée" || item.detail.rfind(L"désactivé", 0) == 0;
    row.tone = unreadable ? RowTone::Danger : disabled ? RowTone::Muted : RowTone::Normal;
    row.detail = Line(L"Source        : ", StartupSourceName(item.source)) + Line(L"Nom           : ", EscapeForDisplay(item.name)) +
                 Line(L"Nom affiché   : ", item.label.empty() ? L"-" : EscapeForDisplay(item.label)) +
                 Line(L"État          : ", item.status) + Line(L"Configuration : ", EscapeForDisplay(item.detail)) +
                 Line(L"Commande      : ", command);
    return row;
}

TableRow FindingRow(const Finding& finding, std::wstring detail)
{
    TableRow row;
    std::visit(
        [&](const auto& item) {
            using T = std::decay_t<decltype(item)>;
            const std::wstring origin = item.source == Origin::Live ? L"réel" : L"rejeu";
            if constexpr (std::is_same_v<T, Alert>) {
                row.cells = {FormatFileTimeUtc(item.timestamp), item.id, RuleName(item.rule), SeverityName(item.severity),
                             origin, EscapeForDisplay(item.message)};
                row.tone = item.severity == Severity::High ? RowTone::Critical : RowTone::Warning;
            } else {
                row.cells = {FormatFileTimeUtc(item.timestamp), item.id, L"Note", L"information", origin,
                             EscapeForDisplay(item.message)};
                row.tone = RowTone::Info;
            }
        },
        finding);
    row.detail = std::move(detail);
    return row;
}

std::vector<TableRow> JournalRows(std::string_view content)
{
    std::vector<TableRow> rows;
    std::size_t lineNumber = 0;
    std::size_t start = 0;
    while (start < content.size()) {
        std::size_t end = content.find('\n', start);
        if (end == std::string_view::npos) {
            end = content.size();  // dernière ligne sans fin de ligne : affichée, l'export la refusera
        }
        std::string_view line = content.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        rows.push_back(JournalRow(++lineNumber, line));
        start = end + 1;
    }
    return rows;
}

bool RowMatches(const TableRow& row, std::wstring_view filter)
{
    const std::vector<std::wstring> words = Words(filter);
    if (words.empty()) {
        return true;
    }
    std::vector<std::wstring> cells;
    cells.reserve(row.cells.size());
    for (const std::wstring& cell : row.cells) {
        cells.push_back(FoldCaseForComparison(cell));
    }
    return std::all_of(words.begin(), words.end(), [&](const std::wstring& word) {
        return std::any_of(cells.begin(), cells.end(),
                           [&](const std::wstring& cell) { return cell.find(word) != std::wstring::npos; });
    });
}

int CompareCells(const std::wstring& a, const std::wstring& b, bool numeric)
{
    if (numeric) {
        const bool aNumber = AllDigits(a);
        const bool bNumber = AllDigits(b);
        if (aNumber && bNumber) {
            const unsigned long long x = std::wcstoull(a.c_str(), nullptr, 10);
            const unsigned long long y = std::wcstoull(b.c_str(), nullptr, 10);
            return x < y ? -1 : x > y ? 1 : 0;
        }
        if (aNumber != bNumber) {
            return aNumber ? -1 : 1;  // les nombres avant le reste (« - », « ? »)
        }
    }
    const int folded = FoldCaseForComparison(a).compare(FoldCaseForComparison(b));
    if (folded != 0) {
        return folded < 0 ? -1 : 1;
    }
    const int exact = a.compare(b);
    return exact < 0 ? -1 : exact > 0 ? 1 : 0;
}

std::wstring EscapeLines(std::wstring_view text)
{
    std::wstring result;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t end = text.find(L'\n', start);
        const std::wstring_view line = text.substr(start, end == std::wstring_view::npos ? std::wstring_view::npos : end - start);
        result += EscapeForDisplay(line);
        if (end == std::wstring_view::npos) {
            break;
        }
        result += L'\n';
        start = end + 1;
    }
    return result;
}

std::wstring PowerShellQuote(std::wstring_view text)
{
    std::wstring quoted = L"'";
    for (const wchar_t c : text) {
        // Apostrophes typographiques comprises : PowerShell les traite aussi comme délimiteurs.
        if (c == L'\'' || c == L'‘' || c == L'’' || c == L'‚' || c == L'‛') {
            quoted += c;
        }
        quoted += c;
    }
    return quoted + L"'";
}
