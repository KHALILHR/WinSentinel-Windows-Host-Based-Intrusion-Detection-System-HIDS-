#include "JournalFile.h"

#include "Text.h"
#include "TimeFormat.h"

#include <nlohmann/json.hpp>

#include <initializer_list>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::ordered_json;

struct JournalError {
    std::wstring message;
};

[[noreturn]] void Fail(std::wstring text)
{
    throw JournalError{std::move(text)};
}

std::wstring Quoted(const std::string& utf8)
{
    return L"« " + EscapeForDisplay(Utf8ToWide(utf8).value_or(L"?")) + L" »";
}

// Même règle que les fichiers de rejeu : une clé répétée, que nlohmann accepterait en gardant la dernière,
// rend l'enregistrement ambigu.
Json ParseLine(std::string_view line)
{
    std::vector<std::set<std::string>> openObjects;
    std::optional<std::string> duplicate;
    const Json::parser_callback_t onEvent = [&](int, Json::parse_event_t event, Json& parsed) {
        if (event == Json::parse_event_t::object_start) {
            openObjects.emplace_back();
        } else if (event == Json::parse_event_t::object_end && !openObjects.empty()) {
            openObjects.pop_back();
        } else if (event == Json::parse_event_t::key && !openObjects.empty() &&
                   !openObjects.back().insert(parsed.get<std::string>()).second && !duplicate) {
            duplicate = parsed.get<std::string>();
        }
        return true;
    };

    Json value;
    try {
        value = Json::parse(line.begin(), line.end(), onEvent);
    } catch (const Json::parse_error& error) {
        Fail(L"JSON invalide à l'octet " + std::to_wstring(error.byte) + L" de la ligne");
    }
    if (duplicate) {
        Fail(L"champ JSON répété " + Quoted(*duplicate));
    }
    return value;
}

const Json& Field(const Json& record, const char* name)
{
    const auto it = record.find(name);
    if (it == record.end()) {
        Fail(L"champ obligatoire absent " + Quoted(name));
    }
    return *it;
}

std::string RequireString(const Json& record, const char* name)
{
    const Json& value = Field(record, name);
    if (!value.is_string()) {
        Fail(L"le champ " + Quoted(name) + L" doit être une chaîne");
    }
    return value.get<std::string>();
}

void RequireTime(const Json& record, const char* name)
{
    const std::string text = RequireString(record, name);
    if (!ParseIsoUtc(Utf8ToWide(text).value_or(L""))) {
        Fail(L"date invalide dans " + Quoted(name) + L" : " + Quoted(text));
    }
}

void RequireCount(const Json& record, const char* name)
{
    if (!Field(record, name).is_number_unsigned()) {
        Fail(L"le champ " + Quoted(name) + L" doit être un entier positif");
    }
}

void RequireOneOf(const Json& record, const char* name, std::initializer_list<const char*> allowed)
{
    const std::string value = RequireString(record, name);
    for (const char* candidate : allowed) {
        if (value == candidate) {
            return;
        }
    }
    Fail(L"valeur inattendue " + Quoted(value) + L" dans " + Quoted(name));
}

void RequireObject(const Json& record, const char* name)
{
    if (!Field(record, name).is_object()) {
        Fail(L"le champ " + Quoted(name) + L" doit être un objet");
    }
}

void CheckRecord(const Json& record, JournalExport& result)
{
    if (!record.is_object()) {
        Fail(L"un enregistrement doit être un objet JSON");
    }
    const std::string type = RequireString(record, "type");
    RequireString(record, "session");
    RequireTime(record, "recorded_utc");

    if (type == "alert") {
        RequireString(record, "alert_id");
        RequireTime(record, "timestamp_utc");
        RequireOneOf(record, "rule_id", {"R1", "R2", "R3"});
        RequireOneOf(record, "severity", {"medium", "high"});
        RequireString(record, "message");
        RequireOneOf(record, "source", {"live", "replay"});
        if (!Field(record, "related_alerts").is_array()) {
            Fail(L"le champ « related_alerts » doit être un tableau");
        }
        RequireObject(record, "evidence");
        ++result.alerts;
    } else if (type == "note") {
        RequireString(record, "note_id");
        RequireTime(record, "timestamp_utc");
        RequireOneOf(record, "kind", {"signature_undetermined", "signature_invalid"});
        RequireOneOf(record, "severity", {"information"});
        RequireString(record, "message");
        RequireOneOf(record, "source", {"live", "replay"});
        RequireObject(record, "evidence");
        ++result.notes;
    } else if (type == "session_start") {
        RequireTime(record, "started_utc");
        RequireOneOf(record, "source", {"live", "replay"});
        RequireObject(record, "agent");
        ++result.sessions;
    } else if (type == "session_end") {
        RequireTime(record, "ended_utc");
        RequireOneOf(record, "ending", {"duration", "ctrl_c", "interrupted", "complete"});
        RequireObject(record, "totals");
    } else if (type == "output_error" || type == "output_restored") {
        RequireTime(record, "timestamp_utc");
        RequireOneOf(record, "output", {"json", "eventlog"});
        if (type == "output_error") {
            RequireCount(record, "error_code");
            RequireString(record, "failed_call");
        } else {
            RequireCount(record, "lost");
        }
        ++result.outputEvents;
    } else {
        Fail(L"type d'enregistrement inconnu " + Quoted(type));
    }
}

}  // namespace

JournalExport ExportJournal(std::string_view content)
{
    JournalExport result;
    Json array = Json::array();
    std::size_t start = 0;
    std::size_t line = 0;
    try {
        while (start < content.size()) {
            ++line;
            if (line == 1 && content.substr(0, 3) == "\xEF\xBB\xBF") {
                Fail(L"indicateur d'ordre des octets (BOM) en tête : le journal a été réenregistré par un autre programme");
            }
            const std::size_t end = content.find('\n', start);
            if (end == std::string_view::npos) {
                Fail(L"ligne incomplète, sans fin de ligne (écriture interrompue ?)");
            }
            const std::string_view text = content.substr(start, end - start);
            if (text.empty()) {
                Fail(L"ligne vide");
            }
            if (!Utf8ToWide(text)) {
                Fail(L"texte UTF-8 invalide");
            }
            Json record = ParseLine(text);
            CheckRecord(record, result);
            array.push_back(std::move(record));
            start = end + 1;
        }
    } catch (const JournalError& error) {
        JournalExport refused;
        refused.error = L"ligne " + std::to_wstring(line) + L" : " + error.message;
        return refused;
    }
    result.records = array.size();
    result.array = array.dump(2, ' ', false, Json::error_handler_t::strict) + "\n";
    result.ok = true;
    return result;
}
