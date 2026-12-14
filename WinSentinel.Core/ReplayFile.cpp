#include "ReplayFile.h"

#include "RegistryData.h"
#include "Text.h"
#include "TimeFormat.h"

#include <nlohmann/json.hpp>

#include <fstream>
#include <initializer_list>
#include <optional>
#include <set>
#include <utility>

namespace {

using Json = nlohmann::json;

// Erreur d'analyse, déjà située dans la ligne (« , clé 2, valeur 1 : … ») ; la ligne est ajoutée par ParseReplay.
struct ReplayError {
    std::wstring message;
};

[[noreturn]] void Fail(const std::wstring& context, const std::wstring& text)
{
    throw ReplayError{context + L" : " + text};
}

// nlohmann a déjà refusé l'UTF-8 mal formé ; la conversion le vérifie une seconde fois.
std::wstring Widen(const std::string& utf8, const std::wstring& context)
{
    std::optional<std::wstring> wide = Utf8ToWide(utf8);
    if (!wide) {
        Fail(context, L"texte UTF-8 invalide");
    }
    return std::move(*wide);
}

std::wstring Quoted(const std::string& utf8)
{
    return L"« " + EscapeForDisplay(Utf8ToWide(utf8).value_or(L"?")) + L" »";
}

// Refuse tout champ non prévu : une faute de frappe dans un fichier de test ne passe pas inaperçue.
void CheckFields(const Json& object, std::initializer_list<std::string_view> allowed, const std::wstring& context)
{
    for (const auto& item : object.items()) {
        bool known = false;
        for (const std::string_view name : allowed) {
            known = known || item.key() == name;
        }
        if (!known) {
            Fail(context, L"champ inattendu " + Quoted(item.key()));
        }
    }
}

const Json* FindField(const Json& object, const char* name)
{
    const auto it = object.find(name);
    return it == object.end() ? nullptr : &*it;
}

std::wstring RequireString(const Json& object, const char* name, const std::wstring& context)
{
    const Json* field = FindField(object, name);
    if (!field || !field->is_string()) {
        Fail(context, L"champ " + Quoted(name) + L" manquant ou non textuel");
    }
    return Widen(field->get<std::string>(), context);
}

std::uint32_t RequireUint32(const Json& object, const char* name, const std::wstring& context)
{
    const Json* field = FindField(object, name);
    if (!field || !field->is_number_unsigned() || field->get<std::uint64_t>() > 0xFFFFFFFFULL) {
        Fail(context, Quoted(name) + L" doit être un entier de 0 à 4294967295");
    }
    return static_cast<std::uint32_t>(field->get<std::uint64_t>());
}

std::uint64_t RequireDate(const Json& object, const char* name, const std::wstring& context)
{
    const std::wstring text = RequireString(object, name, context);
    const std::optional<std::uint64_t> ticks = ParseIsoUtc(text);
    if (!ticks) {
        Fail(context, L"date invalide « " + EscapeForDisplay(text) + L" » (format attendu : 2026-11-30T09:00:00.000Z)");
    }
    return *ticks;
}

// Octets en hexadécimal, en nombre pair ; renvoyés en majuscules comme les lit l'agent.
std::optional<std::wstring> NormalizeHex(const std::wstring& text)
{
    if (text.size() % 2 != 0) {
        return std::nullopt;
    }
    std::wstring upper;
    upper.reserve(text.size());
    for (const wchar_t c : text) {
        if ((c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F')) {
            upper += c;
        } else if (c >= L'a' && c <= L'f') {
            upper += static_cast<wchar_t>(c - 0x20);
        } else {
            return std::nullopt;
        }
    }
    return upper;
}

RegistryValue ParseValue(const Json& object, const std::wstring& context)
{
    if (!object.is_object()) {
        Fail(context, L"une valeur doit être un objet JSON");
    }
    CheckFields(object, {"name", "type", "data"}, context);

    RegistryValue value;
    value.name = RequireString(object, "name", context);
    const std::wstring typeName = RequireString(object, "type", context);
    const std::optional<std::uint32_t> type = ParseRegistryTypeName(typeName);
    if (!type) {
        Fail(context, L"type inconnu « " + EscapeForDisplay(typeName) + L" » (REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD…)");
    }
    value.type = *type;
    value.data = RequireString(object, "data", context);
    if (!IsTextType(value.type)) {
        std::optional<std::wstring> hex = NormalizeHex(value.data);
        if (!hex) {
            Fail(context, L"données hexadécimales attendues pour " + typeName + L" (deux chiffres par octet)");
        }
        value.data = std::move(*hex);
    }
    return value;
}

KeySnapshot ParseKey(const Json& object, std::uint64_t observedAt, const std::wstring& context)
{
    if (!object.is_object()) {
        Fail(context, L"une clé doit être un objet JSON");
    }
    KeySnapshot key;
    key.observedAt = observedAt;
    key.key = RequireString(object, "key", context);
    if (key.key.empty()) {
        Fail(context, L"chemin de clé vide");
    }

    const std::wstring status = RequireString(object, "status", context);
    if (status == L"present") {
        CheckFields(object, {"key", "status", "values"}, context);
        key.status = KeyStatus::Present;
    } else if (status == L"absent") {
        CheckFields(object, {"key", "status"}, context);
        key.status = KeyStatus::Absent;
    } else if (status == L"error") {
        CheckFields(object, {"key", "status", "error_code", "failed_call"}, context);
        key.status = KeyStatus::Error;
        const Json* code = FindField(object, "error_code");
        if (!code || !code->is_number_unsigned() || code->get<std::uint64_t>() > 0xFFFFFFFFULL) {
            Fail(context, L"« error_code » doit être un entier de 0 à 4294967295");
        }
        key.errorCode = static_cast<std::uint32_t>(code->get<std::uint64_t>());
        if (FindField(object, "failed_call")) {
            key.failedCall = RequireString(object, "failed_call", context);
        }
    } else {
        Fail(context, L"statut inconnu « " + EscapeForDisplay(status) + L" » (present, absent ou error)");
    }

    if (const Json* values = FindField(object, "values")) {
        if (!values->is_array()) {
            Fail(context, L"« values » doit être un tableau");
        }
        for (std::size_t i = 0; i < values->size(); ++i) {
            const std::wstring valueContext = context + L", valeur " + std::to_wstring(i + 1);
            RegistryValue value = ParseValue((*values)[i], valueContext);
            for (const RegistryValue& existing : key.values) {
                if (EqualsIgnoreCase(existing.name, value.name)) {
                    Fail(valueContext, L"nom de valeur en double « " + EscapeForDisplay(value.name) + L" »");
                }
            }
            key.values.push_back(std::move(value));
        }
    }
    return key;
}

// « 0x » suivi de 1 à 8 chiffres hexadécimaux, comme l'affiche l'agent (0x800B0100).
std::uint32_t ParseHexCode(const std::wstring& text, const std::wstring& context)
{
    const bool prefixed = text.size() > 2 && text.size() <= 10 && text[0] == L'0' && (text[1] == L'x' || text[1] == L'X');
    std::uint32_t value = 0;
    for (std::size_t i = 2; prefixed && i < text.size(); ++i) {
        const wchar_t c = text[i];
        std::uint32_t digit = 0;
        if (c >= L'0' && c <= L'9') {
            digit = static_cast<std::uint32_t>(c - L'0');
        } else if (c >= L'A' && c <= L'F') {
            digit = static_cast<std::uint32_t>(c - L'A' + 10);
        } else if (c >= L'a' && c <= L'f') {
            digit = static_cast<std::uint32_t>(c - L'a' + 10);
        } else {
            Fail(context, L"« code » attendu sous la forme 0x800B0100");
        }
        value = value * 16 + digit;
    }
    if (!prefixed) {
        Fail(context, L"« code » attendu sous la forme 0x800B0100");
    }
    return value;
}

SignatureCheck ParseSignature(const Json& object, const std::wstring& context)
{
    if (!object.is_object()) {
        Fail(context, L"« signature » doit être un objet JSON");
    }
    CheckFields(object, {"status", "source", "code", "call"}, context);
    SignatureCheck signature;
    const std::wstring status = RequireString(object, "status", context);
    if (status == L"valid") {
        signature.status = SignatureStatus::Valid;
    } else if (status == L"unsigned") {
        signature.status = SignatureStatus::Unsigned;
    } else if (status == L"invalid") {
        signature.status = SignatureStatus::Invalid;
    } else if (status == L"undetermined") {
        signature.status = SignatureStatus::Undetermined;
    } else {
        Fail(context, L"statut de signature inconnu « " + EscapeForDisplay(status) + L" » (valid, unsigned, invalid ou undetermined)");
    }
    if (FindField(object, "source")) {
        const std::wstring source = RequireString(object, "source", context);
        if (signature.status != SignatureStatus::Valid && signature.status != SignatureStatus::Invalid) {
            Fail(context, L"« source » ne s'emploie qu'avec les statuts valid et invalid");
        }
        if (source == L"embedded") {
            signature.source = SignatureSource::Embedded;
        } else if (source == L"catalog") {
            signature.source = SignatureSource::Catalog;
        } else {
            Fail(context, L"source de signature inconnue « " + EscapeForDisplay(source) + L" » (embedded ou catalog)");
        }
    }
    if (FindField(object, "code")) {
        signature.code = ParseHexCode(RequireString(object, "code", context), context);
    }
    if (FindField(object, "call")) {
        signature.call = RequireString(object, "call", context);
    }
    return signature;
}

ReadResult ParseRead(const Json& object, const std::wstring& context)
{
    if (!object.is_object()) {
        Fail(context, L"« read » doit être un objet JSON");
    }
    CheckFields(object, {"status", "error_code", "failed_call"}, context);
    ReadResult read;
    const std::wstring status = RequireString(object, "status", context);
    if (status == L"ok") {
        read.status = ReadStatus::Ok;
    } else if (status == L"access_denied") {
        read.status = ReadStatus::AccessDenied;
    } else if (status == L"exited") {
        read.status = ReadStatus::Exited;
    } else if (status == L"pid_reused") {
        read.status = ReadStatus::PidReused;
    } else if (status == L"not_applicable") {
        read.status = ReadStatus::NotApplicable;
    } else if (status == L"failed") {
        read.status = ReadStatus::Failed;
    } else {
        Fail(context, L"statut de lecture inconnu « " + EscapeForDisplay(status) +
                          L" » (ok, access_denied, exited, pid_reused, not_applicable ou failed)");
    }
    if (FindField(object, "error_code")) {
        read.errorCode = RequireUint32(object, "error_code", context);
    }
    if (FindField(object, "failed_call")) {
        read.failedCall = RequireString(object, "failed_call", context);
    }
    return read;
}

// Processus d'un cliché synthétique, avec les champs que l'agent relève en surveillance.
ProcessObservation ParseProcess(const Json& object, std::uint64_t observedAt, const std::wstring& context)
{
    if (!object.is_object()) {
        Fail(context, L"un processus doit être un objet JSON");
    }
    CheckFields(object, {"pid", "ppid", "name", "created_at", "image_path", "sha256", "signature", "read"}, context);

    ProcessObservation process;
    process.pid = RequireUint32(object, "pid", context);
    if (FindField(object, "ppid")) {
        process.parentPid = RequireUint32(object, "ppid", context);
    }
    process.name = RequireString(object, "name", context);
    if (process.name.empty()) {
        Fail(context, L"nom de processus vide");
    }
    if (FindField(object, "created_at")) {
        process.creationTime = RequireDate(object, "created_at", context);
        if (*process.creationTime > observedAt) {
            Fail(context, L"« created_at » postérieur à « observed_at »");
        }
    }
    process.processRead.status = ReadStatus::Ok;
    if (const Json* read = FindField(object, "read")) {
        process.processRead = ParseRead(*read, context);
    }

    const bool hasPath = FindField(object, "image_path") != nullptr;
    if (hasPath) {
        const ReadStatus status = process.processRead.status;
        if (status == ReadStatus::AccessDenied || status == ReadStatus::PidReused || status == ReadStatus::NotApplicable) {
            Fail(context, L"« image_path » incompatible avec ce statut de lecture : le chemin n'a pas pu être lu");
        }
        process.imagePath = RequireString(object, "image_path", context);
        if (process.imagePath->empty()) {
            Fail(context, L"chemin d'image vide");
        }
    }
    const Json* signature = FindField(object, "signature");
    if (hasPath != (signature != nullptr)) {
        Fail(context, L"« image_path » et « signature » vont ensemble : l'agent vérifie la signature de tout chemin lu");
    }
    if (signature) {
        process.image.signature = ParseSignature(*signature, context);
    }
    if (FindField(object, "sha256")) {
        if (!hasPath) {
            Fail(context, L"« sha256 » exige « image_path »");
        }
        std::optional<std::wstring> hash = NormalizeHex(RequireString(object, "sha256", context));
        if (!hash || hash->size() != 64) {
            Fail(context, L"« sha256 » doit compter 64 chiffres hexadécimaux");
        }
        process.image.sha256 = std::move(*hash);
        process.image.hashRead.status = ReadStatus::Ok;
    }  // sans « sha256 », l'empreinte reste « non demandée » : le scénario ne la fournit pas
    return process;
}

Environment ParseContext(const Json& object)
{
    CheckFields(object, {"context"}, L"");
    const Json& context = object.at("context");
    const std::wstring where = L", contexte";
    if (!context.is_object()) {
        Fail(where, L"« context » doit être un objet JSON");
    }
    CheckFields(context, {"environment"}, where);
    const Json* variables = FindField(context, "environment");
    if (!variables || !variables->is_object()) {
        Fail(where, L"« environment » doit être un objet JSON");
    }
    Environment environment;
    for (const auto& item : variables->items()) {
        const std::wstring name = Widen(item.key(), where);
        const std::wstring variable = where + L", variable « " + EscapeForDisplay(name) + L" »";
        if (name.empty() || name.find_first_of(L"=%") != std::wstring::npos) {
            Fail(variable, L"nom de variable invalide");
        }
        if (!item.value().is_string()) {
            Fail(variable, L"valeur textuelle attendue");
        }
        if (environment.Find(name)) {
            Fail(variable, L"variable en double (casse ignorée)");
        }
        environment.Set(name, Widen(item.value().get<std::string>(), variable));
    }
    return environment;
}

// Analyse une ligne en refusant les clés JSON répétées dans un même objet, que nlohmann accepterait
// en gardant la dernière : un état ambigu ne doit pas être rejoué.
Json ParseJsonLine(std::string_view line)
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
        Fail(L"", L"JSON invalide à l'octet " + std::to_wstring(error.byte) + L" de la ligne");
    }
    if (duplicate) {
        Fail(L"", L"champ JSON répété " + Quoted(*duplicate));
    }
    return value;
}

ReplayState ParseState(const Json& object)
{
    CheckFields(object, {"observed_at", "description", "keys", "processes"}, L"");

    ReplayState state;
    state.observedAt = RequireDate(object, "observed_at", L"");
    if (FindField(object, "description")) {
        state.description = RequireString(object, "description", L"");
    }

    const Json* keys = FindField(object, "keys");
    const Json* processes = FindField(object, "processes");
    if (keys && processes) {
        Fail(L"", L"« keys » et « processes » ne peuvent pas figurer sur la même ligne");
    }
    if (processes) {
        // Cliché complet : un tableau vide signifie qu'aucun processus de la scène ne tourne plus.
        if (!processes->is_array()) {
            Fail(L"", L"« processes » doit être un tableau");
        }
        state.kind = ReplayKind::Processes;
        for (std::size_t i = 0; i < processes->size(); ++i) {
            const std::wstring context = L", processus " + std::to_wstring(i + 1);
            ProcessObservation process = ParseProcess((*processes)[i], state.observedAt, context);
            for (const ProcessObservation& existing : state.processes) {
                if (existing.pid == process.pid) {
                    Fail(context, L"PID en double « " + std::to_wstring(process.pid) + L" »");
                }
            }
            state.processes.push_back(std::move(process));
        }
        return state;
    }

    if (!keys || !keys->is_array() || keys->empty()) {
        Fail(L"", keys ? L"« keys » doit être un tableau non vide" : L"« keys » ou « processes » attendu");
    }
    for (std::size_t i = 0; i < keys->size(); ++i) {
        const std::wstring context = L", clé " + std::to_wstring(i + 1);
        KeySnapshot key = ParseKey((*keys)[i], state.observedAt, context);
        for (const KeySnapshot& existing : state.keys) {
            if (EqualsIgnoreCase(existing.key, key.key)) {
                Fail(context, L"clé en double « " + EscapeForDisplay(key.key) + L" »");
            }
        }
        state.keys.push_back(std::move(key));
    }
    return state;
}

bool IsBlank(std::string_view line)
{
    return line.find_first_not_of(" \t\r") == std::string_view::npos;
}

ReplayParseResult Failure(std::wstring message)
{
    ReplayParseResult result;
    result.error = std::move(message);
    return result;
}

}  // namespace

ReplayParseResult ParseReplay(std::string_view content)
{
    if (content.size() > kMaxReplayBytes) {
        return Failure(L"fichier trop volumineux (plus de 16 Mio)");
    }
    if (content.size() >= 2 && ((content[0] == '\xFF' && content[1] == '\xFE') || (content[0] == '\xFE' && content[1] == '\xFF'))) {
        return Failure(L"fichier en UTF-16 : enregistrez-le en UTF-8 (Out-File -Encoding utf8)");
    }
    if (content.substr(0, 3) == "\xEF\xBB\xBF") {
        content.remove_prefix(3);  // indicateur d'ordre des octets UTF-8, ajouté par Windows PowerShell
    }

    ReplayParseResult result;
    std::size_t lineNumber = 0;
    while (!content.empty()) {
        ++lineNumber;
        const std::size_t end = content.find('\n');
        std::string_view line = content.substr(0, end);
        content.remove_prefix(end == std::string_view::npos ? content.size() : end + 1);
        if (IsBlank(line)) {
            continue;
        }
        try {
            const Json object = ParseJsonLine(line);
            if (!object.is_object()) {
                Fail(L"", L"un état doit être un objet JSON");
            }
            if (object.contains("context")) {
                if (result.environment || !result.states.empty()) {
                    Fail(L"", L"« context » n'est admis qu'une fois, en première ligne");
                }
                result.environment = ParseContext(object);
                result.contextLine = lineNumber;
                continue;
            }
            ReplayState state = ParseState(object);
            state.line = lineNumber;
            if (!result.states.empty() && state.observedAt < result.states.back().observedAt) {
                Fail(L"", L"date antérieure à celle de l'état précédent (ligne " +
                              std::to_wstring(result.states.back().line) + L")");
            }
            result.states.push_back(std::move(state));
        } catch (const ReplayError& error) {
            return Failure(L"ligne " + std::to_wstring(lineNumber) + error.message);
        }
    }
    if (result.states.empty()) {
        return Failure(L"aucun état dans le fichier");
    }
    result.ok = true;
    return result;
}

ReplayParseResult LoadReplayFile(const std::wstring& path)
{
    std::ifstream file(path.c_str(), std::ios::binary);
    if (!file) {
        return Failure(L"impossible d'ouvrir le fichier (absent, illisible ou verrouillé)");
    }
    file.seekg(0, std::ios::end);
    const std::streamoff size = file.tellg();
    if (size < 0) {
        return Failure(L"impossible de lire la taille du fichier");
    }
    if (static_cast<std::uint64_t>(size) > kMaxReplayBytes) {
        return Failure(L"fichier trop volumineux (plus de 16 Mio)");
    }
    std::string content(static_cast<std::size_t>(size), '\0');
    file.seekg(0, std::ios::beg);
    if (!file.read(content.data(), size)) {
        return Failure(L"erreur de lecture du fichier");
    }
    return ParseReplay(content);
}
