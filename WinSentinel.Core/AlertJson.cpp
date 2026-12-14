#include "AlertJson.h"

#include "RegistryData.h"
#include "Text.h"
#include "TimeFormat.h"

#include <nlohmann/json.hpp>

#include <cstdio>

namespace {

// ordered_json : les champs gardent l'ordre d'écriture, ce qui rend les sorties de référence stables.
using Json = nlohmann::ordered_json;

// Convertit les textes d'un enregistrement et retient si un substitut isolé a dû être remplacé.
class Utf8Writer {
public:
    std::string Text(const std::wstring& text) { return WideToUtf8(text, &replaced_); }
    static std::string Time(std::uint64_t ticks) { return WideToUtf8(FormatFileTimeUtc(ticks)); }
    bool replaced() const { return replaced_; }

private:
    bool replaced_ = false;
};

// Même notation que les fichiers de rejeu : « 0x800B0100 ».
std::string HexCode(std::uint32_t code)
{
    char buffer[16];
    std::snprintf(buffer, sizeof buffer, "0x%08X", static_cast<unsigned>(code));
    return buffer;
}

const char* ReadStatusName(ReadStatus status)
{
    switch (status) {
    case ReadStatus::NotRequested: return "not_requested";
    case ReadStatus::Ok: return "ok";
    case ReadStatus::AccessDenied: return "access_denied";
    case ReadStatus::Exited: return "exited";
    case ReadStatus::PidReused: return "pid_reused";
    case ReadStatus::NotApplicable: return "not_applicable";
    case ReadStatus::Failed: return "failed";
    }
    return "?";
}

const char* SignatureStatusName(SignatureStatus status)
{
    switch (status) {
    case SignatureStatus::NotChecked: return "not_checked";
    case SignatureStatus::Valid: return "valid";
    case SignatureStatus::Unsigned: return "unsigned";
    case SignatureStatus::Invalid: return "invalid";
    case SignatureStatus::Undetermined: return "undetermined";
    }
    return "?";
}

const char* SignatureSourceName(SignatureSource source)
{
    switch (source) {
    case SignatureSource::None: return "none";
    case SignatureSource::Embedded: return "embedded";
    case SignatureSource::Catalog: return "catalog";
    }
    return "?";
}

const char* SourceName(Origin origin)
{
    return origin == Origin::Live ? "live" : "replay";
}

const char* RuleText(RuleId rule)
{
    switch (rule) {
    case RuleId::R1: return "R1";
    case RuleId::R2: return "R2";
    case RuleId::R3: return "R3";
    }
    return "?";
}

const char* SeverityText(Severity severity)
{
    return severity == Severity::High ? "high" : "medium";
}

const char* NoteKindName(NoteKind kind)
{
    return kind == NoteKind::SignatureInvalid ? "signature_invalid" : "signature_undetermined";
}

Json OptionalTime(const std::optional<std::uint64_t>& ticks)
{
    return ticks ? Json(Utf8Writer::Time(*ticks)) : Json(nullptr);
}

Json ValueJson(const RegistryValue& value, Utf8Writer& w)
{
    Json json;
    json["type"] = w.Text(RegistryTypeName(value.type));
    json["data"] = w.Text(value.data);
    return json;
}

Json ProcessJson(const ProcessEvidence& process, Utf8Writer& w)
{
    Json json;
    json["pid"] = process.pid;
    json["ppid"] = process.parentPid;
    json["name"] = w.Text(process.name);
    json["created_at"] = OptionalTime(process.creationTime);
    json["image_path"] = w.Text(process.imagePath);
    json["normalized_path"] = w.Text(process.normalizedPath);
    json["folder"] = Json{{"label", w.Text(process.folderLabel)}, {"path", w.Text(process.folderPath)}};
    json["sha256"] = process.image.sha256 ? Json(w.Text(*process.image.sha256)) : Json(nullptr);

    const ReadResult& read = process.image.hashRead;
    Json hashRead;
    hashRead["status"] = ReadStatusName(read.status);
    if (read.errorCode != 0 || !read.failedCall.empty()) {
        hashRead["error_code"] = read.errorCode;
    }
    if (!read.failedCall.empty()) {
        hashRead["failed_call"] = w.Text(read.failedCall);
    }
    json["hash_read"] = hashRead;

    const SignatureCheck& signature = process.image.signature;
    Json check;
    check["status"] = SignatureStatusName(signature.status);
    check["source"] = SignatureSourceName(signature.source);
    if (signature.code != 0 || !signature.call.empty()) {
        check["code"] = HexCode(signature.code);
    }
    if (!signature.call.empty()) {
        check["call"] = w.Text(signature.call);
    }
    json["signature"] = check;
    return json;
}

Json TargetJson(const RunTarget& target, Utf8Writer& w)
{
    Json json;
    switch (target.status) {
    case TargetStatus::Determined:
        json["status"] = "determined";
        json["path"] = w.Text(target.path);
        break;
    case TargetStatus::Ambiguous:
        json["status"] = "ambiguous";
        json["reason"] = w.Text(target.reason);
        break;
    case TargetStatus::None:
        json["status"] = "none";
        break;
    }
    return json;
}

Json RunValueJson(const RunValueEvidence& value, Utf8Writer& w)
{
    Json json;
    json["change"] = value.change == RunKeyEventKind::Modified ? "modified" : "added";
    json["key"] = w.Text(value.key);
    json["value_name"] = w.Text(value.valueName);
    json["before"] = value.before ? ValueJson(*value.before, w) : Json(nullptr);
    json["after"] = ValueJson(value.after, w);
    json["previous_valid_at"] = OptionalTime(value.previousValidAt);
    json["target"] = TargetJson(value.target, w);
    return json;
}

Json CorrelationJson(const CorrelationEvidence& link, Utf8Writer& w)
{
    const std::uint64_t gap = link.runAlertAt > link.processAlertAt ? link.runAlertAt - link.processAlertAt
                                                                    : link.processAlertAt - link.runAlertAt;
    Json json;
    json["path"] = w.Text(link.path);
    json["gap_ms"] = gap / 10'000;
    json["window_seconds"] = link.window / kTicksPerSecond;
    json["pid"] = link.pid;
    json["key"] = w.Text(link.key);
    json["value_name"] = w.Text(link.valueName);
    json["process_alert"] = Json{{"alert_id", w.Text(link.processAlertId)}, {"timestamp_utc", Utf8Writer::Time(link.processAlertAt)}};
    json["run_alert"] = Json{{"alert_id", w.Text(link.runAlertId)}, {"timestamp_utc", Utf8Writer::Time(link.runAlertAt)}};
    return json;
}

Json FoldersJson(const std::vector<WatchedFolder>& folders, Utf8Writer& w)
{
    Json json = Json::array();
    for (const WatchedFolder& folder : folders) {
        json.push_back(Json{{"label", w.Text(folder.label)}, {"path", w.Text(folder.path)}});
    }
    return json;
}

// Champs communs de fin d'enregistrement : session, rejeu, heure d'écriture, remplacement éventuel.
void Finish(Json& record, const RecordContext& context, Utf8Writer& w, std::optional<std::size_t> replayStates = std::nullopt)
{
    record["session"] = w.Text(context.session);
    if (!context.replayFile.empty()) {
        Json replay;
        replay["file"] = w.Text(context.replayFile);
        if (context.replayLine > 0) {
            replay["line"] = context.replayLine;
        }
        if (replayStates) {
            replay["states"] = *replayStates;
        }
        record["replay"] = replay;
    }
    record["recorded_utc"] = Utf8Writer::Time(context.recordedAt);
    if (w.replaced()) {
        record["text_replaced"] = true;
    }
}

// Textes toujours valides (WideToUtf8) : le gestionnaire strict ne peut pas échouer.
std::string Dump(const Json& record)
{
    return record.dump(-1, ' ', false, Json::error_handler_t::strict);
}

}  // namespace

const char* OutputName(OutputKind output)
{
    return output == OutputKind::Json ? "json" : "eventlog";
}

std::string AlertRecord(const Alert& alert, const RecordContext& context)
{
    Utf8Writer w;
    Json record;
    record["type"] = "alert";
    record["alert_id"] = w.Text(alert.id);
    record["timestamp_utc"] = Utf8Writer::Time(alert.timestamp);
    record["rule_id"] = RuleText(alert.rule);
    record["severity"] = SeverityText(alert.severity);
    record["message"] = w.Text(alert.message);
    record["source"] = SourceName(alert.source);
    Json related = Json::array();
    for (const std::wstring& id : alert.relatedAlerts) {
        related.push_back(w.Text(id));
    }
    record["related_alerts"] = related;
    Json evidence = Json::object();
    if (alert.process) {
        evidence["process"] = ProcessJson(*alert.process, w);
    }
    if (alert.runValue) {
        evidence["run_value"] = RunValueJson(*alert.runValue, w);
    }
    if (alert.correlation) {
        evidence["correlation"] = CorrelationJson(*alert.correlation, w);
    }
    record["evidence"] = evidence;
    Finish(record, context, w);
    return Dump(record);
}

std::string NoteRecord(const Note& note, const RecordContext& context)
{
    Utf8Writer w;
    Json record;
    record["type"] = "note";
    record["note_id"] = w.Text(note.id);
    record["timestamp_utc"] = Utf8Writer::Time(note.timestamp);
    record["kind"] = NoteKindName(note.kind);
    record["severity"] = "information";
    record["message"] = w.Text(note.message);
    record["source"] = SourceName(note.source);
    record["evidence"] = Json{{"process", ProcessJson(note.process, w)}};
    Finish(record, context, w);
    return Dump(record);
}

std::string SessionStartRecord(const SessionStartInfo& info, const RecordContext& context)
{
    Utf8Writer w;
    const bool live = info.origin == Origin::Live;
    Json record;
    record["type"] = "session_start";
    record["started_utc"] = Utf8Writer::Time(info.startedAt);
    record["source"] = SourceName(info.origin);
    record["agent"] = Json{{"version", w.Text(info.version)}, {"build", w.Text(info.build)},
                           {"host", w.Text(info.host)}, {"user", w.Text(info.user)}};
    record["command"] = live ? "monitor" : "replay";
    if (live) {
        record["interval_seconds"] = info.intervalSeconds.value_or(0);
        record["duration_seconds"] = info.durationSeconds ? Json(*info.durationSeconds) : Json(nullptr);
    }
    record["window_seconds"] = info.windowSeconds;
    if (live) {
        Json keys = Json::array();
        for (const std::wstring& key : info.keys) {
            keys.push_back(w.Text(key));
        }
        record["keys"] = keys;
        record["test_key"] = info.testKey;
    }
    record["watched_folders"] = FoldersJson(info.folders, w);
    record["outputs"] = Json{{"json", info.jsonPath.empty() ? Json(nullptr) : Json(w.Text(info.jsonPath))},
                             {"eventlog", info.eventLog}};
    Finish(record, context, w, live ? std::nullopt : std::optional<std::size_t>(info.replayStates));
    return Dump(record);
}

std::string SessionEndRecord(const SessionEndInfo& info, const RecordContext& context)
{
    Utf8Writer w;
    const SessionTotals& t = info.totals;
    Json record;
    record["type"] = "session_end";
    record["ended_utc"] = Utf8Writer::Time(info.endedAt);
    record["ending"] = info.ending;
    record["totals"] = Json{{"reads", t.reads}, {"added", t.added}, {"modified", t.modified}, {"removed", t.removed},
                            {"read_errors", t.readErrors}, {"r1", t.r1}, {"r2", t.r2}, {"r3", t.r3},
                            {"notes", t.notes}, {"instances_examined", t.instances}};
    Json outputs = Json::object();
    if (info.json.active) {
        outputs["json"] = Json{{"written", info.json.written}, {"lost", info.json.lost}};
    }
    if (info.eventLog.active) {
        outputs["eventlog"] = Json{{"published", info.eventLog.written}, {"lost", info.eventLog.lost}};
    }
    record["outputs"] = outputs;
    Finish(record, context, w);
    return Dump(record);
}

std::string OutputErrorRecord(OutputKind output, std::uint32_t code, const std::wstring& call, const RecordContext& context)
{
    Utf8Writer w;
    Json record;
    record["type"] = "output_error";
    record["timestamp_utc"] = Utf8Writer::Time(context.recordedAt);
    record["output"] = OutputName(output);
    record["error_code"] = code;
    record["failed_call"] = w.Text(call);
    Finish(record, context, w);
    return Dump(record);
}

std::string OutputRestoredRecord(OutputKind output, std::size_t lost, const RecordContext& context)
{
    Utf8Writer w;
    Json record;
    record["type"] = "output_restored";
    record["timestamp_utc"] = Utf8Writer::Time(context.recordedAt);
    record["output"] = OutputName(output);
    record["lost"] = lost;
    Finish(record, context, w);
    return Dump(record);
}
