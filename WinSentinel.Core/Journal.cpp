#include "Journal.h"

#include "TimeFormat.h"

#include <cwchar>
#include <iterator>
#include <utility>
#include <variant>

namespace {

std::wstring CountText(std::size_t count, const wchar_t* singular, const wchar_t* plural)
{
    return std::to_wstring(count) + L" " + (count > 1 ? plural : singular);
}

// Même notation que la console : décimal pour un code Win32, hexadécimal pour un HRESULT.
std::wstring CodeText(std::uint32_t code)
{
    if (code < 0x10000) {
        return std::to_wstring(code);
    }
    wchar_t buffer[16];
    std::swprintf(buffer, std::size(buffer), L"0x%08X", static_cast<unsigned>(code));
    return buffer;
}

}  // namespace

const wchar_t* OutputLabel(OutputKind kind)
{
    return kind == OutputKind::Json ? L"Journal JSON" : L"Journal Windows";
}

Journal::Journal(std::wstring session, std::wstring replayFile, std::wstring jsonPath, Clock clock)
    : session_(std::move(session)), replayFile_(std::move(replayFile)), jsonPath_(std::move(jsonPath)), clock_(std::move(clock))
{
}

void Journal::AddSink(RecordSink& sink)
{
    SinkState state;
    state.sink = &sink;
    sinks_.push_back(state);
}

RecordContext Journal::Context(std::size_t replayLine) const
{
    RecordContext context;
    context.session = session_;
    context.recordedAt = clock_();
    context.replayFile = replayFile_;
    context.replayLine = replayLine;
    return context;
}

std::wstring Journal::Head() const
{
    return FormatFileTimeUtc(clock_()) + L"  [réel]   ";
}

void Journal::Deliver(SinkState& state, const OutputRecord& record, std::wstring& text, std::vector<Transition>* transitions)
{
    const OutputKind kind = state.sink->kind();
    if (kind == OutputKind::EventLog && !record.event) {
        return;  // panne du journal Windows : consignée dans le fichier JSON seulement
    }
    OutputFailure failure;
    if (state.sink->Write(record, failure)) {
        ++state.written;
        if (state.inError) {
            state.inError = false;
            text += Head() + L"SORTIE RÉTABLIE    " + OutputLabel(kind) + L" : " +
                    CountText(state.lostInStreak, L"enregistrement perdu", L"enregistrements perdus") + L" pendant la panne.\n";
            if (transitions) {
                transitions->push_back({&state, false, {}, state.lostInStreak});
            }
            state.lostInStreak = 0;
        }
        return;
    }
    ++state.lost;
    ++state.lostInStreak;
    if (!state.inError) {
        state.inError = true;
        text += Head() + L"SORTIE EN ERREUR   " + OutputLabel(kind) + L"  [" + failure.call + L", erreur " +
                CodeText(failure.code) + L"]\n        Enregistrement perdu ; les suivants seront retentés, la détection continue.\n";
        if (transitions) {
            transitions->push_back({&state, true, failure, 0});
        }
    }
}

std::wstring Journal::Dispatch(const OutputRecord& record)
{
    std::wstring text;
    std::vector<Transition> transitions;
    for (SinkState& state : sinks_) {
        Deliver(state, record, text, &transitions);
    }
    // Chaque panne est consignée dans les autres sorties ; un rétablissement l'est aussi dans la sortie
    // rétablie, pour marquer la lacune. Ces rapports ne déclenchent pas d'autres rapports.
    for (const Transition& transition : transitions) {
        const OutputKind kind = transition.state->sink->kind();
        OutputRecord report;
        if (transition.failed) {
            report.json = OutputErrorRecord(kind, transition.failure.code, transition.failure.call, Context());
            if (kind == OutputKind::Json) {
                report.event = JsonErrorEvent(session_, jsonPath_, transition.failure.code, transition.failure.call, report.json);
            }
        } else {
            report.json = OutputRestoredRecord(kind, transition.lost, Context());
            if (kind == OutputKind::Json) {
                report.event = JsonRestoredEvent(session_, jsonPath_, transition.lost, report.json);
            }
        }
        for (SinkState& state : sinks_) {
            if (transition.failed && &state == transition.state) {
                continue;
            }
            Deliver(state, report, text, nullptr);
        }
    }
    return text;
}

std::wstring Journal::SessionStart(const SessionStartInfo& info)
{
    OutputRecord record;
    record.json = SessionStartRecord(info, Context());
    record.event = SessionStartEvent(info, session_, record.json);
    return Dispatch(record);
}

std::wstring Journal::Publish(const Finding& finding, std::size_t replayLine)
{
    OutputRecord record;
    if (const Alert* alert = std::get_if<Alert>(&finding)) {
        record.json = AlertRecord(*alert, Context(replayLine));
        record.event = AlertEvent(*alert, record.json);
    } else if (const Note* note = std::get_if<Note>(&finding)) {
        record.json = NoteRecord(*note, Context(replayLine));
        record.event = NoteEvent(*note, record.json);
    }
    return Dispatch(record);
}

std::wstring Journal::SessionEnd(SessionEndInfo info)
{
    info.json = Count(OutputKind::Json);
    info.eventLog = Count(OutputKind::EventLog);
    OutputRecord record;
    record.json = SessionEndRecord(info, Context());
    record.event = SessionEndEvent(info, session_, record.json);
    return Dispatch(record);
}

OutputCount Journal::Count(OutputKind kind) const
{
    OutputCount count;
    for (const SinkState& state : sinks_) {
        if (state.sink->kind() == kind) {
            count.active = true;
            count.written += state.written;
            count.lost += state.lost;
        }
    }
    return count;
}

bool Journal::LostAny() const
{
    for (const SinkState& state : sinks_) {
        if (state.lost > 0) {
            return true;
        }
    }
    return false;
}

std::wstring Journal::Summary() const
{
    std::wstring text = L"Journaux :";
    const OutputCount json = Count(OutputKind::Json);
    const OutputCount events = Count(OutputKind::EventLog);
    if (json.active) {
        text += L" JSON " + CountText(json.written, L"enregistrement écrit", L"enregistrements écrits") + L", " +
                CountText(json.lost, L"perdu", L"perdus") + (events.active ? L" ;" : L"");
    }
    if (events.active) {
        text += L" journal Windows " + CountText(events.written, L"événement publié", L"événements publiés") + L", " +
                CountText(events.lost, L"perdu", L"perdus");
    }
    return text + L".\n";
}
