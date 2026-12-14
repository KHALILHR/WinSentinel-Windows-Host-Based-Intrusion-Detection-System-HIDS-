#include "RunKeys.h"

#include "Text.h"

#include <iterator>

namespace {

const RegistryValue* FindValue(const std::vector<RegistryValue>& values, const std::wstring& name)
{
    for (const RegistryValue& value : values) {
        if (EqualsIgnoreCase(value.name, name)) {
            return &value;
        }
    }
    return nullptr;
}

RunKeyEvent MakeEvent(RunKeyEventKind kind, const KeySnapshot& current)
{
    RunKeyEvent event;
    event.kind = kind;
    event.key = current.key;
    event.observedAt = current.observedAt;
    return event;
}

}  // namespace

std::vector<RunKeyEvent> DiffKey(const KeySnapshot& before, const KeySnapshot& after)
{
    std::vector<RunKeyEvent> events;
    for (const RegistryValue& value : after.values) {
        const RegistryValue* previous = FindValue(before.values, value.name);
        if (previous && previous->type == value.type && previous->data == value.data) {
            continue;
        }
        RunKeyEvent event = MakeEvent(previous ? RunKeyEventKind::Modified : RunKeyEventKind::Added, after);
        event.referenceAt = before.observedAt;
        event.valueName = value.name;
        if (previous) {
            event.before = *previous;
        }
        event.after = value;
        events.push_back(std::move(event));
    }
    for (const RegistryValue& value : before.values) {
        if (FindValue(after.values, value.name)) {
            continue;
        }
        RunKeyEvent event = MakeEvent(RunKeyEventKind::Removed, after);
        event.referenceAt = before.observedAt;
        event.valueName = value.name;
        event.before = value;
        events.push_back(std::move(event));
    }
    return events;
}

RunKeyTracker::Track& RunKeyTracker::TrackFor(const std::wstring& key)
{
    for (auto& [name, track] : tracks_) {
        if (EqualsIgnoreCase(name, key)) {
            return track;
        }
    }
    return tracks_.emplace_back(key, Track{}).second;
}

std::vector<RunKeyEvent> RunKeyTracker::Update(const std::vector<KeySnapshot>& snapshot)
{
    std::vector<RunKeyEvent> events;
    for (const KeySnapshot& current : snapshot) {
        Track& track = TrackFor(current.key);

        if (current.status == KeyStatus::Error) {
            if (!track.inError || track.errorCode != current.errorCode || track.failedCall != current.failedCall) {
                RunKeyEvent event = MakeEvent(RunKeyEventKind::ReadError, current);
                if (track.reference) {
                    event.referenceAt = track.reference->observedAt;
                }
                event.errorCode = current.errorCode;
                event.failedCall = current.failedCall;
                events.push_back(std::move(event));
            }
            track.inError = true;
            track.errorCode = current.errorCode;
            track.failedCall = current.failedCall;
            continue;
        }

        if (track.inError) {
            RunKeyEvent event = MakeEvent(RunKeyEventKind::ReadRestored, current);
            if (track.reference) {
                event.referenceAt = track.reference->observedAt;
            }
            events.push_back(std::move(event));
            track.inError = false;
        }

        if (track.reference) {
            std::vector<RunKeyEvent> changes = DiffKey(*track.reference, current);
            events.insert(events.end(), std::make_move_iterator(changes.begin()), std::make_move_iterator(changes.end()));
        } else {
            RunKeyEvent event = MakeEvent(RunKeyEventKind::Reference, current);
            event.keyStatus = current.status;
            event.values = current.values;
            events.push_back(std::move(event));
        }
        track.reference = current;
    }
    return events;
}
