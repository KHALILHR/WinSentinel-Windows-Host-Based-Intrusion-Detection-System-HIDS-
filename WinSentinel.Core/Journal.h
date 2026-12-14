#pragma once
// Journal de l'étape 5 : chaque constat devient un enregistrement JSON et un événement Windows, remis à
// chaque sortie active. Une sortie en panne n'arrête ni la détection ni les autres sorties : la panne est
// signalée une fois, les enregistrements suivants sont retentés, les pertes sont comptées, et la panne est
// consignée dans l'autre sortie. Sans WinAPI : l'agent fournit les sorties réelles (WinSentinel/JournalOutputs.*),
// les tests des sorties simulées.

#include "Alert.h"
#include "AlertJson.h"
#include "EventRecord.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

struct OutputRecord {
    std::string json;                  // une ligne JSON, sans fin de ligne
    std::optional<EventRecord> event;  // absent : rien à publier dans le journal Windows
};

struct OutputFailure {
    std::uint32_t code = 0;
    std::wstring call;  // fonction Windows en échec
};

class RecordSink {
public:
    virtual ~RecordSink() = default;
    virtual OutputKind kind() const = 0;
    // Faux en cas d'échec, avec la fonction et le code dans `failure`.
    virtual bool Write(const OutputRecord& record, OutputFailure& failure) = 0;
};

const wchar_t* OutputLabel(OutputKind kind);  // « Journal JSON », « Journal Windows »

class Journal {
public:
    using Clock = std::function<std::uint64_t()>;

    // `session` : préfixe des identifiants ; `replayFile` : fichier rejoué, vide en surveillance ;
    // `jsonPath` : fichier JSON, cité par les événements de panne ; `clock` : heure réelle d'écriture.
    Journal(std::wstring session, std::wstring replayFile, std::wstring jsonPath, Clock clock);

    void AddSink(RecordSink& sink);  // la sortie doit vivre plus longtemps que le journal
    bool active() const { return !sinks_.empty(); }

    // Chaque fonction renvoie les lignes à afficher sur la console (pannes et rétablissements), vides sinon.
    std::wstring SessionStart(const SessionStartInfo& info);
    std::wstring Publish(const Finding& finding, std::size_t replayLine = 0);
    std::wstring SessionEnd(SessionEndInfo info);  // comptes des sorties remplis ici

    OutputCount Count(OutputKind kind) const;
    bool LostAny() const;
    // « Journaux : JSON 5 enregistrements écrits, 0 perdu ; journal Windows 5 événements publiés, 0 perdu. »
    std::wstring Summary() const;

private:
    struct SinkState {
        RecordSink* sink = nullptr;
        bool inError = false;
        std::size_t written = 0;
        std::size_t lost = 0;
        std::size_t lostInStreak = 0;  // pertes depuis le début de la panne en cours
    };
    struct Transition {
        SinkState* state = nullptr;
        bool failed = false;  // vrai : début de panne ; faux : rétablissement
        OutputFailure failure;
        std::size_t lost = 0;
    };

    RecordContext Context(std::size_t replayLine = 0) const;
    std::wstring Head() const;
    void Deliver(SinkState& state, const OutputRecord& record, std::wstring& text, std::vector<Transition>* transitions);
    std::wstring Dispatch(const OutputRecord& record);

    std::wstring session_;
    std::wstring replayFile_;
    std::wstring jsonPath_;
    Clock clock_;
    std::vector<SinkState> sinks_;
};
