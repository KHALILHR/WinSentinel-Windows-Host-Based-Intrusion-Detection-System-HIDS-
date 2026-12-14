#pragma once
// Sorties réelles des journaux (étape 5) : fichier JSON Lines et journal Windows Application. Ce sont les
// seules écritures de l'agent : le fichier désigné par --json (en ajout seulement), l'export créé par
// --export (jamais par-dessus un fichier existant) et les événements publiés. Le registre n'est que lu,
// pour vérifier l'inscription de la source. Répartition et pannes : WinSentinel.Core/Journal.*.

#include "EventRecord.h"
#include "Journal.h"
#include "Win32Util.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

// Échec d'ouverture ou d'écriture : fonction Windows et code, ou raison propre à WinSentinel.
struct FileFailure {
    std::uint32_t code = 0;
    std::wstring call;    // vide si `reason` suffit
    std::wstring reason;  // refus décidé par l'agent (fichier qui n'est pas un journal…)
};

// « [CreateFileW, erreur 3] », ou la raison du refus.
std::wstring FailureText(const FileFailure& failure);

// Fichier JSON Lines ouvert avec FILE_APPEND_DATA sans FILE_WRITE_DATA : Windows n'écrit qu'à la fin, les
// enregistrements déjà présents ne peuvent être ni modifiés ni tronqués. Lecture partagée, écriture
// exclusive : une deuxième instance de l'agent ne peut pas écrire dans le même fichier.
class JsonFileSink : public RecordSink {
public:
    // `needsNewline` : la dernière ligne du fichier est incomplète, la prochaine écriture commence par « \n ».
    explicit JsonFileSink(UniqueHandle handle, bool needsNewline = false);
    OutputKind kind() const override { return OutputKind::Json; }
    bool Write(const OutputRecord& record, OutputFailure& failure) override;

private:
    UniqueHandle handle_;
    bool needsNewline_;
};

// Ouvre ou crée le journal. Refus : dossier absent, accès refusé (fichier en lecture seule, dossier),
// fichier déjà ouvert en écriture par une autre instance, fichier non vide qui ne commence pas comme un
// journal WinSentinel (« {"type":" ») : rien n'est alors ajouté à un fichier étranger.
std::unique_ptr<JsonFileSink> OpenJsonFile(const std::wstring& path, FileFailure& failure);

// Source « WinSentinel » du journal Application (RegisterEventSourceW, ReportEventW).
class EventLogSink : public RecordSink {
public:
    explicit EventLogSink(HANDLE source) : source_(source) {}
    ~EventLogSink() override;
    EventLogSink(const EventLogSink&) = delete;
    EventLogSink& operator=(const EventLogSink&) = delete;
    OutputKind kind() const override { return OutputKind::EventLog; }
    bool Write(const OutputRecord& record, OutputFailure& failure) override;

private:
    HANDLE source_;
};

std::unique_ptr<EventLogSink> OpenEventLog(FileFailure& failure);

// Inscription de la source, lue avec le collecteur de registre (KEY_QUERY_VALUE seulement).
RegistrationCheck ReadEventSourceRegistration();

// Lit un fichier entier, au plus `maxBytes` octets, sans bloquer un agent qui y écrit.
bool ReadWholeFile(const std::wstring& path, std::size_t maxBytes, std::string& content, FileFailure& failure);

// Crée `path` (CREATE_NEW : un fichier existant n'est jamais écrasé) et y écrit `bytes`. Si l'écriture
// échoue, le fichier incomplet créé par cet appel est supprimé.
bool WriteNewFile(const std::wstring& path, const std::string& bytes, FileFailure& failure);
