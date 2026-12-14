#pragma once
// Événements du journal Windows (étape 5) : identifiant, niveau et chaînes d'insertion de chaque
// enregistrement, et lecture de l'inscription de la source. Sans WinAPI : l'agent passe ces valeurs à
// ReportEventW, les tests les vérifient sans écrire dans le journal de l'hôte. Les textes affichés par
// l'Observateur d'événements sont dans WinSentinel/Messages.mc, compilé dans l'exécutable.

#include "AlertJson.h"
#include "DetectionEngine.h"
#include "RunKeys.h"
#include "RunTarget.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Le journal classique n'a que trois niveaux utiles : moyenne → Avertissement, haute → Erreur.
enum class EventLevel { Information, Warning, Error };

namespace eventid {
constexpr std::uint16_t kSessionStart = 100;
constexpr std::uint16_t kAlertR1 = 101;
constexpr std::uint16_t kAlertR2 = 102;
constexpr std::uint16_t kAlertR3 = 103;
constexpr std::uint16_t kNoteUndetermined = 110;
constexpr std::uint16_t kNoteInvalid = 111;
constexpr std::uint16_t kJsonError = 120;
constexpr std::uint16_t kJsonRestored = 121;
constexpr std::uint16_t kSessionEnd = 199;
}  // namespace eventid

constexpr const wchar_t* kEventSourceName = L"WinSentinel";
constexpr const wchar_t* kEventSourceKey = L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\WinSentinel";

// Taille maximale d'une chaîne d'insertion. Windows en admet 31 839 caractères par chaîne, mais limite aussi
// la taille totale d'un événement : 16 000 laisse de la marge. Au-delà, la chaîne est tronquée et le dit ;
// le fichier JSON garde l'enregistrement complet.
constexpr std::size_t kMaxInsertionChars = 16'000;

struct EventRecord {
    std::uint16_t id = 0;
    EventLevel level = EventLevel::Information;
    std::vector<std::wstring> strings;  // %1, %2… du message
};

std::wstring LimitInsertion(std::wstring text);
const wchar_t* EventLevelName(EventLevel level);  // « Information », « Avertissement », « Erreur »

// Alertes : %1 identifiant, %2 règle, %3 sévérité, %4 provenance, %5 heure de l'observation, %6 message,
// %7 enregistrement JSON. L'identifiant est une chaîne à part entière : il se recherche exactement.
EventRecord AlertEvent(const Alert& alert, const std::string& json);
// Notes : %1 identifiant, %2 provenance, %3 heure, %4 message, %5 enregistrement JSON.
EventRecord NoteEvent(const Note& note, const std::string& json);
// Début : %1 session, %2 provenance, %3 version, %4 paramètres, %5 JSON.
EventRecord SessionStartEvent(const SessionStartInfo& info, const std::wstring& session, const std::string& json);
// Fin : %1 session, %2 motif de fin, %3 bilan, %4 JSON.
EventRecord SessionEndEvent(const SessionEndInfo& info, const std::wstring& session, const std::string& json);
// Panne et rétablissement du fichier JSON : %1 session, %2 fichier, %3 diagnostic ou pertes, %4 JSON.
EventRecord JsonErrorEvent(const std::wstring& session, const std::wstring& path, std::uint32_t code,
                           const std::wstring& call, const std::string& json);
EventRecord JsonRestoredEvent(const std::wstring& session, const std::wstring& path, std::size_t lost, const std::string& json);

// Inscription de la source, lue en lecture seule dans le registre (clé kEventSourceKey, valeur EventMessageFile).
enum class SourceRegistration {
    Registered,        // EventMessageFile désigne cet exécutable
    OtherMessageFile,  // inscrite, mais avec un autre fichier de messages
    NoMessageFile,     // inscrite sans EventMessageFile : l'Observateur n'affichera pas les textes
    NotRegistered,     // clé absente : événements enregistrés, textes introuvables
    Unreadable,        // lecture impossible : rien n'est conclu
};

struct RegistrationCheck {
    SourceRegistration status = SourceRegistration::Unreadable;
    std::wstring messageFile;  // valeur EventMessageFile telle que lue
    std::uint32_t errorCode = 0;
    std::wstring failedCall;
};

// `ownPath` : chemin de l'exécutable en cours. EventMessageFile peut contenir des variables (développées
// avec `environment`) et plusieurs fichiers séparés par « ; ». Comparaison sans casse, après conversion
// en noms longs par `longPath` (vide : chemins comparés tels quels).
RegistrationCheck CheckEventSource(const KeySnapshot& key, const std::wstring& ownPath, const Environment& environment,
                                   const LongPathResolver& longPath);
