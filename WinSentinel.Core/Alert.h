#pragma once
// Alertes et notes produites par le moteur de détection (étape 4). Les champs de Alert reprennent ceux
// du journal de l'étape 5 : alert_id, timestamp_utc, rule_id, severity, message, source, evidence et,
// pour R3, les alertes liées.

#include "Observation.h"
#include "RunKeys.h"
#include "RunTarget.h"

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

enum class RuleId { R1, R2, R3 };
enum class Severity { Medium, High };

const wchar_t* RuleName(RuleId rule);          // « R1 », « R2 », « R3 »
const wchar_t* SeverityName(Severity severity);  // « moyenne », « haute »

// Processus observé dans un dossier surveillé (R1 et notes).
struct ProcessEvidence {
    std::uint32_t pid = 0;
    std::uint32_t parentPid = 0;
    std::wstring name;
    std::optional<std::uint64_t> creationTime;
    std::wstring imagePath;       // chemin tel que lu
    std::wstring normalizedPath;  // chemin comparé : nom long, normalisation lexicale
    std::wstring folderLabel;     // %TEMP%, %TMP% ou %APPDATA%
    std::wstring folderPath;
    FileIdentity image;           // SHA-256 et signature, avec les codes
};

// Valeur Run ajoutée ou modifiée (R2).
struct RunValueEvidence {
    RunKeyEventKind change = RunKeyEventKind::Added;  // Added ou Modified
    std::wstring key;
    std::wstring valueName;
    std::optional<RegistryValue> before;
    RegistryValue after;
    std::optional<std::uint64_t> previousValidAt;  // dernier état valide : le changement a eu lieu depuis
    RunTarget target;                              // programme lancé, ou raison de l'ambiguïté
};

// Même exécutable désigné par une R1 et une R2 (R3).
struct CorrelationEvidence {
    std::wstring processAlertId;   // R1
    std::uint64_t processAlertAt = 0;
    std::wstring runAlertId;       // R2
    std::uint64_t runAlertAt = 0;
    std::uint64_t window = 0;      // fenêtre appliquée, en unités FILETIME
    std::wstring path;             // chemin normalisé commun
    std::uint32_t pid = 0;
    std::wstring key;
    std::wstring valueName;
};

struct Alert {
    std::wstring id;
    std::uint64_t timestamp = 0;  // FILETIME UTC de l'observation qui remplit la condition
    RuleId rule = RuleId::R1;
    Severity severity = Severity::Medium;
    std::wstring message;
    Origin source = Origin::Live;
    std::optional<ProcessEvidence> process;          // R1
    std::optional<RunValueEvidence> runValue;        // R2
    std::optional<CorrelationEvidence> correlation;  // R3
    std::vector<std::wstring> relatedAlerts;         // R3 : identifiants de la R1 et de la R2
};

// Observation non concluante, jamais une alerte : elle ne déclenche ni R1 ni R3.
enum class NoteKind {
    SignatureUndetermined,  // fichier illisible ou verrouillé, chaîne incomplète… (anomalie A3)
    SignatureInvalid,       // signature présente mais rejetée : hors du champ de R1 (« explicitement non signé »)
};

struct Note {
    std::wstring id;  // préfixe des alertes suivi de « -N0001 » : même identifiant dans la console et les journaux
    NoteKind kind = NoteKind::SignatureUndetermined;
    std::uint64_t timestamp = 0;
    std::wstring message;
    Origin source = Origin::Live;
    ProcessEvidence process;
};

using Finding = std::variant<Alert, Note>;
