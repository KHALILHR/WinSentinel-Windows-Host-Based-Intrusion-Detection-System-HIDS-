#pragma once
// Moteur de détection de l'étape 4 : règles R1, R2 et R3, sans WinAPI. Il reçoit des observations datées
// et un contexte, et renvoie des alertes et des notes. Il ne lit jamais l'horloge : le temps vient des
// observations, et le même scénario donne toujours le même résultat. Règles : docs/moteur-detection.md.

#include "Alert.h"
#include "Observation.h"
#include "ReplayFile.h"
#include "RunKeys.h"
#include "RunTarget.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <string>
#include <vector>

constexpr std::uint64_t kTicksPerSecond = 10'000'000;  // unités FILETIME (100 ns)

struct WatchedFolder {
    std::wstring label;  // %TEMP%, %TMP% ou %APPDATA%
    std::wstring path;   // chemin absolu normalisé
};

// Conversion d'un chemin en nom long (GetLongPathNameW en surveillance). Vide : chemin inchangé.
using LongPathResolver = std::function<std::wstring(const std::wstring&)>;

// Dossiers surveillés par R1 : %TEMP%, %TMP% et %APPDATA% (AppData\Roaming), lus dans `environment`,
// convertis en noms longs par `longPath` puis normalisés. Une variable absente ou un chemin relatif est
// ignoré ; un dossier déjà retenu (même clé de chemin, par exemple TMP identique à TEMP) n'est pas répété.
std::vector<WatchedFolder> WatchedFoldersFrom(const Environment& environment, const LongPathResolver& longPath);

// Préfixe des identifiants d'alerte : « WS- », heure de départ en UTC compact, puis 4 chiffres
// hexadécimaux, par exemple WS-20261130T090000Z-7C1E. Deux exécutions ont ainsi des identifiants distincts.
std::wstring AlertIdPrefix(std::uint64_t startTicks, std::uint16_t tag);

struct DetectionContext {
    std::vector<WatchedFolder> folders;
    Environment environment;                        // développement des REG_EXPAND_SZ (R2, R3)
    std::uint64_t window = 120 * kTicksPerSecond;  // fenêtre de R3, bornes comprises
    std::wstring idPrefix = L"WS";
    LongPathResolver longPath;                      // vide en rejeu : le fichier fait foi
    bool testKey = false;                           // --key : la clé d'essai remplace les clés Run
};

class DetectionEngine {
public:
    DetectionEngine(DetectionContext context, Origin origin);

    // Cliché complet des processus : un processus absent d'un cliché est terminé. Chaque instance
    // (PID et heure de création) n'est évaluée qu'une fois : pas de doublon d'un cycle à l'autre, et un
    // PID réutilisé par un nouveau processus forme une nouvelle instance.
    std::vector<Finding> OnProcesses(std::uint64_t observedAt, const std::vector<ProcessObservation>& processes);

    // Événement du RunKeyTracker : R2 pour un ajout ou une modification, suivie des R3 qu'elle complète.
    std::vector<Finding> OnRunKeyEvent(const RunKeyEvent& event);

    const DetectionContext& context() const { return context_; }
    std::size_t instancesExamined() const { return instancesExamined_; }

private:
    struct InstanceKey {
        std::uint32_t pid = 0;
        std::optional<std::uint64_t> creationTime;
        std::wstring pathKey;
        bool operator==(const InstanceKey& other) const
        {
            return pid == other.pid && creationTime == other.creationTime && pathKey == other.pathKey;
        }
    };

    // Alerte R1 ou R2 gardée pendant la fenêtre de R3.
    struct Recent {
        std::wstring id;
        std::uint64_t at = 0;
        std::wstring pathKey;
        std::wstring path;
        std::wstring folderLabel;  // R1
        std::uint32_t pid = 0;     // R1
        std::wstring key;          // R2
        std::wstring valueName;    // R2
    };

    std::uint64_t Advance(std::uint64_t observedAt);
    std::wstring NextId();
    std::wstring NextNoteId();
    std::wstring LongPath(const std::wstring& path) const;
    std::optional<ProcessEvidence> EvidenceFor(const ProcessObservation& process) const;
    void Correlate(const Recent& added, bool addedIsProcess, std::uint64_t now, std::vector<Finding>& findings);

    DetectionContext context_;
    Origin origin_;
    std::vector<InstanceKey> seen_;         // instances du dernier cliché, déjà évaluées
    std::deque<Recent> recentProcessAlerts_;
    std::deque<Recent> recentRunAlerts_;
    std::uint64_t lastTime_ = 0;            // temps du moteur, jamais décroissant
    std::uint64_t sequence_ = 0;
    std::uint64_t noteSequence_ = 0;        // numérotation propre aux notes : celle des alertes ne change pas
    std::size_t instancesExamined_ = 0;
};

// Contexte d'un rejeu : variables de la ligne « context », dossiers déduits par la même règle qu'en
// surveillance, sans conversion en noms longs. Sans contexte, aucun dossier : R1 est inactive.
DetectionContext ReplayContext(const ReplayParseResult& parsed, std::uint64_t window, std::wstring idPrefix);

struct ReplayStepResult {
    std::vector<RunKeyEvent> events;                  // état des clés Run : événements du suivi
    std::vector<std::vector<Finding>> eventFindings;  // constats de chaque événement, dans le même ordre
    std::vector<Finding> processFindings;             // cliché de processus : alertes R1, R3 et notes
};

// Rejoue les états d'un fichier dans l'ordre : RunKeyTracker de l'étape 3 pour les clés, moteur de
// détection pour tout. La commande --replay et les tests passent par cette même classe.
class ReplaySession {
public:
    explicit ReplaySession(DetectionContext context);
    ReplayStepResult Apply(const ReplayState& state);
    const DetectionEngine& engine() const { return engine_; }

private:
    RunKeyTracker tracker_;
    DetectionEngine engine_;
};
