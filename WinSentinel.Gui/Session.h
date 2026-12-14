#pragma once
// Surveillance et rejeu lancés depuis l'interface. Même déroulement que les commandes --monitor et --replay
// de l'agent (WinSentinel/MonitorCommands.cpp) : mêmes collecteurs, même moteur de règles, mêmes journaux
// et même texte de console. Ce texte, les constats et les compteurs sont remis à un observateur au lieu
// d'être écrits sur la sortie standard. Les fonctions s'exécutent sur un fil de travail.

#include "Alert.h"
#include "RegistryData.h"

#include "../WinSentinel/Report.h"

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

struct SessionProgress {
    ReportTotals totals;
    std::size_t instancesExamined = 0;
    std::size_t startupChanges = 0;  // services et tâches planifiées (surveillance sans clé d'essai)
};

// Appelé depuis le fil de la session.
class SessionObserver {
public:
    virtual ~SessionObserver() = default;
    virtual void OnText(std::wstring text) = 0;                          // texte de la console de l'agent
    virtual void OnFinding(const Finding& finding, std::wstring detail) = 0;  // alerte ou note, avec ses preuves
    virtual void OnProgress(const SessionProgress& progress) = 0;        // après chaque lecture, ou en fin de rejeu
};

// Paramètres de --monitor ; mêmes bornes que la ligne de commande (CommandLine.h).
struct MonitorSettings {
    std::uint32_t intervalSeconds = 5;
    std::optional<std::uint32_t> durationSeconds;  // absent : jusqu'à l'arrêt demandé
    std::uint32_t windowSeconds = 120;
    std::optional<KeyPath> key;                    // clé d'essai à la place des clés Run
    std::wstring jsonPath;                         // vide : pas de journal JSON
    bool eventLog = false;
};

struct ReplaySettings {
    std::wstring replayPath;
    std::uint32_t windowSeconds = 120;
    std::wstring jsonPath;
    bool eventLog = false;
};

// Codes de sortie de l'agent : 0 ; 3 si un journal demandé ne peut pas être ouvert (rien n'est surveillé) ;
// 4 si un enregistrement a été perdu par un journal. `stop` signalé : fin du cycle en cours, bilan, fin de
// session (consignée « ctrl_c », arrêt demandé par l'analyste, comme Ctrl+C dans la console).
int RunMonitorSession(const MonitorSettings& settings, HANDLE stop, SessionObserver& observer);

// Codes : 0 ; 1 si le fichier est illisible ou invalide (rien n'est rejoué) ; 3 et 4 comme ci-dessus.
int RunReplaySession(const ReplaySettings& settings, SessionObserver& observer);

// « fichier refusé ou illisible »… pour un code de sortie.
std::wstring ExitCodeText(int code);
