#pragma once
// Étape 7 : services et tâches planifiées. Comparaison de deux inventaires successifs et texte des
// changements, sans WinAPI : testée sur l'hôte avec des états synthétiques.

#include <optional>
#include <string>
#include <vector>

enum class StartupSource { Service, Task };

struct StartupItem {
    StartupSource source = StartupSource::Service;
    std::wstring name;     // nom du service, ou chemin complet de la tâche (\Dossier\Tâche)
    std::wstring command;  // binaire du service, ou programmes et arguments des actions de la tâche
    std::wstring detail;   // service : démarrage et compte ; tâche : activée ou désactivée
    std::wstring label;    // affiché, non comparé : nom complet du service
    std::wstring status;   // affiché, non comparé : état courant (en cours, arrêté, prête...)
};

enum class StartupChangeKind { Added, Modified, Removed };

struct StartupChange {
    StartupChangeKind kind = StartupChangeKind::Added;
    std::optional<StartupItem> before;
    std::optional<StartupItem> after;
};

// Compare deux inventaires complets d'une même source. Les noms sont comparés sans casse ; une
// différence de commande ou de détail est une modification ; le nom affiché et l'état courant ne
// comptent pas (un service qui démarre n'est pas un changement de configuration). Tri par nom.
std::vector<StartupChange> CompareStartupItems(const std::vector<StartupItem>& before, const std::vector<StartupItem>& after);

// « service » ou « tâche planifiée ».
std::wstring StartupSourceName(StartupSource source);

// Libellé de 18 colonnes de la ligne de changement : « AJOUT SERVICE », « MODIF. TÂCHE »...
std::wstring StartupChangeLabel(const StartupChange& change);

// Lignes de détail d'un changement, indentées de 8 espaces, terminées par un saut de ligne.
std::wstring FormatStartupChangeDetail(const StartupChange& change);
