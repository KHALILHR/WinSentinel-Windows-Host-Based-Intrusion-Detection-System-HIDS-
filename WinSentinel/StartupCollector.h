#pragma once
// Étape 7 : inventaire en lecture seule des services (gestionnaire de services) et des tâches planifiées
// (interface COM du Planificateur de tâches). Aucune fonction de création, de modification, de démarrage
// ou de suppression n'est appelée : droits SC_MANAGER_ENUMERATE_SERVICE et SERVICE_QUERY_CONFIG, et
// seulement les lectures de ITaskService, ITaskFolder et IRegisteredTask.

#include "StartupItems.h"

#include <cstddef>
#include <string>
#include <vector>

struct StartupInventory {
    bool ok = false;               // false : inventaire impossible, voir failedCall et errorCode
    std::wstring failedCall;
    unsigned long errorCode = 0;   // services : code Win32 ; tâches : HRESULT
    std::vector<StartupItem> items;
    std::size_t unreadable = 0;    // entrées ou dossiers listés mais illisibles (accès refusé, en général)
};

// Services Win32 (SERVICE_WIN32), tous états. Un service dont la configuration est illisible reste listé,
// avec la fonction et le code dans son détail, et compte dans unreadable.
StartupInventory CollectServices();

// Tâches planifiées de tous les dossiers, tâches masquées comprises. Commande : actions « exécuter un
// programme » (chemin et arguments), séparées par « | » ; autres actions nommées par leur type.
StartupInventory CollectTasks();
