#pragma once

#include "Observation.h"

#include <optional>
#include <vector>

// Prend un cliché Toolhelp32 des processus puis lit pour chacun, avec les droits du compte
// courant, l'heure de création, le chemin de l'image et, sur demande, les modules (PSAPI).
// Le fichier image reçoit ensuite son SHA-256 et son statut de signature (voir FileInspector.h).
// Aucun privilège n'est activé : un refus d'accès est consigné et l'inventaire continue.
ProcessInventory CollectProcessInventory(bool includeModules, std::optional<std::uint32_t> pidFilter);

// Clichés successifs de la surveillance. Une instance déjà lue au cycle précédent (même PID, même heure
// de création) reprend son observation, sans nouveau calcul d'empreinte ni de signature : son fichier est
// jugé à la première observation. Les autres instances sont lues en entier (chemin, SHA-256, signature,
// sans modules), comme par CollectProcessInventory.
class ProcessWatcher {
public:
    ProcessInventory Collect();

private:
    std::vector<ProcessObservation> previous_;
};
