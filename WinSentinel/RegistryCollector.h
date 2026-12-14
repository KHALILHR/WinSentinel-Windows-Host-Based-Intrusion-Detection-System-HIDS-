#pragma once

#include "RegistryData.h"
#include "RunKeys.h"

#include <windows.h>

#include <string>
#include <vector>

// Clé lue par l'agent : racine, sous-clé, vue du registre (0, KEY_WOW64_64KEY ou KEY_WOW64_32KEY)
// et chemin affiché.
struct WatchedKey {
    HKEY root = nullptr;
    std::wstring subKey;
    REGSAM view = 0;
    std::wstring displayName;
};

// Les six clés de démarrage lues par défaut, avec les droits du compte courant : Run puis RunOnce,
// chacune sous HKCU (utilisateur courant), HKLM vue 64 bits et HKLM vue 32 bits (WOW6432Node).
std::vector<WatchedKey> DefaultRunKeys();

// Clé indiquée par --key, lue dans la vue 64 bits.
WatchedKey ToWatchedKey(const KeyPath& path);

// Lit toutes les valeurs d'une clé en lecture seule : la clé est ouverte avec le seul droit
// KEY_QUERY_VALUE et aucune fonction d'écriture du registre n'est appelée. Les données sont
// conservées telles quelles (variables d'environnement non développées). Clé inexistante : Absent.
// Autre échec : Error, avec la fonction et le code. Si la clé change pendant l'énumération,
// la lecture est recommencée ; après trois tentatives : Error, code ERROR_RETRY (1237).
KeySnapshot ReadRegistryKey(const WatchedKey& target);

std::vector<KeySnapshot> ReadRegistryKeys(const std::vector<WatchedKey>& targets);
