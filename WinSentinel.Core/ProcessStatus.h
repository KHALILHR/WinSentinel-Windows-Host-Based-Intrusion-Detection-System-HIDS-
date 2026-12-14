#pragma once
// Statut des processus noyau qui n'ont pas de fichier image.
// Le code est recopié de winerror.h pour garder ce module indépendant de WinAPI ;
// les tests vérifient qu'il correspond à la constante Windows.

#include <cstdint>

constexpr std::uint32_t kErrorGenFailure = 31;  // ERROR_GEN_FAILURE

// System (PID 4) et les processus « minimaux » qu'il crée (Registry, Memory Compression,
// Secure System) n'ont pas de fichier exécutable : QueryFullProcessImageNameW échoue alors
// avec ERROR_GEN_FAILURE. L'absence de chemin est normale (« sans objet »), pas un échec de collecte.
// pathError : GetLastError() relevé après l'échec de QueryFullProcessImageNameW.
bool IsImagelessKernelProcess(std::uint32_t pid, std::uint32_t parentPid, std::uint32_t pathError);
