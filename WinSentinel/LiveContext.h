#pragma once
// Contexte de la surveillance réelle : environnement du processus de l'agent, noms longs des chemins
// et étiquette aléatoire des identifiants d'alerte. Lecture seule : aucune écriture sur le disque.

#include "RunTarget.h"

#include <cstdint>
#include <string>

// Variables d'environnement du processus de l'agent (GetEnvironmentStringsW). Les entrées « =C:=C:\… »,
// propres à l'interpréteur de commandes, sont ignorées.
Environment ReadProcessEnvironment();

// Nom long d'un chemin existant (GetLongPathNameW), pour qu'un chemin en notation 8.3, comme
// C:\Users\ADMINI~1\AppData\Local\Temp, se compare à sa forme longue. Lit seulement les répertoires ;
// si la conversion échoue (fichier absent, accès refusé), le chemin est renvoyé tel quel.
std::wstring ToLongPath(const std::wstring& path);

// 16 bits aléatoires (BCryptGenRandom) : deux exécutions lancées dans la même seconde ont des
// identifiants d'alerte distincts.
std::uint16_t RandomTag();

// Machine et compte qui exécutent l'agent, cités au début de chaque session des journaux ; « ? » si Windows
// ne les donne pas.
std::wstring HostName();
std::wstring UserName();

// Chemin complet de l'exécutable en cours (GetModuleFileNameW), comparé à l'inscription de la source du
// journal Windows. Vide en cas d'échec.
std::wstring OwnExecutablePath();
