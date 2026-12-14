#pragma once

#include <string>

// Dernier composant d'un chemin Windows (après le dernier « \ » ou « / »).
// Renvoie une chaîne vide si le chemin se termine par un séparateur.
std::wstring FileNameFromPath(const std::wstring& path);

// Ajoute le préfixe « \\?\ » aux chemins absolus de 260 caractères ou plus, que les API Win32
// refusent sans lui. Les chemins plus courts, relatifs, déjà préfixés ou de périphérique (\\.\)
// sont renvoyés tels quels. Un chemin trop long ne doit pas suffire à échapper à l'analyse.
std::wstring ToExtendedLengthPath(const std::wstring& path);
