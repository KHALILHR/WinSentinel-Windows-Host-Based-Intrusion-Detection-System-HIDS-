#pragma once

#include "Observation.h"

#include <string>

// Calcule le SHA-256 du fichier par blocs avec Windows CNG, puis vérifie sa signature Authenticode
// avec WinVerifyTrust, sans interface et sans accès réseau : signature intégrée d'abord, puis
// catalogues système. Le fichier est ouvert une seule fois en refusant les écritures concurrentes :
// l'empreinte et la signature portent sur le même contenu. Une erreur rend chaque résultat
// indisponible séparément, avec la fonction et le code en cause.
FileIdentity InspectFile(const std::wstring& path);

// Chemin absolu (GetFullPathNameW) ; renvoie le chemin reçu si la conversion échoue.
std::wstring ResolveFullPath(const std::wstring& path);
