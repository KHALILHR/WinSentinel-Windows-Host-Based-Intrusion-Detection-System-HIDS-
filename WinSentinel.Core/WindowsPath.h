#pragma once
// Chemins Windows sans WinAPI : normalisation lexicale, clé de comparaison et appartenance à un dossier.
// Rien n'est lu sur le disque : le résultat ne dépend que du texte, et se teste sur l'hôte.

#include <string>
#include <string_view>

// Normalise un chemin comme le fait Win32 avant d'ouvrir un fichier :
// - « / » devient « \ » et les séparateurs répétés sont fusionnés ;
// - les composants « . » sont retirés, « .. » remonte d'un niveau sans dépasser la racine ;
// - les points et espaces finaux de chaque composant sont retirés (« essai.exe. » devient « essai.exe ») ;
// - la lettre de lecteur passe en majuscule, la casse du reste est conservée ;
// - pas de « \ » final, sauf pour une racine (« C:\ »).
// Les préfixes \\?\ et \??\ sont retirés (\\?\UNC\srv\part devient \\srv\part). Windows ne normalise pas
// un chemin \\?\ : le reste de ce chemin est alors conservé tel quel.
std::wstring NormalizeWindowsPath(std::wstring_view path);

// Clé de comparaison : chemin normalisé, casse repliée comme EqualsIgnoreCase.
std::wstring PathKey(std::wstring_view path);

// Chemin absolu : « X:\… », chemin UNC « \\serveur\… », ou préfixé par \\?\ ou \??\.
// « X:fichier » (relatif au dossier courant du lecteur) et « \fichier » ne sont pas absolus.
bool IsAbsoluteWindowsPath(std::wstring_view path);

// Vrai si `path` désigne un élément situé sous `folder`, à n'importe quelle profondeur : la clé du chemin
// commence par celle du dossier et le caractère suivant est « \ ». Ainsi …\Temp2\x.exe n'est pas sous …\Temp,
// et le dossier n'est pas sous lui-même.
bool IsUnderFolder(std::wstring_view path, std::wstring_view folder);

// Dernier composant d'un chemin normalisé portant une extension : un point suivi d'au moins un caractère.
bool HasFileExtension(std::wstring_view normalizedPath);
