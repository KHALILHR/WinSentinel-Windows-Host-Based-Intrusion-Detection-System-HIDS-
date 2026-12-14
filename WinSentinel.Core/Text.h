#pragma once
// Outils de texte sans WinAPI : conversion UTF-8, comparaison des noms du registre et affichage sûr.

#include <optional>
#include <string>
#include <string_view>

// Décode une chaîne UTF-8 stricte en UTF-16. Renvoie nullopt si une séquence est invalide :
// octet de continuation isolé, séquence tronquée, forme trop longue, substitut UTF-16 encodé, valeur > U+10FFFF.
std::optional<std::wstring> Utf8ToWide(std::string_view text);

// Code une chaîne UTF-16 en UTF-8, pour les journaux. Un substitut isolé, que NTFS admet dans un nom de
// fichier mais qu'UTF-8 ne peut pas coder, est remplacé par U+FFFD ; `replaced` passe alors à true.
std::string WideToUtf8(std::wstring_view text, bool* replaced = nullptr);

// Compare deux noms sans tenir compte de la casse, comme le registre pour les noms de clés et de valeurs.
// La casse est repliée pour l'ASCII, Latin-1 et Latin étendu A, qui couvrent le français ; les autres
// caractères sont comparés tels quels. Une différence de casse hors de ces plages fait donc apparaître
// une suppression suivie d'un ajout : un signalement en trop, jamais un changement manqué.
bool EqualsIgnoreCase(std::wstring_view a, std::wstring_view b);

// Même repli de casse appliqué à toute la chaîne : deux textes égaux pour EqualsIgnoreCase ont la même clé.
std::wstring FoldCaseForComparison(std::wstring_view text);

// Rend visibles, sous la forme <U+XXXX>, les caractères qui ne s'affichent pas ou modifient l'affichage :
// contrôles, espaces de largeur nulle, marques de direction (utilisées pour maquiller un nom de fichier)
// et substituts UTF-16 isolés. « < » et « > » sont interdits dans les chemins Windows : la notation ne se
// confond pas avec un chemin réel.
std::wstring EscapeForDisplay(std::wstring_view text);
