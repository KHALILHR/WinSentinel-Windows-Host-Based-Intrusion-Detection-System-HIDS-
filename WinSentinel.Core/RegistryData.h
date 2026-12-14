#pragma once
// Valeurs et chemins du registre, sans WinAPI : types, représentation des données, chemin d'une clé.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// Types recopiés de winnt.h pour garder ce module indépendant de WinAPI ;
// les tests vérifient qu'ils correspondent aux constantes Windows.
namespace regtype {
constexpr std::uint32_t kNone = 0;               // REG_NONE
constexpr std::uint32_t kString = 1;             // REG_SZ
constexpr std::uint32_t kExpandString = 2;       // REG_EXPAND_SZ
constexpr std::uint32_t kBinary = 3;             // REG_BINARY
constexpr std::uint32_t kDword = 4;              // REG_DWORD
constexpr std::uint32_t kDwordBigEndian = 5;     // REG_DWORD_BIG_ENDIAN
constexpr std::uint32_t kLink = 6;               // REG_LINK
constexpr std::uint32_t kMultiString = 7;        // REG_MULTI_SZ
constexpr std::uint32_t kQword = 11;             // REG_QWORD
}  // namespace regtype

// Nom du type tel que l'affiche regedit (REG_SZ…), ou « type N » pour un type non documenté.
std::wstring RegistryTypeName(std::uint32_t type);

// Inverse de RegistryTypeName pour les types nommés ci-dessus, utilisé par les fichiers de rejeu.
std::optional<std::uint32_t> ParseRegistryTypeName(std::wstring_view name);

// REG_SZ et REG_EXPAND_SZ : seuls types que Windows lit comme commande dans une clé Run.
bool IsTextType(std::uint32_t type);

// Données d'une valeur sous forme de texte comparable à l'identique :
// - REG_SZ et REG_EXPAND_SZ : le texte stocké, sans les zéros terminaux. Les variables d'environnement
//   ne sont pas développées : c'est ce texte que Windows lira au démarrage. Un zéro intermédiaire est
//   conservé (EscapeForDisplay le rend visible) ;
// - texte de longueur impaire, donc mal formé : « hex: » suivi des octets en hexadécimal ;
// - autres types : les octets en hexadécimal majuscule, dans l'ordre du stockage.
std::wstring DecodeRegistryData(std::uint32_t type, const std::uint8_t* data, std::size_t size);

enum class RegistryRoot { CurrentUser, LocalMachine };

struct KeyPath {
    RegistryRoot root = RegistryRoot::CurrentUser;
    std::wstring subKey;       // sans la racine ni « \ » final
    std::wstring displayName;  // HKCU\… ou HKLM\…
};

// Lit un chemin de clé de la forme HKCU\…, HKEY_CURRENT_USER\…, HKLM\… ou HKEY_LOCAL_MACHINE\…
// (racine sans distinction de casse, un « \ » final toléré). Refuse une sous-clé vide ou un composant vide.
std::optional<KeyPath> ParseKeyPath(std::wstring_view text);
