#include "RegistryData.h"

#include "Hex.h"
#include "Text.h"

#include <iterator>

namespace {

struct TypeName {
    std::uint32_t type;
    const wchar_t* name;
};

constexpr TypeName kTypeNames[] = {
    {regtype::kNone, L"REG_NONE"},
    {regtype::kString, L"REG_SZ"},
    {regtype::kExpandString, L"REG_EXPAND_SZ"},
    {regtype::kBinary, L"REG_BINARY"},
    {regtype::kDword, L"REG_DWORD"},
    {regtype::kDwordBigEndian, L"REG_DWORD_BIG_ENDIAN"},
    {regtype::kLink, L"REG_LINK"},
    {regtype::kMultiString, L"REG_MULTI_SZ"},
    {regtype::kQword, L"REG_QWORD"},
};

struct RootName {
    std::wstring_view prefix;
    RegistryRoot root;
};

constexpr RootName kRootNames[] = {
    {L"HKCU\\", RegistryRoot::CurrentUser},
    {L"HKEY_CURRENT_USER\\", RegistryRoot::CurrentUser},
    {L"HKLM\\", RegistryRoot::LocalMachine},
    {L"HKEY_LOCAL_MACHINE\\", RegistryRoot::LocalMachine},
};

}  // namespace

std::wstring RegistryTypeName(std::uint32_t type)
{
    for (const TypeName& entry : kTypeNames) {
        if (entry.type == type) {
            return entry.name;
        }
    }
    return L"type " + std::to_wstring(type);
}

std::optional<std::uint32_t> ParseRegistryTypeName(std::wstring_view name)
{
    for (const TypeName& entry : kTypeNames) {
        if (name == entry.name) {
            return entry.type;
        }
    }
    return std::nullopt;
}

bool IsTextType(std::uint32_t type)
{
    return type == regtype::kString || type == regtype::kExpandString;
}

std::wstring DecodeRegistryData(std::uint32_t type, const std::uint8_t* data, std::size_t size)
{
    if (!IsTextType(type)) {
        return ToHexUpper(data, size);
    }
    if (size % 2 != 0) {
        return L"hex:" + ToHexUpper(data, size);
    }
    // Le registre stocke le texte en UTF-16 petit-boutiste, le format de wchar_t sous Windows.
    std::wstring text;
    text.reserve(size / 2);
    for (std::size_t i = 0; i < size; i += 2) {
        text.push_back(static_cast<wchar_t>(data[i] | (data[i + 1] << 8)));
    }
    while (!text.empty() && text.back() == L'\0') {
        text.pop_back();
    }
    return text;
}

std::optional<KeyPath> ParseKeyPath(std::wstring_view text)
{
    for (const RootName& entry : kRootNames) {
        if (text.size() <= entry.prefix.size() || !EqualsIgnoreCase(text.substr(0, entry.prefix.size()), entry.prefix)) {
            continue;
        }
        std::wstring_view subKey = text.substr(entry.prefix.size());
        if (subKey.back() == L'\\') {
            subKey.remove_suffix(1);
        }
        // Composants vides (« \\ », « \ » initial) : chemin mal formé que RegOpenKeyExW interpréterait autrement.
        if (subKey.empty() || subKey.front() == L'\\' || subKey.find(L"\\\\") != std::wstring_view::npos) {
            return std::nullopt;
        }
        KeyPath path;
        path.root = entry.root;
        path.subKey = std::wstring(subKey);
        path.displayName = (entry.root == RegistryRoot::CurrentUser ? L"HKCU\\" : L"HKLM\\") + path.subKey;
        return path;
    }
    return std::nullopt;
}
