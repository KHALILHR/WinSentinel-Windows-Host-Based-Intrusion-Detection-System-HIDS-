#include "WindowsPath.h"

#include "Text.h"

#include <cstddef>
#include <vector>

namespace {

bool StartsWith(std::wstring_view text, std::wstring_view prefix)
{
    return text.substr(0, prefix.size()) == prefix;
}

bool IsSeparator(wchar_t c)
{
    return c == L'\\' || c == L'/';
}

bool IsDriveLetter(wchar_t c)
{
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

// \\?\ : chemin transmis tel quel au système. \??\ : forme NT, parfois lue dans le registre.
bool IsVerbatim(std::wstring_view path)
{
    return StartsWith(path, L"\\\\?\\") || StartsWith(path, L"\\??\\");
}

// Composants séparés par « \ », vides ignorés (séparateurs répétés ou final).
std::vector<std::wstring> SplitComponents(std::wstring_view text)
{
    std::vector<std::wstring> parts;
    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t end = text.find(L'\\', start);
        if (end == std::wstring_view::npos) {
            end = text.size();
        }
        if (end > start) {
            parts.emplace_back(text.substr(start, end - start));
        }
        start = end + 1;
    }
    return parts;
}

// Win32 retire les points et espaces qui terminent un nom de fichier ou de dossier.
std::wstring TrimTrailingDotsAndSpaces(std::wstring component)
{
    const std::size_t last = component.find_last_not_of(L". ");
    component.erase(last == std::wstring::npos ? 0 : last + 1);
    return component;
}

}  // namespace

std::wstring NormalizeWindowsPath(std::wstring_view input)
{
    if (IsVerbatim(input)) {
        const std::wstring_view rest = input.substr(4);
        if (rest.size() >= 4 && EqualsIgnoreCase(rest.substr(0, 4), L"UNC\\")) {
            return L"\\\\" + std::wstring(rest.substr(4));
        }
        return std::wstring(rest);
    }

    std::wstring path(input);
    for (wchar_t& c : path) {
        if (c == L'/') {
            c = L'\\';
        }
    }

    // Racine : « C:\ », « C: » (relatif au lecteur), « \\serveur\partage », « \ » ou aucune (relatif).
    // « .. » ne remonte jamais au-delà d'une racine.
    std::wstring root;
    std::vector<std::wstring> components;
    bool rooted = false;
    if (path.size() >= 2 && IsDriveLetter(path[0]) && path[1] == L':') {
        root = std::wstring(1, static_cast<wchar_t>(path[0] & ~0x20)) + L":";
        rooted = path.size() >= 3 && path[2] == L'\\';
        if (rooted) {
            root += L'\\';
        }
        components = SplitComponents(std::wstring_view(path).substr(2));
    } else if (StartsWith(path, L"\\\\")) {
        // Le serveur et le partage forment la racine d'un chemin UNC.
        components = SplitComponents(std::wstring_view(path).substr(2));
        root = L"\\\\";
        const std::size_t rootParts = components.size() < 2 ? components.size() : 2;
        for (std::size_t i = 0; i < rootParts; ++i) {
            root += (i > 0 ? L"\\" : L"") + components[i];
        }
        components.erase(components.begin(), components.begin() + static_cast<std::ptrdiff_t>(rootParts));
        rooted = true;
    } else {
        rooted = !path.empty() && path[0] == L'\\';
        if (rooted) {
            root = L"\\";
        }
        components = SplitComponents(path);
    }

    std::vector<std::wstring> stack;
    for (std::wstring& component : components) {
        if (component == L".") {
            continue;
        }
        if (component == L"..") {
            if (!stack.empty() && stack.back() != L"..") {
                stack.pop_back();
            } else if (!rooted) {
                stack.push_back(component);
            }
            continue;
        }
        component = TrimTrailingDotsAndSpaces(std::move(component));
        if (!component.empty()) {
            stack.push_back(std::move(component));
        }
    }

    std::wstring result = root;
    const bool uncRoot = StartsWith(root, L"\\\\");
    for (std::size_t i = 0; i < stack.size(); ++i) {
        if (i > 0 || uncRoot) {
            result += L'\\';
        }
        result += stack[i];
    }
    return result;
}

std::wstring PathKey(std::wstring_view path)
{
    return FoldCaseForComparison(NormalizeWindowsPath(path));
}

bool IsAbsoluteWindowsPath(std::wstring_view path)
{
    if (IsVerbatim(path)) {
        return true;
    }
    if (path.size() >= 3 && IsDriveLetter(path[0]) && path[1] == L':' && IsSeparator(path[2])) {
        return true;
    }
    return path.size() >= 3 && IsSeparator(path[0]) && IsSeparator(path[1]) && !IsSeparator(path[2]);
}

bool IsUnderFolder(std::wstring_view path, std::wstring_view folder)
{
    const std::wstring pathKey = PathKey(path);
    const std::wstring folderKey = PathKey(folder);
    if (folderKey.empty() || pathKey.size() <= folderKey.size() || pathKey.compare(0, folderKey.size(), folderKey) != 0) {
        return false;
    }
    // Une racine (« C:\ ») se termine déjà par le séparateur.
    return folderKey.back() == L'\\' || pathKey[folderKey.size()] == L'\\';
}

bool HasFileExtension(std::wstring_view normalizedPath)
{
    const std::size_t separator = normalizedPath.find_last_of(L'\\');
    const std::wstring_view name = separator == std::wstring_view::npos ? normalizedPath : normalizedPath.substr(separator + 1);
    const std::size_t dot = name.rfind(L'.');
    return dot != std::wstring_view::npos && dot + 1 < name.size();
}
