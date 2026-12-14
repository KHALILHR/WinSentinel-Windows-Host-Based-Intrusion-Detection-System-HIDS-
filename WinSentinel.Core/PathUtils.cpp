#include "PathUtils.h"

std::wstring FileNameFromPath(const std::wstring& path)
{
    const std::wstring::size_type separator = path.find_last_of(L"\\/");
    return separator == std::wstring::npos ? path : path.substr(separator + 1);
}

std::wstring ToExtendedLengthPath(const std::wstring& path)
{
    constexpr std::wstring::size_type kMaxPath = 260;  // MAX_PATH, caractère nul compris

    if (path.size() < kMaxPath || path.rfind(L"\\\\?\\", 0) == 0 || path.rfind(L"\\\\.\\", 0) == 0) {
        return path;
    }
    if (path.size() >= 3 && path[1] == L':' && path[2] == L'\\') {
        return L"\\\\?\\" + path;  // C:\... → \\?\C:\...
    }
    if (path.rfind(L"\\\\", 0) == 0) {
        return L"\\\\?\\UNC\\" + path.substr(2);  // \\serveur\partage\... → \\?\UNC\serveur\partage\...
    }
    return path;
}
