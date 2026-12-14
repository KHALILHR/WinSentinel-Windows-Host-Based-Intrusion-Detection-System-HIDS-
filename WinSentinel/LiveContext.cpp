#include "LiveContext.h"

#include "PathUtils.h"
#include "Win32Util.h"

#include <bcrypt.h>
#include <lmcons.h>

#include <cwchar>
#include <iterator>
#include <string_view>

#pragma comment(lib, "bcrypt.lib")

Environment ReadProcessEnvironment()
{
    Environment environment;
    wchar_t* block = GetEnvironmentStringsW();
    if (block == nullptr) {
        return environment;
    }
    for (const wchar_t* entry = block; *entry != L'\0'; entry += std::wcslen(entry) + 1) {
        const std::wstring_view text(entry);
        const std::size_t equals = text.find(L'=', 1);
        if (text[0] == L'=' || equals == std::wstring_view::npos) {
            continue;
        }
        environment.Set(std::wstring(text.substr(0, equals)), std::wstring(text.substr(equals + 1)));
    }
    FreeEnvironmentStringsW(block);
    return environment;
}

std::wstring ToLongPath(const std::wstring& path)
{
    // Un chemin de 260 caractères ou plus exige le préfixe \\?\, retiré ensuite s'il a été ajouté ici.
    const std::wstring query = ToExtendedLengthPath(path);
    const DWORD needed = GetLongPathNameW(query.c_str(), nullptr, 0);
    if (needed == 0) {
        return path;
    }
    std::wstring buffer(needed, L'\0');
    const DWORD length = GetLongPathNameW(query.c_str(), buffer.data(), needed);
    if (length == 0 || length >= needed) {
        return path;
    }
    buffer.resize(length);
    if (query.size() != path.size()) {
        if (buffer.rfind(L"\\\\?\\UNC\\", 0) == 0) {
            return L"\\\\" + buffer.substr(8);
        }
        if (buffer.rfind(L"\\\\?\\", 0) == 0) {
            return buffer.substr(4);
        }
    }
    return buffer;
}

std::uint16_t RandomTag()
{
    std::uint16_t tag = 0;
    if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&tag), sizeof tag, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        tag = static_cast<std::uint16_t>(PreciseNow() ^ GetCurrentProcessId());
    }
    return tag;
}

std::wstring HostName()
{
    wchar_t buffer[256] = {};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    if (!GetComputerNameExW(ComputerNameDnsHostname, buffer, &size)) {
        return L"?";
    }
    return std::wstring(buffer, size);
}

std::wstring UserName()
{
    wchar_t buffer[UNLEN + 1] = {};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    if (!GetUserNameW(buffer, &size) || size == 0) {
        return L"?";
    }
    return std::wstring(buffer, size - 1);  // la taille rendue compte le caractère nul
}

std::wstring OwnExecutablePath()
{
    std::wstring path(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    path.resize(length < path.size() ? length : 0);
    return path;
}
