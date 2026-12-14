#include "RegistryCollector.h"

#include "Win32Util.h"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace {

constexpr int kReadAttempts = 3;
constexpr const wchar_t* kRunSubKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr const wchar_t* kRunOnceSubKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";

// Ferme automatiquement une clé du registre.
class UniqueKey {
public:
    explicit UniqueKey(HKEY key) noexcept : key_(key) {}
    ~UniqueKey() { RegCloseKey(key_); }
    UniqueKey(const UniqueKey&) = delete;
    UniqueKey& operator=(const UniqueKey&) = delete;

    HKEY get() const noexcept { return key_; }

private:
    HKEY key_;
};

enum class Attempt { Done, Retry };

void SetError(KeySnapshot& snapshot, LSTATUS error, const wchar_t* call)
{
    snapshot.status = KeyStatus::Error;
    snapshot.errorCode = static_cast<std::uint32_t>(error);
    snapshot.failedCall = call;
    snapshot.values.clear();
}

// Date de dernière modification de la clé et tailles maximales de ses noms et données.
struct KeyInfo {
    DWORD maxNameChars = 0;  // sans le zéro final
    DWORD maxDataBytes = 0;
    FILETIME lastWrite{};
};

LSTATUS QueryKeyInfo(HKEY key, KeyInfo& info)
{
    return RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                            &info.maxNameChars, &info.maxDataBytes, nullptr, &info.lastWrite);
}

// Une tentative de lecture complète. Retry si la clé change pendant l'énumération : une valeur
// ajoutée ou supprimée décale les index de RegEnumValueW et fausserait l'état lu.
Attempt ReadOnce(const WatchedKey& target, KeySnapshot& snapshot)
{
    snapshot.values.clear();
    HKEY opened = nullptr;
    const LSTATUS openStatus = RegOpenKeyExW(target.root, target.subKey.c_str(), 0, KEY_QUERY_VALUE | target.view, &opened);
    if (openStatus == ERROR_FILE_NOT_FOUND) {
        snapshot.status = KeyStatus::Absent;
        snapshot.errorCode = ERROR_FILE_NOT_FOUND;
        snapshot.failedCall = L"RegOpenKeyExW";
        return Attempt::Done;
    }
    if (openStatus != ERROR_SUCCESS) {
        SetError(snapshot, openStatus, L"RegOpenKeyExW");
        return Attempt::Done;
    }
    const UniqueKey key(opened);

    KeyInfo before;
    LSTATUS status = QueryKeyInfo(key.get(), before);
    if (status == ERROR_KEY_DELETED) {
        return Attempt::Retry;
    }
    if (status != ERROR_SUCCESS) {
        SetError(snapshot, status, L"RegQueryInfoKeyW");
        return Attempt::Done;
    }

    std::vector<wchar_t> name(static_cast<std::size_t>(before.maxNameChars) + 1);
    std::vector<std::uint8_t> data(std::max<DWORD>(before.maxDataBytes, 1));
    for (DWORD index = 0;; ++index) {
        auto nameChars = static_cast<DWORD>(name.size());
        auto dataBytes = static_cast<DWORD>(data.size());
        DWORD type = 0;
        status = RegEnumValueW(key.get(), index, name.data(), &nameChars, nullptr, &type, data.data(), &dataBytes);
        if (status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        // ERROR_MORE_DATA : une valeur a grandi depuis RegQueryInfoKeyW. ERROR_KEY_DELETED : clé supprimée.
        if (status == ERROR_MORE_DATA || status == ERROR_KEY_DELETED) {
            return Attempt::Retry;
        }
        if (status != ERROR_SUCCESS) {
            SetError(snapshot, status, L"RegEnumValueW");
            return Attempt::Done;
        }
        snapshot.values.push_back({std::wstring(name.data(), nameChars), type,
                                   DecodeRegistryData(type, data.data(), dataBytes)});
    }

    KeyInfo after;
    status = QueryKeyInfo(key.get(), after);
    if (status == ERROR_KEY_DELETED || (status == ERROR_SUCCESS && CompareFileTime(&before.lastWrite, &after.lastWrite) != 0)) {
        return Attempt::Retry;
    }
    if (status != ERROR_SUCCESS) {
        SetError(snapshot, status, L"RegQueryInfoKeyW");
        return Attempt::Done;
    }
    snapshot.status = KeyStatus::Present;
    snapshot.errorCode = 0;
    snapshot.failedCall.clear();
    return Attempt::Done;
}

}  // namespace

std::vector<WatchedKey> DefaultRunKeys()
{
    // HKCU\Software n'a pas de vue 32 bits distincte. Pour HKLM, KEY_WOW64_32KEY désigne la vue
    // des programmes 32 bits, enregistrée sous WOW6432Node.
    return {
        {HKEY_CURRENT_USER, kRunSubKey, 0, L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_LOCAL_MACHINE, kRunSubKey, KEY_WOW64_64KEY, L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_LOCAL_MACHINE, kRunSubKey, KEY_WOW64_32KEY,
         L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"},
        // RunOnce (étape 7) : mêmes comptes et vues ; Windows supprime la valeur après l'avoir lancée.
        {HKEY_CURRENT_USER, kRunOnceSubKey, 0, L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_LOCAL_MACHINE, kRunOnceSubKey, KEY_WOW64_64KEY, L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_LOCAL_MACHINE, kRunOnceSubKey, KEY_WOW64_32KEY,
         L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
    };
}

WatchedKey ToWatchedKey(const KeyPath& path)
{
    const HKEY root = path.root == RegistryRoot::CurrentUser ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
    return {root, path.subKey, KEY_WOW64_64KEY, path.displayName};
}

KeySnapshot ReadRegistryKey(const WatchedKey& target)
{
    KeySnapshot snapshot;
    snapshot.key = target.displayName;
    bool done = false;
    for (int attempt = 0; attempt < kReadAttempts && !done; ++attempt) {
        done = ReadOnce(target, snapshot) == Attempt::Done;
    }
    if (!done) {
        SetError(snapshot, ERROR_RETRY, L"RegEnumValueW");  // clé modifiée pendant chacune des tentatives
    }
    snapshot.observedAt = PreciseNow();
    return snapshot;
}

std::vector<KeySnapshot> ReadRegistryKeys(const std::vector<WatchedKey>& targets)
{
    std::vector<KeySnapshot> snapshots;
    snapshots.reserve(targets.size());
    for (const WatchedKey& target : targets) {
        snapshots.push_back(ReadRegistryKey(target));
    }
    return snapshots;
}
