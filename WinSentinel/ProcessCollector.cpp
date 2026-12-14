#include "ProcessCollector.h"

#include "FileInspector.h"
#include "PathUtils.h"
#include "ProcessStatus.h"
#include "Win32Util.h"

#include <psapi.h>
#include <tlhelp32.h>

#include <utility>

namespace {

constexpr std::size_t kMaxPathChars = 32768;  // limite des chemins longs Windows
constexpr int kModuleAttempts = 5;

// OpenProcess renvoie ERROR_INVALID_PARAMETER lorsque le PID n'existe plus.
ReadResult OpenFailure(DWORD error)
{
    ReadResult result = ReadFailure(error, L"OpenProcess");
    if (error == ERROR_INVALID_PARAMETER) {
        result.status = ReadStatus::Exited;
    }
    return result;
}

// Conserve le premier échec : c'est en général la cause des suivants.
void RecordFailure(ReadResult& result, DWORD error, const wchar_t* call)
{
    if (result.status == ReadStatus::Ok) {
        result = ReadFailure(error, call);
    }
}

// STILL_ACTIVE (259) signifie que le processus tourne. Un programme qui se terminerait
// volontairement avec le code 259 serait vu comme actif : limite acceptée ici.
bool HasExited(HANDLE process)
{
    DWORD exitCode = 0;
    return GetExitCodeProcess(process, &exitCode) && exitCode != STILL_ACTIVE;
}

std::optional<std::wstring> QueryImagePath(HANDLE process, DWORD& error)
{
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        DWORD size = static_cast<DWORD>(buffer.size());
        if (QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) {
            buffer.resize(size);
            return buffer;
        }
        error = GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER || buffer.size() >= kMaxPathChars) {
            return std::nullopt;
        }
        buffer.resize(buffer.size() * 2);
    }
}

std::optional<std::wstring> QueryModulePath(HANDLE process, HMODULE module)
{
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const auto capacity = static_cast<DWORD>(buffer.size());
        const DWORD length = GetModuleFileNameExW(process, module, buffer.data(), capacity);
        if (length == 0) {
            return std::nullopt;  // module déchargé entre l'énumération et la lecture, par exemple
        }
        // Un résultat qui remplit le tampon peut être tronqué : on agrandit et on relit.
        if (length < capacity - 1 || buffer.size() >= kMaxPathChars) {
            buffer.resize(length);
            return buffer;
        }
        buffer.resize(buffer.size() * 2);
    }
}

// L'agent est compilé en x64 : LIST_MODULES_ALL couvre aussi les modules 32 bits des processus WOW64.
ReadResult ReadModules(HANDLE process, ProcessObservation& observation)
{
    std::vector<HMODULE> handles(256);
    DWORD lastError = ERROR_PARTIAL_COPY;

    for (int attempt = 0; attempt < kModuleAttempts; ++attempt) {
        const auto bytes = static_cast<DWORD>(handles.size() * sizeof(HMODULE));
        DWORD needed = 0;
        if (!EnumProcessModulesEx(process, handles.data(), bytes, &needed, LIST_MODULES_ALL)) {
            lastError = GetLastError();
            if (HasExited(process)) {
                ReadResult result;
                result.status = ReadStatus::Exited;
                return result;
            }
            // ERROR_PARTIAL_COPY : processus en cours de démarrage ou liste en cours de modification.
            if (lastError != ERROR_PARTIAL_COPY) {
                return ReadFailure(lastError, L"EnumProcessModulesEx");
            }
            Sleep(20);
            continue;
        }
        if (needed > bytes) {
            handles.resize(needed / sizeof(HMODULE) + 16);  // des modules ont été chargés entre deux appels
            lastError = ERROR_INSUFFICIENT_BUFFER;
            continue;
        }

        handles.resize(needed / sizeof(HMODULE));
        for (const HMODULE module : handles) {
            if (auto path = QueryModulePath(process, module)) {
                observation.modules.push_back({FileNameFromPath(*path), std::move(*path)});
            } else {
                ++observation.unreadableModules;
            }
        }
        return ReadSuccess();
    }
    return ReadFailure(lastError, L"EnumProcessModulesEx");
}

ProcessObservation ObserveProcess(const PROCESSENTRY32W& entry, std::uint64_t snapshotTime, bool includeModules)
{
    ProcessObservation observation;
    observation.pid = entry.th32ProcessID;
    observation.parentPid = entry.th32ParentProcessID;
    observation.name = entry.szExeFile;

    // PID 0 : « System Idle Process », un pseudo-processus que Windows ne laisse pas ouvrir.
    if (observation.pid == 0) {
        observation.processRead.status = ReadStatus::NotApplicable;
        if (includeModules) {
            observation.modulesRead.status = ReadStatus::NotApplicable;
        }
        return observation;
    }

    // PSAPI exige PROCESS_QUERY_INFORMATION et PROCESS_VM_READ. Sans modules, ou si ces droits
    // sont refusés, on se contente du droit minimal PROCESS_QUERY_LIMITED_INFORMATION.
    // Un seul handle sert à toutes les lectures : elles concernent donc le même processus.
    UniqueHandle process;
    if (includeModules) {
        process = UniqueHandle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, observation.pid));
        if (!process.valid()) {
            observation.modulesRead = OpenFailure(GetLastError());
        }
    }
    if (!process.valid()) {
        process = UniqueHandle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, observation.pid));
        if (!process.valid()) {
            observation.processRead = OpenFailure(GetLastError());
            return observation;
        }
    }
    observation.processRead = ReadSuccess();

    FILETIME creation{}, exitTime{}, kernelTime{}, userTime{};
    if (GetProcessTimes(process.get(), &creation, &exitTime, &kernelTime, &userTime)) {
        const std::uint64_t created = ToTicks(creation);
        // Tout processus du cliché existait avant snapshotTime. Créé entre le cliché et maintenant,
        // c'est un autre processus qui a reçu le même PID. Une date postérieure à maintenant ne
        // peut venir que d'un recul de l'horloge système : on ne conclut pas et on garde la lecture.
        if (created > snapshotTime && created <= PreciseNow()) {
            observation.processRead = ReadResult{};
            observation.processRead.status = ReadStatus::PidReused;
            observation.modulesRead = ReadResult{};
            if (includeModules) {
                observation.modulesRead.status = ReadStatus::PidReused;
            }
            return observation;
        }
        observation.creationTime = created;
    } else {
        RecordFailure(observation.processRead, GetLastError(), L"GetProcessTimes");
    }

    DWORD pathError = 0;
    if (auto path = QueryImagePath(process.get(), pathError)) {
        observation.imagePath = std::move(*path);
    } else if (IsImagelessKernelProcess(observation.pid, observation.parentPid, pathError)) {
        // Processus noyau sans fichier : rien à hacher ni à vérifier. Le code reste affiché.
        if (observation.processRead.status == ReadStatus::Ok) {
            observation.processRead = ReadFailure(pathError, L"QueryFullProcessImageNameW");
            observation.processRead.status = ReadStatus::NotApplicable;
        }
    } else {
        RecordFailure(observation.processRead, pathError, L"QueryFullProcessImageNameW");
    }

    if (includeModules && observation.modulesRead.status == ReadStatus::NotRequested) {
        observation.modulesRead = ReadModules(process.get(), observation);
    }

    // Les données déjà lues restent valables : elles décrivent le processus du cliché.
    if (HasExited(process.get())) {
        observation.processRead = ReadResult{};
        observation.processRead.status = ReadStatus::Exited;
    }
    return observation;
}

// Lecture complète d'un processus du cliché, puis analyse de son fichier image. Le fichier est analysé
// après fermeture du handle du processus. Sans chemin (accès refusé, PID réutilisé…), l'empreinte et la
// signature restent « non vérifiées ».
ProcessObservation ObserveWithImage(const PROCESSENTRY32W& entry, std::uint64_t snapshotTime, bool includeModules)
{
    ProcessObservation observation = ObserveProcess(entry, snapshotTime, includeModules);
    if (observation.imagePath) {
        observation.image = InspectFile(*observation.imagePath);
    }
    return observation;
}

// Heure de création, avec le droit minimal ; nullopt si le processus ne peut pas être ouvert.
std::optional<std::uint64_t> QueryCreationTime(DWORD pid)
{
    if (pid == 0) {
        return std::nullopt;
    }
    const UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    FILETIME creation{}, exitTime{}, kernelTime{}, userTime{};
    if (!process.valid() || !GetProcessTimes(process.get(), &creation, &exitTime, &kernelTime, &userTime)) {
        return std::nullopt;
    }
    return ToTicks(creation);
}

// Parcourt un cliché Toolhelp32 ; `observe` renvoie l'observation d'une entrée, ou nullopt pour l'écarter.
template <typename Observe>
ProcessInventory TakeSnapshot(Observe observe)
{
    ProcessInventory inventory;

    UniqueHandle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    const DWORD snapshotError = snapshot.valid() ? ERROR_SUCCESS : GetLastError();
    // Relevée après le cliché : aucun processus du cliché n'a pu être créé après cette heure.
    inventory.snapshotTime = PreciseNow();
    if (!snapshot.valid()) {
        inventory.snapshot = ReadFailure(snapshotError, L"CreateToolhelp32Snapshot");
        return inventory;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot.get(), &entry)) {
        inventory.snapshot = ReadFailure(GetLastError(), L"Process32FirstW");
        return inventory;
    }

    do {
        std::optional<ProcessObservation> observation = observe(entry, inventory.snapshotTime);
        if (observation) {
            inventory.processes.push_back(std::move(*observation));
        }
    } while (Process32NextW(snapshot.get(), &entry));

    // ERROR_NO_MORE_FILES marque la fin normale du parcours ; toute autre erreur le rend partiel.
    const DWORD error = GetLastError();
    inventory.snapshot = error == ERROR_NO_MORE_FILES ? ReadSuccess() : ReadFailure(error, L"Process32NextW");
    return inventory;
}

}  // namespace

ProcessInventory ProcessWatcher::Collect()
{
    ProcessInventory inventory = TakeSnapshot([this](const PROCESSENTRY32W& entry, std::uint64_t snapshotTime) {
        // Même PID et même heure de création : la même instance qu'au cycle précédent.
        const std::optional<std::uint64_t> created = QueryCreationTime(entry.th32ProcessID);
        if (created && *created <= snapshotTime) {
            for (const ProcessObservation& known : previous_) {
                if (known.pid == entry.th32ProcessID && known.creationTime == created) {
                    return std::optional<ProcessObservation>(known);
                }
            }
        }
        return std::optional<ProcessObservation>(ObserveWithImage(entry, snapshotTime, false));
    });
    previous_ = inventory.processes;
    return inventory;
}

ProcessInventory CollectProcessInventory(bool includeModules, std::optional<std::uint32_t> pidFilter)
{
    return TakeSnapshot([&](const PROCESSENTRY32W& entry, std::uint64_t snapshotTime) -> std::optional<ProcessObservation> {
        if (pidFilter && *pidFilter != entry.th32ProcessID) {
            return std::nullopt;
        }
        return ObserveWithImage(entry, snapshotTime, includeModules);
    });
}

