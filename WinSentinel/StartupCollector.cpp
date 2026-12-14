#include "StartupCollector.h"

#include <windows.h>

#include <taskschd.h>
#include <wrl/client.h>

#include <cstdint>
#include <cwchar>
#include <utility>

#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

using Microsoft::WRL::ComPtr;

namespace {

class ServiceHandle {
public:
    explicit ServiceHandle(SC_HANDLE handle) : handle_(handle) {}
    ~ServiceHandle()
    {
        if (handle_) {
            CloseServiceHandle(handle_);
        }
    }
    ServiceHandle(const ServiceHandle&) = delete;
    ServiceHandle& operator=(const ServiceHandle&) = delete;
    SC_HANDLE get() const { return handle_; }

private:
    SC_HANDLE handle_;
};

std::wstring CallText(const wchar_t* call, unsigned long code)
{
    wchar_t buffer[96];
    std::swprintf(buffer, 96, L"[%ls, erreur %lu]", call, code);
    return buffer;
}

const wchar_t* StartTypeText(DWORD type)
{
    switch (type) {
    case SERVICE_AUTO_START: return L"démarrage automatique";
    case SERVICE_DEMAND_START: return L"démarrage manuel";
    case SERVICE_DISABLED: return L"désactivé";
    case SERVICE_BOOT_START: return L"démarrage au boot";
    case SERVICE_SYSTEM_START: return L"démarrage système";
    default: return L"démarrage inconnu";
    }
}

std::wstring StateText(DWORD state)
{
    switch (state) {
    case SERVICE_RUNNING: return L"en cours";
    case SERVICE_STOPPED: return L"arrêté";
    case SERVICE_START_PENDING: return L"en démarrage";
    case SERVICE_STOP_PENDING: return L"en arrêt";
    case SERVICE_PAUSED: return L"en pause";
    default: return L"état " + std::to_wstring(state);
    }
}

void ReadServiceConfig(SC_HANDLE manager, StartupItem& item, std::size_t& unreadable)
{
    const ServiceHandle service(OpenServiceW(manager, item.name.c_str(), SERVICE_QUERY_CONFIG));
    if (!service.get()) {
        item.detail = L"configuration illisible " + CallText(L"OpenServiceW", GetLastError());
        ++unreadable;
        return;
    }
    DWORD needed = 0;
    std::vector<std::uint8_t> buffer;
    for (int attempt = 0; attempt < 3; ++attempt) {
        auto* config = buffer.empty() ? nullptr : reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
        if (QueryServiceConfigW(service.get(), config, static_cast<DWORD>(buffer.size()), &needed) && config) {
            item.command = config->lpBinaryPathName ? config->lpBinaryPathName : L"";
            item.detail = std::wstring(StartTypeText(config->dwStartType)) + L" ; compte " +
                          (config->lpServiceStartName ? config->lpServiceStartName : L"(aucun)");
            return;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_INSUFFICIENT_BUFFER && config) {
            item.detail = L"configuration illisible " + CallText(L"QueryServiceConfigW", error);
            ++unreadable;
            return;
        }
        buffer.assign(needed > 0 ? needed : 8'192, 0);
    }
    item.detail = L"configuration illisible " + CallText(L"QueryServiceConfigW", ERROR_INSUFFICIENT_BUFFER);
    ++unreadable;
}

// BSTR libéré à la sortie de portée.
struct Bstr {
    BSTR value = nullptr;
    Bstr() = default;
    explicit Bstr(const wchar_t* text) : value(SysAllocString(text)) {}
    ~Bstr() { SysFreeString(value); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    std::wstring str() const { return value ? std::wstring(value, SysStringLen(value)) : std::wstring(); }
};

VARIANT IndexVariant(LONG index)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = index;
    return v;
}

std::wstring ActionsText(IRegisteredTask* task)
{
    ComPtr<ITaskDefinition> definition;
    if (FAILED(task->get_Definition(&definition)) || !definition) {
        return L"(définition illisible)";
    }
    ComPtr<IActionCollection> actions;
    LONG count = 0;
    if (FAILED(definition->get_Actions(&actions)) || !actions || FAILED(actions->get_Count(&count))) {
        return L"(actions illisibles)";
    }
    std::wstring text;
    for (LONG i = 1; i <= count; ++i) {
        ComPtr<IAction> action;
        if (FAILED(actions->get_Item(i, &action)) || !action) {
            continue;
        }
        TASK_ACTION_TYPE type = TASK_ACTION_EXEC;
        (void)action->get_Type(&type);
        std::wstring one;
        ComPtr<IExecAction> exec;
        if (type == TASK_ACTION_EXEC && SUCCEEDED(action.As(&exec))) {
            Bstr path, arguments;
            (void)exec->get_Path(&path.value);
            (void)exec->get_Arguments(&arguments.value);
            one = path.str();
            if (!arguments.str().empty()) {
                one += L" " + arguments.str();
            }
        } else if (type == TASK_ACTION_COM_HANDLER) {
            one = L"(gestionnaire COM)";
        } else {
            one = L"(action de type " + std::to_wstring(static_cast<int>(type)) + L")";
        }
        text += (text.empty() ? L"" : L" | ") + one;
    }
    return text;
}

const wchar_t* TaskStateText(TASK_STATE state)
{
    switch (state) {
    case TASK_STATE_READY: return L"prête";
    case TASK_STATE_RUNNING: return L"en cours";
    case TASK_STATE_DISABLED: return L"désactivée";
    case TASK_STATE_QUEUED: return L"en file";
    default: return L"état inconnu";
    }
}

void WalkFolder(ITaskFolder* folder, StartupInventory& inventory, int depth)
{
    ComPtr<IRegisteredTaskCollection> tasks;
    LONG count = 0;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) && tasks && SUCCEEDED(tasks->get_Count(&count))) {
        for (LONG i = 1; i <= count; ++i) {
            ComPtr<IRegisteredTask> task;
            if (FAILED(tasks->get_Item(IndexVariant(i), &task)) || !task) {
                ++inventory.unreadable;
                continue;
            }
            StartupItem item;
            item.source = StartupSource::Task;
            Bstr path;
            (void)task->get_Path(&path.value);
            item.name = path.str();
            VARIANT_BOOL enabled = VARIANT_FALSE;
            (void)task->get_Enabled(&enabled);
            item.detail = enabled == VARIANT_TRUE ? L"activée" : L"désactivée";
            TASK_STATE state = TASK_STATE_UNKNOWN;
            (void)task->get_State(&state);
            item.status = TaskStateText(state);
            item.command = ActionsText(task.Get());
            inventory.items.push_back(std::move(item));
        }
    } else {
        ++inventory.unreadable;  // dossier dont les tâches ne sont pas lisibles avec ce compte
    }
    if (depth >= 16) {
        return;
    }
    ComPtr<ITaskFolderCollection> folders;
    LONG folderCount = 0;
    if (FAILED(folder->GetFolders(0, &folders)) || !folders || FAILED(folders->get_Count(&folderCount))) {
        return;
    }
    for (LONG i = 1; i <= folderCount; ++i) {
        ComPtr<ITaskFolder> child;
        if (SUCCEEDED(folders->get_Item(IndexVariant(i), &child)) && child) {
            WalkFolder(child.Get(), inventory, depth + 1);
        }
    }
}

}  // namespace

StartupInventory CollectServices()
{
    StartupInventory inventory;
    const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE));
    if (!manager.get()) {
        inventory.failedCall = L"OpenSCManagerW";
        inventory.errorCode = GetLastError();
        return inventory;
    }
    std::vector<std::uint8_t> buffer(64 * 1024);
    DWORD resume = 0;
    for (;;) {
        DWORD needed = 0, count = 0;
        const BOOL done = EnumServicesStatusExW(manager.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buffer.data(),
                                                static_cast<DWORD>(buffer.size()), &needed, &count, &resume, nullptr);
        const DWORD error = done ? ERROR_SUCCESS : GetLastError();
        if (!done && error != ERROR_MORE_DATA) {
            inventory.failedCall = L"EnumServicesStatusExW";
            inventory.errorCode = error;
            inventory.items.clear();
            return inventory;
        }
        const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
        for (DWORD i = 0; i < count; ++i) {
            StartupItem item;
            item.source = StartupSource::Service;
            item.name = entries[i].lpServiceName ? entries[i].lpServiceName : L"";
            item.label = entries[i].lpDisplayName ? entries[i].lpDisplayName : L"";
            item.status = StateText(entries[i].ServiceStatusProcess.dwCurrentState);
            ReadServiceConfig(manager.get(), item, inventory.unreadable);
            inventory.items.push_back(std::move(item));
        }
        if (done) {
            break;
        }
        if (needed > buffer.size()) {
            buffer.assign(needed, 0);
        }
    }
    inventory.ok = true;
    return inventory;
}

StartupInventory CollectTasks()
{
    StartupInventory inventory;
    const HRESULT init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool uninitialize = SUCCEEDED(init);
    {
        ComPtr<ITaskService> service;
        HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&service));
        if (FAILED(hr)) {
            inventory.failedCall = L"CoCreateInstance";
        } else {
            VARIANT empty;
            VariantInit(&empty);
            hr = service->Connect(empty, empty, empty, empty);
            ComPtr<ITaskFolder> root;
            const Bstr rootPath(L"\\");
            if (FAILED(hr)) {
                inventory.failedCall = L"ITaskService::Connect";
            } else if (FAILED(hr = service->GetFolder(rootPath.value, &root)) || !root) {
                inventory.failedCall = L"ITaskService::GetFolder";
            } else {
                WalkFolder(root.Get(), inventory, 0);
                inventory.ok = true;
            }
        }
        if (!inventory.ok) {
            inventory.errorCode = static_cast<unsigned long>(hr);
        }
    }
    if (uninitialize) {
        CoUninitialize();
    }
    return inventory;
}
