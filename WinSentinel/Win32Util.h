#pragma once
// Outils WinAPI partagés par les collecteurs de l'agent.

#include "Observation.h"

#include <windows.h>

#include <cstdint>
#include <utility>

// Ferme automatiquement un HANDLE (processus, fichier ou cliché Toolhelp32).
class UniqueHandle {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}
    ~UniqueHandle() { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    // OpenProcess renvoie NULL en cas d'échec, CreateFileW et CreateToolhelp32Snapshot INVALID_HANDLE_VALUE.
    bool valid() const noexcept { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const noexcept { return handle_; }

private:
    void reset() noexcept
    {
        if (valid()) {
            CloseHandle(handle_);
        }
        handle_ = nullptr;
    }

    HANDLE handle_ = nullptr;
};

inline std::uint64_t ToTicks(const FILETIME& time)
{
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

// Horloge précise (FILETIME UTC) : toute date de création antérieure à l'appel lui est inférieure ou égale.
inline std::uint64_t PreciseNow()
{
    FILETIME now{};
    GetSystemTimePreciseAsFileTime(&now);
    return ToTicks(now);
}

inline ReadResult ReadSuccess()
{
    ReadResult result;
    result.status = ReadStatus::Ok;
    return result;
}

inline ReadResult ReadFailure(DWORD error, const wchar_t* call)
{
    ReadResult result;
    result.status = error == ERROR_ACCESS_DENIED ? ReadStatus::AccessDenied : ReadStatus::Failed;
    result.errorCode = error;
    result.failedCall = call;
    return result;
}
