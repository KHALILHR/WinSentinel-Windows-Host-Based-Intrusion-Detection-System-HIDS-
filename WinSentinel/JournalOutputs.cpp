#include "JournalOutputs.h"

#include "LiveContext.h"
#include "Messages.h"  // généré par mc.exe à partir de Messages.mc
#include "PathUtils.h"
#include "RegistryCollector.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <optional>
#include <utility>
#include <vector>

// Les identifiants de la table de messages doivent être ceux que publie l'agent.
static_assert(WS_EVENT_SESSION_START == eventid::kSessionStart, "Messages.mc : identifiant de début de session");
static_assert(WS_EVENT_ALERT_R1 == eventid::kAlertR1, "Messages.mc : identifiant de R1");
static_assert(WS_EVENT_ALERT_R2 == eventid::kAlertR2, "Messages.mc : identifiant de R2");
static_assert(WS_EVENT_ALERT_R3 == eventid::kAlertR3, "Messages.mc : identifiant de R3");
static_assert(WS_EVENT_NOTE_UNDETERMINED == eventid::kNoteUndetermined, "Messages.mc : identifiant de note");
static_assert(WS_EVENT_NOTE_INVALID == eventid::kNoteInvalid, "Messages.mc : identifiant de note");
static_assert(WS_EVENT_JSON_ERROR == eventid::kJsonError, "Messages.mc : identifiant de panne JSON");
static_assert(WS_EVENT_JSON_RESTORED == eventid::kJsonRestored, "Messages.mc : identifiant de rétablissement JSON");
static_assert(WS_EVENT_SESSION_END == eventid::kSessionEnd, "Messages.mc : identifiant de fin de session");

namespace {

constexpr char kJournalStart[] = "{\"type\":\"";

FileFailure Win32Failure(const wchar_t* call)
{
    FileFailure failure;
    failure.code = GetLastError();
    failure.call = call;
    return failure;
}

// Lit `size` octets à `offset` sur un handle synchrone, sans dépendre de la position courante.
bool ReadAt(HANDLE file, std::uint64_t offset, void* buffer, DWORD size)
{
    OVERLAPPED position{};
    position.Offset = static_cast<DWORD>(offset);
    position.OffsetHigh = static_cast<DWORD>(offset >> 32);
    DWORD read = 0;
    return ReadFile(file, buffer, size, &read, &position) && read == size;
}

bool WriteAll(HANDLE file, const std::string& bytes, std::size_t& written)
{
    written = 0;
    while (written < bytes.size()) {
        const std::size_t remaining = bytes.size() - written;
        const DWORD chunk = remaining > std::numeric_limits<DWORD>::max() ? std::numeric_limits<DWORD>::max()
                                                                          : static_cast<DWORD>(remaining);
        DWORD done = 0;
        if (!WriteFile(file, bytes.data() + written, chunk, &done, nullptr)) {
            return false;
        }
        written += done;
    }
    return true;
}

WORD EventType(EventLevel level)
{
    switch (level) {
    case EventLevel::Information: return EVENTLOG_INFORMATION_TYPE;
    case EventLevel::Warning: return EVENTLOG_WARNING_TYPE;
    case EventLevel::Error: return EVENTLOG_ERROR_TYPE;
    }
    return EVENTLOG_INFORMATION_TYPE;
}

}  // namespace

std::wstring FailureText(const FileFailure& failure)
{
    if (!failure.reason.empty()) {
        return failure.reason;
    }
    return L"[" + failure.call + L", erreur " + std::to_wstring(failure.code) + L"]";
}

JsonFileSink::JsonFileSink(UniqueHandle handle, bool needsNewline) : handle_(std::move(handle)), needsNewline_(needsNewline)
{
}

bool JsonFileSink::Write(const OutputRecord& record, OutputFailure& failure)
{
    const std::string line = (needsNewline_ ? "\n" : "") + record.json + "\n";
    std::size_t written = 0;
    if (!WriteAll(handle_.get(), line, written)) {
        failure.code = GetLastError();
        failure.call = L"WriteFile";
        // Une ligne commencée puis interrompue serait collée à la suivante : celle-ci repartira à la ligne.
        needsNewline_ = needsNewline_ || written > 0;
        return false;
    }
    needsNewline_ = false;
    return true;
}

std::unique_ptr<JsonFileSink> OpenJsonFile(const std::wstring& path, FileFailure& failure)
{
    UniqueHandle file(CreateFileW(ToExtendedLengthPath(path).c_str(), FILE_READ_DATA | FILE_APPEND_DATA, FILE_SHARE_READ,
                                  nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) {
        failure = Win32Failure(L"CreateFileW");
        return nullptr;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size)) {
        failure = Win32Failure(L"GetFileSizeEx");
        return nullptr;
    }
    bool needsNewline = false;
    if (size.QuadPart > 0) {
        char start[sizeof kJournalStart - 1] = {};
        const bool readable = static_cast<std::uint64_t>(size.QuadPart) >= sizeof start && ReadAt(file.get(), 0, start, sizeof start);
        if (!readable || std::memcmp(start, kJournalStart, sizeof start) != 0) {
            failure.reason = L"le fichier existe et ne commence pas comme un journal WinSentinel ({\"type\":\"…) : rien n'y est ajouté.";
            return nullptr;
        }
        char last = 0;
        if (!ReadAt(file.get(), static_cast<std::uint64_t>(size.QuadPart) - 1, &last, 1)) {
            failure = Win32Failure(L"ReadFile");
            return nullptr;
        }
        needsNewline = last != '\n';
    }
    return std::make_unique<JsonFileSink>(std::move(file), needsNewline);
}

EventLogSink::~EventLogSink()
{
    if (source_ != nullptr) {
        DeregisterEventSource(source_);
    }
}

bool EventLogSink::Write(const OutputRecord& record, OutputFailure& failure)
{
    if (!record.event) {
        return true;
    }
    std::vector<LPCWSTR> strings;
    for (const std::wstring& text : record.event->strings) {
        strings.push_back(text.c_str());
    }
    if (!ReportEventW(source_, EventType(record.event->level), 0, record.event->id, nullptr,
                      static_cast<WORD>(strings.size()), 0, strings.empty() ? nullptr : strings.data(), nullptr)) {
        failure.code = GetLastError();
        failure.call = L"ReportEventW";
        return false;
    }
    return true;
}

std::unique_ptr<EventLogSink> OpenEventLog(FileFailure& failure)
{
    const HANDLE source = RegisterEventSourceW(nullptr, kEventSourceName);
    if (source == nullptr) {
        failure = Win32Failure(L"RegisterEventSourceW");
        return nullptr;
    }
    return std::make_unique<EventLogSink>(source);
}

RegistrationCheck ReadEventSourceRegistration()
{
    const std::optional<KeyPath> path = ParseKeyPath(kEventSourceKey);
    KeySnapshot key;
    if (path) {
        key = ReadRegistryKey(ToWatchedKey(*path));
    }
    return CheckEventSource(key, OwnExecutablePath(), ReadProcessEnvironment(), ToLongPath);
}

bool ReadWholeFile(const std::wstring& path, std::size_t maxBytes, std::string& content, FileFailure& failure)
{
    UniqueHandle file(CreateFileW(ToExtendedLengthPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) {
        failure = Win32Failure(L"CreateFileW");
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size)) {
        failure = Win32Failure(L"GetFileSizeEx");
        return false;
    }
    if (static_cast<std::uint64_t>(size.QuadPart) > maxBytes) {
        failure.reason = L"fichier trop volumineux (" + std::to_wstring(size.QuadPart) + L" octets, " +
                         std::to_wstring(maxBytes) + L" au plus).";
        return false;
    }
    content.assign(static_cast<std::size_t>(size.QuadPart), '\0');
    std::size_t done = 0;
    while (done < content.size()) {
        DWORD read = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(content.size() - done, 1u << 20));
        if (!ReadFile(file.get(), content.data() + done, chunk, &read, nullptr)) {
            failure = Win32Failure(L"ReadFile");
            return false;
        }
        if (read == 0) {
            break;  // fichier raccourci pendant la lecture
        }
        done += read;
    }
    content.resize(done);
    return true;
}

bool WriteNewFile(const std::wstring& path, const std::string& bytes, FileFailure& failure)
{
    const std::wstring target = ToExtendedLengthPath(path);
    UniqueHandle file(CreateFileW(target.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) {
        failure = Win32Failure(L"CreateFileW");
        return false;
    }
    std::size_t written = 0;
    if (!WriteAll(file.get(), bytes, written)) {
        failure = Win32Failure(L"WriteFile");
        file = UniqueHandle();
        DeleteFileW(target.c_str());  // fichier incomplet, créé par cet appel
        return false;
    }
    return true;
}
