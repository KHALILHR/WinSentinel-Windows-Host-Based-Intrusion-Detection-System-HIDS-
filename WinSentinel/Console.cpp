#include "Console.h"

#include <cstdio>
#include <cwchar>
#include <iterator>

namespace {

constexpr const wchar_t* kVersion = L"0.7.0";

#if defined(_M_X64)
constexpr const wchar_t* kArchitecture = L"x64";
#elif defined(_M_IX86)
constexpr const wchar_t* kArchitecture = L"x86";
#elif defined(_M_ARM64)
constexpr const wchar_t* kArchitecture = L"ARM64";
#else
constexpr const wchar_t* kArchitecture = L"inconnue";
#endif

#if defined(NDEBUG)
constexpr const wchar_t* kConfiguration = L"Release";
#else
constexpr const wchar_t* kConfiguration = L"Debug";
#endif

}  // namespace

std::wstring BuildText()
{
    wchar_t buffer[96];
    std::swprintf(buffer, std::size(buffer), L"%ls, %ls, compilé le %hs à %hs", kConfiguration, kArchitecture, __DATE__, __TIME__);
    return buffer;
}

const wchar_t* VersionNumber()
{
    return kVersion;
}

void PrintVersion()
{
    std::wprintf(L"WinSentinel %ls (%ls)\n", kVersion, BuildText().c_str());
}

std::wstring FormatCode(std::uint32_t code)
{
    if (code < 0x10000) {
        return std::to_wstring(code);
    }
    wchar_t buffer[16];
    std::swprintf(buffer, std::size(buffer), L"0x%08X", code);
    return buffer;
}

const wchar_t* StatusLabel(ReadStatus status)
{
    switch (status) {
    case ReadStatus::NotRequested: return L"NON DEMANDÉ";
    case ReadStatus::Ok: return L"OK";
    case ReadStatus::AccessDenied: return L"ACCÈS REFUSÉ";
    case ReadStatus::Exited: return L"DISPARU";
    case ReadStatus::PidReused: return L"PID RÉUTILISÉ";
    case ReadStatus::NotApplicable: return L"SANS OBJET";
    case ReadStatus::Failed: return L"ÉCHEC";
    }
    return L"?";
}

std::wstring Diagnostic(const ReadResult& result)
{
    if (result.failedCall.empty()) {
        return {};
    }
    return L"  [" + result.failedCall + L", erreur " + FormatCode(result.errorCode) + L"]";
}

const wchar_t* SignatureLabel(SignatureStatus status)
{
    switch (status) {
    case SignatureStatus::NotChecked: return L"NON VÉRIFIÉE";
    case SignatureStatus::Valid: return L"VALIDE";
    case SignatureStatus::Unsigned: return L"ABSENTE";
    case SignatureStatus::Invalid: return L"INVALIDE";
    case SignatureStatus::Undetermined: return L"INDÉTERMINÉE";
    }
    return L"?";
}

std::wstring SignatureText(const SignatureCheck& signature)
{
    std::wstring text = SignatureLabel(signature.status);
    if (signature.source == SignatureSource::Embedded) {
        text += L" (signature intégrée)";
    } else if (signature.source == SignatureSource::Catalog) {
        text += L" (catalogue)";
    }
    if (signature.status != SignatureStatus::Valid && !signature.call.empty()) {
        text += L"  [" + signature.call + L", code " + FormatCode(signature.code) + L"]";
    }
    return text;
}

std::wstring HashText(const FileIdentity& identity)
{
    if (identity.sha256) {
        return *identity.sha256;
    }
    return std::wstring(L"indisponible, ") + StatusLabel(identity.hashRead.status) + Diagnostic(identity.hashRead);
}
