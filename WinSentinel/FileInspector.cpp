#include "FileInspector.h"

#include "Hex.h"
#include "PathUtils.h"
#include "TrustResult.h"
#include "Win32Util.h"

#include <bcrypt.h>
#include <mscat.h>
#include <softpub.h>
#include <wintrust.h>

#include <array>
#include <memory>
#include <optional>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")

namespace {

constexpr DWORD kChunkSize = 64 * 1024;

// Les catalogues récents indexent les fichiers par SHA-256, les plus anciens par SHA-1.
constexpr const wchar_t* kCatalogHashAlgorithms[] = {BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM};

struct AlgorithmCloser {
    void operator()(BCRYPT_ALG_HANDLE handle) const noexcept { BCryptCloseAlgorithmProvider(handle, 0); }
};
struct HashDestroyer {
    void operator()(BCRYPT_HASH_HANDLE handle) const noexcept { BCryptDestroyHash(handle); }
};
using AlgorithmHandle = std::unique_ptr<void, AlgorithmCloser>;
using HashHandle = std::unique_ptr<void, HashDestroyer>;

// Contexte de recherche dans les catalogues, libéré dans l'ordre inverse de son acquisition.
struct CatalogContext {
    HCATADMIN admin = nullptr;
    HCATINFO info = nullptr;

    CatalogContext() = default;
    CatalogContext(const CatalogContext&) = delete;
    CatalogContext& operator=(const CatalogContext&) = delete;
    ~CatalogContext()
    {
        if (info != nullptr) {
            CryptCATAdminReleaseCatalogContext(admin, info, 0);
        }
        if (admin != nullptr) {
            CryptCATAdminReleaseContext(admin, 0);
        }
    }
};

struct TrustOutcome {
    std::uint32_t result;
    std::uint32_t lastError;
};

// Le NTSTATUS de CNG est conservé tel quel ; il s'affiche en hexadécimal.
ReadResult CngFailure(NTSTATUS status, const wchar_t* call)
{
    return ReadFailure(static_cast<DWORD>(status), call);
}

SignatureCheck Undetermined(DWORD code, const wchar_t* call)
{
    SignatureCheck check;
    check.status = SignatureStatus::Undetermined;
    check.code = code;
    check.call = call;
    return check;
}

bool Rewind(HANDLE file)
{
    const LARGE_INTEGER start{};
    return SetFilePointerEx(file, start, nullptr, FILE_BEGIN) != FALSE;
}

ReadResult ComputeSha256(HANDLE file, std::optional<std::wstring>& sha256)
{
    BCRYPT_ALG_HANDLE rawAlgorithm = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&rawAlgorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(status)) {
        return CngFailure(status, L"BCryptOpenAlgorithmProvider");
    }
    const AlgorithmHandle algorithm(rawAlgorithm);

    // Sans tampon fourni, CNG alloue et libère lui-même l'objet de hachage.
    BCRYPT_HASH_HANDLE rawHash = nullptr;
    status = BCryptCreateHash(algorithm.get(), &rawHash, nullptr, 0, nullptr, 0, 0);
    if (!BCRYPT_SUCCESS(status)) {
        return CngFailure(status, L"BCryptCreateHash");
    }
    const HashHandle hash(rawHash);

    std::vector<UCHAR> buffer(kChunkSize);
    for (;;) {
        DWORD bytesRead = 0;
        if (!ReadFile(file, buffer.data(), kChunkSize, &bytesRead, nullptr)) {
            return ReadFailure(GetLastError(), L"ReadFile");
        }
        if (bytesRead == 0) {
            break;  // fin du fichier
        }
        status = BCryptHashData(hash.get(), buffer.data(), bytesRead, 0);
        if (!BCRYPT_SUCCESS(status)) {
            return CngFailure(status, L"BCryptHashData");
        }
    }

    std::array<UCHAR, 32> digest{};
    status = BCryptFinishHash(hash.get(), digest.data(), static_cast<ULONG>(digest.size()), 0);
    if (!BCRYPT_SUCCESS(status)) {
        return CngFailure(status, L"BCryptFinishHash");
    }
    sha256 = ToHexUpper(digest.data(), digest.size());
    return ReadSuccess();
}

// WinVerifyTrust sans interface (WTD_UI_NONE, pas de bureau interactif) et sans requête réseau :
// la révocation n'est pas vérifiée et seules les données déjà en cache servent à construire la chaîne.
// L'état du fournisseur est toujours libéré par un second appel WTD_STATEACTION_CLOSE.
TrustOutcome VerifyTrust(WINTRUST_DATA& data)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const HWND noInteractiveUser = static_cast<HWND>(INVALID_HANDLE_VALUE);

    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG result = WinVerifyTrust(noInteractiveUser, &action, &data);
    const DWORD lastError = GetLastError();

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(noInteractiveUser, &action, &data);
    return {static_cast<std::uint32_t>(result), lastError};
}

TrustOutcome VerifyEmbeddedSignature(HANDLE file, const std::wstring& path)
{
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();
    fileInfo.hFile = file;

    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &fileInfo;
    return VerifyTrust(data);
}

// Cherche un catalogue système qui référence l'empreinte du fichier, puis vérifie ce catalogue.
// nullopt : aucun catalogue ne référence le fichier pour cet algorithme.
std::optional<SignatureCheck> VerifyCatalogSignature(HANDLE file, const std::wstring& path,
                                                     const wchar_t* hashAlgorithm)
{
    CatalogContext context;
    GUID subsystem = DRIVER_ACTION_VERIFY;  // base des catalogues du système et des pilotes
    if (!CryptCATAdminAcquireContext2(&context.admin, &subsystem, hashAlgorithm, nullptr, 0)) {
        context.admin = nullptr;
        return Undetermined(GetLastError(), L"CryptCATAdminAcquireContext2");
    }

    if (!Rewind(file)) {
        return Undetermined(GetLastError(), L"SetFilePointerEx");
    }
    std::array<BYTE, 64> hash{};
    auto hashSize = static_cast<DWORD>(hash.size());
    if (!CryptCATAdminCalcHashFromFileHandle2(context.admin, file, &hashSize, hash.data(), 0)) {
        return Undetermined(GetLastError(), L"CryptCATAdminCalcHashFromFileHandle2");
    }

    context.info = CryptCATAdminEnumCatalogFromHash(context.admin, hash.data(), hashSize, 0, nullptr);
    if (context.info == nullptr) {
        const DWORD error = GetLastError();
        if (error == ERROR_NOT_FOUND) {
            return std::nullopt;
        }
        // Une recherche en échec ne prouve pas l'absence de signature.
        return Undetermined(error, L"CryptCATAdminEnumCatalogFromHash");
    }

    CATALOG_INFO catalog{};
    catalog.cbStruct = sizeof(catalog);
    if (!CryptCATCatalogInfoFromContext(context.info, &catalog, 0)) {
        return Undetermined(GetLastError(), L"CryptCATCatalogInfoFromContext");
    }

    const std::wstring memberTag = ToHexUpper(hash.data(), hashSize);
    WINTRUST_CATALOG_INFO catalogInfo{};
    catalogInfo.cbStruct = sizeof(catalogInfo);
    catalogInfo.pcwszCatalogFilePath = catalog.wszCatalogFile;
    catalogInfo.pcwszMemberTag = memberTag.c_str();
    catalogInfo.pcwszMemberFilePath = path.c_str();
    catalogInfo.hMemberFile = file;
    catalogInfo.pbCalculatedFileHash = hash.data();
    catalogInfo.cbCalculatedFileHash = hashSize;
    catalogInfo.hCatAdmin = context.admin;

    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_CATALOG;
    data.pCatalog = &catalogInfo;
    if (!Rewind(file)) {
        return Undetermined(GetLastError(), L"SetFilePointerEx");
    }
    const TrustOutcome outcome = VerifyTrust(data);

    SignatureCheck check;
    check.status = ClassifyTrustResult(outcome.result, outcome.lastError);
    if (check.status == SignatureStatus::Unsigned) {
        check.status = SignatureStatus::Undetermined;  // le catalogue référence pourtant le fichier
    }
    check.source = SignatureSource::Catalog;
    check.code = outcome.result;
    check.call = L"WinVerifyTrust";
    return check;
}

SignatureCheck CheckSignature(HANDLE file, const std::wstring& path)
{
    if (!Rewind(file)) {
        return Undetermined(GetLastError(), L"SetFilePointerEx");
    }
    const TrustOutcome embedded = VerifyEmbeddedSignature(file, path);

    SignatureCheck check;
    check.status = ClassifyTrustResult(embedded.result, embedded.lastError);
    check.call = L"WinVerifyTrust";
    // Pour TRUST_E_NOSIGNATURE non concluant, la cause utile est dans GetLastError().
    const bool causeInLastError = embedded.result == trust::kNoSignature &&
                                  check.status == SignatureStatus::Undetermined;
    check.code = causeInLastError ? embedded.lastError : embedded.result;
    if (check.status == SignatureStatus::Valid || check.status == SignatureStatus::Invalid) {
        check.source = SignatureSource::Embedded;
    }
    if (check.status != SignatureStatus::Unsigned) {
        return check;
    }

    // Pas de signature intégrée : de nombreux fichiers de Windows sont signés par catalogue (CatRoot).
    for (const wchar_t* algorithm : kCatalogHashAlgorithms) {
        if (std::optional<SignatureCheck> catalog = VerifyCatalogSignature(file, path, algorithm)) {
            return *catalog;
        }
    }
    return check;  // ni signature intégrée, ni catalogue : absence explicite de signature
}

}  // namespace

FileIdentity InspectFile(const std::wstring& path)
{
    FileIdentity identity;
    const std::wstring openPath = ToExtendedLengthPath(path);

    // Lecture partagée seulement : les écritures concurrentes sont refusées tant que le fichier est ouvert.
    const UniqueHandle file(CreateFileW(openPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file.valid()) {
        const DWORD error = GetLastError();
        identity.hashRead = ReadFailure(error, L"CreateFileW");
        identity.signature = Undetermined(error, L"CreateFileW");
        return identity;
    }

    // Seul un fichier sur disque est analysé : un canal nommé ou un périphérique pourrait bloquer la lecture.
    if (GetFileType(file.get()) != FILE_TYPE_DISK) {
        identity.hashRead = ReadFailure(ERROR_NOT_SUPPORTED, L"GetFileType");
        identity.signature = Undetermined(ERROR_NOT_SUPPORTED, L"GetFileType");
        return identity;
    }

    identity.hashRead = ComputeSha256(file.get(), identity.sha256);
    identity.signature = CheckSignature(file.get(), openPath);
    return identity;
}

std::wstring ResolveFullPath(const std::wstring& path)
{
    const DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed == 0) {
        return path;
    }
    std::wstring full(needed, L'\0');
    const DWORD length = GetFullPathNameW(path.c_str(), needed, full.data(), nullptr);
    if (length == 0 || length >= needed) {
        return path;
    }
    full.resize(length);
    return full;
}
