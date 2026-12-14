// Tests exécutés sur l'hôte, sans collecte live :
// - logique pure de WinSentinel.Core, dont la comparaison des clés Run et les fichiers de rejeu ;
// - analyse de fichiers (FileInspector) sur des fichiers créés par le test, sur l'exécutable
//   de test lui-même et sur deux fichiers système de l'hôte, en lecture seule ;
// - collecteur de registre sur une clé créée par le test sous HKCU\Software, puis supprimée.
//   Les clés Run réelles de l'hôte ne sont jamais lues.

#include "Alert.h"
#include "AlertJson.h"
#include "CommandLine.h"
#include "DetectionEngine.h"
#include "EventRecord.h"
#include "Hex.h"
#include "Journal.h"
#include "JournalFile.h"
#include "PathUtils.h"
#include "ProcessStatus.h"
#include "RegistryData.h"
#include "ReplayFile.h"
#include "RunKeys.h"
#include "RunTarget.h"
#include "StartupItems.h"
#include "Text.h"
#include "TimeFormat.h"
#include "TrustResult.h"
#include "WindowsPath.h"

#include "../WinSentinel/FileInspector.h"
#include "../WinSentinel/JournalOutputs.h"
#include "../WinSentinel/LiveContext.h"
#include "../WinSentinel/RegistryCollector.h"
#include "../WinSentinel/Report.h"
#include "../WinSentinel.Gui/ViewModel.h"

#include <windows.h>  // FileTimeToSystemTime et constantes WinVerifyTrust servent de référence
#include <sddl.h>

#include "Messages.h"  // généré par mc.exe dans le dossier intermédiaire des tests

#include <nlohmann/json.hpp>

#include <fcntl.h>
#include <io.h>

#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <string>
#include <system_error>
#include <variant>
#include <vector>

// Les codes recopiés dans TrustResult.h doivent rester identiques aux constantes Windows.
#define CHECK_TRUST_CONSTANT(ours, windows) \
    static_assert((ours) == static_cast<std::uint32_t>(windows), #ours " ne correspond pas à " #windows)
CHECK_TRUST_CONSTANT(trust::kProviderUnknown, TRUST_E_PROVIDER_UNKNOWN);
CHECK_TRUST_CONSTANT(trust::kSubjectFormUnknown, TRUST_E_SUBJECT_FORM_UNKNOWN);
CHECK_TRUST_CONSTANT(trust::kSubjectNotTrusted, TRUST_E_SUBJECT_NOT_TRUSTED);
CHECK_TRUST_CONSTANT(trust::kNoSignature, TRUST_E_NOSIGNATURE);
CHECK_TRUST_CONSTANT(trust::kCertExpired, CERT_E_EXPIRED);
CHECK_TRUST_CONSTANT(trust::kCertUntrustedRoot, CERT_E_UNTRUSTEDROOT);
CHECK_TRUST_CONSTANT(trust::kCertChaining, CERT_E_CHAINING);
CHECK_TRUST_CONSTANT(trust::kCertRevoked, CERT_E_REVOKED);
CHECK_TRUST_CONSTANT(trust::kCertUntrustedTestRoot, CERT_E_UNTRUSTEDTESTROOT);
CHECK_TRUST_CONSTANT(trust::kCertRevocationFailure, CERT_E_REVOCATION_FAILURE);
CHECK_TRUST_CONSTANT(trust::kCertWrongUsage, CERT_E_WRONG_USAGE);
CHECK_TRUST_CONSTANT(trust::kExplicitDistrust, TRUST_E_EXPLICIT_DISTRUST);
CHECK_TRUST_CONSTANT(trust::kNoSignerCert, TRUST_E_NO_SIGNER_CERT);
CHECK_TRUST_CONSTANT(trust::kCertSignature, TRUST_E_CERT_SIGNATURE);
CHECK_TRUST_CONSTANT(trust::kBadDigest, TRUST_E_BAD_DIGEST);
CHECK_TRUST_CONSTANT(trust::kSecuritySettings, CRYPT_E_SECURITY_SETTINGS);
static_assert(kErrorGenFailure == ERROR_GEN_FAILURE, "kErrorGenFailure ne correspond pas à ERROR_GEN_FAILURE");

// Types du registre recopiés dans RegistryData.h.
static_assert(regtype::kNone == REG_NONE && regtype::kString == REG_SZ && regtype::kExpandString == REG_EXPAND_SZ &&
                  regtype::kBinary == REG_BINARY && regtype::kDword == REG_DWORD &&
                  regtype::kDwordBigEndian == REG_DWORD_BIG_ENDIAN && regtype::kLink == REG_LINK &&
                  regtype::kMultiString == REG_MULTI_SZ && regtype::kQword == REG_QWORD,
              "les types de RegistryData.h ne correspondent pas à winnt.h");

namespace {

int g_checks = 0;
int g_failures = 0;

// Les expressions et le chemin du fichier sont en UTF-8 (/utf-8) : %hs les afficherait dans la page de codes ANSI.
std::wstring FromSource(const char* text)
{
    return Utf8ToWide(text).value_or(L"<texte non UTF-8>");
}

void Check(bool condition, const char* expression, const char* file, int line)
{
    ++g_checks;
    if (!condition) {
        ++g_failures;
        std::wprintf(L"[ÉCHEC] %ls(%d) : %ls\n", FromSource(file).c_str(), line, FromSource(expression).c_str());
    }
}

void CheckEqual(const std::wstring& actual, const std::wstring& expected, const char* expression,
                const char* file, int line)
{
    ++g_checks;
    if (actual != expected) {
        ++g_failures;
        std::wprintf(L"[ÉCHEC] %ls(%d) : %ls\n  obtenu  : %ls\n  attendu : %ls\n", FromSource(file).c_str(), line,
                     FromSource(expression).c_str(), EscapeForDisplay(actual).c_str(), EscapeForDisplay(expected).c_str());
    }
}

#define CHECK(expr) Check((expr), #expr, __FILE__, __LINE__)
#define CHECK_EQ(actual, expected) CheckEqual((actual), (expected), #actual, __FILE__, __LINE__)

ParseResult Parse(std::initializer_list<const wchar_t*> args)
{
    return ParseCommandLine(std::vector<std::wstring>(args.begin(), args.end()));
}

void TestCommandLine()
{
    {
        const ParseResult r = Parse({});
        CHECK(r.ok && r.options.command == Command::Help);
    }
    {
        const ParseResult r = Parse({L"--version"});
        CHECK(r.ok && r.options.command == Command::Version);
    }
    {
        const ParseResult r = Parse({L"--inventory"});
        CHECK(r.ok && r.options.command == Command::Inventory && !r.options.includeModules && !r.options.pid);
    }
    {
        const ParseResult r = Parse({L"--inventory", L"--modules", L"--pid", L"4242"});
        CHECK(r.ok && r.options.includeModules && r.options.pid == 4242u);
    }
    {
        const ParseResult r = Parse({L"--pid", L"4242", L"--inventory"});  // ordre libre
        CHECK(r.ok && r.options.command == Command::Inventory && r.options.pid == 4242u);
    }
    {
        const ParseResult r = Parse({L"--inventory", L"--pid", L"4294967295"});  // plus grand DWORD
        CHECK(r.ok && r.options.pid == 4294967295u);
    }

    CHECK(!Parse({L"--inventory", L"--pid"}).ok);
    CHECK(!Parse({L"--inventory", L"--pid", L""}).ok);
    CHECK(!Parse({L"--inventory", L"--pid", L"abc"}).ok);
    CHECK(!Parse({L"--inventory", L"--pid", L"-1"}).ok);
    CHECK(!Parse({L"--inventory", L"--pid", L"4294967296"}).ok);
    CHECK(!Parse({L"--inventory", L"--pid", L"1", L"--pid", L"2"}).ok);
    CHECK(!Parse({L"--modules"}).ok);
    CHECK(!Parse({L"--pid", L"4"}).ok);
    CHECK(!Parse({L"--inventory", L"--version"}).ok);
    CHECK(!Parse({L"--inventaire"}).ok);

    {
        const ParseResult r = Parse({L"--file", L"C:\\Temp\\démo signée.exe"});
        CHECK(r.ok && r.options.command == Command::File && r.options.filePath == L"C:\\Temp\\démo signée.exe");
    }
    CHECK(!Parse({L"--file"}).ok);
    CHECK(!Parse({L"--file", L""}).ok);
    CHECK(!Parse({L"--file", L"a.exe", L"--inventory"}).ok);
    CHECK(!Parse({L"--file", L"a.exe", L"--file", L"b.exe"}).ok);
    CHECK(!Parse({L"--file", L"a.exe", L"--pid", L"4"}).ok);
    CHECK(!Parse({L"--file", L"a.exe", L"--modules"}).ok);

    // Étape 3 : clés Run, surveillance et rejeu.
    {
        const ParseResult r = Parse({L"--run-keys"});
        CHECK(r.ok && r.options.command == Command::RunKeys && !r.options.key);
    }
    {
        const ParseResult r = Parse({L"--monitor"});
        CHECK(r.ok && r.options.command == Command::Monitor && !r.options.intervalSeconds && !r.options.durationSeconds);
    }
    {
        const ParseResult r = Parse({L"--monitor", L"--interval", L"2", L"--duration", L"30", L"--key",
                                     L"HKCU\\Software\\WinSentinel.Essai"});
        CHECK(r.ok && r.options.intervalSeconds == 2u && r.options.durationSeconds == 30u);
        CHECK(r.ok && r.options.key && r.options.key->root == RegistryRoot::CurrentUser &&
              r.options.key->subKey == L"Software\\WinSentinel.Essai");
    }
    {
        const ParseResult r = Parse({L"--duration", L"604800", L"--interval", L"3600", L"--monitor"});  // bornes
        CHECK(r.ok && r.options.intervalSeconds == 3600u && r.options.durationSeconds == 604800u);
    }
    {
        const ParseResult r = Parse({L"--run-keys", L"--key", L"HKLM\\SOFTWARE\\Essai"});
        CHECK(r.ok && r.options.key && r.options.key->root == RegistryRoot::LocalMachine);
    }
    {
        const ParseResult r = Parse({L"--replay", L"TESTS\\DATA\\run-02 ajout.jsonl"});
        CHECK(r.ok && r.options.command == Command::Replay && r.options.replayPath == L"TESTS\\DATA\\run-02 ajout.jsonl");
    }

    CHECK(!Parse({L"--monitor", L"--interval", L"0"}).ok);
    CHECK(!Parse({L"--monitor", L"--interval", L"3601"}).ok);
    CHECK(!Parse({L"--monitor", L"--duration", L"604801"}).ok);
    CHECK(!Parse({L"--monitor", L"--interval", L"5s"}).ok);
    CHECK(!Parse({L"--monitor", L"--interval"}).ok);
    CHECK(!Parse({L"--monitor", L"--interval", L"5", L"--interval", L"6"}).ok);
    CHECK(!Parse({L"--interval", L"5"}).ok);                   // sans --monitor
    CHECK(!Parse({L"--run-keys", L"--duration", L"30"}).ok);
    CHECK(!Parse({L"--inventory", L"--interval", L"5"}).ok);
    CHECK(!Parse({L"--key", L"HKCU\\Software\\Essai"}).ok);    // sans commande
    CHECK(!Parse({L"--replay", L"a.jsonl", L"--key", L"HKCU\\Software\\Essai"}).ok);
    CHECK(!Parse({L"--run-keys", L"--key", L"HKCR\\.exe"}).ok);
    CHECK(!Parse({L"--run-keys", L"--key", L"HKCU\\A", L"--key", L"HKCU\\B"}).ok);
    CHECK(!Parse({L"--replay"}).ok);
    CHECK(!Parse({L"--replay", L""}).ok);
    CHECK(!Parse({L"--run-keys", L"--monitor"}).ok);
    CHECK(!Parse({L"--run-keys", L"--modules"}).ok);

    // Étape 4 : fenêtre de corrélation de R3.
    {
        const ParseResult r = Parse({L"--monitor", L"--window", L"60"});
        CHECK(r.ok && r.options.windowSeconds == 60u);
    }
    {
        const ParseResult r = Parse({L"--replay", L"a.jsonl", L"--window", L"3600"});
        CHECK(r.ok && r.options.command == Command::Replay && r.options.windowSeconds == 3600u);
    }
    CHECK(!Parse({L"--window", L"60"}).ok);  // sans commande
    CHECK(!Parse({L"--run-keys", L"--window", L"60"}).ok);
    CHECK(!Parse({L"--inventory", L"--window", L"60"}).ok);
    CHECK(!Parse({L"--monitor", L"--window", L"0"}).ok);
    CHECK(!Parse({L"--monitor", L"--window", L"3601"}).ok);
    CHECK(!Parse({L"--monitor", L"--window"}).ok);
    CHECK(!Parse({L"--monitor", L"--window", L"60", L"--window", L"60"}).ok);
}

void TestToHexUpper()
{
    const std::uint8_t bytes[] = {0x00, 0x01, 0x7F, 0x80, 0xAB, 0xFF};
    CHECK_EQ(ToHexUpper(bytes, std::size(bytes)), L"00017F80ABFF");
    CHECK_EQ(ToHexUpper(bytes, 0), L"");
}

SignatureStatus Classify(HRESULT result, HRESULT lastError = S_OK)
{
    return ClassifyTrustResult(static_cast<std::uint32_t>(result), static_cast<std::uint32_t>(lastError));
}

void TestClassifyTrustResult()
{
    CHECK(Classify(S_OK) == SignatureStatus::Valid);

    // TRUST_E_NOSIGNATURE : absence réelle seulement si GetLastError() le confirme.
    CHECK(Classify(TRUST_E_NOSIGNATURE, TRUST_E_NOSIGNATURE) == SignatureStatus::Unsigned);
    CHECK(Classify(TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN) == SignatureStatus::Unsigned);
    CHECK(Classify(TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN) == SignatureStatus::Unsigned);
    CHECK(Classify(TRUST_E_NOSIGNATURE, ERROR_ACCESS_DENIED) == SignatureStatus::Undetermined);
    CHECK(Classify(TRUST_E_NOSIGNATURE, ERROR_SHARING_VIOLATION) == SignatureStatus::Undetermined);

    for (const HRESULT rejected : {TRUST_E_BAD_DIGEST, TRUST_E_CERT_SIGNATURE, TRUST_E_NO_SIGNER_CERT,
                                   TRUST_E_EXPLICIT_DISTRUST, TRUST_E_SUBJECT_NOT_TRUSTED, CERT_E_EXPIRED,
                                   CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDTESTROOT,
                                   CERT_E_WRONG_USAGE}) {
        CHECK(Classify(rejected) == SignatureStatus::Invalid);
    }

    for (const HRESULT inconclusive : {CERT_E_CHAINING, CERT_E_REVOCATION_FAILURE, CRYPT_E_SECURITY_SETTINGS,
                                       TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN,
                                       HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), E_OUTOFMEMORY}) {
        CHECK(Classify(inconclusive) == SignatureStatus::Undetermined);
    }
}

void TestIsImagelessKernelProcess()
{
    // PID, PID parent et erreur relevés dans la VM en session élevée (essai E2-9).
    CHECK(IsImagelessKernelProcess(4, 0, ERROR_GEN_FAILURE));     // System
    CHECK(IsImagelessKernelProcess(92, 4, ERROR_GEN_FAILURE));    // Registry
    CHECK(IsImagelessKernelProcess(1572, 4, ERROR_GEN_FAILURE));  // Memory Compression

    // Autre erreur, ou processus qui n'est pas lié à System : l'échec est conservé.
    CHECK(!IsImagelessKernelProcess(4, 0, ERROR_ACCESS_DENIED));
    CHECK(!IsImagelessKernelProcess(316, 4, ERROR_PARTIAL_COPY));       // smss.exe, enfant de System
    CHECK(!IsImagelessKernelProcess(2724, 6604, ERROR_GEN_FAILURE));    // processus ordinaire
    CHECK(!IsImagelessKernelProcess(0, 0, ERROR_GEN_FAILURE));          // PID 0 : traité à part
}

void TestUtf8ToWide()
{
    CHECK_EQ(Utf8ToWide("").value_or(L"<invalide>"), L"");
    CHECK_EQ(Utf8ToWide("Run").value_or(L"<invalide>"), L"Run");
    CHECK_EQ(Utf8ToWide("\xC3\xA9t\xC3\xA9 \xE2\x82\xAC").value_or(L"<invalide>"), L"été €");
    CHECK_EQ(Utf8ToWide("\xF0\x9F\x98\x80").value_or(L"<invalide>"), L"\xD83D\xDE00");  // U+1F600 : paire de substituts

    // Octet de continuation isolé, séquence tronquée ou interrompue, formes trop longues,
    // substitut encodé, valeur au-delà de U+10FFFF, octet de tête sur 5 octets.
    for (const char* invalid : {"\x80", "\xC3", "\xC3\x28", "\xC0\xAF", "\xE0\x80\xAF", "\xED\xA0\x80",
                                "\xF4\x90\x80\x80", "\xF8\x88\x80\x80\x80", "a\xE2\x82"}) {
        CHECK(!Utf8ToWide(invalid));
    }
}

void TestEqualsIgnoreCase()
{
    CHECK(EqualsIgnoreCase(L"OneDrive", L"ONEDRIVE"));
    CHECK(EqualsIgnoreCase(L"Mise à jour Démo ç", L"MISE À JOUR DÉMO Ç"));
    CHECK(EqualsIgnoreCase(L"œuvre ÿ ž ĺ", L"ŒUVRE Ÿ Ž Ĺ"));
    CHECK(EqualsIgnoreCase(L"", L""));
    CHECK(!EqualsIgnoreCase(L"Run", L"RunOnce"));
    CHECK(!EqualsIgnoreCase(L"demo", L"démo"));
    CHECK(!EqualsIgnoreCase(L"a÷", L"a×"));  // U+00F7 et U+00D7 ne forment pas une paire de casse
    CHECK(!EqualsIgnoreCase(L"ı", L"I"));    // i sans point : hors du repli, comparé tel quel
}

void TestEscapeForDisplay()
{
    CHECK_EQ(EscapeForDisplay(L"\"C:\\Program Files\\App\\app.exe\" /x"), L"\"C:\\Program Files\\App\\app.exe\" /x");
    CHECK_EQ(EscapeForDisplay(L"Mise à jour €"), L"Mise à jour €");
    CHECK_EQ(EscapeForDisplay(std::wstring(L"C:\\a.exe\0C:\\b.exe", 17)), L"C:\\a.exe<U+0000>C:\\b.exe");
    CHECK_EQ(EscapeForDisplay(L"a\r\nb\t"), L"a<U+000D><U+000A>b<U+0009>");
    CHECK_EQ(EscapeForDisplay(L"\x1B[2J"), L"<U+001B>[2J");          // séquence d'échappement de terminal
    CHECK_EQ(EscapeForDisplay(L"photo\x202Egpj.exe"), L"photo<U+202E>gpj.exe");  // forçage droite à gauche
    CHECK_EQ(EscapeForDisplay(L"a\x200B" L"b\x2066" L"c\xFEFF" L"d\x85"), L"a<U+200B>b<U+2066>c<U+FEFF>d<U+0085>");
    CHECK_EQ(EscapeForDisplay(L"\xD83D\xDE00"), L"\xD83D\xDE00");      // paire valide conservée
    CHECK_EQ(EscapeForDisplay(L"\xD83D" L"x\xDE00"), L"<U+D83D>x<U+DE00>");  // substituts isolés
}

void TestParseIsoUtc()
{
    CHECK(ParseIsoUtc(L"1601-01-01T00:00:00Z") == 0ULL);
    CHECK(ParseIsoUtc(L"1970-01-01T00:00:00.000Z") == 116444736000000000ULL);
    CHECK(ParseIsoUtc(L"2000-02-29T12:34:56.789Z") == 125963012967890000ULL);
    CHECK(ParseIsoUtc(L"2000-02-29T12:34:56.7899999Z") == 125963012967899999ULL);
    CHECK(ParseIsoUtc(L"2000-02-29T12:34:56.7Z") == 125963012967000000ULL);
    CHECK(ParseIsoUtc(L"2024-02-29T23:59:59Z").has_value());

    // Aller-retour avec FormatFileTimeUtc, qui tronque à la milliseconde, jusqu'au 9999-12-31.
    std::uint64_t state = 0x9E3779B97F4A7C15ULL;
    int mismatches = 0;
    for (int i = 0; i < 20'000; ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const std::uint64_t ticks = state % 2'650'467'744'000'000'000ULL;
        if (ParseIsoUtc(FormatFileTimeUtc(ticks)) != ticks - ticks % 10'000 && ++mismatches <= 3) {
            CHECK_EQ(FormatFileTimeUtc(ParseIsoUtc(FormatFileTimeUtc(ticks)).value_or(0)), FormatFileTimeUtc(ticks));
        }
    }
    CHECK(mismatches == 0);

    for (const wchar_t* invalid :
         {L"", L"2026-11-30T09:00:00", L"2026-11-30 09:00:00Z", L"2026-11-30T09:00:00+01:00", L"2026-13-01T00:00:00Z",
          L"2026-00-10T00:00:00Z", L"2026-04-31T00:00:00Z", L"2025-02-29T00:00:00Z", L"1900-02-29T00:00:00Z",
          L"2026-11-30T24:00:00Z", L"2026-11-30T09:60:00Z", L"2026-11-30T09:00:60Z", L"1600-12-31T23:59:59Z",
          L"2026-11-30T09:00:00.Z", L"2026-11-30T09:00:00.12345678Z", L"2026-11-30T09:00:00,5Z", L"2026-1-30T09:00:00Z",
          L"+026-11-30T09:00:00Z", L"2026-11-30t09:00:00z"}) {
        CHECK(!ParseIsoUtc(invalid));
    }
}

std::vector<std::uint8_t> Utf16Bytes(const std::wstring& text, bool terminator)
{
    std::vector<std::uint8_t> bytes;
    for (const wchar_t c : text) {
        bytes.push_back(static_cast<std::uint8_t>(c & 0xFF));
        bytes.push_back(static_cast<std::uint8_t>(c >> 8));
    }
    if (terminator) {
        bytes.insert(bytes.end(), {0, 0});
    }
    return bytes;
}

std::wstring Decode(std::uint32_t type, const std::vector<std::uint8_t>& bytes)
{
    return DecodeRegistryData(type, bytes.data(), bytes.size());
}

void TestRegistryData()
{
    CHECK_EQ(Decode(REG_SZ, Utf16Bytes(L"\"C:\\Program Files\\a.exe\" /b", true)), L"\"C:\\Program Files\\a.exe\" /b");
    CHECK_EQ(Decode(REG_SZ, Utf16Bytes(L"C:\\a.exe", false)), L"C:\\a.exe");  // sans zéro final
    CHECK_EQ(Decode(REG_EXPAND_SZ, Utf16Bytes(L"%TEMP%\\é.exe", true)), L"%TEMP%\\é.exe");  // non développé
    CHECK_EQ(Decode(REG_SZ, Utf16Bytes(std::wstring(L"a\0b\0\0", 5), false)), std::wstring(L"a\0b", 3));
    CHECK_EQ(Decode(REG_SZ, {0x41, 0x00, 0x42}), L"hex:410042");             // longueur impaire
    CHECK_EQ(Decode(REG_SZ, {}), L"");
    CHECK_EQ(Decode(REG_DWORD, {0x78, 0x56, 0x34, 0x12}), L"78563412");
    CHECK_EQ(Decode(REG_MULTI_SZ, Utf16Bytes(std::wstring(L"a\0", 2), true)), L"610000000000");
    CHECK_EQ(Decode(REG_BINARY, {}), L"");

    CHECK_EQ(RegistryTypeName(REG_SZ), L"REG_SZ");
    CHECK_EQ(RegistryTypeName(REG_EXPAND_SZ), L"REG_EXPAND_SZ");
    CHECK_EQ(RegistryTypeName(42), L"type 42");
    CHECK(ParseRegistryTypeName(L"REG_QWORD") == static_cast<std::uint32_t>(REG_QWORD));
    CHECK(!ParseRegistryTypeName(L"reg_sz"));
    CHECK(!ParseRegistryTypeName(L"type 42"));

    {
        const auto path = ParseKeyPath(L"HKCU\\Software\\WinSentinel.Essai");
        CHECK(path && path->root == RegistryRoot::CurrentUser && path->subKey == L"Software\\WinSentinel.Essai");
        CHECK_EQ(path ? path->displayName : L"<refusé>", L"HKCU\\Software\\WinSentinel.Essai");
    }
    {
        const auto path = ParseKeyPath(L"hkey_local_machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\");
        CHECK(path && path->root == RegistryRoot::LocalMachine);
        CHECK_EQ(path ? path->displayName : L"<refusé>", L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run");
    }
    for (const wchar_t* invalid : {L"", L"HKCU", L"HKCU\\", L"HKCU\\\\Software", L"HKCU\\Software\\\\Essai",
                                   L"HKU\\S-1-5-18\\Software", L"HKCR\\.exe", L"Software\\Essai", L"HKCUSoftware"}) {
        CHECK(!ParseKeyPath(invalid));
    }
}

constexpr const wchar_t* kHkcuRun = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr const wchar_t* kHklmRun = L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";

RegistryValue Value(const wchar_t* name, std::uint32_t type, const wchar_t* data)
{
    return {name, type, data};
}

KeySnapshot Key(const wchar_t* path, KeyStatus status, std::uint64_t observedAt, std::vector<RegistryValue> values = {})
{
    KeySnapshot key;
    key.key = path;
    key.status = status;
    key.observedAt = observedAt;
    key.values = std::move(values);
    return key;
}

KeySnapshot ErrorKey(const wchar_t* path, std::uint64_t observedAt, std::uint32_t code)
{
    KeySnapshot key = Key(path, KeyStatus::Error, observedAt);
    key.errorCode = code;
    key.failedCall = L"RegOpenKeyExW";
    return key;
}

const RegistryValue kOneDrive = Value(L"OneDrive", REG_SZ, L"\"C:\\Users\\user\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background");
const RegistryValue kDemo = Value(L"WinSentinelDemo", REG_SZ, L"\"C:\\Users\\user\\AppData\\Local\\Temp\\WinSentinelDemo\\WinSentinelDemo.exe\"");

void TestDiffKey()
{
    const KeySnapshot reference = Key(kHkcuRun, KeyStatus::Present, 100, {kOneDrive});

    CHECK(DiffKey(reference, Key(kHkcuRun, KeyStatus::Present, 200, {kOneDrive})).empty());

    {
        const auto events = DiffKey(reference, Key(kHkcuRun, KeyStatus::Present, 200, {kOneDrive, kDemo}));
        CHECK(events.size() == 1);
        if (events.size() == 1) {
            const RunKeyEvent& e = events[0];
            CHECK(e.kind == RunKeyEventKind::Added && e.observedAt == 200 && e.referenceAt == 100u);
            CHECK_EQ(e.key, kHkcuRun);
            CHECK_EQ(e.valueName, L"WinSentinelDemo");
            CHECK(!e.before && e.after && e.after->data == kDemo.data && e.after->type == static_cast<std::uint32_t>(REG_SZ));
        }
    }
    {
        const RegistryValue moved = Value(L"OneDrive", REG_SZ, L"\"C:\\Users\\user\\AppData\\Roaming\\OneDrive.exe\" /background");
        const auto events = DiffKey(reference, Key(kHkcuRun, KeyStatus::Present, 200, {moved}));
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::Modified);
        CHECK(events.size() == 1 && events[0].before && events[0].before->data == kOneDrive.data);
        CHECK(events.size() == 1 && events[0].after && events[0].after->data == moved.data);
    }
    {
        // Type seul changé : REG_EXPAND_SZ sera développé par Windows, ce n'est plus la même commande.
        const auto events = DiffKey(reference, Key(kHkcuRun, KeyStatus::Present, 200,
                                                   {Value(L"OneDrive", REG_EXPAND_SZ, kOneDrive.data.c_str())}));
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::Modified);
    }
    {
        const auto events = DiffKey(reference, Key(kHkcuRun, KeyStatus::Present, 200));
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::Removed && events[0].valueName == L"OneDrive");
        CHECK(events.size() == 1 && events[0].before && !events[0].after && events[0].referenceAt == 100u);
    }
    // Noms comparés sans tenir compte de la casse, données à l'identique.
    CHECK(DiffKey(reference, Key(kHkcuRun, KeyStatus::Present, 200,
                                 {Value(L"ONEDRIVE", REG_SZ, kOneDrive.data.c_str())})).empty());
    {
        const auto events = DiffKey(reference, Key(kHkcuRun, KeyStatus::Present, 200,
                                                   {Value(L"OneDrive", REG_SZ, L"\"c:\\users\\user\\appdata\\local\\microsoft\\onedrive\\onedrive.exe\" /background")}));
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::Modified);
    }
    // Clé absente : état valide et vide.
    {
        const auto created = DiffKey(Key(kHkcuRun, KeyStatus::Absent, 100), Key(kHkcuRun, KeyStatus::Present, 200, {kOneDrive, kDemo}));
        CHECK(created.size() == 2 && created[0].kind == RunKeyEventKind::Added && created[1].kind == RunKeyEventKind::Added);
        const auto deleted = DiffKey(Key(kHkcuRun, KeyStatus::Present, 100, {kOneDrive, kDemo}), Key(kHkcuRun, KeyStatus::Absent, 200));
        CHECK(deleted.size() == 2 && deleted[0].kind == RunKeyEventKind::Removed && deleted[1].kind == RunKeyEventKind::Removed);
        CHECK(DiffKey(Key(kHkcuRun, KeyStatus::Absent, 100), Key(kHkcuRun, KeyStatus::Absent, 200)).empty());
    }
    // Plusieurs changements : ajouts et modifications dans l'ordre du nouvel état, puis suppressions.
    {
        const KeySnapshot before = Key(kHkcuRun, KeyStatus::Present, 100, {Value(L"A", REG_SZ, L"1"), Value(L"B", REG_SZ, L"2")});
        const KeySnapshot after = Key(kHkcuRun, KeyStatus::Present, 200, {Value(L"", REG_SZ, L"défaut"), Value(L"B", REG_SZ, L"3")});
        const auto events = DiffKey(before, after);
        CHECK(events.size() == 3);
        if (events.size() == 3) {
            CHECK(events[0].kind == RunKeyEventKind::Added && events[0].valueName.empty());  // valeur par défaut
            CHECK(events[1].kind == RunKeyEventKind::Modified && events[1].valueName == L"B");
            CHECK(events[2].kind == RunKeyEventKind::Removed && events[2].valueName == L"A");
        }
    }
}

struct EventCounts {
    int references = 0;
    int added = 0;
    int modified = 0;
    int removed = 0;
    int errors = 0;
    int restored = 0;
};

EventCounts Count(const std::vector<RunKeyEvent>& events)
{
    EventCounts counts;
    for (const RunKeyEvent& event : events) {
        switch (event.kind) {
        case RunKeyEventKind::Reference: ++counts.references; break;
        case RunKeyEventKind::Added: ++counts.added; break;
        case RunKeyEventKind::Modified: ++counts.modified; break;
        case RunKeyEventKind::Removed: ++counts.removed; break;
        case RunKeyEventKind::ReadError: ++counts.errors; break;
        case RunKeyEventKind::ReadRestored: ++counts.restored; break;
        }
    }
    return counts;
}

void TestRunKeyTracker()
{
    RunKeyTracker tracker;

    // Premier état : une référence par clé, aucun changement.
    {
        const auto events = tracker.Update({Key(kHkcuRun, KeyStatus::Present, 100, {kOneDrive}), Key(kHklmRun, KeyStatus::Absent, 100)});
        CHECK(events.size() == 2 && events[0].kind == RunKeyEventKind::Reference && events[1].kind == RunKeyEventKind::Reference);
        CHECK(events.size() == 2 && events[0].keyStatus == KeyStatus::Present && events[0].values.size() == 1);
        CHECK(events.size() == 2 && events[1].keyStatus == KeyStatus::Absent && events[1].values.empty());
    }
    // Deux états identiques : aucun événement.
    CHECK(tracker.Update({Key(kHkcuRun, KeyStatus::Present, 200, {kOneDrive}), Key(kHklmRun, KeyStatus::Absent, 200)}).empty());

    // Un ajout : un seul événement, puis rien tant que l'état ne change plus (pas de doublon).
    {
        const auto events = tracker.Update({Key(kHkcuRun, KeyStatus::Present, 300, {kOneDrive, kDemo}), Key(kHklmRun, KeyStatus::Absent, 300)});
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::Added && events[0].referenceAt == 200u);
    }
    CHECK(tracker.Update({Key(kHkcuRun, KeyStatus::Present, 400, {kOneDrive, kDemo}), Key(kHklmRun, KeyStatus::Absent, 400)}).empty());

    // Lecture en erreur : signalée une fois, sans conclusion ; la référence (400) est conservée.
    {
        const auto events = tracker.Update({ErrorKey(kHkcuRun, 500, ERROR_ACCESS_DENIED), Key(kHklmRun, KeyStatus::Absent, 500)});
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::ReadError);
        CHECK(events.size() == 1 && events[0].errorCode == ERROR_ACCESS_DENIED && events[0].referenceAt == 400u);
    }
    CHECK(tracker.Update({ErrorKey(kHkcuRun, 600, ERROR_ACCESS_DENIED)}).empty());  // même erreur : pas de répétition
    {
        const auto events = tracker.Update({ErrorKey(kHkcuRun, 650, ERROR_KEY_DELETED)});  // autre code : signalé
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::ReadError && events[0].errorCode == ERROR_KEY_DELETED);
    }
    // Retour à l'état de référence : rétablissement, aucun changement ni suppression inventée.
    {
        const auto events = tracker.Update({Key(kHkcuRun, KeyStatus::Present, 700, {kOneDrive, kDemo})});
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::ReadRestored && events[0].referenceAt == 400u);
    }
    // Changement survenu pendant une erreur : comparé au dernier état valide (700).
    CHECK(tracker.Update({ErrorKey(kHkcuRun, 800, ERROR_ACCESS_DENIED)}).size() == 1);
    {
        const auto events = tracker.Update({Key(kHkcuRun, KeyStatus::Present, 900, {kDemo})});
        const EventCounts counts = Count(events);
        CHECK(events.size() == 2 && counts.restored == 1 && counts.removed == 1);
        CHECK(events.size() == 2 && events[1].valueName == L"OneDrive" && events[1].referenceAt == 700u);
    }
    // Clé non observée dans un état : rien n'est conclu ; comparée ensuite au dernier état valide (500).
    CHECK(tracker.Update({Key(kHkcuRun, KeyStatus::Present, 1000, {kDemo})}).empty());
    {
        const auto events = tracker.Update({Key(L"hklm\\software\\microsoft\\windows\\currentversion\\run", KeyStatus::Present, 1100, {kOneDrive})});
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::Added && events[0].referenceAt == 500u);
    }

    // Clé illisible dès la première lecture : pas de référence ; la première lecture valide en sert.
    RunKeyTracker fresh;
    {
        const auto events = fresh.Update({ErrorKey(kHkcuRun, 100, ERROR_ACCESS_DENIED)});
        CHECK(events.size() == 1 && events[0].kind == RunKeyEventKind::ReadError && !events[0].referenceAt);
    }
    {
        const auto events = fresh.Update({Key(kHkcuRun, KeyStatus::Present, 200, {kOneDrive})});
        CHECK(events.size() == 2 && events[0].kind == RunKeyEventKind::ReadRestored && !events[0].referenceAt);
        CHECK(events.size() == 2 && events[1].kind == RunKeyEventKind::Reference);
    }
}

ReplayParseResult Replay(const std::string& content)
{
    return ParseReplay(content);
}

// Le fichier doit être refusé avec un message commençant par `expected`.
void CheckReplayError(const std::string& content, const std::wstring& expected, const char* file, int line)
{
    const ReplayParseResult result = ParseReplay(content);
    Check(!result.ok && result.states.empty(), "fichier de rejeu refusé", file, line);
    CheckEqual(result.error.substr(0, expected.size()), expected, "début du message d'erreur", file, line);
}
#define CHECK_REPLAY_ERROR(content, expected) CheckReplayError((content), (expected), __FILE__, __LINE__)

void TestReplayParser()
{
    const std::string hkcu = R"("key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")";
    const std::string first = R"({"observed_at":"2026-11-30T09:00:00.000Z","description":"Référence","keys":[{)" + hkcu +
                              R"(,"status":"present","values":[{"name":"OneDrive","type":"REG_SZ","data":"\"C:\\Users\\user\\OneDrive.exe\" /background"}]},)"
                              R"({"key":"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run","status":"absent"}]})";
    const std::string second = R"({"observed_at":"2026-11-30T09:05:00Z","keys":[{)" + hkcu +
                               R"(,"status":"error","error_code":5,"failed_call":"RegOpenKeyExW"}]})";
    const std::string third = R"({"observed_at":"2026-11-30T09:10:00.5Z","keys":[{)" + hkcu +
                              R"(,"status":"present","values":[{"name":"Mise à jour ☃","type":"REG_EXPAND_SZ","data":"%APPDATA%\\é.exe"},)"
                              R"({"name":"","type":"REG_DWORD","data":"0a0B0c0D"}]}]})";

    // BOM UTF-8, fins de ligne CRLF, ligne vide : trois états, numéros de ligne conservés.
    {
        const ReplayParseResult r = Replay("\xEF\xBB\xBF" + first + "\r\n" + second + "\r\n\r\n" + third + "\r\n");
        CHECK(r.ok && r.states.size() == 3);
        if (r.ok && r.states.size() == 3) {
            CHECK(r.states[0].line == 1 && r.states[1].line == 2 && r.states[2].line == 4);
            CHECK(r.states[0].observedAt == ParseIsoUtc(L"2026-11-30T09:00:00Z"));
            CHECK_EQ(r.states[0].description, L"Référence");
            CHECK(r.states[0].keys.size() == 2 && r.states[0].keys[1].status == KeyStatus::Absent);
            CHECK(r.states[0].keys[0].status == KeyStatus::Present && r.states[0].keys[0].values.size() == 1);
            CHECK_EQ(r.states[0].keys[0].values[0].data, L"\"C:\\Users\\user\\OneDrive.exe\" /background");
            CHECK(r.states[0].keys[0].observedAt == r.states[0].observedAt);
            const KeySnapshot& failed = r.states[1].keys[0];
            CHECK(failed.status == KeyStatus::Error && failed.errorCode == 5 && failed.failedCall == L"RegOpenKeyExW");
            const KeySnapshot& unicode = r.states[2].keys[0];
            CHECK(unicode.values.size() == 2 && unicode.values[0].type == static_cast<std::uint32_t>(REG_EXPAND_SZ));
            CHECK_EQ(unicode.values[0].name, L"Mise à jour ☃");
            CHECK_EQ(unicode.values[0].data, L"%APPDATA%\\é.exe");
            CHECK_EQ(unicode.values[1].name, L"");
            CHECK_EQ(unicode.values[1].data, L"0A0B0C0D");  // hexadécimal normalisé en majuscules
        }
    }

    const std::string key = "{" + hkcu + R"(,"status":"present","values":[]})";
    auto stateWith = [](const std::string& keys) {
        return R"({"observed_at":"2026-11-30T09:00:00Z","keys":[)" + keys + "]}";
    };

    CHECK_REPLAY_ERROR(first + "\n{\"observed_at\":\n", L"ligne 2 : JSON invalide à l'octet");
    CHECK_REPLAY_ERROR(first + "\n" + first + " x\n", L"ligne 2 : JSON invalide");  // texte après l'objet
    CHECK_REPLAY_ERROR("[" + first + "]", L"ligne 1 : un état doit être un objet JSON");
    CHECK_REPLAY_ERROR(R"({"observed":"2026-11-30T09:00:00Z","keys":[)" + key + "]}", L"ligne 1 : champ inattendu « observed »");
    CHECK_REPLAY_ERROR(R"({"keys":[)" + key + "]}", L"ligne 1 : champ « observed_at » manquant ou non textuel");
    CHECK_REPLAY_ERROR(R"({"observed_at":"2026-02-30T00:00:00Z","keys":[)" + key + "]}", L"ligne 1 : date invalide");
    CHECK_REPLAY_ERROR(R"({"observed_at":"2026-11-30T09:00:00Z","keys":[]})", L"ligne 1 : « keys » doit être un tableau non vide");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"present","error_code":5})"), L"ligne 1, clé 1 : champ inattendu « error_code »");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"absent","values":[]})"), L"ligne 1, clé 1 : champ inattendu « values »");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"missing"})"), L"ligne 1, clé 1 : statut inconnu « missing »");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"error"})"), L"ligne 1, clé 1 : « error_code » doit être");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"error","error_code":-5})"), L"ligne 1, clé 1 : « error_code » doit être");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"error","error_code":4294967296})"), L"ligne 1, clé 1 : « error_code » doit être");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"error","error_code":"5"})"), L"ligne 1, clé 1 : « error_code » doit être");
    CHECK_REPLAY_ERROR(stateWith(R"({"key":"","status":"absent"})"), L"ligne 1, clé 1 : chemin de clé vide");
    CHECK_REPLAY_ERROR(stateWith(key + "," + key), L"ligne 1, clé 2 : clé en double");
    CHECK_REPLAY_ERROR(stateWith(key + R"(,{"key":"hkcu\\software\\microsoft\\windows\\currentversion\\run","status":"absent"})"),
                       L"ligne 1, clé 2 : clé en double");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"present","values":[{"name":"A","type":"REG_XYZ","data":""}]})"),
                       L"ligne 1, clé 1, valeur 1 : type inconnu « REG_XYZ »");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"present","values":[{"name":"A","type":"REG_DWORD","data":"ABC"}]})"),
                       L"ligne 1, clé 1, valeur 1 : données hexadécimales attendues");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"present","values":[{"name":"A","type":"REG_SZ"}]})"),
                       L"ligne 1, clé 1, valeur 1 : champ « data » manquant");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + R"(,"status":"present","values":[{"name":"A","type":"REG_SZ","data":"1"},{"name":"a","type":"REG_SZ","data":"2"}]})"),
                       L"ligne 1, clé 1, valeur 2 : nom de valeur en double");
    CHECK_REPLAY_ERROR(R"({"observed_at":"2026-11-30T09:00:00Z","observed_at":"2026-11-30T10:00:00Z","keys":[)" + key + "]}",
                       L"ligne 1 : champ JSON répété « observed_at »");
    CHECK_REPLAY_ERROR(first + "\n" + R"({"observed_at":"2026-11-30T08:59:59Z","keys":[)" + key + "]}",
                       L"ligne 2 : date antérieure à celle de l'état précédent (ligne 1)");
    CHECK_REPLAY_ERROR(stateWith("{" + hkcu + ",\"status\":\"present\",\"values\":[{\"name\":\"\xC3\x28\",\"type\":\"REG_SZ\",\"data\":\"\"}]}"),
                       L"ligne 1 : JSON invalide");  // UTF-8 mal formé dans une chaîne
    CHECK_REPLAY_ERROR("", L"aucun état dans le fichier");
    CHECK_REPLAY_ERROR("\r\n  \n\t\n", L"aucun état dans le fichier");
    CHECK_REPLAY_ERROR(std::string("\xFF\xFE{\0", 4), L"fichier en UTF-16");

}

void TestToExtendedLengthPath()
{
    const std::wstring tail(300, L'a');
    CHECK_EQ(ToExtendedLengthPath(L"C:\\Windows\\notepad.exe"), L"C:\\Windows\\notepad.exe");
    CHECK_EQ(ToExtendedLengthPath(L"C:\\" + tail), L"\\\\?\\C:\\" + tail);
    CHECK_EQ(ToExtendedLengthPath(L"\\\\serveur\\partage\\" + tail), L"\\\\?\\UNC\\serveur\\partage\\" + tail);
    CHECK_EQ(ToExtendedLengthPath(L"\\\\?\\C:\\" + tail), L"\\\\?\\C:\\" + tail);
    CHECK_EQ(ToExtendedLengthPath(L"\\\\.\\" + tail), L"\\\\.\\" + tail);
    CHECK_EQ(ToExtendedLengthPath(tail), tail);  // relatif : inchangé

    // 259 caractères tiennent dans MAX_PATH avec le caractère nul ; 260 non.
    const std::wstring at259 = L"C:\\" + std::wstring(256, L'b');
    CHECK_EQ(ToExtendedLengthPath(at259), at259);
    CHECK_EQ(ToExtendedLengthPath(at259 + L"c"), L"\\\\?\\" + at259 + L"c");
}

// Dossier temporaire propre au test, supprimé avec son contenu à la fin.
class TempDirectory {
public:
    TempDirectory()
    {
        wchar_t base[MAX_PATH + 1] = {};
        const DWORD length = GetTempPathW(MAX_PATH + 1, base);
        path_ = std::wstring(base, length) + L"WinSentinel.Tests." + std::to_wstring(GetCurrentProcessId());
        CreateDirectoryW(path_.c_str(), nullptr);
    }
    ~TempDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(L"\\\\?\\" + path_, ignored);
    }
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;

    const std::wstring& path() const { return path_; }

private:
    std::wstring path_;
};

bool WriteFileBytes(const std::wstring& path, const std::string& bytes)
{
    const HANDLE file = CreateFileW(ToExtendedLengthPath(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
    CloseHandle(file);
    return ok && written == bytes.size();
}

bool FlipMiddleByte(const std::wstring& path)
{
    std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
    file.seekg(0, std::ios::end);
    const std::streamoff middle = file.tellg() / 2;
    char byte = 0;
    file.seekg(middle);
    file.get(byte);
    file.seekp(middle);
    file.put(static_cast<char>(byte ^ 0xFF));
    return static_cast<bool>(file);
}

std::wstring SystemDirectory()
{
    wchar_t buffer[MAX_PATH] = {};
    const UINT length = GetSystemDirectoryW(buffer, MAX_PATH);
    return std::wstring(buffer, length);
}

std::wstring OwnExecutablePath()
{
    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
    return path;
}

void TestInspectFileHashes(const TempDirectory& temp)
{
    struct Vector {
        const wchar_t* name;
        std::string content;
        const wchar_t* sha256;
    };
    const Vector vectors[] = {
        {L"vide.bin", "", L"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"},
        {L"abc.txt", "abc", L"BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"},
        // Vecteur NIST « un million de a » : plusieurs blocs de 64 Kio et un bloc final partiel.
        {L"million-a.bin", std::string(1'000'000, 'a'), L"CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0"},
    };
    for (const Vector& vector : vectors) {
        const std::wstring path = temp.path() + L"\\" + vector.name;
        CHECK(WriteFileBytes(path, vector.content));
        const FileIdentity identity = InspectFile(path);
        CHECK(identity.hashRead.status == ReadStatus::Ok);
        CHECK_EQ(identity.sha256.value_or(L"<absent>"), vector.sha256);
        CHECK(DeleteFileW(path.c_str()) != FALSE);  // le handle a bien été fermé
    }

    // Chemin de plus de 260 caractères : l'analyse aboutit grâce au préfixe \\?\.
    std::wstring directory = temp.path();
    bool created = true;
    while (directory.size() < 300) {
        directory += L"\\" + std::wstring(60, L'd');
        created = created && CreateDirectoryW((L"\\\\?\\" + directory).c_str(), nullptr) != FALSE;
    }
    CHECK(created);
    const std::wstring longPath = directory + L"\\abc.txt";
    CHECK(longPath.size() >= 260);
    CHECK(WriteFileBytes(longPath, "abc"));
    CHECK_EQ(InspectFile(longPath).sha256.value_or(L"<absent>"),
             L"BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");

    // Fichier absent : empreinte indisponible et signature indéterminée, avec la cause.
    const FileIdentity missing = InspectFile(temp.path() + L"\\absent.exe");
    CHECK(!missing.sha256);
    CHECK(missing.hashRead.status == ReadStatus::Failed && missing.hashRead.errorCode == ERROR_FILE_NOT_FOUND);
    CHECK_EQ(missing.hashRead.failedCall, L"CreateFileW");
    CHECK(missing.signature.status == SignatureStatus::Undetermined &&
          missing.signature.code == ERROR_FILE_NOT_FOUND);

    // Fichier ouvert en écriture exclusive par un autre handle : refus explicite, pas de résultat partiel.
    const std::wstring lockedPath = temp.path() + L"\\verrouille.bin";
    CHECK(WriteFileBytes(lockedPath, "abc"));
    const HANDLE lock = CreateFileW(lockedPath.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(lock != INVALID_HANDLE_VALUE);
    const FileIdentity locked = InspectFile(lockedPath);
    CloseHandle(lock);
    CHECK(!locked.sha256 && locked.hashRead.errorCode == ERROR_SHARING_VIOLATION);
    CHECK(locked.signature.status == SignatureStatus::Undetermined);
}

void TestInspectFileSignatures(const TempDirectory& temp)
{
    // Exécutable de test compilé localement : ni signature intégrée, ni catalogue.
    const FileIdentity own = InspectFile(OwnExecutablePath());
    CHECK(own.signature.status == SignatureStatus::Unsigned);
    CHECK(own.signature.source == SignatureSource::None);
    CHECK(own.signature.code == static_cast<std::uint32_t>(TRUST_E_NOSIGNATURE));

    // Sur cet hôte, notepad.exe est signé par catalogue et kernel32.dll porte une signature intégrée
    // (vérifié avec dumpbin /headers : répertoire des certificats vide pour notepad.exe).
    const std::wstring system = SystemDirectory();
    const FileIdentity catalogSigned = InspectFile(system + L"\\notepad.exe");
    CHECK(catalogSigned.signature.status == SignatureStatus::Valid);
    CHECK(catalogSigned.signature.source == SignatureSource::Catalog);

    const FileIdentity embeddedSigned = InspectFile(system + L"\\kernel32.dll");
    CHECK(embeddedSigned.signature.status == SignatureStatus::Valid);
    CHECK(embeddedSigned.signature.source == SignatureSource::Embedded);

    // Copie de kernel32.dll modifiée d'un octet : la signature ne correspond plus au contenu.
    const std::wstring copy = temp.path() + L"\\kernel32-modifie.dll";
    CHECK(CopyFileW((system + L"\\kernel32.dll").c_str(), copy.c_str(), FALSE) != FALSE);
    SetFileAttributesW(copy.c_str(), FILE_ATTRIBUTE_NORMAL);
    CHECK(FlipMiddleByte(copy));
    const FileIdentity tampered = InspectFile(copy);
    CHECK(tampered.signature.status == SignatureStatus::Invalid);
    CHECK(tampered.signature.source == SignatureSource::Embedded);
    CHECK(tampered.signature.code == static_cast<std::uint32_t>(TRUST_E_BAD_DIGEST));
    CHECK(tampered.sha256 && embeddedSigned.sha256 && *tampered.sha256 != *embeddedSigned.sha256);
}

// Fichiers synthétiques de TESTS/DATA, rejoués avec le même suivi que la surveillance.
void TestReplayDataFiles()
{
    const std::filesystem::path root = std::filesystem::path(OwnExecutablePath()).parent_path().parent_path().parent_path().parent_path();
    const std::filesystem::path data = root / L"TESTS" / L"DATA";

    struct Expected {
        const wchar_t* file;
        std::size_t states;
        EventCounts counts;
    };
    const Expected expectations[] = {
        {L"run-01-identique.jsonl", 2, {3, 0, 0, 0, 0, 0}},
        {L"run-02-ajout.jsonl", 2, {3, 1, 0, 0, 0, 0}},
        {L"run-03-modification.jsonl", 2, {3, 0, 1, 0, 0, 0}},
        {L"run-04-suppression.jsonl", 2, {3, 0, 0, 1, 0, 0}},
        {L"run-05-erreur.jsonl", 6, {3, 1, 0, 0, 2, 2}},
        {L"run-06-scenario.jsonl", 6, {3, 1, 1, 1, 0, 0}},
    };
    for (const Expected& expected : expectations) {
        const ReplayParseResult parsed = LoadReplayFile((data / expected.file).wstring());
        CHECK_EQ(parsed.ok ? std::wstring(L"valide") : parsed.error, L"valide");
        CHECK(parsed.states.size() == expected.states);
        RunKeyTracker tracker;
        std::vector<RunKeyEvent> events;
        for (const ReplayState& state : parsed.states) {
            const std::vector<RunKeyEvent> stateEvents = tracker.Update(state.keys);
            events.insert(events.end(), stateEvents.begin(), stateEvents.end());
        }
        const EventCounts c = Count(events);
        const EventCounts& e = expected.counts;
        CHECK(c.references == e.references && c.added == e.added && c.modified == e.modified && c.removed == e.removed &&
              c.errors == e.errors && c.restored == e.restored);

        // Données attendues des changements.
        for (const RunKeyEvent& event : events) {
            if (event.kind == RunKeyEventKind::Added) {
                CHECK_EQ(event.valueName, L"WinSentinelDemo");
                CHECK_EQ(event.after ? event.after->data : L"", kDemo.data);
            } else if (event.kind == RunKeyEventKind::Modified && expected.file == std::wstring(L"run-03-modification.jsonl")) {
                CHECK_EQ(event.valueName, L"Mise à jour Contoso");
                CHECK_EQ(event.before ? event.before->data : L"", L"\"C:\\Program Files\\Contoso\\updater.exe\" /silent");
                CHECK_EQ(event.after ? event.after->data : L"", L"\"C:\\Users\\user\\AppData\\Roaming\\Contoso\\updater.exe\" /silent");
            }
        }
    }

    const ReplayParseResult invalid = LoadReplayFile((data / L"run-07-invalide.jsonl").wstring());
    CHECK(!invalid.ok && invalid.states.empty());
    CHECK_EQ(invalid.error, L"ligne 2 : JSON invalide à l'octet 2 de la ligne");  // message cité dans TESTS/DATA/README.md

    const ReplayParseResult missing = LoadReplayFile((data / L"absent.jsonl").wstring());
    CHECK_EQ(missing.error.substr(0, 19), L"impossible d'ouvrir");
}

// Clé de test propre au processus sous HKCU\Software, supprimée avec son contenu à la fin.
class TestRegistryKey {
public:
    TestRegistryKey() : subKey_(L"Software\\WinSentinel.Tests." + std::to_wstring(GetCurrentProcessId())) {}
    ~TestRegistryKey() { RegDeleteTreeW(HKEY_CURRENT_USER, subKey_.c_str()); }
    TestRegistryKey(const TestRegistryKey&) = delete;
    TestRegistryKey& operator=(const TestRegistryKey&) = delete;

    const std::wstring& subKey() const { return subKey_; }

private:
    std::wstring subKey_;
};

bool SetRegistryString(HKEY key, const wchar_t* name, DWORD type, const std::wstring& text, bool terminator = true)
{
    const auto bytes = static_cast<DWORD>((text.size() + (terminator ? 1 : 0)) * sizeof(wchar_t));
    return RegSetValueExW(key, name, 0, type, reinterpret_cast<const BYTE*>(text.c_str()), bytes) == ERROR_SUCCESS;
}

bool SetKeyDacl(HKEY key, const wchar_t* sddl)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr)) {
        return false;
    }
    const LSTATUS status = RegSetKeySecurity(key, DACL_SECURITY_INFORMATION, descriptor);
    LocalFree(descriptor);
    return status == ERROR_SUCCESS;
}

const RegistryValue* FindValue(const KeySnapshot& snapshot, const std::wstring& name)
{
    for (const RegistryValue& value : snapshot.values) {
        if (value.name == name) {
            return &value;
        }
    }
    return nullptr;
}

void CheckValue(const KeySnapshot& snapshot, const std::wstring& name, DWORD type, const std::wstring& data,
                const char* file, int line)
{
    const RegistryValue* value = FindValue(snapshot, name);
    Check(value && value->type == type, "valeur présente avec le type attendu", file, line);
    CheckEqual(value ? value->data : L"<absente>", data, "données de la valeur", file, line);
}
#define CHECK_VALUE(snapshot, name, type, data) CheckValue((snapshot), (name), (type), (data), __FILE__, __LINE__)

// Collecteur de registre exercé sur des valeurs créées par le test : les clés Run de l'hôte ne sont pas lues.
void TestRegistryCollector()
{
    // Les six clés lues dans la VM (Run, puis RunOnce) : chemins et vues, vérifiés sans les lire.
    const std::vector<WatchedKey> defaults = DefaultRunKeys();
    CHECK(defaults.size() == 6);
    if (defaults.size() == 6) {
        CHECK(defaults[3].root == HKEY_CURRENT_USER && defaults[3].view == 0);
        CHECK(defaults[4].root == HKEY_LOCAL_MACHINE && defaults[4].view == KEY_WOW64_64KEY);
        CHECK(defaults[5].root == HKEY_LOCAL_MACHINE && defaults[5].view == KEY_WOW64_32KEY);
        CHECK(defaults[3].subKey == L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" && defaults[5].subKey == defaults[3].subKey);
        CHECK_EQ(defaults[3].displayName, L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce");
        CHECK_EQ(defaults[5].displayName, L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce");
        CHECK(defaults[0].root == HKEY_CURRENT_USER && defaults[0].view == 0);
        CHECK(defaults[1].root == HKEY_LOCAL_MACHINE && defaults[1].view == KEY_WOW64_64KEY);
        CHECK(defaults[2].root == HKEY_LOCAL_MACHINE && defaults[2].view == KEY_WOW64_32KEY);
        CHECK(defaults[0].subKey == L"Software\\Microsoft\\Windows\\CurrentVersion\\Run" && defaults[2].subKey == defaults[0].subKey);
        CHECK_EQ(defaults[2].displayName, L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run");
    }

    std::wstring testSubKey;
    {
        const TestRegistryKey test;
        testSubKey = test.subKey();
        const std::wstring path = test.subKey() + L"\\Valeurs";
        HKEY key = nullptr;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key, nullptr) == ERROR_SUCCESS);
        const std::wstring longData(40'000, L'x');  // plus grand que les tampons usuels
        const DWORD number = 0x12345678;
        CHECK(SetRegistryString(key, L"Essai", REG_SZ, L"\"C:\\Program Files\\Essai\\essai.exe\" /v1"));
        CHECK(SetRegistryString(key, L"Variable", REG_EXPAND_SZ, L"%TEMP%\\essai.exe"));
        CHECK(SetRegistryString(key, L"Sans zéro final", REG_SZ, L"C:\\a.exe", false));
        CHECK(SetRegistryString(key, L"", REG_SZ, L"défaut"));
        CHECK(SetRegistryString(key, L"Mise à jour ☃", REG_SZ, L"C:\\Données\\é.exe"));
        CHECK(SetRegistryString(key, L"Masquée", REG_SZ, std::wstring(L"C:\\a.exe\0C:\\b.exe", 17)));
        CHECK(SetRegistryString(key, L"Long", REG_SZ, longData));
        CHECK(RegSetValueExW(key, L"Nombre", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&number), sizeof number) == ERROR_SUCCESS);
        RegCloseKey(key);

        const KeySnapshot snapshot = ReadRegistryKey({HKEY_CURRENT_USER, path, 0, L"HKCU\\" + path});
        CHECK(snapshot.status == KeyStatus::Present && snapshot.values.size() == 8);
        CHECK(snapshot.errorCode == 0 && snapshot.failedCall.empty() && snapshot.observedAt > 0);
        CHECK_EQ(snapshot.key, L"HKCU\\" + path);
        CHECK_VALUE(snapshot, L"Essai", REG_SZ, L"\"C:\\Program Files\\Essai\\essai.exe\" /v1");
        CHECK_VALUE(snapshot, L"Variable", REG_EXPAND_SZ, L"%TEMP%\\essai.exe");  // variable non développée
        CHECK_VALUE(snapshot, L"Sans zéro final", REG_SZ, L"C:\\a.exe");
        CHECK_VALUE(snapshot, L"", REG_SZ, L"défaut");
        CHECK_VALUE(snapshot, L"Mise à jour ☃", REG_SZ, L"C:\\Données\\é.exe");
        CHECK_VALUE(snapshot, L"Masquée", REG_SZ, std::wstring(L"C:\\a.exe\0C:\\b.exe", 17));
        CHECK_VALUE(snapshot, L"Long", REG_SZ, longData);
        CHECK_VALUE(snapshot, L"Nombre", REG_DWORD, L"78563412");

        // Clé absente : état valide, distinct d'une erreur.
        const KeySnapshot absent = ReadRegistryKey({HKEY_CURRENT_USER, test.subKey() + L"\\Absente", 0, L"absente"});
        CHECK(absent.status == KeyStatus::Absent && absent.values.empty() && absent.errorCode == ERROR_FILE_NOT_FOUND);

        // Clé dont la liste de contrôle d'accès n'accorde que la lecture : si le collecteur demandait
        // un droit d'écriture, l'ouverture échouerait.
        const std::wstring readOnlyPath = test.subKey() + L"\\LectureSeule";
        HKEY readOnly = nullptr;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, readOnlyPath.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &readOnly, nullptr) == ERROR_SUCCESS);
        CHECK(SetRegistryString(readOnly, L"Essai", REG_SZ, L"C:\\essai.exe"));
        CHECK(SetKeyDacl(readOnly, L"D:P(A;;KR;;;WD)"));  // tout le monde : lecture seule, sans héritage
        RegCloseKey(readOnly);

        HKEY probe = nullptr;
        const LSTATUS writeAttempt = RegOpenKeyExW(HKEY_CURRENT_USER, readOnlyPath.c_str(), 0, KEY_SET_VALUE, &probe);
        CHECK(writeAttempt == ERROR_ACCESS_DENIED);  // la restriction est bien effective
        if (writeAttempt == ERROR_SUCCESS) {
            RegCloseKey(probe);
        }
        const KeySnapshot readOnlySnapshot = ReadRegistryKey({HKEY_CURRENT_USER, readOnlyPath, 0, L"lecture seule"});
        CHECK(readOnlySnapshot.status == KeyStatus::Present && readOnlySnapshot.values.size() == 1);
        CHECK_VALUE(readOnlySnapshot, L"Essai", REG_SZ, L"C:\\essai.exe");

        // Le propriétaire garde le droit de modifier la liste d'accès : accès complet rétabli pour la suppression.
        HKEY restore = nullptr;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, readOnlyPath.c_str(), 0, WRITE_DAC, &restore) == ERROR_SUCCESS);
        CHECK(restore && SetKeyDacl(restore, L"D:P(A;;KA;;;WD)"));
        if (restore) {
            RegCloseKey(restore);
        }

        const std::vector<KeySnapshot> both = ReadRegistryKeys({{HKEY_CURRENT_USER, path, 0, L"a"}, {HKEY_CURRENT_USER, readOnlyPath, 0, L"b"}});
        CHECK(both.size() == 2 && both[0].key == L"a" && both[1].key == L"b");
    }

    // La clé de test a bien été supprimée.
    HKEY leftover = nullptr;
    const LSTATUS reopened = RegOpenKeyExW(HKEY_CURRENT_USER, testSubKey.c_str(), 0, KEY_QUERY_VALUE, &leftover);
    CHECK(reopened == ERROR_FILE_NOT_FOUND);
    if (reopened == ERROR_SUCCESS) {
        RegCloseKey(leftover);
    }
}

void TestFileNameFromPath()
{
    CHECK_EQ(FileNameFromPath(L"C:\\Windows\\System32\\notepad.exe"), L"notepad.exe");
    CHECK_EQ(FileNameFromPath(L"C:/Program Files/App/app.exe"), L"app.exe");
    CHECK_EQ(FileNameFromPath(L"C:\\Users\\Hélène\\AppData\\Local\\Temp\\démo.exe"), L"démo.exe");
    CHECK_EQ(FileNameFromPath(L"notepad.exe"), L"notepad.exe");
    CHECK_EQ(FileNameFromPath(L"C:\\Temp\\"), L"");
    CHECK_EQ(FileNameFromPath(L""), L"");
}

// Même format que FormatFileTimeUtc, calculé par Windows.
std::wstring FormatWithWindows(std::uint64_t ticks)
{
    FILETIME fileTime{};
    fileTime.dwLowDateTime = static_cast<DWORD>(ticks);
    fileTime.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&fileTime, &st)) {
        return L"<FileTimeToSystemTime en échec>";
    }
    wchar_t buffer[40];
    std::swprintf(buffer, std::size(buffer), L"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  unsigned{st.wYear}, unsigned{st.wMonth}, unsigned{st.wDay}, unsigned{st.wHour},
                  unsigned{st.wMinute}, unsigned{st.wSecond}, unsigned{st.wMilliseconds});
    return buffer;
}

void CompareWithWindows(std::uint64_t ticks, int& mismatches)
{
    const std::wstring actual = FormatFileTimeUtc(ticks);
    const std::wstring expected = FormatWithWindows(ticks);
    if (actual != expected && ++mismatches <= 5) {
        CHECK_EQ(actual, expected);
    }
}

void TestFormatFileTimeUtc()
{
    CHECK_EQ(FormatFileTimeUtc(0), L"1601-01-01T00:00:00.000Z");
    CHECK_EQ(FormatFileTimeUtc(116444736000000000ULL), L"1970-01-01T00:00:00.000Z");
    CHECK_EQ(FormatFileTimeUtc(125963012967890000ULL), L"2000-02-29T12:34:56.789Z");
    CHECK_EQ(FormatFileTimeUtc(125963012967899999ULL), L"2000-02-29T12:34:56.789Z");  // troncature

    int mismatches = 0;

    // Chaque changement de jour de 1601 à 2400, à la milliseconde près : couvre toutes les années bissextiles.
    constexpr std::uint64_t kTicksPerDay = 864'000'000'000ULL;
    for (std::uint64_t day = 1; day < 292'000; ++day) {
        CompareWithWindows(day * kTicksPerDay - 10'000, mismatches);
        CompareWithWindows(day * kTicksPerDay, mismatches);
    }

    // Valeurs pseudo-aléatoires jusqu'à la limite de FileTimeToSystemTime (bit de poids fort à 0).
    std::uint64_t state = 0x2545F4914F6CDD1DULL;
    for (int i = 0; i < 200'000; ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        CompareWithWindows(state & 0x7FFF'FFFF'FFFF'FFFFULL, mismatches);
    }
    CHECK(mismatches == 0);
}

// ---------------------------------------------------------------------------------------------------------
// Étape 4 : moteur de détection.

constexpr const wchar_t* kTemp = L"C:\\Users\\user\\AppData\\Local\\Temp";
constexpr const wchar_t* kAppData = L"C:\\Users\\user\\AppData\\Roaming";
const std::wstring kDemoPath = std::wstring(kTemp) + L"\\WinSentinelDemo\\WinSentinelDemo.exe";

void TestWindowsPath()
{
    struct Case {
        const wchar_t* input;
        const wchar_t* expected;
    };
    const Case cases[] = {
        {L"C:\\Users\\user\\AppData\\Local\\Temp\\x.exe", L"C:\\Users\\user\\AppData\\Local\\Temp\\x.exe"},
        {L"c:/users/user//appdata\\local\\temp\\x.exe", L"C:\\users\\user\\appdata\\local\\temp\\x.exe"},
        {L"C:\\Temp\\.\\a\\..\\b\\x.exe", L"C:\\Temp\\b\\x.exe"},
        {L"C:\\..\\..\\Temp\\x.exe", L"C:\\Temp\\x.exe"},  // jamais au-delà de la racine
        {L"C:\\Temp\\x.exe.", L"C:\\Temp\\x.exe"},          // point final retiré, comme par Win32
        {L"C:\\Temp\\x.exe . .", L"C:\\Temp\\x.exe"},
        {L"C:\\Temp \\x.exe", L"C:\\Temp\\x.exe"},          // espace final d'un dossier
        {L"C:\\Temp\\", L"C:\\Temp"},
        {L"C:\\", L"C:\\"},
        {L"\\\\?\\C:\\Temp\\x.exe.", L"C:\\Temp\\x.exe."},  // \\?\ : Windows ne normalise pas
        {L"\\??\\C:\\Temp\\x.exe", L"C:\\Temp\\x.exe"},
        {L"\\\\?\\UNC\\srv\\part\\x.exe", L"\\\\srv\\part\\x.exe"},
        {L"\\\\srv\\part\\a\\..\\..\\x.exe", L"\\\\srv\\part\\x.exe"},  // le partage est la racine
        {L"//srv/part/x.exe", L"\\\\srv\\part\\x.exe"},
        {L"C:\\Users\\Hélène\\démo.exe", L"C:\\Users\\Hélène\\démo.exe"},
        {L"demo.exe", L"demo.exe"},
        {L"..\\demo.exe", L"..\\demo.exe"},
        {L"C:demo.exe", L"C:demo.exe"},
        {L"\\Temp\\..\\x.exe", L"\\x.exe"},
        {L"", L""},
    };
    for (const Case& c : cases) {
        CHECK_EQ(NormalizeWindowsPath(c.input), c.expected);
    }

    CHECK_EQ(PathKey(L"C:\\USERS\\Hélène\\X.EXE"), PathKey(L"c:\\users\\HÉLÈNE\\x.exe."));
    CHECK(PathKey(L"C:\\a\\b.exe") != PathKey(L"C:\\a\\c.exe"));

    for (const wchar_t* absolute : {L"C:\\x.exe", L"c:/x.exe", L"\\\\srv\\part\\x.exe", L"//srv/part/x.exe",
                                    L"\\\\?\\C:\\x.exe", L"\\??\\C:\\x.exe"}) {
        CHECK(IsAbsoluteWindowsPath(absolute));
    }
    for (const wchar_t* relative : {L"C:x.exe", L"\\x.exe", L"x.exe", L"..\\x.exe", L"", L"\\\\", L"\\\\\\x"}) {
        CHECK(!IsAbsoluteWindowsPath(relative));
    }

    // Appartenance à un dossier, sur une limite de répertoire.
    const std::wstring temp = kTemp;
    CHECK(IsUnderFolder(temp + L"\\x.exe", temp));
    CHECK(IsUnderFolder(kDemoPath, temp));  // à n'importe quelle profondeur
    CHECK(IsUnderFolder(L"c:\\users\\USER\\appdata\\local\\temp\\X.EXE", temp));
    CHECK(IsUnderFolder(temp + L"\\Mon dossier\\démo.exe", temp));
    CHECK(IsUnderFolder(temp + L"\\a\\..\\x.exe", temp));
    CHECK(IsUnderFolder(temp + L"\\x.exe", temp + L"\\"));
    CHECK(!IsUnderFolder(L"C:\\Users\\user\\AppData\\Local\\Temp2\\x.exe", temp));      // préfixe trompeur
    CHECK(!IsUnderFolder(L"C:\\Users\\user\\AppData\\Local\\TempFiles\\x.exe", temp));
    CHECK(!IsUnderFolder(temp, temp));                                                 // le dossier lui-même
    CHECK(!IsUnderFolder(temp + L"\\", temp));
    CHECK(!IsUnderFolder(temp + L"\\..\\x.exe", temp));                                // remonte hors du dossier
    CHECK(!IsUnderFolder(L"C:\\Users\\user\\AppData\\Local\\x.exe", temp));
    CHECK(IsUnderFolder(L"C:\\x.exe", L"C:\\"));
    CHECK(!IsUnderFolder(L"D:\\x.exe", L"C:\\"));
    CHECK(!IsUnderFolder(L"C:\\x.exe", L""));

    CHECK(HasFileExtension(L"C:\\a\\b.exe"));
    CHECK(HasFileExtension(L"C:\\a\\.exe"));
    CHECK(!HasFileExtension(L"C:\\a\\b"));
    CHECK(!HasFileExtension(L"C:\\a.b\\c"));
    CHECK(!HasFileExtension(L"C:\\a\\b."));
}

Environment TestEnvironment()
{
    Environment environment;
    environment.Set(L"TEMP", kTemp);
    environment.Set(L"TMP", kTemp);
    environment.Set(L"APPDATA", kAppData);
    environment.Set(L"LOCALAPPDATA", L"C:\\Users\\user\\AppData\\Local");
    environment.Set(L"windir", L"C:\\Windows");
    return environment;
}

void TestEnvironmentExpansion()
{
    Environment environment = TestEnvironment();
    CHECK(environment.Find(L"temp") && *environment.Find(L"temp") == kTemp);  // nom sans casse
    environment.Set(L"Temp", L"C:\\T");                                       // remplace TEMP
    CHECK(environment.Find(L"TEMP") && *environment.Find(L"TEMP") == L"C:\\T");
    environment.Set(L"TEMP", kTemp);

    std::wstring unknown;
    CHECK_EQ(ExpandVariables(L"%TEMP%\\x.exe", environment, unknown).value_or(L"?"), std::wstring(kTemp) + L"\\x.exe");
    CHECK_EQ(ExpandVariables(L"%temp%;%APPDATA%", environment, unknown).value_or(L"?"), std::wstring(kTemp) + L";" + kAppData);
    CHECK_EQ(ExpandVariables(L"100%", environment, unknown).value_or(L"?"), L"100%");  // « % » isolé conservé
    CHECK_EQ(ExpandVariables(L"a%%b", environment, unknown).value_or(L"?"), L"a%%b");
    CHECK_EQ(ExpandVariables(L"%%TEMP%", environment, unknown).value_or(L"?"), L"%" + std::wstring(kTemp));
    CHECK(!ExpandVariables(L"%INCONNUE%\\x.exe", environment, unknown) && unknown == L"INCONNUE");

    CHECK(!FindVariableReference(L"C:\\x.exe"));
    CHECK(!FindVariableReference(L"50%"));
    CHECK(!FindVariableReference(L"%%"));
    CHECK_EQ(FindVariableReference(L"%TEMP%\\x.exe").value_or(L"?"), L"TEMP");
    CHECK_EQ(FindVariableReference(L"%%A%").value_or(L"?"), L"A");
}

void CheckTarget(std::uint32_t type, const std::wstring& data, TargetStatus status, const std::wstring& expected,
                 const char* file, int line)
{
    const RunTarget target = AnalyzeRunTarget(type, data, TestEnvironment());
    Check(target.status == status, "statut de la cible", file, line);
    const std::wstring actual = status == TargetStatus::Determined ? target.path : target.reason.substr(0, expected.size());
    CheckEqual(actual, expected, status == TargetStatus::Determined ? "chemin de la cible" : "début de la raison", file, line);
}
#define CHECK_TARGET(type, data, status, expected) CheckTarget((type), (data), (status), (expected), __FILE__, __LINE__)

void TestRunTarget()
{
    constexpr auto kDetermined = TargetStatus::Determined;
    constexpr auto kAmbiguous = TargetStatus::Ambiguous;
    const std::wstring quotedDemo = L"\"" + kDemoPath + L"\"";

    CHECK_TARGET(REG_SZ, quotedDemo + L" --silencieux", kDetermined, kDemoPath);
    CHECK_TARGET(REG_SZ, L"  \"C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe\" -n vmusr", kDetermined,
                 L"C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe");
    CHECK_TARGET(REG_SZ, L"C:\\Users\\user\\AppData\\Roaming\\x.exe -autorun", kDetermined, L"C:\\Users\\user\\AppData\\Roaming\\x.exe");
    CHECK_TARGET(REG_SZ, L"C:\\Users\\user\\AppData\\Roaming\\x.exe\t-autorun", kDetermined, L"C:\\Users\\user\\AppData\\Roaming\\x.exe");
    CHECK_TARGET(REG_EXPAND_SZ, L"%TEMP%\\WinSentinelDemo\\WinSentinelDemo.exe", kDetermined, kDemoPath);
    CHECK_TARGET(REG_EXPAND_SZ, L"%windir%\\system32\\SecurityHealthSystray.exe", kDetermined, L"C:\\Windows\\system32\\SecurityHealthSystray.exe");
    CHECK_TARGET(REG_SZ, L"\"C:\\Temp\\x.exe.\"", kDetermined, L"C:\\Temp\\x.exe");
    CHECK_TARGET(REG_SZ, L"C:\\Temp\\a\\..\\x.exe", kDetermined, L"C:\\Temp\\x.exe");
    CHECK_TARGET(REG_SZ, L"\\\\srv\\part\\x.exe /a", kDetermined, L"\\\\srv\\part\\x.exe");
    CHECK_TARGET(REG_SZ, L"C:\\Windows\\System32\\cmd.exe /c \"C:\\Temp\\x.exe\"", kDetermined, L"C:\\Windows\\System32\\cmd.exe");

    CHECK_TARGET(REG_SZ, L"%TEMP%\\x.exe", kAmbiguous, L"variable « %TEMP% » dans un REG_SZ");
    CHECK_TARGET(REG_EXPAND_SZ, L"%INCONNUE%\\x.exe", kAmbiguous, L"variable inconnue « %INCONNUE% »");
    CHECK_TARGET(REG_SZ, std::wstring(kTemp) + L"\\Mon dossier\\x.exe", kAmbiguous,
                 L"sans guillemets, le premier élément « C:\\Users\\user\\AppData\\Local\\Temp\\Mon »");
    CHECK_TARGET(REG_SZ, L"\"C:\\Temp\\x.exe", kAmbiguous, L"guillemet non fermé");
    CHECK_TARGET(REG_SZ, L"\"\" x", kAmbiguous, L"chemin vide entre guillemets");
    CHECK_TARGET(REG_SZ, L"demo.exe /run", kAmbiguous, L"chemin relatif « demo.exe »");
    CHECK_TARGET(REG_SZ, L"cmd.exe /c x.exe", kAmbiguous, L"chemin relatif « cmd.exe »");
    CHECK_TARGET(REG_SZ, L"C:demo.exe", kAmbiguous, L"chemin relatif");
    CHECK_TARGET(REG_SZ, L"\"C:\\Temp\\x\"", kAmbiguous, L"chemin sans extension");
    CHECK_TARGET(REG_SZ, L"C:\\Temp\\x", kAmbiguous, L"chemin sans extension");
    CHECK_TARGET(REG_SZ, L"   ", kAmbiguous, L"donnée vide");
    CHECK_TARGET(REG_SZ, L"", kAmbiguous, L"donnée vide");
    CHECK_TARGET(REG_SZ, std::wstring(L"C:\\a.exe\0C:\\b.exe", 17), kAmbiguous, L"caractère nul");

    for (const DWORD type : {DWORD{REG_DWORD}, DWORD{REG_BINARY}, DWORD{REG_MULTI_SZ}, DWORD{REG_QWORD}}) {
        CHECK(AnalyzeRunTarget(type, L"0100", TestEnvironment()).status == TargetStatus::None);
    }
}

void TestWatchedFolders()
{
    {
        const std::vector<WatchedFolder> folders = WatchedFoldersFrom(TestEnvironment(), {});
        CHECK(folders.size() == 2);  // TMP identique à TEMP : non répété ; LOCALAPPDATA non surveillé
        if (folders.size() == 2) {
            CHECK_EQ(folders[0].label, L"%TEMP%");
            CHECK_EQ(folders[0].path, kTemp);
            CHECK_EQ(folders[1].label, L"%APPDATA%");
            CHECK_EQ(folders[1].path, kAppData);
        }
    }
    {
        Environment environment;
        environment.Set(L"TEMP", std::wstring(kTemp) + L"\\");  // séparateur final retiré
        environment.Set(L"TMP", L"c:\\users\\USER\\appdata\\local\\temp");  // même dossier, autre casse
        environment.Set(L"APPDATA", L"Roaming");                           // relatif : ignoré
        const std::vector<WatchedFolder> folders = WatchedFoldersFrom(environment, {});
        CHECK(folders.size() == 1 && folders[0].path == kTemp);
    }
    {
        Environment environment;
        environment.Set(L"TMP", L"C:\\Temp");
        CHECK(WatchedFoldersFrom(environment, {}).size() == 1 && WatchedFoldersFrom(environment, {})[0].label == L"%TMP%");
        CHECK(WatchedFoldersFrom(Environment{}, {}).empty());
    }
    {
        // %TEMP% en notation 8.3 : converti en nom long par le résolveur.
        Environment environment;
        environment.Set(L"TEMP", L"C:\\Users\\ADMINI~1\\AppData\\Local\\Temp");
        const LongPathResolver resolver = [](const std::wstring& path) {
            return path == L"C:\\Users\\ADMINI~1\\AppData\\Local\\Temp" ? std::wstring(L"C:\\Users\\Administrator\\AppData\\Local\\Temp") : path;
        };
        const std::vector<WatchedFolder> folders = WatchedFoldersFrom(environment, resolver);
        CHECK(folders.size() == 1 && folders[0].path == L"C:\\Users\\Administrator\\AppData\\Local\\Temp");
    }

    CHECK_EQ(AlertIdPrefix(ParseIsoUtc(L"2026-11-30T09:00:00.123Z").value_or(0), 0x7C1E), L"WS-20261130T090000Z-7C1E");
    CHECK_EQ(AlertIdPrefix(ParseIsoUtc(L"2027-01-02T03:04:05Z").value_or(0), 0x000A), L"WS-20270102T030405Z-000A");
}

std::uint64_t At(int seconds)
{
    return ParseIsoUtc(L"2026-11-30T09:00:00Z").value_or(0) + static_cast<std::uint64_t>(seconds) * kTicksPerSecond;
}

DetectionContext TestContext()
{
    DetectionContext context;
    context.environment = TestEnvironment();
    context.folders = WatchedFoldersFrom(context.environment, {});
    context.window = 120 * kTicksPerSecond;
    context.idPrefix = L"WS-TEST";
    return context;
}

ProcessObservation Proc(std::uint32_t pid, int createdAt, const std::wstring& path, SignatureStatus status)
{
    ProcessObservation process;
    process.pid = pid;
    process.parentPid = 2404;
    process.name = FileNameFromPath(path);
    process.creationTime = At(createdAt);
    process.imagePath = path;
    process.processRead.status = ReadStatus::Ok;
    process.image.signature.status = status;
    if (status == SignatureStatus::Unsigned) {
        process.image.signature.code = static_cast<std::uint32_t>(TRUST_E_NOSIGNATURE);
        process.image.signature.call = L"WinVerifyTrust";
    }
    return process;
}

ProcessObservation Denied(std::uint32_t pid)
{
    ProcessObservation process;
    process.pid = pid;
    process.name = L"svchost.exe";
    process.processRead.status = ReadStatus::AccessDenied;
    return process;
}

RunKeyEvent ValueEvent(RunKeyEventKind kind, int observedAt, const std::wstring& name, std::uint32_t type,
                       const std::wstring& data, int previousValidAt = 0)
{
    RunKeyEvent event;
    event.kind = kind;
    event.key = kHkcuRun;
    event.observedAt = At(observedAt);
    event.referenceAt = At(previousValidAt);
    event.valueName = name;
    if (kind != RunKeyEventKind::Removed) {
        event.after = RegistryValue{name, type, data};
    }
    if (kind != RunKeyEventKind::Added) {
        event.before = RegistryValue{name, REG_SZ, L"\"C:\\Program Files\\Ancien\\ancien.exe\""};
    }
    return event;
}

RunKeyEvent AddDemo(int observedAt, const std::wstring& path = kDemoPath)
{
    return ValueEvent(RunKeyEventKind::Added, observedAt, L"WinSentinelDemo", REG_SZ, L"\"" + path + L"\"");
}

// Suite des règles déclenchées, par exemple « R1 R2 R3 » ; « note » pour une note.
std::wstring Rules(const std::vector<Finding>& findings)
{
    std::wstring text;
    for (const Finding& finding : findings) {
        text += text.empty() ? L"" : L" ";
        const Alert* alert = std::get_if<Alert>(&finding);
        text += alert ? RuleName(alert->rule) : L"note";
    }
    return text;
}

const Alert* AlertAt(const std::vector<Finding>& findings, std::size_t index)
{
    return index < findings.size() ? std::get_if<Alert>(&findings[index]) : nullptr;
}

void Append(std::vector<Finding>& all, const std::vector<Finding>& more)
{
    all.insert(all.end(), more.begin(), more.end());
}

void TestRuleR1()
{
    DetectionEngine engine(TestContext(), Origin::Replay);
    const std::vector<ProcessObservation> snapshot = {
        Proc(100, 5, kDemoPath, SignatureStatus::Unsigned),
        Proc(101, 5, std::wstring(kTemp) + L"\\signe.exe", SignatureStatus::Valid),
        Proc(102, 5, std::wstring(kTemp) + L"\\verrou.exe", SignatureStatus::Undetermined),
        Proc(103, 5, std::wstring(kTemp) + L"\\modifie.exe", SignatureStatus::Invalid),
        Denied(104),
        Proc(105, 5, L"C:\\Tools\\x.exe", SignatureStatus::Unsigned),
        Proc(106, 5, std::wstring(kAppData) + L"\\x.exe", SignatureStatus::Unsigned),
        Proc(107, 5, L"C:\\Users\\user\\AppData\\Local\\Programs\\x.exe", SignatureStatus::Unsigned),  // %LOCALAPPDATA%
        Proc(108, 5, L"C:\\Users\\user\\AppData\\Local\\Temp2\\x.exe", SignatureStatus::Unsigned),
    };
    const std::vector<Finding> first = engine.OnProcesses(At(10), snapshot);
    CHECK_EQ(Rules(first), L"R1 note note R1");
    if (const Alert* r1 = AlertAt(first, 0)) {
        CHECK_EQ(r1->id, L"WS-TEST-0001");
        CHECK(r1->timestamp == At(10) && r1->severity == Severity::Medium && r1->source == Origin::Replay);
        CHECK_EQ(r1->message, L"Exécutable non signé sous %TEMP%");
        CHECK(r1->process && r1->process->pid == 100 && r1->process->parentPid == 2404 && r1->process->creationTime == At(5));
        CHECK(r1->process && r1->process->normalizedPath == kDemoPath && r1->process->folderLabel == L"%TEMP%");
        CHECK(r1->process && r1->process->image.signature.code == static_cast<std::uint32_t>(TRUST_E_NOSIGNATURE));
        CHECK(!r1->runValue && !r1->correlation && r1->relatedAlerts.empty());
    }
    if (first.size() == 4) {
        const Note* undetermined = std::get_if<Note>(&first[1]);
        const Note* invalid = std::get_if<Note>(&first[2]);
        CHECK(undetermined && undetermined->kind == NoteKind::SignatureUndetermined && undetermined->process.pid == 102);
        CHECK(invalid && invalid->kind == NoteKind::SignatureInvalid && invalid->process.pid == 103);
        // Choix C3 : les notes ont leur propre numérotation, sans décaler celle des alertes.
        CHECK(undetermined && undetermined->id == L"WS-TEST-N0001");
        CHECK(invalid && invalid->id == L"WS-TEST-N0002");
        const Alert* appData = AlertAt(first, 3);
        CHECK(appData && appData->id == L"WS-TEST-0002" && appData->process && appData->process->folderLabel == L"%APPDATA%");
    }

    // Même cliché au cycle suivant : ni alerte ni note en double.
    CHECK(engine.OnProcesses(At(15), snapshot).empty());
    CHECK(engine.instancesExamined() == snapshot.size());

    // PID 100 réutilisé par une nouvelle instance (autre heure de création) : nouvelle R1.
    {
        const std::vector<Finding> reused = engine.OnProcesses(At(20), {Proc(100, 18, kDemoPath, SignatureStatus::Unsigned)});
        CHECK_EQ(Rules(reused), L"R1");
        CHECK(AlertAt(reused, 0) && AlertAt(reused, 0)->process->creationTime == At(18));
    }
    // Processus disparu dont le chemin et la signature ont été lus : il a bien été observé.
    {
        ProcessObservation exited = Proc(200, 19, kDemoPath, SignatureStatus::Unsigned);
        exited.processRead.status = ReadStatus::Exited;
        CHECK_EQ(Rules(engine.OnProcesses(At(25), {exited})), L"R1");
    }
    // PID réutilisé pendant la lecture : aucune donnée, donc rien.
    {
        ProcessObservation reused;
        reused.pid = 201;
        reused.name = L"WinSentinelDemo.exe";
        reused.processRead.status = ReadStatus::PidReused;
        CHECK(engine.OnProcesses(At(30), {reused}).empty());
    }
    // Deux exécutables de même nom à deux chemins : deux R1.
    CHECK_EQ(Rules(engine.OnProcesses(At(35), {Proc(300, 34, std::wstring(kTemp) + L"\\A\\WinSentinelDemo.exe", SignatureStatus::Unsigned),
                                              Proc(301, 34, std::wstring(kAppData) + L"\\B\\WinSentinelDemo.exe", SignatureStatus::Unsigned)})),
             L"R1 R1");
    // Horloge qui recule : l'alerte garde le temps du moteur.
    {
        const std::vector<Finding> late = engine.OnProcesses(At(5), {Proc(400, 4, kDemoPath, SignatureStatus::Unsigned)});
        CHECK(AlertAt(late, 0) && AlertAt(late, 0)->timestamp == At(35));
    }

    // Sans dossier surveillé, R1 est inactive.
    {
        DetectionContext context = TestContext();
        context.folders.clear();
        DetectionEngine inactive(context, Origin::Live);
        CHECK(inactive.OnProcesses(At(10), {Proc(100, 5, kDemoPath, SignatureStatus::Unsigned)}).empty());
    }
    // Chemin en notation 8.3 : rapproché grâce au résolveur de noms longs, et seulement avec lui.
    {
        const std::wstring shortPath = L"C:\\Users\\USER~1\\AppData\\Local\\Temp\\demo.exe";
        DetectionContext context = TestContext();
        context.longPath = [shortPath](const std::wstring& path) {
            return path == shortPath ? std::wstring(kTemp) + L"\\demo.exe" : path;
        };
        DetectionEngine resolved(context, Origin::Live);
        const std::vector<Finding> found = resolved.OnProcesses(At(10), {Proc(100, 5, shortPath, SignatureStatus::Unsigned)});
        CHECK_EQ(Rules(found), L"R1");
        if (const Alert* r1 = AlertAt(found, 0)) {
            CHECK(r1->source == Origin::Live && r1->process->imagePath == shortPath);
            CHECK_EQ(r1->process->normalizedPath, std::wstring(kTemp) + L"\\demo.exe");
        }
        DetectionEngine unresolved(TestContext(), Origin::Live);
        CHECK(unresolved.OnProcesses(At(10), {Proc(100, 5, shortPath, SignatureStatus::Unsigned)}).empty());
    }
}

void TestRuleR2()
{
    DetectionEngine engine(TestContext(), Origin::Replay);

    // Ni la référence, ni une suppression, ni une erreur, ni un rétablissement ne produisent R2.
    RunKeyEvent reference;
    reference.kind = RunKeyEventKind::Reference;
    reference.key = kHkcuRun;
    reference.observedAt = At(0);
    CHECK(engine.OnRunKeyEvent(reference).empty());
    CHECK(engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Removed, 5, L"Ancien", REG_SZ, L"")).empty());
    RunKeyEvent error = reference;
    error.kind = RunKeyEventKind::ReadError;
    error.errorCode = ERROR_ACCESS_DENIED;
    CHECK(engine.OnRunKeyEvent(error).empty());
    RunKeyEvent restored = reference;
    restored.kind = RunKeyEventKind::ReadRestored;
    CHECK(engine.OnRunKeyEvent(restored).empty());

    {
        const std::vector<Finding> added = engine.OnRunKeyEvent(AddDemo(10));
        CHECK_EQ(Rules(added), L"R2");
        if (const Alert* r2 = AlertAt(added, 0)) {
            CHECK_EQ(r2->id, L"WS-TEST-0001");
            CHECK_EQ(r2->message, L"Valeur Run ajoutée");
            CHECK(r2->timestamp == At(10) && r2->severity == Severity::Medium && r2->runValue);
            CHECK(r2->runValue && r2->runValue->change == RunKeyEventKind::Added && r2->runValue->key == kHkcuRun);
            CHECK(r2->runValue && r2->runValue->valueName == L"WinSentinelDemo" && !r2->runValue->before);
            CHECK(r2->runValue && r2->runValue->previousValidAt == At(0));
            CHECK(r2->runValue && r2->runValue->target.status == TargetStatus::Determined && r2->runValue->target.path == kDemoPath);
        }
    }
    {
        const std::vector<Finding> modified =
            engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Modified, 20, L"Mise à jour", REG_SZ, L"\"C:\\Users\\user\\AppData\\Roaming\\u.exe\"", 10));
        CHECK_EQ(Rules(modified), L"R2");
        const Alert* r2 = AlertAt(modified, 0);
        CHECK(r2 && r2->message == L"Valeur Run modifiée" && r2->runValue && r2->runValue->before);
        CHECK(r2 && r2->runValue && r2->runValue->previousValidAt == At(10));
    }
    {
        const std::vector<Finding> ambiguous = engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Added, 30, L"Relatif", REG_SZ, L"demo.exe"));
        CHECK(AlertAt(ambiguous, 0) && AlertAt(ambiguous, 0)->runValue->target.status == TargetStatus::Ambiguous);
        const std::vector<Finding> binary = engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Added, 31, L"Nombre", REG_DWORD, L"01000000"));
        CHECK(AlertAt(binary, 0) && AlertAt(binary, 0)->runValue->target.status == TargetStatus::None);
    }
    {
        DetectionContext context = TestContext();
        context.testKey = true;
        DetectionEngine testKey(context, Origin::Live);
        const std::vector<Finding> added = testKey.OnRunKeyEvent(AddDemo(10));
        CHECK(AlertAt(added, 0) && AlertAt(added, 0)->message.find(L"clé d'essai") != std::wstring::npos);
    }
    {
        // RunOnce (étape 7) : même règle, libellé distinct ; casse indifférente ; « RunOnceX » n'est pas RunOnce.
        DetectionEngine runOnce(TestContext(), Origin::Replay);
        RunKeyEvent add = AddDemo(10);
        add.key = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
        const std::vector<Finding> added = runOnce.OnRunKeyEvent(add);
        CHECK(AlertAt(added, 0) && AlertAt(added, 0)->message == L"Valeur RunOnce ajoutée");
        RunKeyEvent modified = ValueEvent(RunKeyEventKind::Modified, 20, L"Mise à jour", REG_SZ, L"\"C:\\Users\\user\\AppData\\Roaming\\u.exe\"", 10);
        modified.key = L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\runonce";
        const std::vector<Finding> changed = runOnce.OnRunKeyEvent(modified);
        CHECK(AlertAt(changed, 0) && AlertAt(changed, 0)->message == L"Valeur RunOnce modifiée");
        RunKeyEvent other = ValueEvent(RunKeyEventKind::Added, 30, L"Autre", REG_SZ, L"\"C:\\x.exe\"");
        other.key = L"HKCU\\Software\\RunOnceX";
        const std::vector<Finding> otherKey = runOnce.OnRunKeyEvent(other);
        CHECK(AlertAt(otherKey, 0) && AlertAt(otherKey, 0)->message == L"Valeur Run ajoutée");
        RunKeyEvent removed = ValueEvent(RunKeyEventKind::Removed, 40, L"Mise à jour", REG_SZ, L"");
        removed.key = modified.key;
        CHECK(runOnce.OnRunKeyEvent(removed).empty());
    }
}

// Étape 7 : commandes, et comparaison de deux inventaires synthétiques de services et de tâches.
void TestStartupItems()
{
    {
        const ParseResult services = ParseCommandLine({L"--services"});
        CHECK(services.ok && services.options.command == Command::Services);
        const ParseResult tasks = ParseCommandLine({L"--tasks"});
        CHECK(tasks.ok && tasks.options.command == Command::Tasks);
        CHECK(!ParseCommandLine({L"--services", L"--tasks"}).ok);
        CHECK(!ParseCommandLine({L"--tasks", L"--json", L"j.jsonl"}).ok);
        CHECK(!ParseCommandLine({L"--services", L"--key", L"HKCU\\Software\\X"}).ok);
    }
    const auto service = [](const wchar_t* name, const wchar_t* command, const wchar_t* detail) {
        StartupItem item;
        item.source = StartupSource::Service;
        item.name = name;
        item.command = command;
        item.detail = detail;
        return item;
    };
    const std::vector<StartupItem> before = {
        service(L"Alpha", L"C:\\a.exe", L"démarrage automatique ; compte LocalSystem"),
        service(L"Beta", L"C:\\b.exe", L"démarrage manuel ; compte LocalSystem"),
        service(L"Gamma", L"C:\\g.exe", L"désactivé ; compte LocalSystem"),
    };
    // État courant et nom affiché ignorés ; nom comparé sans casse.
    std::vector<StartupItem> same = before;
    same[0].status = L"arrêté";
    same[0].label = L"Autre nom";
    same[1].name = L"BETA";
    CHECK(CompareStartupItems(before, same).empty());
    CHECK(CompareStartupItems({}, {}).empty());

    std::vector<StartupItem> after = before;
    after.erase(after.begin() + 2);
    after[1].detail = L"démarrage automatique ; compte LocalSystem";
    after.push_back(service(L"Demo", L"C:\\Users\\user\\AppData\\Local\\Temp\\WinSentinelDemo\\WinSentinelDemo.exe",
                            L"démarrage automatique ; compte LocalSystem"));
    const std::vector<StartupChange> changes = CompareStartupItems(before, after);
    CHECK(changes.size() == 3);
    if (changes.size() == 3) {
        CHECK(changes[0].kind == StartupChangeKind::Modified && changes[0].after->name == L"Beta");
        CHECK(changes[1].kind == StartupChangeKind::Added && changes[1].after->name == L"Demo" && !changes[1].before);
        CHECK(changes[2].kind == StartupChangeKind::Removed && changes[2].before->name == L"Gamma" && !changes[2].after);
        CHECK_EQ(StartupChangeLabel(changes[1]), L"AJOUT SERVICE     ");
        CHECK_EQ(StartupChangeLabel(changes[2]), L"SUPPRESSION SERVICE");
        CHECK_EQ(FormatStartupChangeDetail(changes[0]),
                 L"        Détail    : démarrage manuel ; compte LocalSystem -> démarrage automatique ; compte LocalSystem\n");
        CHECK_EQ(FormatStartupChangeDetail(changes[1]),
                 L"        Commande  : C:\\Users\\user\\AppData\\Local\\Temp\\WinSentinelDemo\\WinSentinelDemo.exe\n"
                 L"        Détail    : démarrage automatique ; compte LocalSystem\n");
    }

    StartupItem task;
    task.source = StartupSource::Task;
    task.name = L"\\WinSentinel\\Essai";
    task.command = L"C:\\old.exe";
    task.detail = L"activée";
    StartupItem changed = task;
    changed.command = L"C:\\new.exe /x";
    const std::vector<StartupChange> taskChanges = CompareStartupItems({task}, {changed});
    CHECK(taskChanges.size() == 1);
    if (taskChanges.size() == 1) {
        CHECK_EQ(StartupChangeLabel(taskChanges[0]), L"MODIF. TÂCHE      ");
        CHECK_EQ(FormatStartupChangeDetail(taskChanges[0]), L"        Avant     : C:\\old.exe\n        Après     : C:\\new.exe /x\n");
    }
    StartupItem disabled = task;
    disabled.detail = L"désactivée";
    const std::vector<StartupChange> stateChanges = CompareStartupItems({task}, {disabled});
    CHECK(stateChanges.size() == 1 && FormatStartupChangeDetail(stateChanges[0]) == L"        Détail    : activée -> désactivée\n");
    CHECK_EQ(StartupSourceName(StartupSource::Task), L"tâche planifiée");
}

void TestRuleR3()
{
    // R1 puis R2, dans la fenêtre.
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        CHECK_EQ(Rules(engine.OnProcesses(At(10), {Proc(4242, 8, kDemoPath, SignatureStatus::Unsigned)})), L"R1");
        const std::vector<Finding> found = engine.OnRunKeyEvent(AddDemo(15));
        CHECK_EQ(Rules(found), L"R2 R3");
        if (const Alert* r3 = AlertAt(found, 1)) {
            CHECK_EQ(r3->id, L"WS-TEST-0003");
            CHECK(r3->severity == Severity::High && r3->timestamp == At(15) && r3->correlation);
            CHECK_EQ(r3->message, L"Même exécutable lancé depuis %TEMP% et inscrit au démarrage");
            CHECK(r3->relatedAlerts == std::vector<std::wstring>({L"WS-TEST-0001", L"WS-TEST-0002"}));
            CHECK(r3->correlation && r3->correlation->processAlertAt == At(10) && r3->correlation->runAlertAt == At(15));
            CHECK(r3->correlation && r3->correlation->path == kDemoPath && r3->correlation->pid == 4242);
            CHECK(r3->correlation && r3->correlation->valueName == L"WinSentinelDemo" && r3->correlation->key == kHkcuRun);
            CHECK(r3->correlation && r3->correlation->window == 120 * kTicksPerSecond);
        }
    }
    // R2 puis R1 : l'ordre inverse est rapproché aussi.
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        CHECK_EQ(Rules(engine.OnRunKeyEvent(AddDemo(10))), L"R2");
        const std::vector<Finding> found = engine.OnProcesses(At(60), {Proc(4242, 58, kDemoPath, SignatureStatus::Unsigned)});
        CHECK_EQ(Rules(found), L"R1 R3");
        const Alert* r3 = AlertAt(found, 1);
        CHECK(r3 && r3->correlation && r3->correlation->processAlertAt == At(60) && r3->correlation->runAlertAt == At(10));
        CHECK(r3 && r3->relatedAlerts == std::vector<std::wstring>({L"WS-TEST-0002", L"WS-TEST-0001"}));
    }
    // Bornes de la fenêtre : 120 s compris, 121 s exclu, dans les deux ordres.
    const auto r1Then = [](int r2At) {
        DetectionEngine engine(TestContext(), Origin::Replay);
        engine.OnProcesses(At(0), {Proc(4242, 0, kDemoPath, SignatureStatus::Unsigned)});
        return Rules(engine.OnRunKeyEvent(AddDemo(r2At)));
    };
    CHECK_EQ(r1Then(120), L"R2 R3");
    CHECK_EQ(r1Then(121), L"R2");
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        engine.OnRunKeyEvent(AddDemo(0));
        CHECK_EQ(Rules(engine.OnProcesses(At(121), {Proc(4242, 121, kDemoPath, SignatureStatus::Unsigned)})), L"R1");
    }
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        engine.OnRunKeyEvent(AddDemo(0));
        CHECK_EQ(Rules(engine.OnProcesses(At(120), {Proc(4242, 119, kDemoPath, SignatureStatus::Unsigned)})), L"R1 R3");
    }
    // Fenêtre configurable.
    {
        DetectionContext context = TestContext();
        context.window = 10 * kTicksPerSecond;
        DetectionEngine engine(context, Origin::Replay);
        engine.OnProcesses(At(0), {Proc(4242, 0, kDemoPath, SignatureStatus::Unsigned)});
        CHECK_EQ(Rules(engine.OnRunKeyEvent(AddDemo(11))), L"R2");
    }
    // Cible ambiguë, autre chemin, signature indéterminée : pas de R3.
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        engine.OnProcesses(At(0), {Proc(4242, 0, kDemoPath, SignatureStatus::Unsigned)});
        CHECK_EQ(Rules(engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Added, 5, L"Variable", REG_SZ, L"%TEMP%\\WinSentinelDemo\\WinSentinelDemo.exe"))), L"R2");
        CHECK_EQ(Rules(engine.OnRunKeyEvent(AddDemo(6, std::wstring(kAppData) + L"\\WinSentinelDemo.exe"))), L"R2");
    }
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        CHECK_EQ(Rules(engine.OnProcesses(At(0), {Proc(4242, 0, kDemoPath, SignatureStatus::Undetermined)})), L"note");
        CHECK_EQ(Rules(engine.OnRunKeyEvent(AddDemo(5))), L"R2");
    }
    // Une R3 par couple : ajout puis modification vers le même exécutable, et deux instances du même exécutable.
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        engine.OnProcesses(At(0), {Proc(4242, 0, kDemoPath, SignatureStatus::Unsigned)});
        CHECK_EQ(Rules(engine.OnRunKeyEvent(AddDemo(5))), L"R2 R3");
        CHECK_EQ(Rules(engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Modified, 10, L"WinSentinelDemo", REG_SZ,
                                                       L"\"" + kDemoPath + L"\" --silencieux", 5))),
                 L"R2 R3");
        CHECK_EQ(Rules(engine.OnProcesses(At(20), {Proc(4242, 18, kDemoPath, SignatureStatus::Unsigned)})), L"R1 R3 R3");
    }
    // Casse et point final dans la valeur Run : même fichier.
    {
        DetectionEngine engine(TestContext(), Origin::Replay);
        engine.OnProcesses(At(0), {Proc(4242, 0, kDemoPath, SignatureStatus::Unsigned)});
        std::wstring upper = kDemoPath;
        for (wchar_t& c : upper) {
            c = static_cast<wchar_t>(std::towupper(c));
        }
        CHECK_EQ(Rules(engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Added, 5, L"Casse", REG_SZ, upper + L" /min"))), L"R2 R3");
        CHECK_EQ(Rules(engine.OnRunKeyEvent(ValueEvent(RunKeyEventKind::Added, 6, L"Point", REG_SZ, L"\"" + kDemoPath + L".\""))), L"R2 R3");
    }
    // Clé d'essai : la R3 le précise.
    {
        DetectionContext context = TestContext();
        context.testKey = true;
        DetectionEngine engine(context, Origin::Live);
        engine.OnProcesses(At(0), {Proc(4242, 0, kDemoPath, SignatureStatus::Unsigned)});
        const std::vector<Finding> found = engine.OnRunKeyEvent(AddDemo(5));
        CHECK(AlertAt(found, 1) && AlertAt(found, 1)->message == L"Même exécutable lancé depuis %TEMP% et inscrit dans la clé d'essai");
    }
}

void TestReplayDetectionParser()
{
    const std::string context = R"({"context":{"environment":{"TEMP":"C:\\Users\\user\\AppData\\Local\\Temp","APPDATA":"C:\\Users\\user\\AppData\\Roaming"}}})";
    const std::string keys = R"({"observed_at":"2026-11-30T09:00:00Z","keys":[{"key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","status":"absent"}]})";
    const std::string demo = R"({"pid":4242,"ppid":2404,"name":"WinSentinelDemo.exe","created_at":"2026-11-30T09:00:08Z",)"
                             R"("image_path":"C:\\Users\\user\\AppData\\Local\\Temp\\WinSentinelDemo\\WinSentinelDemo.exe",)"
                             R"("sha256":"bd4a12028a73c9712f1c4426605c7158e5ffba02d24ec7659f46118234c18cb9",)"
                             R"("signature":{"status":"unsigned","code":"0x800B0100","call":"WinVerifyTrust"}})";
    const std::string system = R"({"pid":4,"name":"System","read":{"status":"not_applicable","error_code":31,"failed_call":"QueryFullProcessImageNameW"}})";
    auto snapshot = [](const std::string& processes) {
        return R"({"observed_at":"2026-11-30T09:00:10Z","description":"Cliché","processes":[)" + processes + "]}";
    };

    {
        const ReplayParseResult r = Replay(context + "\n" + keys + "\n" + snapshot(demo + "," + system) + "\n" + snapshot(""));
        CHECK_EQ(r.ok ? std::wstring(L"valide") : r.error, L"valide");
        CHECK(r.environment && r.contextLine == 1 && r.environment->Find(L"temp") && *r.environment->Find(L"temp") == kTemp);
        CHECK(r.states.size() == 3);
        if (r.ok && r.states.size() == 3) {
            CHECK(r.states[0].kind == ReplayKind::Keys && r.states[0].line == 2);
            CHECK(r.states[1].kind == ReplayKind::Processes && r.states[1].processes.size() == 2 && r.states[1].keys.empty());
            CHECK(r.states[2].kind == ReplayKind::Processes && r.states[2].processes.empty());  // cliché vide admis
            const ProcessObservation& p = r.states[1].processes[0];
            CHECK(p.pid == 4242 && p.parentPid == 2404 && p.name == L"WinSentinelDemo.exe");
            CHECK(p.creationTime == ParseIsoUtc(L"2026-11-30T09:00:08Z") && p.imagePath == kDemoPath);
            CHECK(p.processRead.status == ReadStatus::Ok && p.image.hashRead.status == ReadStatus::Ok);
            CHECK_EQ(p.image.sha256.value_or(L""), L"BD4A12028A73C9712F1C4426605C7158E5FFBA02D24EC7659F46118234C18CB9");
            CHECK(p.image.signature.status == SignatureStatus::Unsigned && p.image.signature.code == 0x800B0100u);
            CHECK_EQ(p.image.signature.call, L"WinVerifyTrust");
            const ProcessObservation& s = r.states[1].processes[1];
            CHECK(s.processRead.status == ReadStatus::NotApplicable && s.processRead.errorCode == 31 && !s.imagePath);
            CHECK(s.image.signature.status == SignatureStatus::NotChecked && !s.creationTime);
        }
    }
    // Les fichiers de l'étape 3 restent valides : pas de contexte, que des états de clés.
    {
        const ReplayParseResult r = Replay(keys);
        CHECK(r.ok && !r.environment && r.states.size() == 1 && r.states[0].kind == ReplayKind::Keys);
    }

    const std::string withPath = R"("image_path":"C:\\x.exe")";
    const std::string unsignedSignature = R"("signature":{"status":"unsigned"})";
    auto process = [&](const std::string& fields) { return snapshot("{\"pid\":1,\"name\":\"x.exe\"," + fields + "}"); };

    CHECK_REPLAY_ERROR(context + "\n" + context + "\n" + keys, L"ligne 2 : « context » n'est admis qu'une fois, en première ligne");
    CHECK_REPLAY_ERROR(keys + "\n" + context, L"ligne 2 : « context » n'est admis qu'une fois, en première ligne");
    CHECK_REPLAY_ERROR(R"({"context":{"environment":{}},"x":1})", L"ligne 1 : champ inattendu « x »");
    CHECK_REPLAY_ERROR(R"({"context":{"env":{}}})", L"ligne 1, contexte : champ inattendu « env »");
    CHECK_REPLAY_ERROR(R"({"context":{"environment":[]}})", L"ligne 1, contexte : « environment » doit être un objet JSON");
    CHECK_REPLAY_ERROR(R"({"context":[]})", L"ligne 1, contexte : « context » doit être un objet JSON");
    CHECK_REPLAY_ERROR(R"({"context":{"environment":{"TEMP":5}}})", L"ligne 1, contexte, variable « TEMP » : valeur textuelle attendue");
    CHECK_REPLAY_ERROR(R"({"context":{"environment":{"TEMP":"a","temp":"b"}}})", L"ligne 1, contexte, variable « temp » : variable en double");
    CHECK_REPLAY_ERROR(R"({"context":{"environment":{"A=B":"x"}}})", L"ligne 1, contexte, variable « A=B » : nom de variable invalide");
    CHECK_REPLAY_ERROR(context, L"aucun état dans le fichier");
    CHECK_REPLAY_ERROR(R"({"observed_at":"2026-11-30T09:00:10Z","keys":[],"processes":[]})",
                       L"ligne 1 : « keys » et « processes » ne peuvent pas figurer sur la même ligne");
    CHECK_REPLAY_ERROR(R"({"observed_at":"2026-11-30T09:00:10Z"})", L"ligne 1 : « keys » ou « processes » attendu");
    CHECK_REPLAY_ERROR(R"({"observed_at":"2026-11-30T09:00:10Z","processes":{}})", L"ligne 1 : « processes » doit être un tableau");
    CHECK_REPLAY_ERROR(snapshot("5"), L"ligne 1, processus 1 : un processus doit être un objet JSON");
    CHECK_REPLAY_ERROR(process(R"("user":"x")"), L"ligne 1, processus 1 : champ inattendu « user »");
    CHECK_REPLAY_ERROR(snapshot(R"({"name":"x.exe"})"), L"ligne 1, processus 1 : « pid » doit être un entier");
    CHECK_REPLAY_ERROR(snapshot(R"({"pid":-1,"name":"x.exe"})"), L"ligne 1, processus 1 : « pid » doit être un entier");
    CHECK_REPLAY_ERROR(snapshot(R"({"pid":1,"name":""})"), L"ligne 1, processus 1 : nom de processus vide");
    CHECK_REPLAY_ERROR(process(R"("created_at":"2026-11-30T09:00:11Z")"), L"ligne 1, processus 1 : « created_at » postérieur à « observed_at »");
    CHECK_REPLAY_ERROR(process(R"("created_at":"hier")"), L"ligne 1, processus 1 : date invalide « hier »");
    CHECK_REPLAY_ERROR(process(unsignedSignature), L"ligne 1, processus 1 : « image_path » et « signature » vont ensemble");
    CHECK_REPLAY_ERROR(process(withPath), L"ligne 1, processus 1 : « image_path » et « signature » vont ensemble");
    CHECK_REPLAY_ERROR(process(R"("image_path":"",)" + unsignedSignature), L"ligne 1, processus 1 : chemin d'image vide");
    CHECK_REPLAY_ERROR(process(R"("sha256":"AB")"), L"ligne 1, processus 1 : « sha256 » exige « image_path »");
    CHECK_REPLAY_ERROR(process(withPath + "," + unsignedSignature + R"(,"sha256":")" + std::string(63, 'A') + "\""),
                       L"ligne 1, processus 1 : « sha256 » doit compter 64 chiffres hexadécimaux");
    CHECK_REPLAY_ERROR(process(withPath + "," + unsignedSignature + R"(,"sha256":")" + std::string(64, 'G') + "\""),
                       L"ligne 1, processus 1 : « sha256 » doit compter 64 chiffres hexadécimaux");
    CHECK_REPLAY_ERROR(process(withPath + R"(,"signature":{"status":"signed"})"), L"ligne 1, processus 1 : statut de signature inconnu « signed »");
    CHECK_REPLAY_ERROR(process(withPath + R"(,"signature":{"status":"unsigned","code":"800B0100"})"),
                       L"ligne 1, processus 1 : « code » attendu sous la forme 0x800B0100");
    CHECK_REPLAY_ERROR(process(withPath + R"(,"signature":{"status":"unsigned","code":"0x1234567890"})"),
                       L"ligne 1, processus 1 : « code » attendu sous la forme 0x800B0100");
    CHECK_REPLAY_ERROR(process(withPath + R"(,"signature":{"status":"unsigned","source":"catalog"})"),
                       L"ligne 1, processus 1 : « source » ne s'emploie qu'avec les statuts valid et invalid");
    CHECK_REPLAY_ERROR(process(withPath + R"(,"signature":{"status":"valid","source":"web"})"),
                       L"ligne 1, processus 1 : source de signature inconnue « web »");
    CHECK_REPLAY_ERROR(process(R"("read":{"status":"lost"})"), L"ligne 1, processus 1 : statut de lecture inconnu « lost »");
    CHECK_REPLAY_ERROR(process(withPath + "," + unsignedSignature + R"(,"read":{"status":"access_denied","error_code":5})"),
                       L"ligne 1, processus 1 : « image_path » incompatible avec ce statut de lecture");
    CHECK_REPLAY_ERROR(snapshot(demo + "," + demo), L"ligne 1, processus 2 : PID en double « 4242 »");
    CHECK_REPLAY_ERROR(context + "\n" + snapshot(demo) + "\n" + keys, L"ligne 3 : date antérieure à celle de l'état précédent (ligne 2)");
}

std::filesystem::path DataDirectory()
{
    return std::filesystem::path(OwnExecutablePath()).parent_path().parent_path().parent_path().parent_path() / L"TESTS" / L"DATA";
}

// Rejoue un fichier de TESTS/DATA comme la commande --replay et renvoie tous les constats, dans l'ordre.
std::vector<Finding> ReplayFindings(const wchar_t* file, std::size_t* folderCount = nullptr)
{
    const ReplayParseResult parsed = LoadReplayFile((DataDirectory() / file).wstring());
    CheckEqual(parsed.ok ? std::wstring(L"valide") : parsed.error, L"valide", "fichier de rejeu valide", __FILE__, __LINE__);
    const DetectionContext context = ReplayContext(parsed, 120 * kTicksPerSecond, L"WS-TEST");
    if (folderCount) {
        *folderCount = context.folders.size();
    }
    ReplaySession session(context);
    std::vector<Finding> findings;
    for (const ReplayState& state : parsed.states) {
        const ReplayStepResult step = session.Apply(state);
        Append(findings, step.processFindings);
        for (const std::vector<Finding>& eventFindings : step.eventFindings) {
            Append(findings, eventFindings);
        }
    }
    return findings;
}

void TestDetectionDataFiles()
{
    struct Expected {
        const wchar_t* file;
        const wchar_t* rules;
    };
    const Expected expectations[] = {
        {L"det-01-scenario.jsonl", L"R1 R2 R3"},
        {L"det-02-chemins-differents.jsonl", L"R1 R2"},
        {L"det-03-signature-indeterminee.jsonl", L"note R2"},
        {L"det-04-delai-depasse.jsonl", L"R1 R2"},
        {L"det-05-ordre-inverse.jsonl", L"R2 R1 R3"},
        {L"det-06-doublons.jsonl", L"R1 R1 R1 R2 R3 R2"},
        {L"det-07-cibles.jsonl", L"R1 R2 R3 R2 R3 R2 R3 R2 R3 R2 R3 R2 R2 R2 R2 R2 R2"},
        {L"det-08-dossiers.jsonl", L"R1 R1 R1 note"},
        // Fichiers de l'étape 3 : mêmes événements qu'avant (TestReplayDataFiles), plus les R2 attendues.
        {L"run-01-identique.jsonl", L""},
        {L"run-02-ajout.jsonl", L"R2"},
        {L"run-03-modification.jsonl", L"R2"},
        {L"run-04-suppression.jsonl", L""},
        {L"run-05-erreur.jsonl", L"R2"},
        {L"run-06-scenario.jsonl", L"R2 R2"},
    };
    for (const Expected& expected : expectations) {
        CHECK_EQ(Rules(ReplayFindings(expected.file)), expected.rules);
    }

    {
        std::size_t folders = 0;
        const std::vector<Finding> f = ReplayFindings(L"det-01-scenario.jsonl", &folders);
        CHECK(folders == 2);  // %TEMP% (TMP identique) et %APPDATA%
        const Alert* r3 = AlertAt(f, 2);
        CHECK(r3 && r3->relatedAlerts == std::vector<std::wstring>({L"WS-TEST-0001", L"WS-TEST-0002"}));
        CHECK(r3 && r3->correlation && r3->correlation->runAlertAt - r3->correlation->processAlertAt == 5 * kTicksPerSecond);
        const Alert* r1 = AlertAt(f, 0);
        CHECK(r1 && r1->process && r1->process->image.sha256 == L"BD4A12028A73C9712F1C4426605C7158E5FFBA02D24EC7659F46118234C18CB9");
    }
    {
        const std::vector<Finding> f = ReplayFindings(L"det-03-signature-indeterminee.jsonl");
        const Note* note = f.empty() ? nullptr : std::get_if<Note>(&f[0]);
        CHECK(note && note->kind == NoteKind::SignatureUndetermined && note->process.image.signature.code == 32);
    }
    {
        const std::vector<Finding> f = ReplayFindings(L"det-06-doublons.jsonl");
        const Alert* r3 = AlertAt(f, 4);
        CHECK(r3 && r3->correlation && r3->correlation->pid == 5150);
        CHECK(AlertAt(f, 1) && AlertAt(f, 1)->process->pid == 4242 && AlertAt(f, 1)->process->creationTime != AlertAt(f, 0)->process->creationTime);
    }
    {
        // Onze cibles : cinq déterminées vers la démo, cinq ambiguës, l'interpréteur déterminé mais distinct.
        int ambiguous = 0;
        int determined = 0;
        for (const Finding& finding : ReplayFindings(L"det-07-cibles.jsonl")) {
            const Alert* alert = std::get_if<Alert>(&finding);
            if (alert && alert->runValue) {
                ++(alert->runValue->target.status == TargetStatus::Ambiguous ? ambiguous : determined);
                if (alert->runValue->valueName == L"Interpréteur") {
                    CHECK_EQ(alert->runValue->target.path, L"C:\\Windows\\System32\\cmd.exe");
                }
            }
        }
        CHECK(ambiguous == 5 && determined == 6);
    }
    {
        const std::vector<Finding> f = ReplayFindings(L"det-08-dossiers.jsonl");
        CHECK(AlertAt(f, 0) && AlertAt(f, 0)->process->pid == 3001);
        CHECK(AlertAt(f, 1) && AlertAt(f, 1)->process->pid == 3004);
        CHECK(AlertAt(f, 2) && AlertAt(f, 2)->process->pid == 3005 && AlertAt(f, 2)->process->folderLabel == L"%APPDATA%");
        const Note* note = f.size() == 4 ? std::get_if<Note>(&f[3]) : nullptr;
        CHECK(note && note->kind == NoteKind::SignatureInvalid && note->process.pid == 3009);
    }
    {
        // Fichier de l'étape 3, sans contexte : R1 inactive, cible REG_SZ déterminée sans variable.
        std::size_t folders = 1;
        const std::vector<Finding> f = ReplayFindings(L"run-03-modification.jsonl", &folders);
        CHECK(folders == 0);
        const Alert* r2 = AlertAt(f, 0);
        CHECK(r2 && r2->runValue && r2->runValue->target.path == L"C:\\Users\\user\\AppData\\Roaming\\Contoso\\updater.exe");
    }
}

// Texte que --replay affiche après la ligne « Rejeu du fichier », avec le préfixe d'identifiants WS-TEST.
std::wstring ReplayReport(const wchar_t* file)
{
    const ReplayParseResult parsed = LoadReplayFile((DataDirectory() / file).wstring());
    return FormatReplay(parsed, ReplayContext(parsed, 120 * kTicksPerSecond, L"WS-TEST"), 120);
}

constexpr const wchar_t* kReplayFiles[] = {
    L"run-01-identique.jsonl", L"run-02-ajout.jsonl", L"run-03-modification.jsonl", L"run-04-suppression.jsonl",
    L"run-05-erreur.jsonl", L"run-06-scenario.jsonl", L"det-01-scenario.jsonl", L"det-02-chemins-differents.jsonl",
    L"det-03-signature-indeterminee.jsonl", L"det-04-delai-depasse.jsonl", L"det-05-ordre-inverse.jsonl",
    L"det-06-doublons.jsonl", L"det-07-cibles.jsonl", L"det-08-dossiers.jsonl",
};

// Avec WINSENTINEL_TESTS_DUMP=<dossier>, écrit la sortie attendue de chaque rejeu (UTF-8), pour la procédure de recette.
void DumpReplayReports()
{
    wchar_t directory[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"WINSENTINEL_TESTS_DUMP", directory, MAX_PATH) == 0) {
        return;
    }
    for (const wchar_t* file : kReplayFiles) {
        const std::wstring name = std::filesystem::path(file).replace_extension(L".txt").wstring();
        std::ofstream out(std::filesystem::path(directory) / name, std::ios::binary);
        const std::wstring text = ReplayReport(file);
        std::string utf8;
        for (std::size_t i = 0; i < text.size(); ++i) {
            std::uint32_t c = text[i];
            if (c >= 0xD800 && c <= 0xDBFF && i + 1 < text.size()) {
                c = 0x10000 + ((c - 0xD800) << 10) + (static_cast<std::uint32_t>(text[++i]) - 0xDC00);
            }
            if (c < 0x80) {
                utf8 += static_cast<char>(c);
            } else if (c < 0x800) {
                utf8 += static_cast<char>(0xC0 | (c >> 6));
                utf8 += static_cast<char>(0x80 | (c & 0x3F));
            } else if (c < 0x10000) {
                utf8 += static_cast<char>(0xE0 | (c >> 12));
                utf8 += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
                utf8 += static_cast<char>(0x80 | (c & 0x3F));
            } else {
                utf8 += static_cast<char>(0xF0 | (c >> 18));
                utf8 += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
                utf8 += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
                utf8 += static_cast<char>(0x80 | (c & 0x3F));
            }
        }
        out << utf8;
    }
}

// Sorties de référence de TESTS/DATA/attendu : la procédure de recette compare la sortie de la VM à ces
// fichiers. Ils sont vérifiés ici à l'identique ; s'ils divergent, l'affichage a changé.
void TestReplayReports()
{
    for (const wchar_t* file : kReplayFiles) {
        const std::filesystem::path expectedPath =
            DataDirectory() / L"attendu" / std::filesystem::path(file).replace_extension(L".txt");
        std::ifstream in(expectedPath, std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        CheckEqual(ReplayReport(file), Utf8ToWide(bytes).value_or(L"<fichier absent ou non UTF-8>"),
                   "sortie de --replay identique à TESTS/DATA/attendu", __FILE__, __LINE__);
    }
}

// Fonctions de l'agent pour la surveillance réelle, exercées sur l'environnement du processus de test.
void TestLiveContext(const TempDirectory& temp)
{
    const Environment environment = ReadProcessEnvironment();
    CHECK(environment.Find(L"SystemRoot") != nullptr);
    CHECK(environment.Find(L"=C:") == nullptr);  // entrées propres à l'interpréteur ignorées

    // Même développement que Windows pour une variable connue.
    wchar_t windows[MAX_PATH] = {};
    CHECK(ExpandEnvironmentStringsW(L"%SystemRoot%\\system32", windows, MAX_PATH) > 0);
    std::wstring unknown;
    CHECK_EQ(ExpandVariables(L"%SystemRoot%\\system32", environment, unknown).value_or(L"?"), windows);

    // %TEMP% du processus de test : dossier absolu, en nom long.
    const std::vector<WatchedFolder> folders = WatchedFoldersFrom(environment, ToLongPath);
    CHECK(!folders.empty() && folders[0].label == L"%TEMP%" && IsAbsoluteWindowsPath(folders[0].path));

    // Nom long d'un dossier créé par le test, à partir de son nom court quand le volume en attribue.
    const std::wstring longDirectory = temp.path() + L"\\Dossier au nom long";
    CHECK(CreateDirectoryW(longDirectory.c_str(), nullptr) != FALSE);
    wchar_t shortName[MAX_PATH] = {};
    const DWORD shortLength = GetShortPathNameW(longDirectory.c_str(), shortName, MAX_PATH);
    CHECK(shortLength > 0 && shortLength < MAX_PATH);
    CHECK_EQ(PathKey(ToLongPath(shortName)), PathKey(ToLongPath(longDirectory)));
    CHECK_EQ(ToLongPath(temp.path() + L"\\absent\\x.exe"), temp.path() + L"\\absent\\x.exe");  // inchangé

    const std::uint16_t first = RandomTag();
    const std::uint16_t second = RandomTag();
    const std::uint16_t third = RandomTag();
    CHECK(first != second || second != third);  // trois tirages identiques : probabilité 2^-32
}

// ---------------------------------------------------------------------------------------------------------
// Étape 5 : journal JSON, journal Windows, export.

using TestJson = nlohmann::ordered_json;

std::vector<std::string> Keys(const TestJson& object)
{
    std::vector<std::string> keys;
    for (auto it = object.begin(); it != object.end(); ++it) {
        keys.push_back(it.key());
    }
    return keys;
}

std::string ReadFileBytes(const std::wstring& path)
{
    std::ifstream in(std::filesystem::path(path), std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// Heure réelle fixe des tests : 29/11/2026 à 12:00:00 UTC.
std::uint64_t JournalClock()
{
    return ParseIsoUtc(L"2026-11-29T12:00:00Z").value_or(0);
}

RecordContext ReplayRecordContext(std::size_t line)
{
    RecordContext context;
    context.session = L"WS-TEST";
    context.recordedAt = JournalClock();
    context.replayFile = L"det-01-scenario.jsonl";
    context.replayLine = line;
    return context;
}

RecordContext LiveRecordContext()
{
    RecordContext context;
    context.session = L"WS-TEST";
    context.recordedAt = JournalClock();
    return context;
}

// Sortie simulée : garde les enregistrements, ou échoue sur demande avec la fonction et le code indiqués.
class MemorySink : public RecordSink {
public:
    explicit MemorySink(OutputKind kind) : kind_(kind) {}
    OutputKind kind() const override { return kind_; }
    bool Write(const OutputRecord& record, OutputFailure& failure) override
    {
        if (failing) {
            failure = failureToReport;
            return false;
        }
        records.push_back(record);
        return true;
    }

    std::vector<OutputRecord> records;
    bool failing = false;
    OutputFailure failureToReport{112, L"WriteFile"};

private:
    OutputKind kind_;
};

std::vector<std::string> RecordTypes(const MemorySink& sink)
{
    std::vector<std::string> types;
    for (const OutputRecord& record : sink.records) {
        types.push_back(TestJson::parse(record.json)["type"].get<std::string>());
    }
    return types;
}

std::vector<int> EventIds(const MemorySink& sink)
{
    std::vector<int> ids;
    for (const OutputRecord& record : sink.records) {
        ids.push_back(record.event ? record.event->id : -1);
    }
    return ids;
}

const Note* NoteAt(const std::vector<Finding>& findings, std::size_t index)
{
    return index < findings.size() ? std::get_if<Note>(&findings[index]) : nullptr;
}

std::size_t Occurrences(const std::wstring& text, const std::wstring& part)
{
    std::size_t count = 0;
    for (std::size_t at = text.find(part); at != std::wstring::npos; at = text.find(part, at + part.size())) {
        ++count;
    }
    return count;
}

void TestJournalCommandLine()
{
    {
        const ParseResult r = Parse({L"--monitor", L"--json", L"alertes.jsonl", L"--eventlog"});
        CHECK(r.ok && r.options.command == Command::Monitor && r.options.jsonPath == L"alertes.jsonl" && r.options.eventLog);
    }
    {
        const ParseResult r = Parse({L"--replay", L"det.jsonl", L"--eventlog"});
        CHECK(r.ok && r.options.command == Command::Replay && r.options.eventLog && r.options.jsonPath.empty());
    }
    {
        const ParseResult r = Parse({L"--export", L"journal.jsonl", L"--output", L"tableau.json"});
        CHECK(r.ok && r.options.command == Command::Export && r.options.exportPath == L"journal.jsonl" &&
              r.options.outputPath == L"tableau.json");
    }
    {
        const ParseResult r = Parse({L"--monitor"});  // journaux facultatifs : rien n'est écrit sans option
        CHECK(r.ok && r.options.jsonPath.empty() && !r.options.eventLog);
    }
    const std::wstring logsWith = L"--json et --eventlog s'utilisent avec --monitor ou --replay.";
    CHECK_EQ(Parse({L"--run-keys", L"--json", L"a.jsonl"}).error, logsWith);
    CHECK_EQ(Parse({L"--inventory", L"--eventlog"}).error, logsWith);
    CHECK_EQ(Parse({L"--export", L"j.jsonl", L"--output", L"t.json", L"--json", L"a.jsonl"}).error, logsWith);
    CHECK_EQ(Parse({L"--monitor", L"--json"}).error, L"--json attend le chemin du journal JSON (.jsonl).");
    CHECK_EQ(Parse({L"--monitor", L"--json", L"a", L"--json", L"b"}).error, L"--json est indiqué plusieurs fois.");
    CHECK_EQ(Parse({L"--export"}).error, L"--export attend le chemin d'un journal JSON (.jsonl).");
    CHECK_EQ(Parse({L"--export", L"j.jsonl"}).error, L"--export attend aussi --output <tableau.json>.");
    CHECK_EQ(Parse({L"--monitor", L"--output", L"t.json"}).error, L"--output s'utilise avec --export.");
    CHECK_EQ(Parse({L"--export", L"j", L"--output", L"t", L"--output", L"u"}).error, L"--output est indiqué plusieurs fois.");
    CHECK_EQ(Parse({L"--export", L"j", L"--output", L"t", L"--window", L"5"}).error, L"--window s'utilise avec --monitor ou --replay.");
    CHECK(!Parse({L"--export", L"j", L"--replay", L"f"}).ok);
}

void TestWideToUtf8()
{
    bool replaced = false;
    CHECK(WideToUtf8(L"abc", &replaced) == "abc" && !replaced);
    CHECK(WideToUtf8(L"\u00E9\u20AC") == "\xC3\xA9\xE2\x82\xAC");
    CHECK(WideToUtf8(L"\U0001F600") == "\xF0\x9F\x98\x80");  // paire de substituts
    CHECK(WideToUtf8(std::wstring(1, static_cast<wchar_t>(0xD800)) + L"x", &replaced) == "\xEF\xBF\xBDx" && replaced);
    replaced = false;
    CHECK(WideToUtf8(L"x" + std::wstring(1, static_cast<wchar_t>(0xDC00)), &replaced) == "x\xEF\xBF\xBD" && replaced);
    const std::wstring mixed = L"Démo \u202E C:\\Temp\\\U0001F600.exe";
    CHECK(Utf8ToWide(WideToUtf8(mixed)).value_or(L"") == mixed);
    CHECK(WideToUtf8(std::wstring(L"a\0b", 3)) == std::string("a\0b", 3));
}

void TestAlertJson()
{
    const std::vector<Finding> findings = ReplayFindings(L"det-01-scenario.jsonl");
    const Alert* r1 = AlertAt(findings, 0);
    const Alert* r2 = AlertAt(findings, 1);
    const Alert* r3 = AlertAt(findings, 2);
    CHECK(r1 && r2 && r3);
    if (!r1 || !r2 || !r3) {
        return;
    }

    // R1 : champs, ordre et valeurs.
    const TestJson j1 = TestJson::parse(AlertRecord(*r1, ReplayRecordContext(3)));
    CHECK(Keys(j1) == std::vector<std::string>({"type", "alert_id", "timestamp_utc", "rule_id", "severity", "message", "source",
                                                "related_alerts", "evidence", "session", "replay", "recorded_utc"}));
    CHECK(j1["type"] == "alert" && j1["alert_id"] == "WS-TEST-0001" && j1["timestamp_utc"] == "2026-11-30T09:00:10.000Z");
    CHECK(j1["rule_id"] == "R1" && j1["severity"] == "medium" && j1["source"] == "replay" && j1["related_alerts"].empty());
    CHECK(j1["message"] == WideToUtf8(L"Exécutable non signé sous %TEMP%"));
    const TestJson& p = j1["evidence"]["process"];
    CHECK(Keys(j1["evidence"]) == std::vector<std::string>({"process"}));
    CHECK(Keys(p) == std::vector<std::string>({"pid", "ppid", "name", "created_at", "image_path", "normalized_path", "folder",
                                               "sha256", "hash_read", "signature"}));
    CHECK(p["pid"] == 4242 && p["ppid"] == 2404 && p["name"] == "WinSentinelDemo.exe" && p["created_at"] == "2026-11-30T09:00:08.000Z");
    CHECK(p["image_path"] == WideToUtf8(kDemoPath) && p["normalized_path"] == WideToUtf8(kDemoPath));
    CHECK(p["folder"]["label"] == "%TEMP%" && p["folder"]["path"] == WideToUtf8(kTemp));
    CHECK(p["sha256"] == "BD4A12028A73C9712F1C4426605C7158E5FFBA02D24EC7659F46118234C18CB9" && p["hash_read"]["status"] == "ok");
    CHECK(!p["hash_read"].contains("error_code") && !p["hash_read"].contains("failed_call"));
    CHECK(p["signature"]["status"] == "unsigned" && p["signature"]["source"] == "none" &&
          p["signature"]["code"] == "0x800B0100" && p["signature"]["call"] == "WinVerifyTrust");
    CHECK(j1["session"] == "WS-TEST" && j1["replay"]["file"] == "det-01-scenario.jsonl" && j1["replay"]["line"] == 3);
    CHECK(j1["recorded_utc"] == "2026-11-29T12:00:00.000Z" && !j1.contains("text_replaced"));

    // R2 : valeur Run, cible et dernier état valide.
    const TestJson j2 = TestJson::parse(AlertRecord(*r2, ReplayRecordContext(4)));
    const TestJson& v = j2["evidence"]["run_value"];
    CHECK(Keys(v) == std::vector<std::string>({"change", "key", "value_name", "before", "after", "previous_valid_at", "target"}));
    CHECK(v["change"] == "added" && v["key"] == WideToUtf8(kHkcuRun) && v["value_name"] == "WinSentinelDemo" && v["before"].is_null());
    CHECK(v["after"]["type"] == "REG_SZ" && v["after"]["data"] == WideToUtf8(L"\"" + kDemoPath + L"\""));
    CHECK(v["previous_valid_at"] == "2026-11-30T09:00:00.000Z");
    CHECK(v["target"]["status"] == "determined" && v["target"]["path"] == WideToUtf8(kDemoPath) && !v["target"].contains("reason"));

    // R3 : alertes liées et corrélation.
    const TestJson j3 = TestJson::parse(AlertRecord(*r3, ReplayRecordContext(4)));
    CHECK(j3["rule_id"] == "R3" && j3["severity"] == "high");
    CHECK(j3["related_alerts"] == TestJson::array({"WS-TEST-0001", "WS-TEST-0002"}));
    const TestJson& c = j3["evidence"]["correlation"];
    CHECK(Keys(c) == std::vector<std::string>({"path", "gap_ms", "window_seconds", "pid", "key", "value_name", "process_alert", "run_alert"}));
    CHECK(c["gap_ms"] == 5000 && c["window_seconds"] == 120 && c["pid"] == 4242 && c["path"] == WideToUtf8(kDemoPath));
    CHECK(c["process_alert"]["alert_id"] == "WS-TEST-0001" && c["process_alert"]["timestamp_utc"] == "2026-11-30T09:00:10.000Z");
    CHECK(c["run_alert"]["alert_id"] == "WS-TEST-0002" && c["run_alert"]["timestamp_utc"] == "2026-11-30T09:00:15.000Z");

    // Surveillance réelle : pas d'objet « replay ».
    Alert live = *r1;
    live.source = Origin::Live;
    const TestJson jl = TestJson::parse(AlertRecord(live, LiveRecordContext()));
    CHECK(jl["source"] == "live" && !jl.contains("replay"));

    // Échappement et texte : guillemets, barres obliques inverses, contrôles échappés ; U+202E et emoji gardés ;
    // demi-substitut remplacé par U+FFFD et signalé. L'enregistrement tient sur une seule ligne.
    Alert odd = *r1;
    odd.message = L"guillemet \" barre \\ fin\nligne";
    odd.process->imagePath = L"C:\\Temp\\a\x01" L"b\u202E" + std::wstring(1, static_cast<wchar_t>(0xD800)) + L"\U0001F600.exe";
    const std::string raw = AlertRecord(odd, ReplayRecordContext(3));
    CHECK(raw.find("guillemet \\\" barre \\\\ fin\\nligne") != std::string::npos);
    CHECK(raw.find("C:\\\\Temp\\\\a\\u0001b") != std::string::npos);
    CHECK(raw.find("\xE2\x80\xAE\xEF\xBF\xBD\xF0\x9F\x98\x80.exe") != std::string::npos);
    CHECK(raw.find('\n') == std::string::npos && raw.find('\r') == std::string::npos);
    const TestJson jo = TestJson::parse(raw);
    CHECK(jo["evidence"]["process"]["image_path"] == WideToUtf8(odd.process->imagePath));
    CHECK(jo.contains("text_replaced") && jo["text_replaced"] == true);

    // Note : identifiant propre, signature indéterminée, empreinte non fournie par le scénario.
    const std::vector<Finding> notes = ReplayFindings(L"det-03-signature-indeterminee.jsonl");
    const Note* note = NoteAt(notes, 0);
    CHECK(note != nullptr);
    if (note) {
        const TestJson jn = TestJson::parse(NoteRecord(*note, ReplayRecordContext(3)));
        CHECK(Keys(jn) == std::vector<std::string>({"type", "note_id", "timestamp_utc", "kind", "severity", "message", "source",
                                                    "evidence", "session", "replay", "recorded_utc"}));
        CHECK(jn["type"] == "note" && jn["note_id"] == "WS-TEST-N0001" && jn["kind"] == "signature_undetermined");
        CHECK(jn["severity"] == "information" && jn["source"] == "replay");
        const TestJson& np = jn["evidence"]["process"];
        CHECK(np["sha256"].is_null() && np["hash_read"]["status"] == "not_requested");
        CHECK(np["signature"]["status"] == "undetermined" && np["signature"]["code"] == "0x00000020" && np["signature"]["call"] == "CreateFileW");
    }

    // Début de session, surveillance réelle de la clé d'essai.
    SessionStartInfo info;
    info.origin = Origin::Live;
    info.startedAt = JournalClock();
    info.version = L"0.5.0";
    info.build = L"Release, x64, test";
    info.host = L"VM-TEST";
    info.user = L"user";
    info.intervalSeconds = 2;
    info.windowSeconds = 120;
    info.keys = {L"HKCU\\Software\\WinSentinel.Essai"};
    info.testKey = true;
    info.folders = TestContext().folders;
    info.jsonPath = L"C:\\preuves\\e5.jsonl";
    info.eventLog = true;
    const TestJson js = TestJson::parse(SessionStartRecord(info, LiveRecordContext()));
    CHECK(Keys(js) == std::vector<std::string>({"type", "started_utc", "source", "agent", "command", "interval_seconds",
                                                "duration_seconds", "window_seconds", "keys", "test_key", "watched_folders",
                                                "outputs", "session", "recorded_utc"}));
    CHECK(js["command"] == "monitor" && js["interval_seconds"] == 2 && js["duration_seconds"].is_null() && js["test_key"] == true);
    CHECK(js["agent"]["version"] == "0.5.0" && js["agent"]["host"] == "VM-TEST" && js["agent"]["user"] == "user");
    CHECK(js["keys"] == TestJson::array({"HKCU\\Software\\WinSentinel.Essai"}) && js["watched_folders"].size() == 2);
    CHECK(js["outputs"]["json"] == "C:\\preuves\\e5.jsonl" && js["outputs"]["eventlog"] == true);

    // Début de session en rejeu : nombre d'états, sans paramètres de sondage.
    info.origin = Origin::Replay;
    info.replayStates = 3;
    const TestJson jr = TestJson::parse(SessionStartRecord(info, ReplayRecordContext(0)));
    CHECK(Keys(jr) == std::vector<std::string>({"type", "started_utc", "source", "agent", "command", "window_seconds",
                                                "watched_folders", "outputs", "session", "replay", "recorded_utc"}));
    CHECK(jr["command"] == "replay" && jr["replay"]["states"] == 3 && !jr["replay"].contains("line"));

    // Fin de session : bilan et sorties actives seulement.
    SessionEndInfo end;
    end.endedAt = JournalClock();
    end.ending = "duration";
    end.totals.reads = 16;
    end.totals.r1 = 1;
    end.totals.instances = 93;
    end.json = {true, 4, 1};
    const TestJson je = TestJson::parse(SessionEndRecord(end, LiveRecordContext()));
    CHECK(je["ending"] == "duration" && je["totals"]["reads"] == 16 && je["totals"]["r1"] == 1 && je["totals"]["instances_examined"] == 93);
    CHECK(Keys(je["outputs"]) == std::vector<std::string>({"json"}) && je["outputs"]["json"]["written"] == 4 && je["outputs"]["json"]["lost"] == 1);

    // Pannes de sortie.
    const TestJson jx = TestJson::parse(OutputErrorRecord(OutputKind::EventLog, 1502, L"ReportEventW", LiveRecordContext()));
    CHECK(jx["type"] == "output_error" && jx["output"] == "eventlog" && jx["error_code"] == 1502 && jx["failed_call"] == "ReportEventW");
    const TestJson jy = TestJson::parse(OutputRestoredRecord(OutputKind::Json, 2, LiveRecordContext()));
    CHECK(jy["type"] == "output_restored" && jy["output"] == "json" && jy["lost"] == 2 && jy["timestamp_utc"] == "2026-11-29T12:00:00.000Z");
}

void TestEventRecords()
{
    const std::vector<Finding> findings = ReplayFindings(L"det-01-scenario.jsonl");
    const Alert* r1 = AlertAt(findings, 0);
    const Alert* r2 = AlertAt(findings, 1);
    const Alert* r3 = AlertAt(findings, 2);
    if (!r1 || !r2 || !r3) {
        CHECK(false);
        return;
    }
    const std::string json1 = AlertRecord(*r1, ReplayRecordContext(3));
    const EventRecord e1 = AlertEvent(*r1, json1);
    CHECK(e1.id == 101 && e1.level == EventLevel::Warning && e1.strings.size() == 7);
    if (e1.strings.size() == 7) {
        CHECK_EQ(e1.strings[0], L"WS-TEST-0001");
        CHECK_EQ(e1.strings[1], L"R1");
        CHECK_EQ(e1.strings[2], L"moyenne");
        CHECK_EQ(e1.strings[3], L"rejeu");
        CHECK_EQ(e1.strings[4], L"2026-11-30T09:00:10.000Z");
        CHECK_EQ(e1.strings[5], L"Exécutable non signé sous %TEMP%");
        CHECK_EQ(e1.strings[6], Utf8ToWide(json1).value_or(L"?"));
    }
    const EventRecord e2 = AlertEvent(*r2, AlertRecord(*r2, ReplayRecordContext(4)));
    const EventRecord e3 = AlertEvent(*r3, AlertRecord(*r3, ReplayRecordContext(4)));
    CHECK(e2.id == 102 && e2.level == EventLevel::Warning);
    CHECK(e3.id == 103 && e3.level == EventLevel::Error && e3.strings.size() == 7 && e3.strings[2] == L"haute");

    const std::vector<Finding> det03 = ReplayFindings(L"det-03-signature-indeterminee.jsonl");
    const std::vector<Finding> det08 = ReplayFindings(L"det-08-dossiers.jsonl");
    const Note* undetermined = NoteAt(det03, 0);
    const Note* invalid = nullptr;
    for (const Finding& finding : det08) {
        invalid = invalid ? invalid : std::get_if<Note>(&finding);
    }
    CHECK(undetermined && invalid && invalid->kind == NoteKind::SignatureInvalid);
    if (undetermined && invalid) {
        const std::string noteJson = NoteRecord(*undetermined, ReplayRecordContext(3));
        const EventRecord n1 = NoteEvent(*undetermined, noteJson);
        CHECK(n1.id == 110 && n1.level == EventLevel::Information && n1.strings.size() == 5);
        CHECK(n1.strings.size() == 5 && n1.strings[0] == L"WS-TEST-N0001" && n1.strings[1] == L"rejeu" &&
              n1.strings[4] == Utf8ToWide(noteJson).value_or(L"?"));
        const EventRecord n2 = NoteEvent(*invalid, NoteRecord(*invalid, ReplayRecordContext(2)));
        CHECK(n2.id == 111 && n2.level == EventLevel::Information && n2.strings[0] == L"WS-TEST-N0001");
    }

    SessionStartInfo info;
    info.origin = Origin::Live;
    info.version = L"0.5.0";
    info.build = L"Release, x64, test";
    info.intervalSeconds = 2;
    info.keys = {L"HKCU\\Software\\WinSentinel.Essai"};
    info.testKey = true;
    info.folders = TestContext().folders;
    const EventRecord start = SessionStartEvent(info, L"WS-TEST", "{}");
    CHECK(start.id == 100 && start.level == EventLevel::Information && start.strings.size() == 5);
    if (start.strings.size() == 5) {
        CHECK_EQ(start.strings[1], L"réel");
        CHECK_EQ(start.strings[2], L"WinSentinel 0.5.0 (Release, x64, test)");
        CHECK_EQ(start.strings[3],
                 L"Surveillance réelle des processus et de 1 clé, une lecture toutes les 2 s jusqu'à Ctrl+C. Fenêtre de corrélation "
                 L"(R3) : 120 s. Clé d'essai HKCU\\Software\\WinSentinel.Essai surveillée à la place des clés Run.\r\n"
                 L"Dossiers surveillés (R1) : %TEMP% = C:\\Users\\user\\AppData\\Local\\Temp ; %APPDATA% = "
                 L"C:\\Users\\user\\AppData\\Roaming.");
    }

    SessionEndInfo end;
    end.ending = "duration";
    end.totals = {16, 1, 0, 1, 0, 1, 1, 1, 0, 93};
    end.json = {true, 4, 0};
    end.eventLog = {true, 4, 0};
    const EventRecord last = SessionEndEvent(end, L"WS-TEST", "{}");
    CHECK(last.id == 199 && last.level == EventLevel::Information && last.strings.size() == 4);
    if (last.strings.size() == 4) {
        CHECK_EQ(last.strings[1], L"fin de la durée prévue");
        CHECK_EQ(last.strings[2], L"16 lectures ; 1 ajout, 0 modification, 1 suppression ; 0 erreur de lecture.\r\n"
                                  L"Alertes : R1 1, R2 1, R3 1 ; 0 note ; 93 instances de processus examinées.\r\n"
                                  L"Journaux, avant cet enregistrement : JSON 4 enregistrements écrits, 0 perdu ; journal "
                                  L"Windows 4 événements publiés, 0 perdu.");
    }
    const EventRecord jsonError = JsonErrorEvent(L"WS-TEST", L"C:\\preuves\\e5.jsonl", 112, L"WriteFile", "{}");
    CHECK(jsonError.id == 120 && jsonError.level == EventLevel::Error && jsonError.strings.size() == 4 &&
          jsonError.strings[2] == L"[WriteFile, erreur 112]");
    const EventRecord jsonRestored = JsonRestoredEvent(L"WS-TEST", L"C:\\preuves\\e5.jsonl", 2, "{}");
    CHECK(jsonRestored.id == 121 && jsonRestored.level == EventLevel::Information && jsonRestored.strings[2] == L"2");

    // Troncature des chaînes d'insertion, sans couper une paire de substituts.
    const std::wstring limit(kMaxInsertionChars, L'a');
    CHECK(LimitInsertion(limit) == limit);
    const std::wstring cut = LimitInsertion(limit + L"b");
    CHECK(cut.substr(0, kMaxInsertionChars) == limit && cut.size() > kMaxInsertionChars);
    CHECK(cut.find(L"(tronqué : enregistrement complet dans le journal JSON)") != std::wstring::npos);
    const std::wstring pair = LimitInsertion(std::wstring(kMaxInsertionChars - 1, L'a') + L"\U0001F600bbb");
    CHECK(pair.substr(0, kMaxInsertionChars) == std::wstring(kMaxInsertionChars - 1, L'a') + L" ");
    Alert huge = *r1;
    huge.message = std::wstring(20'000, L'm');
    const EventRecord big = AlertEvent(huge, AlertRecord(huge, ReplayRecordContext(3)));
    CHECK(big.strings.size() == 7 && big.strings[5].size() < 20'000 && big.strings[6].size() < 20'000);
    CHECK_EQ(EventLevelName(EventLevel::Warning), L"Avertissement");
}

// Texte que l'Observateur d'événements affiche, mis en forme depuis la table de messages du binaire de test.
std::wstring FormatEventMessage(DWORD id, const std::vector<std::wstring>& inserts)
{
    std::vector<DWORD_PTR> arguments;
    for (const std::wstring& text : inserts) {
        arguments.push_back(reinterpret_cast<DWORD_PTR>(text.c_str()));
    }
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                                        GetModuleHandleW(nullptr), id, 0, reinterpret_cast<LPWSTR>(&buffer), 0,
                                        reinterpret_cast<va_list*>(arguments.data()));
    if (length == 0 || buffer == nullptr) {
        return L"<message " + std::to_wstring(id) + L" introuvable, erreur " + std::to_wstring(GetLastError()) + L">";
    }
    std::wstring text(buffer, length);
    LocalFree(buffer);
    return text;
}

void TestMessageTable()
{
    static_assert(WS_EVENT_SESSION_START == eventid::kSessionStart && WS_EVENT_ALERT_R1 == eventid::kAlertR1 &&
                      WS_EVENT_ALERT_R2 == eventid::kAlertR2 && WS_EVENT_ALERT_R3 == eventid::kAlertR3 &&
                      WS_EVENT_NOTE_UNDETERMINED == eventid::kNoteUndetermined && WS_EVENT_NOTE_INVALID == eventid::kNoteInvalid &&
                      WS_EVENT_JSON_ERROR == eventid::kJsonError && WS_EVENT_JSON_RESTORED == eventid::kJsonRestored &&
                      WS_EVENT_SESSION_END == eventid::kSessionEnd,
                  "Messages.mc et EventRecord.h divergent");

    const std::vector<std::wstring> alert = {L"ID", L"R3", L"haute", L"rejeu", L"2026-11-30T09:00:15.000Z", L"Message", L"{json}"};
    const std::wstring alertText = L"Alerte ID : R3, sévérité haute (rejeu)\r\nMessage\r\nObservation : 2026-11-30T09:00:15.000Z\r\n"
                                   L"\r\nEnregistrement JSON :\r\n{json}";
    for (const DWORD id : {101u, 102u, 103u}) {
        CHECK_EQ(FormatEventMessage(id, alert), alertText);
    }
    const std::vector<std::wstring> note = {L"N", L"réel", L"T", L"M", L"{j}"};
    for (const DWORD id : {110u, 111u}) {
        CHECK_EQ(FormatEventMessage(id, note), L"Note N, sans alerte (réel)\r\nM\r\nObservation : T\r\n\r\nEnregistrement JSON :\r\n{j}");
    }
    CHECK_EQ(FormatEventMessage(100, {L"S", L"réel", L"V", L"P", L"J"}),
             L"Début de session WinSentinel S (réel).\r\nV\r\nP\r\n\r\nEnregistrement JSON :\r\nJ");
    CHECK_EQ(FormatEventMessage(199, {L"S", L"E", L"B", L"J"}), L"Fin de session WinSentinel S : E.\r\nB\r\n\r\nEnregistrement JSON :\r\nJ");
    CHECK_EQ(FormatEventMessage(120, {L"S", L"F", L"D", L"J"}),
             L"Journal JSON en erreur : F D\r\nSession S. Les enregistrements suivants seront retentés ; ils restent publiés dans "
             L"ce journal.\r\n\r\nEnregistrement JSON :\r\nJ");
    CHECK_EQ(FormatEventMessage(121, {L"S", L"F", L"N", L"J"}),
             L"Journal JSON rétabli : F\r\nSession S. Enregistrements perdus pendant la panne : N.\r\n\r\nEnregistrement JSON :\r\nJ");
    // Un texte inséré n'est pas réinterprété : « %1 » ou « %TEMP% » dans une donnée restent tels quels.
    CHECK_EQ(FormatEventMessage(110, {L"%1", L"%TEMP%", L"%2", L"%%", L"%0"}),
             L"Note %1, sans alerte (%TEMP%)\r\n%%\r\nObservation : %2\r\n\r\nEnregistrement JSON :\r\n%0");
    CHECK(FormatEventMessage(150, {}).rfind(L"<message 150 introuvable", 0) == 0);
}

void TestEventSourceCheck()
{
    Environment environment;
    environment.Set(L"AGENT", L"C:\\Agent");
    const std::wstring own = L"c:\\agent\\WINSENTINEL.exe";
    const auto key = [](KeyStatus status, std::vector<RegistryValue> values = {}) {
        return Key(kEventSourceKey, status, 100, std::move(values));
    };

    KeySnapshot unreadable = key(KeyStatus::Error);
    unreadable.errorCode = 5;
    unreadable.failedCall = L"RegOpenKeyExW";
    const RegistrationCheck denied = CheckEventSource(unreadable, own, environment, {});
    CHECK(denied.status == SourceRegistration::Unreadable && denied.errorCode == 5 && denied.failedCall == L"RegOpenKeyExW");
    CHECK(CheckEventSource(key(KeyStatus::Absent), own, environment, {}).status == SourceRegistration::NotRegistered);
    CHECK(CheckEventSource(key(KeyStatus::Present, {Value(L"TypesSupported", REG_DWORD, L"07000000")}), own, environment, {}).status ==
          SourceRegistration::NoMessageFile);
    CHECK(CheckEventSource(key(KeyStatus::Present, {Value(L"EventMessageFile", REG_SZ, L"  ")}), own, environment, {}).status ==
          SourceRegistration::NoMessageFile);

    const RegistrationCheck expanded =
        CheckEventSource(key(KeyStatus::Present, {Value(L"EventMessageFile", REG_EXPAND_SZ, L"%AGENT%\\WinSentinel.exe")}), own, environment, {});
    CHECK(expanded.status == SourceRegistration::Registered && expanded.messageFile == L"%AGENT%\\WinSentinel.exe");
    CHECK(CheckEventSource(key(KeyStatus::Present, {Value(L"eventmessagefile", REG_SZ,
                                                          L"C:\\Windows\\EventLogMessages.dll; C:\\Agent\\.\\WinSentinel.exe")}),
                           own, environment, {}).status == SourceRegistration::Registered);
    const RegistrationCheck other =
        CheckEventSource(key(KeyStatus::Present, {Value(L"EventMessageFile", REG_SZ, L"C:\\Ancien\\WinSentinel.exe")}), own, environment, {});
    CHECK(other.status == SourceRegistration::OtherMessageFile && other.messageFile == L"C:\\Ancien\\WinSentinel.exe");
    // REG_SZ : la variable n'est pas développée, le fichier ne correspond donc pas.
    CHECK(CheckEventSource(key(KeyStatus::Present, {Value(L"EventMessageFile", REG_SZ, L"%AGENT%\\WinSentinel.exe")}), own, environment, {})
              .status == SourceRegistration::OtherMessageFile);
}

void TestJournalDispatch()
{
    const std::vector<Finding> findings = ReplayFindings(L"det-01-scenario.jsonl");  // R1, R2, R3
    if (findings.size() != 3) {
        CHECK(false);
        return;
    }
    SessionStartInfo start;
    start.origin = Origin::Live;
    start.version = L"0.5.0";

    MemorySink json(OutputKind::Json);
    MemorySink events(OutputKind::EventLog);
    Journal journal(L"WS-TEST", L"", L"C:\\preuves\\e5.jsonl", JournalClock);
    journal.AddSink(json);
    journal.AddSink(events);
    CHECK(journal.active());
    CHECK_EQ(journal.SessionStart(start), L"");
    CHECK_EQ(journal.Publish(findings[0]), L"");

    // Panne du fichier JSON : signalée une fois, consignée dans le journal Windows (120), sans arrêter la suite.
    json.failing = true;
    CHECK_EQ(journal.Publish(findings[1]), L"2026-11-29T12:00:00.000Z  [réel]   SORTIE EN ERREUR   Journal JSON  [WriteFile, erreur 112]\n"
                                           L"        Enregistrement perdu ; les suivants seront retentés, la détection continue.\n");
    CHECK_EQ(journal.Publish(findings[2]), L"");
    json.failing = false;
    CHECK_EQ(journal.Publish(findings[0]),
             L"2026-11-29T12:00:00.000Z  [réel]   SORTIE RÉTABLIE    Journal JSON : 2 enregistrements perdus pendant la panne.\n");

    CHECK(RecordTypes(json) == std::vector<std::string>({"session_start", "alert", "alert", "output_restored"}));
    if (json.records.size() == 4) {
        const TestJson restored = TestJson::parse(json.records[3].json);
        CHECK(restored["output"] == "json" && restored["lost"] == 2);
    }
    CHECK(EventIds(events) == std::vector<int>({100, 101, 102, 120, 103, 101, 121}));
    if (events.records.size() == 7 && events.records[3].event) {
        CHECK_EQ(events.records[3].event->strings[1], L"C:\\preuves\\e5.jsonl");
        CHECK_EQ(events.records[3].event->strings[2], L"[WriteFile, erreur 112]");
    }
    const OutputCount jsonCount = journal.Count(OutputKind::Json);
    const OutputCount eventCount = journal.Count(OutputKind::EventLog);
    CHECK(jsonCount.active && jsonCount.written == 4 && jsonCount.lost == 2);
    CHECK(eventCount.active && eventCount.written == 7 && eventCount.lost == 0);
    CHECK(journal.LostAny());

    // Fin de session : comptes arrêtés avant son propre enregistrement.
    SessionEndInfo end;
    end.ending = "duration";
    CHECK_EQ(journal.SessionEnd(end), L"");
    if (json.records.size() == 5) {
        const TestJson last = TestJson::parse(json.records[4].json);
        CHECK(last["type"] == "session_end" && last["outputs"]["json"]["written"] == 4 && last["outputs"]["json"]["lost"] == 2);
        CHECK(last["outputs"]["eventlog"]["published"] == 7 && last["outputs"]["eventlog"]["lost"] == 0);
    }
    CHECK_EQ(journal.Summary(), L"Journaux : JSON 5 enregistrements écrits, 2 perdus ; journal Windows 8 événements publiés, 0 perdu.\n");

    // Panne du journal Windows : consignée dans le fichier JSON seulement (pas d'événement pour elle-même).
    MemorySink json2(OutputKind::Json);
    MemorySink events2(OutputKind::EventLog);
    Journal second(L"WS-TEST", L"", L"C:\\preuves\\e5.jsonl", JournalClock);
    second.AddSink(json2);
    second.AddSink(events2);
    events2.failing = true;
    events2.failureToReport = {1502, L"ReportEventW"};
    CHECK(second.Publish(findings[0]).find(L"SORTIE EN ERREUR   Journal Windows  [ReportEventW, erreur 1502]") != std::wstring::npos);
    events2.failing = false;
    CHECK_EQ(second.Publish(findings[1]),
             L"2026-11-29T12:00:00.000Z  [réel]   SORTIE RÉTABLIE    Journal Windows : 1 enregistrement perdu pendant la panne.\n");
    CHECK(RecordTypes(json2) == std::vector<std::string>({"alert", "output_error", "alert", "output_restored"}));
    if (json2.records.size() == 4) {
        const TestJson error = TestJson::parse(json2.records[1].json);
        CHECK(error["output"] == "eventlog" && error["error_code"] == 1502 && error["failed_call"] == "ReportEventW");
        CHECK(!json2.records[1].event);
    }
    CHECK(EventIds(events2) == std::vector<int>({102}));
    CHECK(second.Count(OutputKind::EventLog).lost == 1 && second.Count(OutputKind::Json).lost == 0);
    CHECK_EQ(second.Summary(), L"Journaux : JSON 4 enregistrements écrits, 0 perdu ; journal Windows 1 événement publié, 1 perdu.\n");

    // Les deux sorties en panne : deux signalements, la détection continue, tout est compté comme perdu.
    MemorySink json3(OutputKind::Json);
    MemorySink events3(OutputKind::EventLog);
    json3.failing = true;
    events3.failing = true;
    Journal third(L"WS-TEST", L"", L"", JournalClock);
    third.AddSink(json3);
    third.AddSink(events3);
    CHECK(Occurrences(third.Publish(findings[0]), L"SORTIE EN ERREUR") == 2);
    CHECK(third.Count(OutputKind::Json).lost == 2 && third.Count(OutputKind::EventLog).lost == 2 && third.LostAny());

    Journal none(L"WS-TEST", L"", L"", JournalClock);
    CHECK(!none.active() && !none.LostAny());
}

// Journal de « --replay <fichier> --json … --eventlog », avec des valeurs fixes pour la machine, le compte et
// les heures réelles. `console` reçoit le texte affiché (diagnostics des journaux compris).
std::string ReplayJournal(const wchar_t* file, std::wstring* console = nullptr, MemorySink* eventsOut = nullptr)
{
    const ReplayParseResult parsed = LoadReplayFile((DataDirectory() / file).wstring());
    const DetectionContext context = ReplayContext(parsed, 120 * kTicksPerSecond, L"WS-TEST");
    MemorySink json(OutputKind::Json);
    MemorySink localEvents(OutputKind::EventLog);
    MemorySink& events = eventsOut ? *eventsOut : localEvents;
    Journal journal(L"WS-TEST", file, L"C:\\Users\\user\\Desktop\\WinSentinel\\preuves-etape5\\e5-journal.jsonl", JournalClock);
    journal.AddSink(json);
    journal.AddSink(events);

    SessionStartInfo start;
    start.origin = Origin::Replay;
    start.startedAt = JournalClock();
    start.version = L"0.5.0";
    start.build = L"Release, x64, test";
    start.host = L"VM-TEST";
    start.user = L"user";
    start.windowSeconds = 120;
    start.folders = context.folders;
    start.jsonPath = L"C:\\Users\\user\\Desktop\\WinSentinel\\preuves-etape5\\e5-journal.jsonl";
    start.eventLog = true;
    start.replayStates = parsed.states.size();
    std::wstring text = journal.SessionStart(start);

    ReplayOutcome outcome;
    text += FormatReplay(parsed, context, 120,
                         [&](const Finding& finding, std::size_t line) { return journal.Publish(finding, line); }, &outcome);
    SessionEndInfo end;
    end.endedAt = JournalClock();
    end.ending = "complete";
    end.totals = ToSessionTotals(outcome.totals, outcome.instancesExamined);
    text += journal.SessionEnd(end);
    if (console) {
        *console = text;
    }
    std::string lines;
    for (const OutputRecord& record : json.records) {
        lines += record.json + "\n";
    }
    return lines;
}

// Avec WINSENTINEL_TESTS_DUMP=<dossier>, écrit aussi le journal JSON de chaque rejeu (<nom>.jsonl).
void DumpReplayJournals()
{
    wchar_t directory[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"WINSENTINEL_TESTS_DUMP", directory, MAX_PATH) == 0) {
        return;
    }
    for (const wchar_t* file : kReplayFiles) {
        std::ofstream out(std::filesystem::path(directory) / std::filesystem::path(file).filename(), std::ios::binary);
        out << ReplayJournal(file);
    }
}

// Journaux de référence (TESTS/DATA/attendu-json) : la procédure de recette compare les alertes et notes du
// journal produit dans la VM à ces fichiers.
void TestReplayJournals()
{
    for (const wchar_t* file : kReplayFiles) {
        const std::filesystem::path expectedPath =
            DataDirectory() / L"attendu-json" / std::filesystem::path(file).replace_extension(L".jsonl");
        std::wstring console;
        MemorySink events(OutputKind::EventLog);
        const std::string journal = ReplayJournal(file, &console, &events);
        CheckEqual(Utf8ToWide(journal).value_or(L"<non UTF-8>"), Utf8ToWide(ReadFileBytes(expectedPath.wstring())).value_or(L"<absent>"),
                   "journal JSON identique à TESTS/DATA/attendu-json", __FILE__, __LINE__);
        // Console inchangée par les journaux quand ils fonctionnent ; un événement par enregistrement.
        CheckEqual(console, ReplayReport(file), "affichage du rejeu inchangé avec --json et --eventlog", __FILE__, __LINE__);
        std::size_t lines = 0;
        for (const char c : journal) {
            lines += c == '\n' ? 1 : 0;
        }
        CHECK(events.records.size() == lines);
        // Chaque journal produit passe la relecture stricte de l'export.
        const JournalExport exported = ExportJournal(journal);
        CheckEqual(exported.ok ? std::wstring(L"accepté") : exported.error, L"accepté", "journal accepté par --export", __FILE__, __LINE__);
    }
}

OutputRecord Line(const char* json)
{
    OutputRecord record;
    record.json = json;
    return record;
}

// Fichier JSON réel : ajout, partage, refus et échecs d'écriture, dans le dossier temporaire du test.
void TestJsonFileSink(const TempDirectory& temp)
{
    const std::wstring path = temp.path() + L"\\journal.jsonl";
    OutputFailure failure;
    {
        FileFailure open;
        const std::unique_ptr<JsonFileSink> sink = OpenJsonFile(path, open);
        CHECK(sink != nullptr);
        if (sink) {
            CHECK(sink->Write(Line("{\"type\":\"a\"}"), failure));
            CHECK(sink->Write(Line("{\"type\":\"b\"}"), failure));
            // Lecture possible pendant l'écriture ; deuxième écrivain refusé.
            const UniqueHandle reader(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
            CHECK(reader.valid());
            FileFailure second;
            CHECK(OpenJsonFile(path, second) == nullptr && second.code == ERROR_SHARING_VIOLATION && second.call == L"CreateFileW");
        }
    }
    CHECK(ReadFileBytes(path) == "{\"type\":\"a\"}\n{\"type\":\"b\"}\n");  // ni BOM ni CR
    {
        FileFailure open;
        const std::unique_ptr<JsonFileSink> sink = OpenJsonFile(path, open);
        CHECK(sink && sink->Write(Line("{\"type\":\"c\"}"), failure));
    }
    CHECK(ReadFileBytes(path) == "{\"type\":\"a\"}\n{\"type\":\"b\"}\n{\"type\":\"c\"}\n");  // ajout, sans troncature

    // Dernière ligne interrompue : l'enregistrement suivant repart à la ligne.
    const std::wstring partial = temp.path() + L"\\partiel.jsonl";
    CHECK(WriteFileBytes(partial, "{\"type\":\"x\""));
    {
        FileFailure open;
        const std::unique_ptr<JsonFileSink> sink = OpenJsonFile(partial, open);
        CHECK(sink && sink->Write(Line("{\"type\":\"y\"}"), failure));
    }
    CHECK(ReadFileBytes(partial) == "{\"type\":\"x\"\n{\"type\":\"y\"}\n");

    // Refus à l'ouverture.
    FileFailure missing;
    CHECK(OpenJsonFile(temp.path() + L"\\absent\\j.jsonl", missing) == nullptr && missing.code == ERROR_PATH_NOT_FOUND &&
          missing.call == L"CreateFileW");
    CHECK_EQ(FailureText(missing), L"[CreateFileW, erreur 3]");
    FileFailure directory;
    CHECK(OpenJsonFile(temp.path(), directory) == nullptr && directory.code == ERROR_ACCESS_DENIED);
    const std::wstring readOnly = temp.path() + L"\\lecture-seule.jsonl";
    CHECK(WriteFileBytes(readOnly, "{\"type\":\"a\"}\n") && SetFileAttributesW(readOnly.c_str(), FILE_ATTRIBUTE_READONLY));
    FileFailure denied;
    CHECK(OpenJsonFile(readOnly, denied) == nullptr && denied.code == ERROR_ACCESS_DENIED);
    SetFileAttributesW(readOnly.c_str(), FILE_ATTRIBUTE_NORMAL);
    const std::wstring foreign = temp.path() + L"\\notes.txt";
    CHECK(WriteFileBytes(foreign, "notes personnelles\n"));
    FileFailure refused;
    CHECK(OpenJsonFile(foreign, refused) == nullptr && refused.call.empty() &&
          refused.reason == L"le fichier existe et ne commence pas comme un journal WinSentinel ({\"type\":\"…) : rien n'y est ajouté.");
    CHECK(ReadFileBytes(foreign) == "notes personnelles\n");

    // Échec réel d'écriture : tube dont l'extrémité de lecture est fermée.
    HANDLE readEnd = nullptr;
    HANDLE writeEnd = nullptr;
    CHECK(CreatePipe(&readEnd, &writeEnd, nullptr, 0) != FALSE);
    if (readEnd != nullptr && writeEnd != nullptr) {
        CloseHandle(readEnd);
        JsonFileSink broken{UniqueHandle(writeEnd)};
        OutputFailure pipeFailure;
        CHECK(!broken.Write(Line("{\"type\":\"a\"}"), pipeFailure));
        CHECK(pipeFailure.call == L"WriteFile" && (pipeFailure.code == ERROR_NO_DATA || pipeFailure.code == ERROR_BROKEN_PIPE));
    }
}

std::string ReplaceOnce(std::string text, const std::string& from, const std::string& to)
{
    const std::size_t at = text.find(from);
    CHECK(at != std::string::npos && text.find(from, at + 1) == std::string::npos);
    if (at != std::string::npos) {
        text.replace(at, from.size(), to);
    }
    return text;
}

void TestJournalExport(const TempDirectory& temp)
{
    const std::string journal = ReplayJournal(L"det-01-scenario.jsonl");
    const JournalExport ok = ExportJournal(journal);
    CHECK(ok.ok && ok.records == 5 && ok.alerts == 3 && ok.notes == 0 && ok.sessions == 1 && ok.outputEvents == 0);
    if (ok.ok) {
        const TestJson array = TestJson::parse(ok.array);
        CHECK(array.is_array() && array.size() == 5);
        // Mêmes objets, dans le même ordre et avec les champs dans le même ordre.
        std::size_t start = 0;
        for (std::size_t i = 0; i < array.size() && start < journal.size(); ++i) {
            const std::size_t end = journal.find('\n', start);
            CHECK(TestJson::parse(journal.substr(start, end - start)).dump() == array[i].dump());
            start = end + 1;
        }
        CHECK(ok.array.back() == '\n' && ok.array.find("\n  {\n    \"type\": \"session_start\"") != std::string::npos);
    }
    CHECK(ExportJournal("").ok && ExportJournal("").array == "[]\n");

    CHECK_EQ(ExportJournal("\xEF\xBB\xBF" + journal).error,
             L"ligne 1 : indicateur d'ordre des octets (BOM) en tête : le journal a été réenregistré par un autre programme");
    CHECK_EQ(ExportJournal(journal.substr(0, journal.size() - 1)).error, L"ligne 5 : ligne incomplète, sans fin de ligne (écriture interrompue ?)");
    CHECK_EQ(ExportJournal(journal + "\n").error, L"ligne 6 : ligne vide");
    CHECK(ExportJournal("{\"type\":\n").error.rfind(L"ligne 1 : JSON invalide à l'octet ", 0) == 0);
    CHECK_EQ(ExportJournal("[1]\n").error, L"ligne 1 : un enregistrement doit être un objet JSON");
    CHECK_EQ(ExportJournal("{\"type\":\"x\",\"session\":\"S\",\"recorded_utc\":\"2026-11-29T12:00:00.000Z\"}\n").error,
             L"ligne 1 : type d'enregistrement inconnu « x »");
    CHECK_EQ(ExportJournal("{\"type\":\"a\",\"type\":\"b\"}\n").error, L"ligne 1 : champ JSON répété « type »");
    CHECK_EQ(ExportJournal("{\"type\":\"\xC3\x28\"}\n").error, L"ligne 1 : texte UTF-8 invalide");
    CHECK_EQ(ExportJournal(ReplaceOnce(journal, "\"severity\":\"high\"", "\"severity\":\"critical\"")).error,
             L"ligne 4 : valeur inattendue « critical » dans « severity »");
    CHECK_EQ(ExportJournal(ReplaceOnce(journal, "\"alert_id\":\"WS-TEST-0003\",", "")).error, L"ligne 4 : champ obligatoire absent « alert_id »");
    CHECK_EQ(ExportJournal(ReplaceOnce(journal, "\"timestamp_utc\":\"2026-11-30T09:00:15.000Z\",\"rule_id\":\"R3\"",
                                       "\"timestamp_utc\":\"2026-13-30T09:00:15.000Z\",\"rule_id\":\"R3\""))
                 .error,
             L"ligne 4 : date invalide dans « timestamp_utc » : « 2026-13-30T09:00:15.000Z »");
    CHECK_EQ(ExportJournal(ReplaceOnce(journal, "\"related_alerts\":[\"WS-TEST-0001\",\"WS-TEST-0002\"]", "\"related_alerts\":\"WS-TEST-0001\"")).error,
             L"ligne 4 : le champ « related_alerts » doit être un tableau");
    CHECK_EQ(ExportJournal(ReplaceOnce(journal, "\"states\":3},\"recorded_utc\":\"2026-11-29T12:00:00.000Z\"",
                                       "\"states\":3},\"recorded_utc\":12"))
                 .error,
             L"ligne 1 : le champ « recorded_utc » doit être une chaîne");

    // Fichier d'export : jamais d'écrasement.
    const std::wstring target = temp.path() + L"\\export.json";
    FileFailure created;
    CHECK(WriteNewFile(target, ok.array, created) && ReadFileBytes(target) == ok.array);
    FileFailure exists;
    CHECK(!WriteNewFile(target, "[]\n", exists) && exists.code == ERROR_FILE_EXISTS && exists.call == L"CreateFileW");
    CHECK(ReadFileBytes(target) == ok.array);

    // Relecture bornée.
    std::string content;
    FileFailure read;
    CHECK(ReadWholeFile(target, ok.array.size(), content, read) && content == ok.array);
    FileFailure tooBig;
    CHECK(!ReadWholeFile(target, ok.array.size() - 1, content, tooBig) && !tooBig.reason.empty());
    FileFailure absent;
    CHECK(!ReadWholeFile(temp.path() + L"\\absent.jsonl", 100, content, absent) && absent.code == ERROR_FILE_NOT_FOUND);
}

// Observation O4 : un nom de valeur plus large que sa colonne occupe sa propre ligne.
void TestValuesDisplay()
{
    const std::wstring longName = L"MicrosoftEdgeAutoLaunch_8714F0D917266FE3AFB7F8BB98EEBC18";
    const std::wstring data = L"\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --no-startup-window";
    const std::wstring type = L" REG_SZ" + std::wstring(9, L' ');
    CHECK_EQ(FormatValues({Value(longName.c_str(), REG_SZ, data.c_str())}),
             L"        " + longName + L"\n        " + std::wstring(30, L' ') + type + data + L"\n");
    const std::wstring thirty(30, L'n');
    CHECK_EQ(FormatValues({Value(thirty.c_str(), REG_SZ, L"x")}), L"        " + thirty + type + L"x\n");
    CHECK_EQ(FormatValues({Value(L"OneDrive", REG_SZ, L"x")}), L"        OneDrive" + std::wstring(22, L' ') + type + L"x\n");
}

// Interface graphique (WinSentinel.Gui/ViewModel.cpp) : lignes des tableaux, teintes, détails, filtre et tri,
// sans ouvrir de fenêtre.
void TestGuiProcessRows()
{
    ProcessObservation demo;
    demo.pid = 4242;
    demo.parentPid = 2404;
    demo.name = L"WinSentinelDemo.exe";
    demo.creationTime = ParseIsoUtc(L"2026-11-30T09:00:08Z");
    demo.imagePath = L"C:\\Users\\user\\AppData\\Local\\Temp\\WinSentinelDemo.exe";
    demo.processRead.status = ReadStatus::Ok;
    demo.image.hashRead.status = ReadStatus::Ok;
    demo.image.sha256 = std::wstring(64, L'A');
    demo.image.signature = {SignatureStatus::Unsigned, SignatureSource::None, 0x800B0100, L"WinVerifyTrust"};

    TableRow row = ProcessRow(demo);
    CHECK(row.cells.size() == 8);
    CHECK_EQ(row.cells[0], L"4242");
    CHECK_EQ(row.cells[1], L"2404");
    CHECK_EQ(row.cells[3], L"OK");
    CHECK_EQ(row.cells[4], L"ABSENTE");
    CHECK_EQ(row.cells[5], L"2026-11-30T09:00:08.000Z");
    CHECK_EQ(row.cells[6], std::wstring(64, L'A'));
    CHECK(row.tone == RowTone::Warning);
    CHECK(row.detail.find(L"ABSENTE  [WinVerifyTrust, code 0x800B0100]") != std::wstring::npos);
    CHECK(row.detail.find(L"Modules   : NON DEMANDÉ") != std::wstring::npos);

    demo.image.signature = {SignatureStatus::Valid, SignatureSource::Catalog, 0, L""};
    row = ProcessRow(demo);
    CHECK_EQ(row.cells[4], L"VALIDE (catalogue)");
    CHECK(row.tone == RowTone::Normal);
    demo.image.signature = {SignatureStatus::Invalid, SignatureSource::Embedded, 0x80096010, L"WinVerifyTrust"};
    CHECK(ProcessRow(demo).tone == RowTone::Danger);
    demo.image.signature = {SignatureStatus::Undetermined, SignatureSource::None, 32, L"CreateFileW"};
    CHECK(ProcessRow(demo).tone == RowTone::Info);
    demo.processRead.status = ReadStatus::Exited;
    CHECK(ProcessRow(demo).tone == RowTone::Muted);

    // Modules lus : listés dans le détail.
    demo.processRead.status = ReadStatus::Ok;
    demo.modulesRead.status = ReadStatus::Ok;
    demo.modules = {{L"ntdll.dll", L"C:\\Windows\\SYSTEM32\\ntdll.dll"}};
    CHECK(ProcessRow(demo).detail.find(L"OK, 1 lus, 0 illisibles") != std::wstring::npos);
    CHECK(ProcessRow(demo).detail.find(L"C:\\Windows\\SYSTEM32\\ntdll.dll") != std::wstring::npos);

    // Accès refusé, sans chemin : rien à juger. Un nom trompeur est rendu visible.
    ProcessObservation denied;
    denied.pid = 640;
    denied.name = L"a\u202Eexe.txt";
    denied.processRead = {ReadStatus::AccessDenied, 5, L"OpenProcess"};
    row = ProcessRow(denied);
    CHECK_EQ(row.cells[2], L"a<U+202E>exe.txt");
    CHECK_EQ(row.cells[4], L"-");
    CHECK_EQ(row.cells[6], L"-");
    CHECK_EQ(row.cells[7], L"-");
    CHECK(row.tone == RowTone::Muted);
    CHECK(row.detail.find(L"ACCÈS REFUSÉ  [OpenProcess, erreur 5]") != std::wstring::npos);

    // Bilan de l'inventaire, comme celui de --inventory.
    demo.image.signature = {SignatureStatus::Valid, SignatureSource::Catalog, 0, L""};
    ProcessInventory inventory;
    inventory.snapshotTime = *ParseIsoUtc(L"2026-11-30T09:00:10Z");
    inventory.snapshot.status = ReadStatus::Ok;
    inventory.processes = {demo, denied};
    const std::wstring summary = InventorySummary(inventory);
    CHECK_EQ(summary, L"Cliché du 2026-11-30T09:00:10.000Z : 2 processus — OK 1 ACCÈS REFUSÉ 1 — SHA-256 : 1 calculés, "
                      L"0 indisponibles — Signatures : VALIDE 1 NON VÉRIFIÉE 1");
    inventory.snapshot = {ReadStatus::Failed, 18, L"Process32NextW"};
    CHECK(InventorySummary(inventory).find(L"inventaire partiel  [Process32NextW, erreur 18]") != std::wstring::npos);
}

void TestGuiFileAndStartupRows()
{
    FileIdentity identity;
    identity.hashRead.status = ReadStatus::Ok;
    identity.sha256 = std::wstring(64, L'B');
    identity.signature = {SignatureStatus::Valid, SignatureSource::Embedded, 0, L""};
    const std::uint64_t at = *ParseIsoUtc(L"2026-12-03T10:00:00Z");
    TableRow row = FileRow(L"C:\\Mes essais\\l'outil.exe", identity, at);
    CHECK_EQ(row.cells[0], L"2026-12-03T10:00:00.000Z");
    CHECK_EQ(row.cells[3], L"VALIDE (signature intégrée)");
    CHECK(row.tone == RowTone::Normal);
    CHECK(row.detail.find(L"Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\\Mes essais\\l''outil.exe'") != std::wstring::npos);
    CHECK(row.detail.find(L"Get-AuthenticodeSignature -LiteralPath 'C:\\Mes essais\\l''outil.exe'") != std::wstring::npos);

    FileIdentity locked;
    locked.hashRead = {ReadStatus::Failed, 32, L"CreateFileW"};
    locked.signature = {SignatureStatus::Undetermined, SignatureSource::None, 32, L"CreateFileW"};
    row = FileRow(L"C:\\x.exe", locked, at);
    CHECK_EQ(row.cells[2], L"indisponible, ÉCHEC  [CreateFileW, erreur 32]");
    CHECK(row.tone == RowTone::Danger);

    CHECK_EQ(PowerShellQuote(L"C:\\a b\\c.exe"), L"'C:\\a b\\c.exe'");
    CHECK_EQ(PowerShellQuote(L"x\u2019y"), L"'x\u2019\u2019y'");

    StartupItem service;
    service.name = L"Spooler";
    service.label = L"Spouleur d'impression";
    service.status = L"en cours";
    service.detail = L"démarrage automatique ; compte LocalSystem";
    service.command = L"C:\\Windows\\System32\\spoolsv.exe";
    row = StartupRow(service);
    CHECK(row.cells.size() == 5);
    CHECK_EQ(row.cells[4], L"C:\\Windows\\System32\\spoolsv.exe");
    CHECK(row.tone == RowTone::Normal);
    CHECK(row.detail.find(L"Source        : service") != std::wstring::npos);
    service.detail = L"configuration illisible [QueryServiceConfigW, erreur 5]";
    CHECK(StartupRow(service).tone == RowTone::Danger);
    service.detail = L"désactivé ; compte LocalSystem";
    CHECK(StartupRow(service).tone == RowTone::Muted);

    StartupItem task;
    task.source = StartupSource::Task;
    task.name = L"\\Microsoft\\Essai";
    task.status = L"prête";
    task.detail = L"désactivée";
    row = StartupRow(task);
    CHECK_EQ(row.cells[4], L"(aucune commande)");
    CHECK(row.tone == RowTone::Muted);
}

void TestGuiRunKeyRows()
{
    KeySnapshot present;
    present.key = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    present.status = KeyStatus::Present;
    present.observedAt = *ParseIsoUtc(L"2026-11-30T09:00:00Z");
    present.values = {Value(L"Demo", REG_SZ, L"\"C:\\Temp\\demo.exe\" /x"), Value(L"", REG_SZ, L"demo.exe"),
                      Value(L"Bin", REG_BINARY, L"0102")};
    KeySnapshot absent;
    absent.key = L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
    absent.status = KeyStatus::Absent;
    absent.observedAt = present.observedAt;
    KeySnapshot failed;
    failed.key = L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run";
    failed.status = KeyStatus::Error;
    failed.errorCode = 5;
    failed.failedCall = L"RegOpenKeyExW";

    const std::vector<TableRow> rows = RunKeyRows({present, absent, failed}, Environment{});
    CHECK(rows.size() == 5);
    if (rows.size() != 5) {
        return;
    }
    CHECK_EQ(rows[0].cells[1], L"PRÉSENTE, 3 valeurs");
    CHECK_EQ(rows[0].cells[2], L"Demo");
    CHECK_EQ(rows[0].cells[3], L"REG_SZ");
    CHECK_EQ(rows[0].cells[5], L"C:\\Temp\\demo.exe");
    CHECK(rows[0].tone == RowTone::Normal);
    CHECK(rows[0].detail.find(L"C:\\Temp\\demo.exe (déterminée)") != std::wstring::npos);
    CHECK_EQ(rows[1].cells[2], L"(par défaut)");
    CHECK(rows[1].cells[5].rfind(L"ambiguë : ", 0) == 0);  // chemin relatif : jamais rapproché par R3
    CHECK(rows[1].tone == RowTone::Info);
    CHECK_EQ(rows[2].cells[5], L"- (type non textuel)");
    CHECK_EQ(rows[3].cells[1], L"ABSENTE");
    CHECK(rows[3].tone == RowTone::Muted);
    CHECK_EQ(rows[4].cells[1], L"ERREUR  [RegOpenKeyExW, erreur 5]");
    CHECK(rows[4].tone == RowTone::Danger);
    CHECK_EQ(RunKeysSummary({present, absent, failed}),
             L"3 clés : 1 présente(s), 1 absente(s), 1 en erreur ; 3 valeurs — lecture du 2026-11-30T09:00:00.000Z");
}

void TestGuiFindingAndJournalRows()
{
    Alert alert;
    alert.id = L"WS-X-0003";
    alert.timestamp = *ParseIsoUtc(L"2026-11-30T09:00:15Z");
    alert.rule = RuleId::R3;
    alert.severity = Severity::High;
    alert.message = L"Même exécutable lancé depuis %TEMP% et inscrit au démarrage";
    alert.source = Origin::Replay;
    TableRow row = FindingRow(alert, L"détail");
    CHECK(row.cells == std::vector<std::wstring>({L"2026-11-30T09:00:15.000Z", L"WS-X-0003", L"R3", L"haute", L"rejeu",
                                                  L"Même exécutable lancé depuis %TEMP% et inscrit au démarrage"}));
    CHECK(row.tone == RowTone::Critical);
    CHECK_EQ(row.detail, L"détail");
    alert.rule = RuleId::R1;
    alert.severity = Severity::Medium;
    alert.source = Origin::Live;
    row = FindingRow(alert, L"");
    CHECK(row.tone == RowTone::Warning);
    CHECK_EQ(row.cells[4], L"réel");
    Note note;
    note.id = L"WS-X-N0001";
    note.message = L"Signature indéterminée sous %TEMP%";
    row = FindingRow(note, L"");
    CHECK_EQ(row.cells[2], L"Note");
    CHECK_EQ(row.cells[3], L"information");
    CHECK(row.tone == RowTone::Info);

    // Journal de référence du scénario det-01 : début, R1, R2, R3, fin.
    const std::string reference = ReadFileBytes((DataDirectory() / L"attendu-json" / L"det-01-scenario.jsonl").wstring());
    std::vector<TableRow> rows = JournalRows(reference);
    CHECK(rows.size() == 5);
    if (rows.size() == 5) {
        CHECK_EQ(rows[0].cells[1], L"Début de session");
        CHECK_EQ(rows[0].cells[3], L"WS-TEST");
        CHECK_EQ(rows[0].cells[7], L"Rejeu de det-01-scenario.jsonl — WinSentinel 0.5.0, VM-TEST\\user");
        CHECK(rows[0].tone == RowTone::Muted);
        CHECK(rows[1].cells == std::vector<std::wstring>({L"2", L"Alerte", L"2026-11-30T09:00:10.000Z", L"WS-TEST-0001", L"R1",
                                                          L"moyenne", L"rejeu", L"Exécutable non signé sous %TEMP%"}));
        CHECK(rows[1].tone == RowTone::Warning);
        CHECK_EQ(rows[3].cells[4], L"R3");
        CHECK_EQ(rows[3].cells[5], L"haute");
        CHECK(rows[3].tone == RowTone::Critical);
        CHECK(rows[3].detail.find(L"\"related_alerts\": [\n    \"WS-TEST-0001\",\n    \"WS-TEST-0002\"\n  ]") != std::wstring::npos);
        CHECK_EQ(rows[4].cells[7], L"Fin : rejeu terminé — R1 1, R2 1, R3 1, notes 0");
        // Le détail garde l'ordre des champs du journal : « type » d'abord.
        CHECK(rows[1].detail.find(L"\"type\": \"alert\"") < rows[1].detail.find(L"\"alert_id\""));
    }

    // Lecture tolérante : une ligne illisible est montrée comme telle et la lecture continue.
    rows = JournalRows("{\"type\":\"alert\",\"alert_id\":\"A\",\"severity\":\"high\"}\nnot json\n\n{\"type\":\"mystery\"}\r\n");
    CHECK(rows.size() == 4);
    if (rows.size() == 4) {
        CHECK(rows[0].tone == RowTone::Critical);
        CHECK_EQ(rows[1].cells[1], L"illisible");
        CHECK(rows[1].tone == RowTone::Danger);
        CHECK(rows[1].detail.find(L"not json") != std::wstring::npos);
        CHECK_EQ(rows[2].cells[7], L"Ligne vide");
        CHECK_EQ(rows[3].cells[1], L"mystery");
        CHECK(rows[3].tone == RowTone::Danger);
    }
    // UTF-8 invalide : la ligne est refusée sans exception, l'octet fautif devient U+FFFD.
    rows = JournalRows(std::string("{\"type\":\"note\",\"message\":\"\xC3\x28\"}\n"));
    CHECK(rows.size() == 1 && rows[0].cells[1] == L"illisible" && rows[0].detail.find(L"\uFFFD") != std::wstring::npos);
    // Un caractère trompeur dans un champ du journal est rendu visible, dans la cellule comme dans le détail.
    rows = JournalRows("{\"type\":\"alert\",\"message\":\"a\u202Eb\"}");
    CHECK(rows.size() == 1 && rows[0].cells[7] == L"a<U+202E>b" && rows[0].detail.find(L"a<U+202E>b") != std::wstring::npos);
    CHECK(JournalRows("").empty());
}

void TestGuiFilterAndSort()
{
    TableRow row;
    row.cells = {L"1234", L"ÉCHEC", L"C:\\Temp\\Démo.exe"};
    CHECK(RowMatches(row, L""));
    CHECK(RowMatches(row, L"   "));
    CHECK(RowMatches(row, L"échec"));
    CHECK(RowMatches(row, L"  temp   DÉMO "));
    CHECK(RowMatches(row, L"123"));
    CHECK(!RowMatches(row, L"échec absente"));

    CHECK(CompareCells(L"9", L"10", true) < 0);
    CHECK(CompareCells(L"9", L"10", false) > 0);
    CHECK(CompareCells(L"-", L"5", true) > 0);  // sans valeur numérique : après les nombres
    CHECK(CompareCells(L"abc", L"ABD", false) < 0);
    CHECK(CompareCells(L"Élan", L"élan", false) != 0);  // même clé repliée, départagés à l'identique
    CHECK(CompareCells(L"a", L"a", false) == 0);

    CHECK_EQ(EscapeLines(L"a\u200Bb\nc\n"), L"a<U+200B>b\nc\n");
    CHECK_EQ(EscapeLines(L"x\ty"), L"x<U+0009>y");
}

}  // namespace

int wmain()
{
    (void)_setmode(_fileno(stdout), _O_U8TEXT);

    TestCommandLine();
    TestFileNameFromPath();
    TestFormatFileTimeUtc();
    TestToHexUpper();
    TestClassifyTrustResult();
    TestIsImagelessKernelProcess();
    TestToExtendedLengthPath();
    TestUtf8ToWide();
    TestEqualsIgnoreCase();
    TestEscapeForDisplay();
    TestParseIsoUtc();
    TestRegistryData();
    TestDiffKey();
    TestRunKeyTracker();
    TestReplayParser();
    TestReplayDataFiles();
    TestWindowsPath();
    TestEnvironmentExpansion();
    TestRunTarget();
    TestWatchedFolders();
    TestRuleR1();
    TestRuleR2();
    TestStartupItems();
    TestRuleR3();
    TestReplayDetectionParser();
    TestDetectionDataFiles();
    DumpReplayReports();
    TestReplayReports();
    TestJournalCommandLine();
    TestWideToUtf8();
    TestAlertJson();
    TestEventRecords();
    TestMessageTable();
    TestEventSourceCheck();
    TestJournalDispatch();
    DumpReplayJournals();
    TestReplayJournals();
    TestValuesDisplay();
    TestGuiProcessRows();
    TestGuiFileAndStartupRows();
    TestGuiRunKeyRows();
    TestGuiFindingAndJournalRows();
    TestGuiFilterAndSort();
    {
        const TempDirectory temp;
        TestInspectFileHashes(temp);
        TestInspectFileSignatures(temp);
        TestLiveContext(temp);
        TestJsonFileSink(temp);
        TestJournalExport(temp);
    }
    TestRegistryCollector();

    std::wprintf(L"%d vérifications, %d échec(s)\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
