#pragma once
// Interprétation des codes renvoyés par WinVerifyTrust.
// Les valeurs sont recopiées de winerror.h pour garder ce module indépendant de WinAPI ;
// les tests vérifient qu'elles correspondent aux constantes Windows.

#include "Observation.h"

#include <cstdint>

namespace trust {

constexpr std::uint32_t kSuccess = 0x00000000;
constexpr std::uint32_t kProviderUnknown = 0x800B0001;        // TRUST_E_PROVIDER_UNKNOWN
constexpr std::uint32_t kSubjectFormUnknown = 0x800B0003;     // TRUST_E_SUBJECT_FORM_UNKNOWN
constexpr std::uint32_t kSubjectNotTrusted = 0x800B0004;      // TRUST_E_SUBJECT_NOT_TRUSTED
constexpr std::uint32_t kNoSignature = 0x800B0100;            // TRUST_E_NOSIGNATURE
constexpr std::uint32_t kCertExpired = 0x800B0101;            // CERT_E_EXPIRED
constexpr std::uint32_t kCertUntrustedRoot = 0x800B0109;      // CERT_E_UNTRUSTEDROOT
constexpr std::uint32_t kCertChaining = 0x800B010A;           // CERT_E_CHAINING
constexpr std::uint32_t kCertRevoked = 0x800B010C;            // CERT_E_REVOKED
constexpr std::uint32_t kCertUntrustedTestRoot = 0x800B010D;  // CERT_E_UNTRUSTEDTESTROOT
constexpr std::uint32_t kCertRevocationFailure = 0x800B010E;  // CERT_E_REVOCATION_FAILURE
constexpr std::uint32_t kCertWrongUsage = 0x800B0110;         // CERT_E_WRONG_USAGE
constexpr std::uint32_t kExplicitDistrust = 0x800B0111;       // TRUST_E_EXPLICIT_DISTRUST
constexpr std::uint32_t kNoSignerCert = 0x80096002;           // TRUST_E_NO_SIGNER_CERT
constexpr std::uint32_t kCertSignature = 0x80096004;          // TRUST_E_CERT_SIGNATURE
constexpr std::uint32_t kBadDigest = 0x80096010;              // TRUST_E_BAD_DIGEST
constexpr std::uint32_t kSecuritySettings = 0x80092026;       // CRYPT_E_SECURITY_SETTINGS

}  // namespace trust

// result : valeur renvoyée par WinVerifyTrust ; lastError : GetLastError() lu juste après.
// lastError distingue, pour TRUST_E_NOSIGNATURE, une vraie absence de signature d'un échec de lecture.
// Unsigned signifie ici « aucune signature intégrée » : la recherche dans les catalogues reste à faire.
SignatureStatus ClassifyTrustResult(std::uint32_t result, std::uint32_t lastError);
