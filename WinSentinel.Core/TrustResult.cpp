#include "TrustResult.h"

SignatureStatus ClassifyTrustResult(std::uint32_t result, std::uint32_t lastError)
{
    using namespace trust;

    switch (result) {
    case kSuccess:
        return SignatureStatus::Valid;

    case kNoSignature:
        // Même logique que l'exemple Microsoft « Verifying the Signature of a PE File » :
        // seuls ces trois codes signifient que le fichier ne porte réellement aucune signature.
        if (lastError == kNoSignature || lastError == kSubjectFormUnknown || lastError == kProviderUnknown) {
            return SignatureStatus::Unsigned;
        }
        return SignatureStatus::Undetermined;

    // Signature examinée et rejetée. CERT_E_UNTRUSTEDROOT peut aussi signaler, dans une VM hors ligne,
    // une racine légitime absente du magasin local : le code conservé permet de le vérifier.
    case kBadDigest:
    case kCertSignature:
    case kNoSignerCert:
    case kExplicitDistrust:
    case kSubjectNotTrusted:
    case kCertExpired:
    case kCertRevoked:
    case kCertUntrustedRoot:
    case kCertUntrustedTestRoot:
    case kCertWrongUsage:
        return SignatureStatus::Invalid;

    // Chaîne incomplète hors ligne, échec de révocation, stratégie locale, erreur de lecture…
    default:
        return SignatureStatus::Undetermined;
    }
}
