#pragma once
// Sortie console partagée par les commandes de l'agent.

#include "Observation.h"

#include <cstdint>
#include <string>

// Ligne de version : numéro, configuration, architecture et date de compilation.
void PrintVersion();
const wchar_t* VersionNumber();  // « 0.5.0 »
std::wstring BuildText();        // « Release, x64, compilé le Nov 29 2026 à 18:10:49 »

// Codes Win32 en décimal (ex. 5), HRESULT et NTSTATUS en hexadécimal (ex. 0x800B0100).
std::wstring FormatCode(std::uint32_t code);

// Statut d'une lecture (OK, ACCÈS REFUSÉ, DISPARU…).
const wchar_t* StatusLabel(ReadStatus status);

// Fonction Windows en échec et code d'erreur, pour que l'analyste puisse vérifier la cause.
std::wstring Diagnostic(const ReadResult& result);

// Statut de signature (VALIDE, ABSENTE…), et texte complet avec la source et le code.
const wchar_t* SignatureLabel(SignatureStatus status);
std::wstring SignatureText(const SignatureCheck& signature);

// Empreinte, ou « indisponible » avec la cause.
std::wstring HashText(const FileIdentity& identity);
