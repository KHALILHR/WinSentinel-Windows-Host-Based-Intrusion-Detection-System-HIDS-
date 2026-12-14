#pragma once
// Texte des sorties de --run-keys, --monitor et --replay : états des clés, événements Run, alertes, notes et
// bilans. Fonctions sans WinAPI ni écriture : les commandes affichent ce texte, les tests le comparent à la
// sortie attendue, sans exécuter l'agent sur l'hôte.

#include "Alert.h"
#include "AlertJson.h"
#include "DetectionEngine.h"
#include "ReplayFile.h"
#include "RunKeys.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

// Compteurs affichés dans le bilan.
struct ReportTotals {
    std::size_t reads = 0;  // lectures en surveillance, états en rejeu
    std::size_t added = 0;
    std::size_t modified = 0;
    std::size_t removed = 0;
    std::size_t errors = 0;  // erreurs signalées (une par apparition)
    std::size_t r1 = 0;
    std::size_t r2 = 0;
    std::size_t r3 = 0;
    std::size_t notes = 0;
};

std::wstring Plural(std::size_t count, const wchar_t* singular, const wchar_t* plural);
const wchar_t* OriginTag(Origin origin);  // « [réel] » ou « [rejeu] »

// « PRÉSENTE, 2 valeurs », « ABSENTE »…, et diagnostic « [RegOpenKeyExW, erreur 5] ».
std::wstring KeyStateText(KeyStatus status, std::size_t valueCount);
std::wstring KeyDiagnostic(std::uint32_t code, const std::wstring& call);

// Une ligne par valeur : nom, type, données (caractères invisibles rendus visibles).
std::wstring FormatValues(const std::vector<RegistryValue>& values);

std::wstring FormatRunKeyEvent(const RunKeyEvent& event, Origin origin, ReportTotals& totals);
std::wstring FormatFindings(const std::vector<Finding>& findings, ReportTotals& totals);

// Dossiers surveillés, fenêtre et préfixe des identifiants, annoncés en tête de sortie.
std::wstring FormatDetectionContext(const DetectionContext& context, std::uint32_t windowSeconds, bool live);

// Deux lignes : changements et erreurs, puis alertes, notes et instances examinées.
std::wstring FormatTotals(const ReportTotals& totals, std::size_t instancesExamined, const wchar_t* singular, const wchar_t* plural);

// Compteurs du bilan, repris dans l'enregistrement de fin de session des journaux.
SessionTotals ToSessionTotals(const ReportTotals& totals, std::size_t instancesExamined);

// Appelée après l'affichage de chaque constat, avec la ligne de l'état rejoué (0 en surveillance) : le texte
// renvoyé (pannes et rétablissements des journaux) suit celui du constat.
using FindingHook = std::function<std::wstring(const Finding&, std::size_t line)>;
std::wstring FormatFindings(const std::vector<Finding>& findings, ReportTotals& totals, std::size_t line, const FindingHook& hook);

struct ReplayOutcome {
    ReportTotals totals;
    std::size_t instancesExamined = 0;
};

// Sortie de --replay après la ligne « Rejeu du fichier » : en-tête, chaque état, bilan. Sans `hook`, le texte
// est celui de v0.4.0 (sorties de référence de TESTS/DATA/attendu).
std::wstring FormatReplay(const ReplayParseResult& parsed, const DetectionContext& context, std::uint32_t windowSeconds,
                          const FindingHook& hook = {}, ReplayOutcome* outcome = nullptr);
