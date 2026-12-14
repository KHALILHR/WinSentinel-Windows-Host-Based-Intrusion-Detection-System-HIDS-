#pragma once
// Interface graphique : lignes des tableaux et textes des panneaux de détail, sans WinAPI. Les pages
// affichent ces lignes ; WinSentinel.Tests les vérifie sur l'hôte, sans ouvrir de fenêtre.

#include "Alert.h"
#include "Observation.h"
#include "RunKeys.h"
#include "RunTarget.h"
#include "StartupItems.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// Teinte d'une ligne, traduite en couleur par le tableau.
enum class RowTone {
    Normal,
    Muted,     // rien à juger : clé absente, processus sans chemin, début ou fin de session
    Info,      // note, cible Run ambiguë, signature indéterminée
    Warning,   // signature absente, alerte de sévérité moyenne
    Danger,    // signature invalide, lecture en erreur, ligne de journal illisible
    Critical,  // alerte de sévérité haute (R3)
};

struct TableRow {
    std::vector<std::wstring> cells;
    RowTone tone = RowTone::Normal;
    std::wstring detail;  // texte du panneau de détail quand la ligne est sélectionnée
};

// Processus : PID, PPID, Nom, Statut, Signature, Création (UTC), SHA-256, Chemin.
TableRow ProcessRow(const ProcessObservation& process);
// Bilan de l'inventaire, comme celui de --inventory, sur une ligne.
std::wstring InventorySummary(const ProcessInventory& inventory);

// Fichier analysé : Heure (UTC), Fichier, SHA-256, Signature. Le détail rappelle les commandes PowerShell
// qui permettent de vérifier le résultat.
TableRow FileRow(const std::wstring& path, const FileIdentity& identity, std::uint64_t analyzedAt);

// Clés Run et RunOnce : Clé, État, Valeur, Type, Données, Cible. Une ligne par valeur, et une seule ligne
// pour une clé vide, absente ou en erreur. La cible est celle que retient la corrélation R3 (RunTarget.h).
std::vector<TableRow> RunKeyRows(const std::vector<KeySnapshot>& keys, const Environment& environment);
std::wstring RunKeysSummary(const std::vector<KeySnapshot>& keys);

// Services et tâches planifiées : Nom, Nom affiché, État, Configuration, Commande.
TableRow StartupRow(const StartupItem& item);

// Alertes et notes d'une session : Heure (UTC), Identifiant, Règle, Sévérité, Provenance, Message.
TableRow FindingRow(const Finding& finding, std::wstring detail);

// Journal JSON Lines : Ligne, Type, Heure (UTC), Identifiant, Règle, Sévérité, Provenance, Message.
// Lecture tolérante, pour l'affichage : une ligne illisible est montrée comme telle et la lecture continue.
// La conformité du journal est jugée à part par la relecture stricte de l'export (JournalFile.h).
std::vector<TableRow> JournalRows(std::string_view content);

// Filtre : chaque mot doit figurer dans au moins une cellule, sans tenir compte de la casse.
bool RowMatches(const TableRow& row, std::wstring_view filter);

// Ordre d'une colonne, numérique (PID, ligne) ou alphabétique sans casse : négatif, nul ou positif.
int CompareCells(const std::wstring& a, const std::wstring& b, bool numeric);

// Applique EscapeForDisplay ligne par ligne : les fins de ligne restent, les autres caractères invisibles
// ou trompeurs deviennent <U+XXXX>.
std::wstring EscapeLines(std::wstring_view text);

// Chaîne PowerShell entre apostrophes : 'C:\Mes fichiers\l''essai.exe'.
std::wstring PowerShellQuote(std::wstring_view text);
