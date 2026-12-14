#pragma once
// Relecture stricte d'un journal JSON Lines de WinSentinel et export en tableau JSON (commande --export).
// Le journal est refusé en entier à la première ligne invalide : un export ne contient jamais un journal
// partiellement relu. Format des enregistrements : docs/journalisation.md.

#include <cstddef>
#include <string>
#include <string_view>

// Taille maximale d'un journal exporté : protège l'agent d'un fichier démesuré.
constexpr std::size_t kMaxJournalBytes = 256 * 1024 * 1024;

struct JournalExport {
    bool ok = false;
    std::string array;             // tableau JSON indenté, UTF-8 sans BOM, terminé par une fin de ligne
    std::size_t records = 0;
    std::size_t alerts = 0;
    std::size_t notes = 0;
    std::size_t sessions = 0;      // débuts de session
    std::size_t outputEvents = 0;  // pannes et rétablissements de sortie
    std::wstring error;            // « ligne N : … » lorsque ok vaut false
};

// Chaque ligne doit être terminée par « \n », non vide, en UTF-8 strict, et contenir un objet JSON sans
// champ répété, d'un type connu, avec les champs obligatoires de ce type. Un fichier vide donne « [] ».
JournalExport ExportJournal(std::string_view content);
