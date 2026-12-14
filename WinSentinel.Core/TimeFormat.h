#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

// Convertit un FILETIME (intervalles de 100 ns depuis le 1601-01-01 UTC) en ISO 8601 UTC
// au format 2026-11-26T21:05:00.512Z. Les fractions inférieures à la milliseconde sont tronquées.
std::wstring FormatFileTimeUtc(std::uint64_t ticks);

// Opération inverse, pour les dates des fichiers de rejeu : AAAA-MM-JJTHH:MM:SS, fraction facultative
// de 1 à 7 chiffres, suffixe Z obligatoire (UTC). Renvoie nullopt pour un format ou une date invalide
// (31 avril, 29 février d'une année non bissextile, 24 h, seconde 60…) et pour les années hors de 1601 à 9999.
std::optional<std::uint64_t> ParseIsoUtc(std::wstring_view text);
