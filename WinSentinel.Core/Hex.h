#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

// Représentation hexadécimale en majuscules (deux caractères par octet), comme Get-FileHash.
std::wstring ToHexUpper(const std::uint8_t* data, std::size_t size);
