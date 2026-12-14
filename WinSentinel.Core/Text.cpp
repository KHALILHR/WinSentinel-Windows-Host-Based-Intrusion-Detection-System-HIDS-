#include "Text.h"

#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <iterator>

namespace {

// Majuscule correspondante pour l'ASCII, Latin-1 et Latin étendu A ; autre caractère renvoyé tel quel.
// ı, İ, ſ, µ, ß et ĸ n'ont pas d'équivalent simple dans ces plages : ils restent inchangés.
wchar_t FoldCase(wchar_t c)
{
    if ((c >= L'a' && c <= L'z') || (c >= 0xE0 && c <= 0xFE && c != 0xF7)) {
        return static_cast<wchar_t>(c - 0x20);
    }
    if (c == 0xFF) {
        return 0x178;  // ÿ → Ÿ
    }
    // Latin étendu A : chaque minuscule suit sa majuscule, qui occupe un code pair ou impair selon le bloc.
    const bool upperOnEven = (c >= 0x100 && c <= 0x12F) || (c >= 0x132 && c <= 0x137) || (c >= 0x14A && c <= 0x177);
    const bool upperOnOdd = (c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E);
    if ((upperOnEven && c % 2 == 1) || (upperOnOdd && c % 2 == 0)) {
        return static_cast<wchar_t>(c - 1);
    }
    return c;
}

bool IsHighSurrogate(wchar_t c) { return c >= 0xD800 && c <= 0xDBFF; }
bool IsLowSurrogate(wchar_t c) { return c >= 0xDC00 && c <= 0xDFFF; }

bool IsInvisible(wchar_t c)
{
    return c < 0x20 || (c >= 0x7F && c <= 0x9F)  // contrôles C0, DEL et C1
           || (c >= 0x200B && c <= 0x200F)       // espaces de largeur nulle, marques LRM et RLM
           || (c >= 0x202A && c <= 0x202E)       // incorporations et forçages de direction (RLO…)
           || (c >= 0x2060 && c <= 0x2069)       // gluon de mots, isolats de direction
           || c == 0xFEFF;                       // indicateur d'ordre des octets, espace insécable sans chasse
}

void AppendCodePoint(std::wstring& out, wchar_t c)
{
    wchar_t buffer[12];
    std::swprintf(buffer, std::size(buffer), L"<U+%04X>", static_cast<unsigned>(c));
    out += buffer;
}

}  // namespace

std::string WideToUtf8(std::wstring_view text, bool* replaced)
{
    std::string result;
    result.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        std::uint32_t c = text[i];
        if (IsHighSurrogate(text[i]) && i + 1 < text.size() && IsLowSurrogate(text[i + 1])) {
            c = 0x10000 + ((c - 0xD800) << 10) + (static_cast<std::uint32_t>(text[++i]) - 0xDC00);
        } else if (IsHighSurrogate(text[i]) || IsLowSurrogate(text[i])) {
            c = 0xFFFD;
            if (replaced) {
                *replaced = true;
            }
        }
        if (c < 0x80) {
            result += static_cast<char>(c);
        } else if (c < 0x800) {
            result += static_cast<char>(0xC0 | (c >> 6));
            result += static_cast<char>(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            result += static_cast<char>(0xE0 | (c >> 12));
            result += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            result += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            result += static_cast<char>(0xF0 | (c >> 18));
            result += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
            result += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            result += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    return result;
}

std::optional<std::wstring> Utf8ToWide(std::string_view text)
{
    std::wstring result;
    result.reserve(text.size());
    std::size_t i = 0;
    while (i < text.size()) {
        const auto lead = static_cast<unsigned char>(text[i]);
        std::uint32_t codePoint = 0;
        std::size_t length = 0;
        std::uint32_t minimum = 0;  // plus petite valeur codable sur cette longueur : refuse les formes trop longues
        if (lead < 0x80) {
            codePoint = lead;
            length = 1;
        } else if ((lead & 0xE0) == 0xC0) {
            codePoint = lead & 0x1Fu;
            length = 2;
            minimum = 0x80;
        } else if ((lead & 0xF0) == 0xE0) {
            codePoint = lead & 0x0Fu;
            length = 3;
            minimum = 0x800;
        } else if ((lead & 0xF8) == 0xF0) {
            codePoint = lead & 0x07u;
            length = 4;
            minimum = 0x10000;
        } else {
            return std::nullopt;
        }
        if (text.size() - i < length) {
            return std::nullopt;
        }
        for (std::size_t k = 1; k < length; ++k) {
            const auto next = static_cast<unsigned char>(text[i + k]);
            if ((next & 0xC0) != 0x80) {
                return std::nullopt;
            }
            codePoint = (codePoint << 6) | (next & 0x3Fu);
        }
        if (codePoint < minimum || codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF)) {
            return std::nullopt;
        }
        if (codePoint >= 0x10000) {
            codePoint -= 0x10000;
            result.push_back(static_cast<wchar_t>(0xD800 + (codePoint >> 10)));
            result.push_back(static_cast<wchar_t>(0xDC00 + (codePoint & 0x3FF)));
        } else {
            result.push_back(static_cast<wchar_t>(codePoint));
        }
        i += length;
    }
    return result;
}

bool EqualsIgnoreCase(std::wstring_view a, std::wstring_view b)
{
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (FoldCase(a[i]) != FoldCase(b[i])) {
            return false;
        }
    }
    return true;
}

std::wstring FoldCaseForComparison(std::wstring_view text)
{
    std::wstring folded;
    folded.reserve(text.size());
    for (const wchar_t c : text) {
        folded += FoldCase(c);
    }
    return folded;
}

std::wstring EscapeForDisplay(std::wstring_view text)
{
    std::wstring result;
    result.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        const wchar_t c = text[i];
        if (IsHighSurrogate(c) && i + 1 < text.size() && IsLowSurrogate(text[i + 1])) {
            result += c;  // paire valide : caractère hors du plan de base, affiché normalement
            result += text[++i];
        } else if (IsInvisible(c) || IsHighSurrogate(c) || IsLowSurrogate(c)) {
            AppendCodePoint(result, c);
        } else {
            result += c;
        }
    }
    return result;
}
