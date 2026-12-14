#include "TimeFormat.h"

#include <cstddef>
#include <cwchar>
#include <iterator>

namespace {

struct CivilDate {
    std::int64_t year;
    unsigned month;
    unsigned day;
};

// Jours depuis le 1970-01-01 vers date grégorienne (algorithme « civil_from_days » de Howard Hinnant).
CivilDate CivilFromDays(std::int64_t days)
{
    days += 719468;
    const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const std::int64_t dayOfEra = days - era * 146097;
    const std::int64_t yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365;
    const std::int64_t dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
    const std::int64_t shiftedMonth = (5 * dayOfYear + 2) / 153;  // 0 = mars
    const auto day = static_cast<unsigned>(dayOfYear - (153 * shiftedMonth + 2) / 5 + 1);
    const auto month = static_cast<unsigned>(shiftedMonth < 10 ? shiftedMonth + 3 : shiftedMonth - 9);
    const std::int64_t year = yearOfEra + era * 400 + (month <= 2 ? 1 : 0);
    return {year, month, day};
}

// Date grégorienne vers jours depuis le 1970-01-01 (algorithme « days_from_civil » de Howard Hinnant).
std::int64_t DaysFromCivil(std::int64_t year, unsigned month, unsigned day)
{
    year -= month <= 2 ? 1 : 0;
    const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
    const auto yearOfEra = static_cast<unsigned>(year - era * 400);
    const unsigned dayOfYear = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1;
    const unsigned dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
    return era * 146097 + static_cast<std::int64_t>(dayOfEra) - 719468;
}

unsigned DaysInMonth(std::int64_t year, unsigned month)
{
    constexpr unsigned kDays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    return month == 2 && leap ? 29 : kDays[month - 1];
}

// Lit exactement `count` chiffres à partir de `position`.
std::optional<unsigned> ReadDigits(std::wstring_view text, std::size_t position, std::size_t count)
{
    if (position + count > text.size()) {
        return std::nullopt;
    }
    unsigned value = 0;
    for (std::size_t i = position; i < position + count; ++i) {
        if (text[i] < L'0' || text[i] > L'9') {
            return std::nullopt;
        }
        value = value * 10 + static_cast<unsigned>(text[i] - L'0');
    }
    return value;
}

constexpr std::int64_t kDaysFrom1601To1970 = 134'774;

}  // namespace

std::wstring FormatFileTimeUtc(std::uint64_t ticks)
{
    constexpr std::uint64_t kTicksPerMillisecond = 10'000;
    constexpr std::uint64_t kMillisecondsPerDay = 86'400'000;

    const std::uint64_t totalMilliseconds = ticks / kTicksPerMillisecond;
    const auto days = static_cast<std::int64_t>(totalMilliseconds / kMillisecondsPerDay);
    const auto msOfDay = static_cast<unsigned>(totalMilliseconds % kMillisecondsPerDay);
    const CivilDate date = CivilFromDays(days - kDaysFrom1601To1970);

    wchar_t buffer[40];
    std::swprintf(buffer, std::size(buffer), L"%04lld-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  static_cast<long long>(date.year), date.month, date.day,
                  msOfDay / 3'600'000, msOfDay / 60'000 % 60, msOfDay / 1'000 % 60, msOfDay % 1'000);
    return buffer;
}

std::optional<std::uint64_t> ParseIsoUtc(std::wstring_view text)
{
    // Positions fixes : AAAA-MM-JJTHH:MM:SS, puis fraction éventuelle, puis Z.
    if (text.size() < 20 || text[4] != L'-' || text[7] != L'-' || text[10] != L'T' || text[13] != L':' ||
        text[16] != L':' || text.back() != L'Z') {
        return std::nullopt;
    }
    const auto year = ReadDigits(text, 0, 4);
    const auto month = ReadDigits(text, 5, 2);
    const auto day = ReadDigits(text, 8, 2);
    const auto hour = ReadDigits(text, 11, 2);
    const auto minute = ReadDigits(text, 14, 2);
    const auto second = ReadDigits(text, 17, 2);
    if (!year || !month || !day || !hour || !minute || !second || *year < 1601 || *month < 1 || *month > 12 ||
        *day < 1 || *day > DaysInMonth(*year, *month) || *hour > 23 || *minute > 59 || *second > 59) {
        return std::nullopt;
    }

    std::uint64_t fraction = 0;  // en intervalles de 100 ns
    const std::size_t fractionLength = text.size() - 20;  // caractères entre les secondes et le Z
    if (fractionLength > 0) {
        const std::size_t digits = fractionLength - 1;
        if (text[19] != L'.' || digits < 1 || digits > 7) {
            return std::nullopt;
        }
        const auto value = ReadDigits(text, 20, digits);
        if (!value) {
            return std::nullopt;
        }
        fraction = *value;
        for (std::size_t i = digits; i < 7; ++i) {
            fraction *= 10;
        }
    }

    const std::int64_t days = DaysFromCivil(*year, *month, *day) + kDaysFrom1601To1970;
    const std::uint64_t seconds = static_cast<std::uint64_t>(days) * 86'400 + *hour * 3'600ULL + *minute * 60ULL + *second;
    return seconds * 10'000'000ULL + fraction;
}
