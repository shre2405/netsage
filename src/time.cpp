#include "netsage/core/events.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace netsage {
namespace {

bool isLeap(int year) {
    return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
}

int daysInMonth(int year, int month) {
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month == 2 && isLeap(year)) return 29;
    return days[month - 1];
}

std::int64_t daysBeforeYear(int year) {
    std::int64_t days = 0;
    for (int y = 1970; y < year; ++y) days += isLeap(y) ? 366 : 365;
    return days;
}

std::int64_t toEpochSeconds(int year, int month, int day, int hour, int minute, int second) {
    std::int64_t days = daysBeforeYear(year);
    for (int m = 1; m < month; ++m) days += daysInMonth(year, m);
    days += day - 1;
    return days * 86400 + hour * 3600 + minute * 60 + second;
}

} // namespace

EventTime parseTimestamp(const std::string& value) {
    EventTime out;
    out.iso8601 = value;
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    int consumed = 0;
    if (std::sscanf(value.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &year, &month, &day, &hour, &minute, &second, &consumed) != 6) {
        return out;
    }
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return out;
    if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59) return out;

    std::int64_t offsetSeconds = 0;
    if (consumed < 0 || static_cast<std::size_t>(consumed) >= value.size()) return out;
    const char tz = value[static_cast<std::size_t>(consumed)];
    if (tz == 'Z') {
        if (static_cast<std::size_t>(consumed + 1) != value.size()) return out;
    } else if (tz == '+' || tz == '-') {
        char offsetSign = 0;
        int offsetHour = 0;
        int offsetMinute = 0;
        int offsetConsumed = 0;
        if (std::sscanf(value.c_str() + consumed, "%c%2d:%2d%n", &offsetSign, &offsetHour, &offsetMinute, &offsetConsumed) < 3) return out;
        if (static_cast<std::size_t>(consumed + offsetConsumed) != value.size()) return out;
        if (offsetHour < 0 || offsetHour > 23 || offsetMinute < 0 || offsetMinute > 59) return out;
        offsetSeconds = (offsetHour * 3600 + offsetMinute * 60) * (offsetSign == '+' ? 1 : -1);
    } else {
        return out;
    }

    out.valid = true;
    out.epochSeconds = toEpochSeconds(year, month, day, hour, minute, second) - offsetSeconds;
    out.iso8601 = formatTimestamp(out.epochSeconds);
    return out;
}

std::string formatTimestamp(std::int64_t epochSeconds) {
    std::time_t raw = static_cast<std::time_t>(epochSeconds);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &raw);
#else
    gmtime_r(&raw, &tm);
#endif
    std::ostringstream out;
    out << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

std::vector<TimeWindow> buildSlidingWindows(
    const std::vector<NormalizedEvent>& events,
    std::int64_t windowSeconds,
    std::int64_t slideSeconds) {
    std::vector<NormalizedEvent> valid;
    for (const auto& event : events) {
        if (event.timestamp.valid) valid.push_back(event);
    }
    if (valid.empty()) return {};
    std::sort(valid.begin(), valid.end(), [](const auto& a, const auto& b) {
        return a.timestamp.epochSeconds < b.timestamp.epochSeconds;
    });

    if (windowSeconds <= 0) windowSeconds = 300;
    if (slideSeconds <= 0) slideSeconds = windowSeconds;

    std::vector<TimeWindow> windows;
    const auto first = valid.front().timestamp.epochSeconds;
    const auto last = valid.back().timestamp.epochSeconds;
    for (std::int64_t start = first; start <= last; start += slideSeconds) {
        const std::int64_t end = start + windowSeconds;
        TimeWindow window;
        window.start = EventTime{true, start, formatTimestamp(start)};
        window.end = EventTime{true, end, formatTimestamp(end)};
        for (const auto& event : valid) {
            if (event.timestamp.epochSeconds >= start && event.timestamp.epochSeconds < end) {
                window.events.push_back(event);
            }
        }
        if (!window.events.empty()) windows.push_back(window);
        if (start + slideSeconds > last && start != last) break;
    }
    return windows;
}

} // namespace netsage
