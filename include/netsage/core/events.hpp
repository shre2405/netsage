#pragma once

#include "netsage/core/json.hpp"

#include <cstdint>
#include <string>
#include <map>
#include <vector>

namespace netsage {

enum class EventType {
    NetFlow,
    Dns,
    Connection,
    Unknown
};

enum class Severity {
    Low,
    Medium,
    High,
    Critical
};

struct RawEvent {
    EventType type{EventType::Unknown};
    Json payload;
    std::string sourceFile;
    std::size_t lineNumber{0};
};

struct EventTime {
    bool valid{false};
    std::int64_t epochSeconds{0};
    std::string iso8601;
};

struct NormalizedEvent {
    EventType type{EventType::Unknown};
    std::string eventId;
    std::string schemaVersion;
    std::string sensorId;
    std::string tenant;
    std::string timestampRaw;
    EventTime timestamp;
    std::string srcIp;
    std::string dstIp;
    std::string direction;
    std::string username;
    std::string host;
    std::string protocol;
    std::string dnsQuery;
    std::string dnsRcode;
    std::string action;
    std::string tcpFlags;
    std::string processName;
    std::string assetId;
    std::string assetRole;
    std::string geoCountry;
    std::string asn;
    std::uint64_t bytesOut{0};
    std::uint64_t bytesIn{0};
    std::uint64_t packets{0};
    std::uint64_t durationMs{0};
    int srcPort{0};
    int dstPort{0};
    int assetCriticality{1};
    bool internalSource{false};
    bool timestampValid{false};
    Json original;
};

struct TimeWindow {
    EventTime start;
    EventTime end;
    std::vector<NormalizedEvent> events;
};

struct DetectionFinding {
    std::string findingId;
    std::string ruleId;
    std::string ruleVersion;
    std::string detectorId;
    std::string detectorName;
    std::string entity;
    std::string entityType;
    std::string summary;
    std::string recommendedAction;
    std::string mitreTactic;
    std::string mitreTechnique;
    std::string windowStart;
    std::string windowEnd;
    std::string dedupeKey;
    std::string baselineStatus{"available"};
    std::string confidenceRationale;
    Severity severity{Severity::Low};
    double confidence{0.0};
    int riskScore{0};
    double anomalyMagnitude{0.0};
    double novelty{0.0};
    double recurrence{0.0};
    double detectorReliability{0.0};
    double assetCriticality{1.0};
    bool allowlisted{false};
    bool missingBaseline{false};
    bool correlated{false};
    double missingBaselinePenalty{0.0};
    double correlationBoost{0.0};
    double allowlistPenalty{0.0};
    std::vector<std::string> relatedEventIds;
    std::map<std::string, std::string> structuredEvidence;
};

std::string toString(EventType type);
std::string toString(Severity severity);
Severity severityFromString(const std::string& value, Severity fallback = Severity::Low);
EventTime parseTimestamp(const std::string& value);
std::string formatTimestamp(std::int64_t epochSeconds);
std::vector<TimeWindow> buildSlidingWindows(
    const std::vector<NormalizedEvent>& events,
    std::int64_t windowSeconds,
    std::int64_t slideSeconds);

} // namespace netsage
