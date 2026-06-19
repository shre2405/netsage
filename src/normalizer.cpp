#include "netsage/normalize/normalizer.hpp"

#include <algorithm>
#include <cstdint>
#include <sstream>

namespace netsage {
namespace {

std::string firstString(const Json& json, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const std::string value = json.at(key).asString();
        if (!value.empty()) return value;
    }
    return "";
}

int firstInt(const Json& json, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const double value = json.at(key).asNumber(-1);
        if (value >= 0) return static_cast<int>(value);
    }
    return 0;
}

std::uint64_t firstUint64(const Json& json, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const double value = json.at(key).asNumber(-1);
        if (value >= 0) return static_cast<std::uint64_t>(value);
    }
    return 0;
}

std::string fallbackEventId(const RawEvent& raw) {
    std::ostringstream out;
    out << toString(raw.type) << ":" << raw.sourceFile << ":" << raw.lineNumber;
    return out.str();
}

} // namespace

NormalizedEvent EventNormalizer::normalize(const RawEvent& raw) const {
    const Json& j = raw.payload;
    NormalizedEvent event;
    event.type = raw.type;
    event.eventId = firstString(j, {"event_id", "id"});
    if (event.eventId.empty()) event.eventId = fallbackEventId(raw);
    event.schemaVersion = firstString(j, {"schema_version"});
    if (event.schemaVersion.empty()) event.schemaVersion = "netsage.event.v2";
    event.sensorId = firstString(j, {"sensor_id", "sensor"});
    event.tenant = firstString(j, {"tenant", "tenant_id"});
    event.timestampRaw = firstString(j, {"timestamp", "ts", "time"});
    event.timestamp = parseTimestamp(event.timestampRaw);
    event.timestampValid = event.timestamp.valid;
    event.srcIp = firstString(j, {"src_ip", "source_ip", "src"});
    event.dstIp = firstString(j, {"dst_ip", "destination_ip", "dst"});
    event.direction = firstString(j, {"direction"});
    event.username = firstString(j, {"username", "user", "account"});
    event.host = firstString(j, {"host", "hostname", "src_host"});
    event.protocol = firstString(j, {"protocol", "proto"});
    event.dnsQuery = firstString(j, {"query", "dns_query", "domain", "fqdn"});
    event.dnsRcode = firstString(j, {"dns_rcode", "rcode"});
    event.action = firstString(j, {"action", "disposition", "status"});
    event.tcpFlags = firstString(j, {"tcp_flags", "flags"});
    event.processName = firstString(j, {"process_name", "process"});
    event.assetId = firstString(j, {"asset_id"});
    event.assetRole = firstString(j, {"asset_role"});
    event.geoCountry = firstString(j, {"geo_country", "country"});
    event.asn = firstString(j, {"asn"});
    event.srcPort = firstInt(j, {"src_port", "source_port", "sport"});
    event.dstPort = firstInt(j, {"dst_port", "destination_port", "dport"});
    event.bytesOut = firstUint64(j, {"bytes_out", "out_bytes", "bytes_sent"});
    event.bytesIn = firstUint64(j, {"bytes_in", "in_bytes", "bytes_received"});
    event.durationMs = firstUint64(j, {"duration_ms", "duration"});
    event.packets = firstUint64(j, {"packets", "packet_count"});
    event.assetCriticality = std::max(1, firstInt(j, {"asset_criticality", "criticality"}));
    event.internalSource = isInternalIp(event.srcIp);
    event.original = raw.payload;
    return event;
}

bool EventNormalizer::isInternalIp(const std::string& ip) {
    int a = 0;
    int b = 0;
    int c = 0;
    int d = 0;
    char dot1 = 0;
    char dot2 = 0;
    char dot3 = 0;
    std::istringstream in(ip);
    if (!(in >> a >> dot1 >> b >> dot2 >> c >> dot3 >> d) || dot1 != '.' || dot2 != '.' || dot3 != '.') {
        return false;
    }
    return a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31);
}

std::string toString(EventType type) {
    switch (type) {
        case EventType::NetFlow: return "netflow";
        case EventType::Dns: return "dns";
        case EventType::Connection: return "connection";
        default: return "unknown";
    }
}

std::string toString(Severity severity) {
    switch (severity) {
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "low";
}

Severity severityFromString(const std::string& value, Severity fallback) {
    if (value == "low") return Severity::Low;
    if (value == "medium") return Severity::Medium;
    if (value == "high") return Severity::High;
    if (value == "critical") return Severity::Critical;
    return fallback;
}

} // namespace netsage
