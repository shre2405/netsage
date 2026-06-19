#include "netsage/detectors/detector.hpp"

#include <algorithm>
#include <cmath>
#include <map>
#include <numeric>
#include <set>
#include <sstream>
#include <utility>

namespace netsage {
namespace {

bool isInternal(const std::string& ip) {
    int a = 0, b = 0, c = 0, d = 0;
    char dot1 = 0, dot2 = 0, dot3 = 0;
    std::istringstream in(ip);
    if (!(in >> a >> dot1 >> b >> dot2 >> c >> dot3 >> d) || dot1 != '.' || dot2 != '.' || dot3 != '.') return false;
    return a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31);
}

bool isFailure(const std::string& action) {
    return action == "blocked" || action == "denied" || action == "failed" || action == "reject";
}

bool isAdminPort(int port, int ceiling) {
    static const std::set<int> known{22, 23, 135, 139, 389, 445, 3389, 5985, 5986};
    return known.count(port) > 0 || (port > 0 && port <= ceiling);
}

double threshold(const RuleDefinition& rule, const std::string& key, double fallback) {
    const auto it = rule.thresholds.find(key);
    return it == rule.thresholds.end() ? fallback : it->second;
}

bool allowlisted(const RuleDefinition& rule, const std::string& value) {
    return std::find(rule.allowlists.begin(), rule.allowlists.end(), value) != rule.allowlists.end();
}

std::string joinKey(const std::string& a, const std::string& b, const std::string& c) {
    return a + "|" + b + "|" + c;
}

std::vector<std::string> relatedIds(const std::vector<const NormalizedEvent*>& events) {
    std::vector<std::string> ids;
    for (const auto* event : events) ids.push_back(event->eventId);
    std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    return ids;
}

double meanInterval(const std::vector<std::int64_t>& times) {
    if (times.size() < 2) return 0.0;
    double total = 0.0;
    for (std::size_t i = 1; i < times.size(); ++i) total += static_cast<double>(times[i] - times[i - 1]);
    return total / static_cast<double>(times.size() - 1);
}

double jitter(const std::vector<std::int64_t>& times) {
    if (times.size() < 3) return 0.0;
    std::vector<double> intervals;
    for (std::size_t i = 1; i < times.size(); ++i) intervals.push_back(static_cast<double>(times[i] - times[i - 1]));
    const auto minmax = std::minmax_element(intervals.begin(), intervals.end());
    return *minmax.second - *minmax.first;
}

double maxCriticality(const std::vector<const NormalizedEvent*>& events) {
    int value = 1;
    for (const auto* event : events) value = std::max(value, event->assetCriticality);
    return static_cast<double>(value);
}

template <typename T>
int unknownCount(const std::set<T>& observed, const std::set<T>& known) {
    int count = 0;
    for (const auto& value : observed) {
        if (known.find(value) == known.end()) ++count;
    }
    return count;
}

std::string firstUnknown(const std::set<std::string>& observed, const std::set<std::string>& known) {
    for (const auto& value : observed) {
        if (known.find(value) == known.end()) return value;
    }
    return observed.empty() ? "none" : *observed.begin();
}

DetectionFinding baseFinding(
    const RuleDefinition& rule,
    const std::string& detectorId,
    const std::string& detectorName,
    const std::string& entity,
    const TimeWindow& window,
    const std::vector<const NormalizedEvent*>& events) {
    DetectionFinding f;
    f.ruleId = rule.ruleId;
    f.ruleVersion = rule.ruleVersion;
    f.detectorId = detectorId;
    f.detectorName = detectorName;
    f.entity = entity;
    f.entityType = "host";
    f.severity = severityFromString(rule.severity, Severity::Medium);
    f.recommendedAction = rule.recommendedAction;
    f.mitreTactic = rule.mitreTactic;
    f.mitreTechnique = rule.mitreTechnique;
    f.windowStart = window.start.iso8601;
    f.windowEnd = window.end.iso8601;
    f.relatedEventIds = relatedIds(events);
    f.detectorReliability = rule.detectorReliability;
    f.assetCriticality = maxCriticality(events);
    f.findingId = rule.ruleId + ":" + entity + ":" + f.windowStart;
    f.dedupeKey = detectorId + ":" + rule.ruleId + ":" + entity;
    return f;
}

void applyBaselineStatus(DetectionFinding& f, const BaselineProfile* profile) {
    if (profile) {
        f.baselineStatus = "available";
        f.missingBaseline = false;
    } else {
        f.baselineStatus = "missing";
        f.missingBaseline = true;
        f.confidence *= 0.65;
    }
}

class DataExfiltrationDetector final : public IDetector {
public:
    std::string id() const override { return "det.exfiltration.v2"; }
    std::string name() const override { return "Data Exfiltration Detector"; }

    std::vector<DetectionFinding> detect(const TimeWindow& window, const DetectorContext& context) const override {
        const auto* rule = context.rules.findByDetector("exfiltration");
        if (!rule) return {};
        struct State { std::uint64_t bytes{0}; std::set<std::string> dst; std::set<std::string> asns; std::set<std::string> countries; std::set<std::string> processes; std::vector<const NormalizedEvent*> events; };
        std::map<std::string, State> states;
        for (const auto& event : window.events) {
            if (event.srcIp.empty() || event.dstIp.empty() || isInternal(event.dstIp)) continue;
            auto& state = states[event.srcIp];
            state.bytes += event.bytesOut;
            state.dst.insert(event.dstIp);
            if (!event.asn.empty()) state.asns.insert(event.asn);
            if (!event.geoCountry.empty()) state.countries.insert(event.geoCountry);
            if (!event.processName.empty()) state.processes.insert(event.processName);
            state.events.push_back(&event);
        }

        std::vector<DetectionFinding> findings;
        for (const auto& kv : states) {
            const auto* profile = context.baseline.profileFor(kv.first);
            const double p95 = profile ? std::max(1.0, profile->p95BytesOut) : threshold(*rule, "min_bytes_out", 1000000.0);
            const double multiplier = threshold(*rule, "p95_multiplier", 2.0);
            const double minBytes = threshold(*rule, "min_bytes_out", 1000000.0);
            const double magnitude = kv.second.bytes / std::max(1.0, p95 * multiplier);
            const int unknownDestinations = profile ? unknownCount(kv.second.dst, profile->knownDestinations) : static_cast<int>(kv.second.dst.size());
            const int unknownAsns = profile ? unknownCount(kv.second.asns, profile->knownAsns) : static_cast<int>(kv.second.asns.size());
            const int unknownCountries = profile ? unknownCount(kv.second.countries, profile->knownCountries) : static_cast<int>(kv.second.countries.size());
            const int unknownProcesses = profile ? unknownCount(kv.second.processes, profile->knownProcesses) : static_cast<int>(kv.second.processes.size());
            const double novelty = std::min(1.0, (unknownDestinations + unknownAsns + unknownCountries + unknownProcesses) / 4.0);
            if (kv.second.bytes < minBytes && magnitude < 1.0) continue;
            if (profile && magnitude < 1.0 && novelty < threshold(*rule, "novel_dst_ratio", 0.5)) continue;

            auto finding = baseFinding(*rule, id(), name(), kv.first, window, kv.second.events);
            finding.summary = "Outbound transfer exceeds host profile and includes destination novelty";
            finding.confidence = profile ? 0.84 : 0.55;
            finding.anomalyMagnitude = std::min(1.0, magnitude);
            finding.novelty = std::min(1.0, novelty);
            finding.recurrence = std::min(1.0, kv.second.events.size() / 8.0);
            finding.allowlisted = allowlisted(*rule, kv.first);
            finding.dedupeKey += ":" + firstUnknown(kv.second.dst, profile ? profile->knownDestinations : std::set<std::string>{});
            finding.structuredEvidence = {
                {"bytes_out", std::to_string(kv.second.bytes)},
                {"baseline_p95_bytes_out", profile ? std::to_string(static_cast<std::uint64_t>(profile->p95BytesOut)) : "missing"},
                {"distinct_external_destinations", std::to_string(kv.second.dst.size())},
                {"unknown_destinations", std::to_string(unknownDestinations)},
                {"unknown_asns", std::to_string(unknownAsns)},
                {"unknown_countries", std::to_string(unknownCountries)},
                {"unknown_processes", std::to_string(unknownProcesses)},
                {"baseline_status", profile ? "available" : "missing"}
            };
            finding.confidenceRationale = profile ? "Host exceeded p95 outbound profile with external destination novelty." : "No host baseline exists; confidence reduced and static minimum threshold used.";
            applyBaselineStatus(finding, profile);
            findings.push_back(finding);
        }
        return findings;
    }
};

class BeaconingDetector final : public IDetector {
public:
    std::string id() const override { return "det.beaconing.v2"; }
    std::string name() const override { return "Beaconing Detector"; }

    std::vector<DetectionFinding> detect(const TimeWindow& window, const DetectorContext& context) const override {
        const auto* rule = context.rules.findByDetector("beaconing");
        if (!rule) return {};
        struct State { std::vector<std::int64_t> times; std::vector<const NormalizedEvent*> events; };
        std::map<std::string, State> states;
        for (const auto& event : window.events) {
            if (event.srcIp.empty() || event.dstIp.empty() || isInternal(event.dstIp) || !event.timestamp.valid) continue;
            auto& state = states[joinKey(event.srcIp, event.dstIp, std::to_string(event.dstPort))];
            state.times.push_back(event.timestamp.epochSeconds);
            state.events.push_back(&event);
        }

        std::vector<DetectionFinding> findings;
        for (auto& kv : states) {
            std::sort(kv.second.times.begin(), kv.second.times.end());
            const int minConnections = static_cast<int>(threshold(*rule, "min_connections", 4.0));
            if (static_cast<int>(kv.second.times.size()) < minConnections) continue;
            const double mean = meanInterval(kv.second.times);
            const double intervalJitter = jitter(kv.second.times);
            if (mean < threshold(*rule, "min_mean_interval_seconds", 20.0)) continue;
            if (intervalJitter > threshold(*rule, "max_jitter_seconds", 8.0)) continue;

            const auto entity = kv.second.events.front()->srcIp;
            const auto* profile = context.baseline.profileFor(entity);
            auto finding = baseFinding(*rule, id(), name(), entity, window, kv.second.events);
            finding.summary = "Low-jitter outbound connection pattern suggests automated beaconing";
            finding.confidence = profile ? 0.78 : 0.55;
            finding.anomalyMagnitude = std::min(1.0, kv.second.times.size() / static_cast<double>(minConnections * 2));
            finding.novelty = 0.65;
            finding.recurrence = std::min(1.0, kv.second.times.size() / 10.0);
            finding.allowlisted = allowlisted(*rule, kv.second.events.front()->dstIp);
            finding.dedupeKey += ":" + kv.second.events.front()->dstIp + ":" + std::to_string(kv.second.events.front()->dstPort);
            finding.structuredEvidence = {
                {"external_endpoint", kv.second.events.front()->dstIp + ":" + std::to_string(kv.second.events.front()->dstPort)},
                {"connection_count", std::to_string(kv.second.times.size())},
                {"mean_interval_seconds", std::to_string(static_cast<int>(std::round(mean)))},
                {"jitter_seconds", std::to_string(static_cast<int>(std::round(intervalJitter)))},
                {"baseline_status", profile ? "available" : "missing"}
            };
            finding.confidenceRationale = "Connections show stable periodicity using mean interval and low jitter.";
            applyBaselineStatus(finding, profile);
            findings.push_back(finding);
        }
        return findings;
    }
};

class PortSweepDetector final : public IDetector {
public:
    std::string id() const override { return "det.port_sweep.v2"; }
    std::string name() const override { return "Port Sweep Detector"; }

    std::vector<DetectionFinding> detect(const TimeWindow& window, const DetectorContext& context) const override {
        const auto* rule = context.rules.findByDetector("port_sweep");
        if (!rule) return {};
        struct State { std::set<int> ports; std::set<std::string> targets; int failures{0}; int total{0}; std::vector<const NormalizedEvent*> events; };
        std::map<std::string, State> states;
        for (const auto& event : window.events) {
            if (event.srcIp.empty() || event.dstIp.empty() || event.dstPort <= 0) continue;
            auto& state = states[event.srcIp];
            state.ports.insert(event.dstPort);
            state.targets.insert(event.dstIp);
            state.failures += isFailure(event.action) ? 1 : 0;
            ++state.total;
            state.events.push_back(&event);
        }

        std::vector<DetectionFinding> findings;
        for (const auto& kv : states) {
            const int minPorts = static_cast<int>(threshold(*rule, "min_distinct_ports", 6.0));
            const int minTargets = static_cast<int>(threshold(*rule, "min_distinct_targets", 3.0));
            const double failureRatio = kv.second.total == 0 ? 0.0 : kv.second.failures / static_cast<double>(kv.second.total);
            if (static_cast<int>(kv.second.ports.size()) < minPorts) continue;
            if (static_cast<int>(kv.second.targets.size()) < minTargets) continue;
            if (failureRatio < threshold(*rule, "min_failure_ratio", 0.30)) continue;
            const auto* profile = context.baseline.profileFor(kv.first);
            const double normalPorts = profile ? std::max(1, profile->normalPortCount) : minPorts;
            const int unknownPorts = profile ? unknownCount(kv.second.ports, profile->knownPorts) : static_cast<int>(kv.second.ports.size());
            const int unknownTargets = profile ? unknownCount(kv.second.targets, profile->knownDestinations) : static_cast<int>(kv.second.targets.size());

            auto finding = baseFinding(*rule, id(), name(), kv.first, window, kv.second.events);
            finding.summary = "High destination port and target fan-out with failed connection context";
            finding.confidence = profile ? 0.82 : 0.58;
            finding.anomalyMagnitude = std::min(1.0, kv.second.ports.size() / (normalPorts * 2.0));
            finding.novelty = std::min(1.0, (unknownPorts + unknownTargets) / static_cast<double>(std::max(1, minPorts)));
            finding.recurrence = failureRatio;
            finding.allowlisted = allowlisted(*rule, kv.first);
            finding.dedupeKey += ":ports=" + std::to_string(kv.second.ports.size()) + ":targets=" + std::to_string(kv.second.targets.size());
            finding.structuredEvidence = {
                {"distinct_ports", std::to_string(kv.second.ports.size())},
                {"distinct_targets", std::to_string(kv.second.targets.size())},
                {"unknown_ports", std::to_string(unknownPorts)},
                {"unknown_targets", std::to_string(unknownTargets)},
                {"failure_ratio", std::to_string(failureRatio)},
                {"baseline_normal_port_count", profile ? std::to_string(profile->normalPortCount) : "missing"},
                {"baseline_status", profile ? "available" : "missing"}
            };
            finding.confidenceRationale = "Source exceeded port and target fan-out thresholds with denied or failed connection context.";
            applyBaselineStatus(finding, profile);
            findings.push_back(finding);
        }
        return findings;
    }
};

class LateralMovementDetector final : public IDetector {
public:
    std::string id() const override { return "det.lateral_movement.v2"; }
    std::string name() const override { return "Lateral Movement Detector"; }

    std::vector<DetectionFinding> detect(const TimeWindow& window, const DetectorContext& context) const override {
        const auto* rule = context.rules.findByDetector("lateral_movement");
        if (!rule) return {};
        struct State { std::set<std::string> peers; std::set<int> ports; std::vector<const NormalizedEvent*> events; };
        std::map<std::string, State> states;
        const int adminCeiling = static_cast<int>(threshold(*rule, "admin_port_ceiling", 1024.0));
        for (const auto& event : window.events) {
            if (event.srcIp.empty() || event.dstIp.empty() || !isInternal(event.srcIp) || !isInternal(event.dstIp)) continue;
            if (!isAdminPort(event.dstPort, adminCeiling)) continue;
            auto& state = states[event.srcIp];
            state.peers.insert(event.dstIp);
            state.ports.insert(event.dstPort);
            state.events.push_back(&event);
        }

        std::vector<DetectionFinding> findings;
        for (const auto& kv : states) {
            const int minTargets = static_cast<int>(threshold(*rule, "min_internal_targets", 3.0));
            if (static_cast<int>(kv.second.peers.size()) < minTargets) continue;
            const auto* profile = context.baseline.profileFor(kv.first);
            const int normalPeers = profile ? std::max(1, profile->normalPeerCount) : minTargets;
            const int unknownPeers = profile ? unknownCount(kv.second.peers, profile->knownPeers) : static_cast<int>(kv.second.peers.size());
            const int unknownPorts = profile ? unknownCount(kv.second.ports, profile->knownPorts) : static_cast<int>(kv.second.ports.size());
            const double rarity = kv.second.peers.size() / static_cast<double>(normalPeers);
            if (profile && rarity < threshold(*rule, "peer_rarity_ratio", 1.5)) continue;

            auto finding = baseFinding(*rule, id(), name(), kv.first, window, kv.second.events);
            finding.summary = "Internal source accessed multiple peers over administrative services";
            finding.confidence = profile ? 0.86 : 0.60;
            finding.anomalyMagnitude = std::min(1.0, rarity / 2.0);
            finding.novelty = std::min(1.0, (unknownPeers + unknownPorts) / static_cast<double>(std::max(1, minTargets)));
            finding.recurrence = std::min(1.0, kv.second.events.size() / 8.0);
            finding.allowlisted = allowlisted(*rule, kv.first);
            finding.dedupeKey += ":peers=" + std::to_string(kv.second.peers.size()) + ":ports=" + std::to_string(kv.second.ports.size());
            finding.structuredEvidence = {
                {"internal_peers", std::to_string(kv.second.peers.size())},
                {"admin_ports", std::to_string(kv.second.ports.size())},
                {"unknown_peers", std::to_string(unknownPeers)},
                {"unknown_ports", std::to_string(unknownPorts)},
                {"baseline_normal_peer_count", profile ? std::to_string(profile->normalPeerCount) : "missing"},
                {"max_asset_criticality", std::to_string(static_cast<int>(finding.assetCriticality))},
                {"baseline_status", profile ? "available" : "missing"}
            };
            finding.confidenceRationale = profile ? "Peer fan-out exceeded historical east-west profile on administrative services." : "No peer baseline exists; confidence reduced while preserving admin-port fan-out signal.";
            applyBaselineStatus(finding, profile);
            findings.push_back(finding);
        }
        return findings;
    }
};

} // namespace

std::vector<std::unique_ptr<IDetector>> createDefaultDetectors() {
    std::vector<std::unique_ptr<IDetector>> detectors;
    detectors.push_back(std::make_unique<DataExfiltrationDetector>());
    detectors.push_back(std::make_unique<BeaconingDetector>());
    detectors.push_back(std::make_unique<PortSweepDetector>());
    detectors.push_back(std::make_unique<LateralMovementDetector>());
    return detectors;
}

} // namespace netsage
