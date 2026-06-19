#include "netsage/config/rule_catalog.hpp"

#include <fstream>
#include <sstream>
#include <stdexcept>

namespace netsage {
namespace {

std::string readFile(const std::string& path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("Unable to open rule catalog: " + path);
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

std::vector<std::string> stringArray(const Json& value) {
    std::vector<std::string> out;
    if (!value.isArray()) return out;
    for (const auto& item : value.asArray()) out.push_back(item.asString());
    return out;
}

std::map<std::string, double> numberMap(const Json& value) {
    std::map<std::string, double> out;
    if (!value.isObject()) return out;
    for (const auto& kv : value.asObject()) out[kv.first] = kv.second.asNumber();
    return out;
}

Json arrayJson(const std::vector<std::string>& values) {
    Json::Array array;
    for (const auto& value : values) array.push_back(value);
    return array;
}

Json numberMapJson(const std::map<std::string, double>& values) {
    Json::Object object;
    for (const auto& kv : values) object[kv.first] = kv.second;
    return object;
}

RuleDefinition rule(
    std::string id,
    std::string detector,
    std::string severity,
    std::string description,
    std::string action,
    std::string tactic,
    std::string technique,
    double reliability,
    std::map<std::string, double> thresholds,
    std::vector<std::string> tags) {
    RuleDefinition r;
    r.ruleId = std::move(id);
    r.detector = std::move(detector);
    r.severity = std::move(severity);
    r.description = std::move(description);
    r.recommendedAction = std::move(action);
    r.mitreTactic = std::move(tactic);
    r.mitreTechnique = std::move(technique);
    r.detectorReliability = reliability;
    r.thresholds = std::move(thresholds);
    r.owner = "Detection Engineering";
    r.tags = std::move(tags);
    return r;
}

} // namespace

RuleCatalog RuleCatalog::defaults() {
    RuleCatalog catalog;
    catalog.rules = {
        rule("NS-EXFIL-001", "exfiltration", "high",
             "Outbound transfer exceeds host baseline and includes novel destinations.",
             "Validate the destination, inspect host process activity, and contain the asset if transfer is unauthorized.",
             "Exfiltration", "T1041 - Exfiltration Over C2 Channel", 0.82,
             {{"p95_multiplier", 2.0}, {"min_bytes_out", 1000000.0}, {"novel_dst_ratio", 0.5}},
             {"network", "exfiltration"}),
        rule("NS-BEACON-001", "beaconing", "medium",
             "Repeated low-jitter outbound connections to a stable endpoint.",
             "Review endpoint process and DNS history, then block or sinkhole the destination if malicious.",
             "Command and Control", "T1071 - Application Layer Protocol", 0.76,
             {{"min_connections", 4.0}, {"max_jitter_seconds", 8.0}, {"min_mean_interval_seconds", 20.0}},
             {"network", "c2"}),
        rule("NS-SWEEP-001", "port_sweep", "high",
             "Source contacts many destination ports or hosts in a short time window with failure context.",
             "Confirm whether the source is an approved scanner; otherwise isolate and inspect for reconnaissance tooling.",
             "Discovery", "T1046 - Network Service Discovery", 0.78,
             {{"min_distinct_ports", 6.0}, {"min_distinct_targets", 3.0}, {"min_failure_ratio", 0.30}},
             {"network", "recon"}),
        rule("NS-LATERAL-001", "lateral_movement", "critical",
             "Internal source reaches multiple peers over administrative services with peer rarity.",
             "Validate administrator activity, inspect authentication logs, and restrict east-west access for the source.",
             "Lateral Movement", "T1021 - Remote Services", 0.84,
             {{"min_internal_targets", 3.0}, {"admin_port_ceiling", 1024.0}, {"peer_rarity_ratio", 1.5}},
             {"network", "lateral-movement"})
    };
    return catalog;
}

RuleCatalog RuleCatalog::loadFromFile(const std::string& path) {
    RuleCatalog catalog = defaults();
    if (path.empty()) return catalog;
    const Json root = Json::parse(readFile(path));
    catalog.windowSeconds = static_cast<std::int64_t>(root.at("window_seconds").asNumber(static_cast<double>(catalog.windowSeconds)));
    catalog.slideSeconds = static_cast<std::int64_t>(root.at("slide_seconds").asNumber(static_cast<double>(catalog.slideSeconds)));

    const Json& risk = root.at("risk");
    catalog.risk.severityWeight = risk.at("severity_weight").asNumber(catalog.risk.severityWeight);
    catalog.risk.magnitudeWeight = risk.at("magnitude_weight").asNumber(catalog.risk.magnitudeWeight);
    catalog.risk.criticalityWeight = risk.at("criticality_weight").asNumber(catalog.risk.criticalityWeight);
    catalog.risk.reliabilityWeight = risk.at("reliability_weight").asNumber(catalog.risk.reliabilityWeight);
    catalog.risk.noveltyWeight = risk.at("novelty_weight").asNumber(catalog.risk.noveltyWeight);
    catalog.risk.recurrenceWeight = risk.at("recurrence_weight").asNumber(catalog.risk.recurrenceWeight);
    catalog.risk.correlationBoost = risk.at("correlation_boost").asNumber(catalog.risk.correlationBoost);
    catalog.risk.allowlistPenalty = risk.at("allowlist_penalty").asNumber(catalog.risk.allowlistPenalty);
    catalog.risk.missingBaselinePenalty = risk.at("missing_baseline_penalty").asNumber(catalog.risk.missingBaselinePenalty);

    const Json& rules = root.at("rules");
    if (rules.isArray()) {
        catalog.rules.clear();
        for (const auto& item : rules.asArray()) {
            RuleDefinition r;
            r.ruleId = item.at("rule_id").asString();
            r.ruleVersion = item.at("rule_version").asString("1.0.0");
            r.enabled = item.at("enabled").asBool(true);
            r.detector = item.at("detector").asString();
            r.severity = item.at("severity").asString("medium");
            r.description = item.at("description").asString();
            r.recommendedAction = item.at("recommended_action").asString();
            r.mitreTactic = item.at("mitre_tactic").asString();
            r.mitreTechnique = item.at("mitre_technique").asString();
            r.detectorReliability = item.at("detector_reliability").asNumber(0.7);
            r.thresholds = numberMap(item.at("thresholds"));
            r.allowlists = stringArray(item.at("allowlists"));
            r.owner = item.at("owner").asString();
            r.tags = stringArray(item.at("tags"));
            if (!r.ruleId.empty() && !r.detector.empty()) catalog.rules.push_back(r);
        }
    }
    return catalog;
}

const RuleDefinition* RuleCatalog::findByDetector(const std::string& detector) const {
    for (const auto& rule : rules) {
        if (rule.enabled && rule.detector == detector) return &rule;
    }
    return nullptr;
}

Json RuleCatalog::toJson() const {
    Json::Array ruleArray;
    for (const auto& rule : rules) {
        ruleArray.push_back(Json::Object{
            {"rule_id", rule.ruleId},
            {"rule_version", rule.ruleVersion},
            {"enabled", rule.enabled},
            {"detector", rule.detector},
            {"severity", rule.severity},
            {"description", rule.description},
            {"recommended_action", rule.recommendedAction},
            {"mitre_tactic", rule.mitreTactic},
            {"mitre_technique", rule.mitreTechnique},
            {"detector_reliability", rule.detectorReliability},
            {"thresholds", numberMapJson(rule.thresholds)},
            {"allowlists", arrayJson(rule.allowlists)},
            {"owner", rule.owner},
            {"tags", arrayJson(rule.tags)}
        });
    }
    return Json::Object{
        {"window_seconds", static_cast<double>(windowSeconds)},
        {"slide_seconds", static_cast<double>(slideSeconds)},
        {"rules", ruleArray},
        {"risk", Json::Object{
            {"severity_weight", risk.severityWeight},
            {"magnitude_weight", risk.magnitudeWeight},
            {"criticality_weight", risk.criticalityWeight},
            {"reliability_weight", risk.reliabilityWeight},
            {"novelty_weight", risk.noveltyWeight},
            {"recurrence_weight", risk.recurrenceWeight},
            {"correlation_boost", risk.correlationBoost},
            {"allowlist_penalty", risk.allowlistPenalty},
            {"missing_baseline_penalty", risk.missingBaselinePenalty}
        }}
    };
}

} // namespace netsage
