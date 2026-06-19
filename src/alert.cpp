#include "netsage/alert/alert.hpp"

namespace netsage {
namespace {

Json stringArray(const std::vector<std::string>& values) {
    Json::Array array;
    for (const auto& value : values) array.push_back(value);
    return array;
}

Json evidenceObject(const std::map<std::string, std::string>& evidence) {
    Json::Object object;
    for (const auto& kv : evidence) object[kv.first] = kv.second;
    return object;
}

Json riskFactors(const DetectionFinding& finding) {
    return Json::Object{
        {"anomaly_magnitude", finding.anomalyMagnitude},
        {"asset_criticality", finding.assetCriticality},
        {"detector_reliability", finding.detectorReliability},
        {"novelty", finding.novelty},
        {"missing_baseline_penalty", finding.missingBaselinePenalty},
        {"correlation_boost", finding.correlationBoost},
        {"allowlist_penalty", finding.allowlistPenalty}
    };
}

} // namespace

AlertEngine::AlertEngine(RiskScoringEngine risk) : risk_(risk) {}

Json AlertEngine::buildAlert(const DetectionFinding& finding) const {
    return Json::Object{
        {"finding_id", finding.findingId},
        {"rule_id", finding.ruleId},
        {"rule_version", finding.ruleVersion},
        {"severity", toString(finding.severity)},
        {"confidence", finding.confidence},
        {"risk_score", finding.riskScore > 0 ? finding.riskScore : risk_.score(finding)},
        {"entity", finding.entity},
        {"entity_type", finding.entityType},
        {"detector", finding.detectorName},
        {"detector_id", finding.detectorId},
        {"summary", finding.summary},
        {"recommended_action", finding.recommendedAction},
        {"mitre_tactic", finding.mitreTactic},
        {"mitre_technique", finding.mitreTechnique},
        {"window_start", finding.windowStart},
        {"window_end", finding.windowEnd},
        {"related_event_ids", stringArray(finding.relatedEventIds)},
        {"dedupe_key", finding.dedupeKey},
        {"structured_evidence", evidenceObject(finding.structuredEvidence)},
        {"risk_factors", riskFactors(finding)},
        {"confidence_rationale", finding.confidenceRationale},
        {"baseline_status", finding.baselineStatus},
        {"schema", "netsage.finding.v2"}
    };
}

Json AlertEngine::buildAlertEnvelope(const std::vector<DetectionFinding>& findings) const {
    Json::Array alerts;
    for (const auto& finding : findings) alerts.push_back(buildAlert(finding));
    return Json::Object{
        {"platform", "NetSage"},
        {"schema", "netsage.alert_envelope.v2"},
        {"alert_count", static_cast<int>(alerts.size())},
        {"alerts", alerts}
    };
}

} // namespace netsage
