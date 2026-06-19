#include "netsage/risk/risk.hpp"

#include <algorithm>
#include <cmath>

namespace netsage {
namespace {

double severitySignal(Severity severity) {
    switch (severity) {
        case Severity::Low: return 0.25;
        case Severity::Medium: return 0.50;
        case Severity::High: return 0.75;
        case Severity::Critical: return 1.0;
    }
    return 0.25;
}

double clamp01(double value) {
    return std::clamp(value, 0.0, 1.0);
}

} // namespace

RiskScoringEngine::RiskScoringEngine(RiskRule rule) : rule_(rule) {}

int RiskScoringEngine::score(const DetectionFinding& finding) const {
    double raw =
        severitySignal(finding.severity) * rule_.severityWeight +
        clamp01(finding.anomalyMagnitude) * rule_.magnitudeWeight +
        clamp01((finding.assetCriticality - 1.0) / 4.0) * rule_.criticalityWeight +
        clamp01(finding.detectorReliability) * rule_.reliabilityWeight +
        clamp01(finding.novelty) * rule_.noveltyWeight +
        clamp01(finding.recurrence) * rule_.recurrenceWeight;

    if (finding.correlated) raw += rule_.correlationBoost;
    if (finding.allowlisted) raw -= rule_.allowlistPenalty;
    if (finding.missingBaseline) raw -= rule_.missingBaselinePenalty;

    return static_cast<int>(std::round(std::clamp(raw, 0.0, 100.0)));
}

void RiskScoringEngine::apply(std::vector<DetectionFinding>& findings) const {
    for (auto& finding : findings) {
        finding.missingBaselinePenalty = finding.missingBaseline ? rule_.missingBaselinePenalty : 0.0;
        finding.correlationBoost = finding.correlated ? rule_.correlationBoost : 0.0;
        finding.allowlistPenalty = finding.allowlisted ? rule_.allowlistPenalty : 0.0;
        finding.riskScore = score(finding);
    }
}

} // namespace netsage
