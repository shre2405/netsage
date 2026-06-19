#pragma once

#include "netsage/core/events.hpp"
#include "netsage/core/json.hpp"
#include "netsage/risk/risk.hpp"

#include <vector>

namespace netsage {

class AlertEngine {
public:
    explicit AlertEngine(RiskScoringEngine risk);
    Json buildAlert(const DetectionFinding& finding) const;
    Json buildAlertEnvelope(const std::vector<DetectionFinding>& findings) const;

private:
    RiskScoringEngine risk_;
};

} // namespace netsage
