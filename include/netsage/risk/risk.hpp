#pragma once

#include "netsage/config/rule_catalog.hpp"
#include "netsage/core/events.hpp"

namespace netsage {

class RiskScoringEngine {
public:
    explicit RiskScoringEngine(RiskRule rule);
    int score(const DetectionFinding& finding) const;
    void apply(std::vector<DetectionFinding>& findings) const;

private:
    RiskRule rule_;
};

} // namespace netsage
