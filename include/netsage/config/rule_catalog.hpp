#pragma once

#include "netsage/core/json.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace netsage {

struct RiskRule {
    double severityWeight{25.0};
    double magnitudeWeight{22.0};
    double criticalityWeight{16.0};
    double reliabilityWeight{14.0};
    double noveltyWeight{12.0};
    double recurrenceWeight{6.0};
    double correlationBoost{10.0};
    double allowlistPenalty{35.0};
    double missingBaselinePenalty{15.0};
};

struct RuleDefinition {
    std::string ruleId;
    std::string ruleVersion{"1.0.0"};
    bool enabled{true};
    std::string detector;
    std::string severity{"medium"};
    std::string description;
    std::string recommendedAction;
    std::string mitreTactic;
    std::string mitreTechnique;
    double detectorReliability{0.7};
    std::map<std::string, double> thresholds;
    std::vector<std::string> allowlists;
    std::string owner;
    std::vector<std::string> tags;
};

struct RuleCatalog {
    std::int64_t windowSeconds{300};
    std::int64_t slideSeconds{300};
    RiskRule risk;
    std::vector<RuleDefinition> rules;

    static RuleCatalog defaults();
    static RuleCatalog loadFromFile(const std::string& path);
    const RuleDefinition* findByDetector(const std::string& detector) const;
    Json toJson() const;
};

} // namespace netsage
