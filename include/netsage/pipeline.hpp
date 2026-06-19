#pragma once

#include "netsage/config/rule_catalog.hpp"
#include "netsage/core/json.hpp"

#include <string>
#include <vector>

namespace netsage {

struct InputSpec {
    std::string netflowPath;
    std::string dnsPath;
    std::string connectionPath;
    std::string baselineProfilePath;
    std::string rejectionOutputPath{"outputs/rejected_events.json"};
    std::string alertOutputPath{"outputs/alerts.json"};
};

class DetectionPipeline {
public:
    explicit DetectionPipeline(RuleCatalog rules);
    Json run(const InputSpec& input) const;

private:
    RuleCatalog rules_;
};

} // namespace netsage
