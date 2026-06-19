#pragma once

#include "netsage/baseline/baseline.hpp"
#include "netsage/config/rule_catalog.hpp"
#include "netsage/core/events.hpp"

#include <memory>
#include <string>
#include <vector>

namespace netsage {

struct DetectorContext {
    const RuleCatalog& rules;
    const BaselineEngine& baseline;
};

class IDetector {
public:
    virtual ~IDetector() = default;
    virtual std::string id() const = 0;
    virtual std::string name() const = 0;
    virtual std::vector<DetectionFinding> detect(
        const TimeWindow& window,
        const DetectorContext& context) const = 0;
};

std::vector<std::unique_ptr<IDetector>> createDefaultDetectors();

} // namespace netsage
