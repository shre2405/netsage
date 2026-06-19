#pragma once

#include "netsage/core/events.hpp"

namespace netsage {

class EventNormalizer {
public:
    NormalizedEvent normalize(const RawEvent& raw) const;

private:
    static bool isInternalIp(const std::string& ip);
};

} // namespace netsage
