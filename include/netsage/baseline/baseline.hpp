#pragma once

#include "netsage/core/events.hpp"

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace netsage {

struct EntityBaseline {
    std::uint64_t totalBytesOut{0};
    std::uint64_t totalBytesIn{0};
    int eventCount{0};
    std::set<std::string> externalDestinations;
    std::set<std::string> internalDestinations;
    std::set<int> destinationPorts;
    std::map<std::string, int> dnsQueries;
};

struct BaselineProfile {
    std::string entity;
    double avgBytesOut{0.0};
    double p95BytesOut{0.0};
    int normalDstCount{0};
    int normalPortCount{0};
    int normalDnsQueryCount{0};
    int normalPeerCount{0};
    std::string firstSeen;
    std::string lastSeen;
    std::set<std::string> knownDestinations;
    std::set<int> knownPorts;
    std::set<std::string> knownPeers;
    std::set<std::string> knownAsns;
    std::set<std::string> knownCountries;
    std::set<std::string> knownDnsDomains;
    std::set<std::string> knownProcesses;
};

class BaselineEngine {
public:
    static BaselineEngine loadProfiles(const std::string& path);
    const BaselineProfile* profileFor(const std::string& entity) const;

private:
    std::map<std::string, BaselineProfile> profiles_;
    static const EntityBaseline empty_;
};

} // namespace netsage
