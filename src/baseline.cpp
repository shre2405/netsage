#include "netsage/baseline/baseline.hpp"

#include <fstream>
#include <sstream>
#include <stdexcept>

namespace netsage {
namespace {

std::string readFile(const std::string& path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("Unable to open baseline profiles: " + path);
    std::ostringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

std::set<std::string> stringSet(const Json& value) {
    std::set<std::string> out;
    if (!value.isArray()) return out;
    for (const auto& item : value.asArray()) {
        const auto text = item.asString();
        if (!text.empty()) out.insert(text);
    }
    return out;
}

std::set<int> intSet(const Json& value) {
    std::set<int> out;
    if (!value.isArray()) return out;
    for (const auto& item : value.asArray()) out.insert(static_cast<int>(item.asNumber()));
    return out;
}

} // namespace

const EntityBaseline BaselineEngine::empty_{};

BaselineEngine BaselineEngine::loadProfiles(const std::string& path) {
    BaselineEngine engine;
    if (path.empty()) return engine;
    const Json root = Json::parse(readFile(path));
    const Json& profiles = root.at("profiles");
    if (!profiles.isArray()) return engine;
    for (const auto& item : profiles.asArray()) {
        BaselineProfile profile;
        profile.entity = item.at("entity").asString();
        profile.avgBytesOut = item.at("avg_bytes_out").asNumber();
        profile.p95BytesOut = item.at("p95_bytes_out").asNumber();
        profile.normalDstCount = static_cast<int>(item.at("normal_dst_count").asNumber());
        profile.normalPortCount = static_cast<int>(item.at("normal_port_count").asNumber());
        profile.normalDnsQueryCount = static_cast<int>(item.at("normal_dns_query_count").asNumber());
        profile.normalPeerCount = static_cast<int>(item.at("normal_peer_count").asNumber());
        profile.firstSeen = item.at("first_seen").asString();
        profile.lastSeen = item.at("last_seen").asString();
        profile.knownDestinations = stringSet(item.at("known_destinations"));
        profile.knownPorts = intSet(item.at("known_ports"));
        profile.knownPeers = stringSet(item.at("known_peers"));
        profile.knownAsns = stringSet(item.at("known_asns"));
        profile.knownCountries = stringSet(item.at("known_countries"));
        profile.knownDnsDomains = stringSet(item.at("known_dns_domains"));
        profile.knownProcesses = stringSet(item.at("known_processes"));
        if (!profile.entity.empty()) engine.profiles_[profile.entity] = profile;
    }
    return engine;
}

const BaselineProfile* BaselineEngine::profileFor(const std::string& entity) const {
    const auto it = profiles_.find(entity);
    return it == profiles_.end() ? nullptr : &it->second;
}

} // namespace netsage
