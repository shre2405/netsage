#include "netsage/alert/alert.hpp"
#include "netsage/baseline/baseline.hpp"
#include "netsage/config/rule_catalog.hpp"
#include "netsage/core/json.hpp"
#include "netsage/detectors/detector.hpp"
#include "netsage/ingest/ingestion.hpp"
#include "netsage/normalize/normalizer.hpp"
#include "netsage/pipeline.hpp"
#include "netsage/risk/risk.hpp"

#include <fstream>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

netsage::NormalizedEvent event(
    std::string id,
    std::string ts,
    std::string src,
    std::string dst,
    int port,
    std::string action = "allowed",
    std::uint64_t out = 0,
    int criticality = 3) {
    netsage::NormalizedEvent e;
    e.type = netsage::EventType::Connection;
    e.eventId = std::move(id);
    e.timestampRaw = ts;
    e.timestamp = netsage::parseTimestamp(ts);
    e.timestampValid = e.timestamp.valid;
    e.srcIp = std::move(src);
    e.dstIp = std::move(dst);
    e.dstPort = port;
    e.action = std::move(action);
    e.bytesOut = out;
    e.assetCriticality = criticality;
    return e;
}

netsage::BaselineEngine baselineWithProfiles(const std::string& path) {
    return netsage::BaselineEngine::loadProfiles(path);
}

std::string fixturePath(const std::string& path) {
    if (std::filesystem::exists(path)) return path;
    return "../" + path;
}

std::vector<netsage::DetectionFinding> runDetector(
    const std::string& detectorName,
    const std::vector<netsage::NormalizedEvent>& events,
    const netsage::BaselineEngine& baseline,
    const netsage::RuleCatalog& rules) {
    auto windows = netsage::buildSlidingWindows(events, rules.windowSeconds, rules.slideSeconds);
    require(!windows.empty(), "expected at least one window");
    netsage::DetectorContext context{rules, baseline};
    for (const auto& detector : netsage::createDefaultDetectors()) {
        if (detector->name() == detectorName) return detector->detect(windows.front(), context);
    }
    throw std::runtime_error("detector not found");
}

} // namespace

int main() {
    try {
        auto goodTime = netsage::parseTimestamp("2026-06-18T13:00:00Z");
        auto offsetTime = netsage::parseTimestamp("2026-06-18T15:00:00+02:00");
        auto badTime = netsage::parseTimestamp("not-a-time");
        auto badSuffix = netsage::parseTimestamp("2026-06-18T13:00:00X");
        auto badTrailing = netsage::parseTimestamp("2026-06-18T13:00:00Zjunk");
        require(goodTime.valid, "timestamp validation should accept ISO-8601 UTC");
        require(offsetTime.valid && offsetTime.iso8601 == "2026-06-18T13:00:00Z", "timestamp validation should support explicit offsets");
        require(!badTime.valid, "timestamp validation should reject invalid timestamps");
        require(!badSuffix.valid, "timestamp validation should reject invalid timezone suffix");
        require(!badTrailing.valid, "timestamp validation should reject trailing junk");

        {
            std::filesystem::create_directories("work");
            std::ofstream file("work/test_malformed.jsonl");
            file << "{\"event_id\":\"ok\",\"timestamp\":\"2026-06-18T13:00:00Z\"}\n";
            file << "{\"event_id\":\"bad\"\n";
        }
        netsage::JsonLineIngestor ingestor;
        auto ingest = ingestor.ingestFile("work/test_malformed.jsonl", netsage::EventType::NetFlow);
        require(ingest.events.size() == 1, "malformed JSONL should preserve valid records");
        require(ingest.rejected.size() == 1, "malformed JSONL should quarantine bad records");
        require(ingest.stats.front().rejectedRecords == 1, "source stats should count rejected records");

        const auto rules = netsage::RuleCatalog::loadFromFile(fixturePath("config/rules.json"));
        const auto baseline = baselineWithProfiles(fixturePath("config/baseline_profiles.json"));

        std::vector<netsage::NormalizedEvent> exfilEvents = {
            event("ex-1", "2026-06-18T13:00:00Z", "10.40.7.21", "203.0.113.88", 443, "allowed", 950000, 5),
            event("ex-2", "2026-06-18T13:01:00Z", "10.40.7.21", "203.0.113.99", 443, "allowed", 900000, 5)
        };
        auto exfilFindings = runDetector("Data Exfiltration Detector", exfilEvents, baseline, rules);
        require(!exfilFindings.empty(), "exfil detector should compare against p95 baseline");
        require(exfilFindings.front().baselineStatus == "available", "exfil finding should report available baseline");
        require(exfilFindings.front().structuredEvidence.at("unknown_destinations") == "2", "unknown destinations should count as novel");

        std::vector<netsage::NormalizedEvent> knownDestinationEvents = {
            event("kd-1", "2026-06-18T13:00:00Z", "10.40.7.21", "203.0.113.10", 443, "allowed", 950000, 5),
            event("kd-2", "2026-06-18T13:01:00Z", "10.40.7.21", "203.0.113.10", 443, "allowed", 900000, 5)
        };
        auto knownFindings = runDetector("Data Exfiltration Detector", knownDestinationEvents, baseline, rules);
        require(!knownFindings.empty(), "known destination high-volume exfil should still alert on magnitude");
        require(knownFindings.front().structuredEvidence.at("unknown_destinations") == "0", "known destination should not count as novel");

        std::vector<netsage::NormalizedEvent> missingBaselineEvents = {
            event("mb-1", "2026-06-18T13:00:00Z", "10.250.1.9", "203.0.113.44", 443, "allowed", 1500000, 2),
            event("mb-2", "2026-06-18T13:01:00Z", "10.250.1.9", "203.0.113.45", 443, "allowed", 1500000, 2)
        };
        auto missingFindings = runDetector("Data Exfiltration Detector", missingBaselineEvents, baseline, rules);
        require(!missingFindings.empty(), "missing baseline should still produce a lower-confidence alert");
        require(missingFindings.front().baselineStatus == "missing", "missing baseline should be explicit");
        require(missingFindings.front().confidence < 0.60, "missing baseline should lower confidence");

        std::vector<netsage::NormalizedEvent> beaconEvents = {
            event("b-1", "2026-06-18T13:00:00Z", "10.55.4.10", "198.51.100.42", 443),
            event("b-2", "2026-06-18T13:01:00Z", "10.55.4.10", "198.51.100.42", 443),
            event("b-3", "2026-06-18T13:02:00Z", "10.55.4.10", "198.51.100.42", 443),
            event("b-4", "2026-06-18T13:03:00Z", "10.55.4.10", "198.51.100.42", 443)
        };
        auto beaconFindings = runDetector("Beaconing Detector", beaconEvents, baseline, rules);
        require(!beaconFindings.empty(), "beacon detector should detect low-jitter intervals");
        require(beaconFindings.front().structuredEvidence.count("mean_interval_seconds") == 1, "beacon evidence should include mean interval");

        std::vector<netsage::NormalizedEvent> sweepEvents = {
            event("s-1", "2026-06-18T13:00:00Z", "10.77.1.25", "10.77.2.10", 22, "denied"),
            event("s-2", "2026-06-18T13:00:10Z", "10.77.1.25", "10.77.2.11", 445, "denied"),
            event("s-3", "2026-06-18T13:00:20Z", "10.77.1.25", "10.77.2.12", 3389, "denied"),
            event("s-4", "2026-06-18T13:00:30Z", "10.77.1.25", "10.77.2.13", 80, "denied"),
            event("s-5", "2026-06-18T13:00:40Z", "10.77.1.25", "10.77.2.14", 443, "allowed"),
            event("s-6", "2026-06-18T13:00:50Z", "10.77.1.25", "10.77.2.15", 8080, "denied")
        };
        auto sweepFindings = runDetector("Port Sweep Detector", sweepEvents, baseline, rules);
        require(!sweepFindings.empty(), "port sweep should detect windowed port fan-out with failures");
        require(sweepFindings.front().windowStart == "2026-06-18T13:00:00Z", "finding should include window start");

        std::vector<netsage::NormalizedEvent> lateralEvents = {
            event("l-1", "2026-06-18T13:00:00Z", "10.9.8.77", "10.9.20.10", 445, "allowed", 100, 4),
            event("l-2", "2026-06-18T13:00:20Z", "10.9.8.77", "10.9.20.11", 445, "allowed", 100, 4),
            event("l-3", "2026-06-18T13:00:40Z", "10.9.8.77", "10.9.20.12", 445, "allowed", 100, 4)
        };
        auto lateralFindings = runDetector("Lateral Movement Detector", lateralEvents, baseline, rules);
        require(!lateralFindings.empty(), "lateral movement should detect admin-port peer fan-out");

        netsage::RiskScoringEngine risk(rules.risk);
        risk.apply(lateralFindings);
        netsage::AlertEngine alerts(risk);
        const auto alert = alerts.buildAlert(lateralFindings.front());
        require(alert.at("finding_id").asString().find("NS-LATERAL-001") == 0, "golden alert should include finding_id");
        require(alert.at("rule_id").asString() == "NS-LATERAL-001", "golden alert should include rule id");
        require(alert.at("window_start").asString() == "2026-06-18T13:00:00Z", "golden alert should include window_start");
        require(alert.at("structured_evidence").isObject(), "golden alert should include structured evidence object");
        require(alert.at("risk_factors").isObject(), "golden alert should include risk factors");
        require(alert.at("related_event_ids").isArray(), "golden alert should include related event ids");

        {
            std::ofstream file("work/test_invalid_timestamp.jsonl");
            file << "{\"event_id\":\"ok-ts\",\"timestamp\":\"2026-06-18T13:00:00Z\",\"src_ip\":\"10.1.1.1\",\"dst_ip\":\"203.0.113.1\"}\n";
            file << "{\"event_id\":\"bad-ts\",\"timestamp\":\"2026-06-18T13:00:00BAD\",\"src_ip\":\"10.1.1.2\",\"dst_ip\":\"203.0.113.2\"}\n";
            file.close();
            netsage::RuleCatalog pipelineRules = rules;
            netsage::DetectionPipeline pipeline(pipelineRules);
            auto envelope = pipeline.run(netsage::InputSpec{"work/test_invalid_timestamp.jsonl", "", "", fixturePath("config/baseline_profiles.json"), "work/rejected_invalid_ts.json"});
            const auto stats = envelope.at("source_stats");
            require(static_cast<int>(stats.at("total_records").asNumber()) == 2, "source stats total should include invalid timestamp record");
            require(static_cast<int>(stats.at("valid_records").asNumber()) == 1, "source stats valid should exclude invalid timestamp record");
            require(static_cast<int>(stats.at("rejected_records").asNumber()) == 1, "source stats rejected should include invalid timestamp record");
        }

        {
            std::ofstream file("work/test_overlap.jsonl");
            file << "{\"event_id\":\"ov-1\",\"timestamp\":\"2026-06-18T13:00:00Z\",\"src_ip\":\"10.40.7.21\",\"dst_ip\":\"203.0.113.88\",\"dst_port\":443,\"bytes_out\":950000,\"asset_criticality\":5,\"asn\":\"AS64500\",\"geo_country\":\"US\",\"process_name\":\"curl\"}\n";
            file << "{\"event_id\":\"ov-2\",\"timestamp\":\"2026-06-18T13:01:00Z\",\"src_ip\":\"10.40.7.21\",\"dst_ip\":\"203.0.113.88\",\"dst_port\":443,\"bytes_out\":900000,\"asset_criticality\":5,\"asn\":\"AS64500\",\"geo_country\":\"US\",\"process_name\":\"curl\"}\n";
            file.close();
            netsage::RuleCatalog overlapRules = rules;
            overlapRules.windowSeconds = 300;
            overlapRules.slideSeconds = 60;
            netsage::DetectionPipeline pipeline(overlapRules);
            auto envelope = pipeline.run(netsage::InputSpec{"work/test_overlap.jsonl", "", "", fixturePath("config/baseline_profiles.json"), "work/rejected_overlap.json", "work/alerts_overlap.json"});
            require(static_cast<int>(envelope.at("alert_count").asNumber()) == 1, "overlapping windows should suppress duplicate findings");
        }

        {
            std::ofstream file("work/test_alert_persistence.jsonl");
            file << "{\"event_id\":\"pa-1\",\"timestamp\":\"2026-06-18T13:00:00Z\",\"src_ip\":\"10.40.7.21\",\"dst_ip\":\"203.0.113.88\",\"dst_port\":443,\"bytes_out\":950000,\"asset_criticality\":5,\"asn\":\"AS64500\",\"geo_country\":\"US\",\"process_name\":\"curl\"}\n";
            file << "{\"event_id\":\"pa-2\",\"timestamp\":\"2026-06-18T13:01:00Z\",\"src_ip\":\"10.40.7.21\",\"dst_ip\":\"203.0.113.88\",\"dst_port\":443,\"bytes_out\":900000,\"asset_criticality\":5,\"asn\":\"AS64500\",\"geo_country\":\"US\",\"process_name\":\"curl\"}\n";
            file.close();
            netsage::DetectionPipeline pipeline(rules);
            const std::string alertsPath = "work/alerts_persistence.json";
            auto envelope = pipeline.run(netsage::InputSpec{"work/test_alert_persistence.jsonl", "", "", fixturePath("config/baseline_profiles.json"), "work/rejected_persistence.json", alertsPath});
            require(std::filesystem::exists(alertsPath), "alerts.json should be created");
            std::ifstream persistedFile(alertsPath);
            std::string persistedText((std::istreambuf_iterator<char>(persistedFile)), std::istreambuf_iterator<char>());
            auto persisted = netsage::Json::parse(persistedText);
            require(persisted.at("schema").asString() == envelope.at("schema").asString(), "persisted alert schema should match stdout envelope schema");
            require(static_cast<int>(persisted.at("alert_count").asNumber()) == static_cast<int>(envelope.at("alert_count").asNumber()), "persisted alert count should match envelope");
        }

        std::cout << "NetSage v3 tests passed\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Test failure: " << ex.what() << '\n';
        return 1;
    }
}
