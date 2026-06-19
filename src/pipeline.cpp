#include "netsage/pipeline.hpp"

#include "netsage/alert/alert.hpp"
#include "netsage/baseline/baseline.hpp"
#include "netsage/detectors/detector.hpp"
#include "netsage/ingest/ingestion.hpp"
#include "netsage/normalize/normalizer.hpp"
#include "netsage/risk/risk.hpp"

#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <utility>

namespace netsage {
namespace {

void append(IngestResult& target, IngestResult source) {
    target.events.insert(target.events.end(), source.events.begin(), source.events.end());
    target.rejected.insert(target.rejected.end(), source.rejected.begin(), source.rejected.end());
    target.stats.insert(target.stats.end(), source.stats.begin(), source.stats.end());
}

Json rejectedJson(const std::vector<RejectedRecord>& rejected) {
    Json::Array records;
    for (const auto& item : rejected) {
        records.push_back(Json::Object{
            {"source_file", item.sourceFile},
            {"line_number", static_cast<int>(item.lineNumber)},
            {"reason", item.reason},
            {"raw", item.raw}
        });
    }
    return Json::Object{{"schema", "netsage.rejected_events.v1"}, {"rejected_records", records}};
}

void writeRejected(const std::string& path, const std::vector<RejectedRecord>& rejected) {
    if (path.empty()) return;
    const std::filesystem::path output(path);
    if (output.has_parent_path()) std::filesystem::create_directories(output.parent_path());
    std::ofstream file(path);
    file << rejectedJson(rejected).dump(2) << '\n';
}

void atomicWriteJson(const std::string& path, const Json& json) {
    if (path.empty()) return;
    const std::filesystem::path output(path);
    if (output.has_parent_path()) std::filesystem::create_directories(output.parent_path());
    const auto temp = output.string() + ".tmp";
    {
        std::ofstream file(temp, std::ios::trunc);
        if (!file) throw std::runtime_error("Unable to open temporary output file: " + temp);
        file << json.dump(2) << '\n';
        if (!file) throw std::runtime_error("Unable to write output file: " + temp);
    }
    std::filesystem::rename(temp, output);
}

Json sourceStatsJson(const std::vector<SourceStats>& stats) {
    Json::Array array;
    int total = 0;
    int valid = 0;
    int rejected = 0;
    for (const auto& item : stats) {
        total += item.totalRecords;
        valid += item.validRecords;
        rejected += item.rejectedRecords;
        array.push_back(Json::Object{
            {"source_file", item.sourceFile},
            {"event_type", toString(item.type)},
            {"total_records", item.totalRecords},
            {"valid_records", item.validRecords},
            {"rejected_records", item.rejectedRecords},
            {"json_rejected_records", item.jsonRejectedRecords},
            {"normalization_rejected_records", item.normalizationRejectedRecords}
        });
    }
    return Json::Object{
        {"total_records", total},
        {"valid_records", valid},
        {"rejected_records", rejected},
        {"sources", array}
    };
}

void markCorrelations(std::vector<DetectionFinding>& findings) {
    std::map<std::string, int> counts;
    for (const auto& finding : findings) counts[finding.entity]++;
    for (auto& finding : findings) finding.correlated = counts[finding.entity] > 1;
}

void accountNormalizationReject(std::vector<SourceStats>& stats, const RawEvent& event) {
    for (auto& item : stats) {
        if (item.sourceFile == event.sourceFile && item.type == event.type) {
            if (item.validRecords > 0) --item.validRecords;
            ++item.rejectedRecords;
            ++item.normalizationRejectedRecords;
            return;
        }
    }
}

std::vector<DetectionFinding> suppressDuplicates(const std::vector<DetectionFinding>& findings) {
    std::vector<DetectionFinding> out;
    std::set<std::string> seen;
    for (const auto& finding : findings) {
        if (seen.insert(finding.dedupeKey).second) out.push_back(finding);
    }
    return out;
}

} // namespace

DetectionPipeline::DetectionPipeline(RuleCatalog rules) : rules_(std::move(rules)) {}

Json DetectionPipeline::run(const InputSpec& input) const {
    JsonLineIngestor ingestor;
    IngestResult ingest;
    append(ingest, ingestor.ingestFile(input.netflowPath, EventType::NetFlow));
    append(ingest, ingestor.ingestFile(input.dnsPath, EventType::Dns));
    append(ingest, ingestor.ingestFile(input.connectionPath, EventType::Connection));
    writeRejected(input.rejectionOutputPath, ingest.rejected);

    EventNormalizer normalizer;
    std::vector<NormalizedEvent> normalized;
    normalized.reserve(ingest.events.size());
    for (const auto& event : ingest.events) {
        auto normalizedEvent = normalizer.normalize(event);
        if (normalizedEvent.timestampValid) normalized.push_back(normalizedEvent);
        else {
            accountNormalizationReject(ingest.stats, event);
            ingest.rejected.push_back(RejectedRecord{event.sourceFile, event.lineNumber, "Invalid or missing timestamp", event.payload.dump()});
        }
    }
    writeRejected(input.rejectionOutputPath, ingest.rejected);

    BaselineEngine baseline = BaselineEngine::loadProfiles(input.baselineProfilePath);

    const auto windows = buildSlidingWindows(normalized, rules_.windowSeconds, rules_.slideSeconds);
    DetectorContext context{rules_, baseline};
    std::vector<DetectionFinding> findings;
    for (const auto& window : windows) {
        for (const auto& detector : createDefaultDetectors()) {
            auto detectorFindings = detector->detect(window, context);
            findings.insert(findings.end(), detectorFindings.begin(), detectorFindings.end());
        }
    }

    findings = suppressDuplicates(findings);
    markCorrelations(findings);
    RiskScoringEngine risk(rules_.risk);
    risk.apply(findings);
    AlertEngine alerts(risk);
    Json envelope = alerts.buildAlertEnvelope(findings);
    Json::Object object = envelope.asObject();
    object["event_count"] = static_cast<int>(normalized.size());
    object["window_count"] = static_cast<int>(windows.size());
    object["source_stats"] = sourceStatsJson(ingest.stats);
    object["rejected_events_path"] = input.rejectionOutputPath;
    object["alerts_output_path"] = input.alertOutputPath;
    object["rule_catalog"] = rules_.toJson();
    Json finalEnvelope = object;
    atomicWriteJson(input.alertOutputPath, finalEnvelope);
    return finalEnvelope;
}

} // namespace netsage
