#include "netsage/ingest/ingestion.hpp"

#include <fstream>
#include <stdexcept>

namespace netsage {

IngestResult JsonLineIngestor::ingestFile(const std::string& path, EventType type) const {
    IngestResult result;
    if (path.empty()) return result;

    SourceStats stats;
    stats.sourceFile = path;
    stats.type = type;

    std::ifstream file(path);
    if (!file) throw std::runtime_error("Unable to open telemetry file: " + path);

    std::string line;
    std::size_t lineNumber = 0;
    while (std::getline(file, line)) {
        ++lineNumber;
        if (line.empty()) continue;
        ++stats.totalRecords;
        try {
            result.events.push_back(RawEvent{type, Json::parse(line), path, lineNumber});
            ++stats.validRecords;
        } catch (const std::exception& ex) {
            ++stats.rejectedRecords;
            ++stats.jsonRejectedRecords;
            result.rejected.push_back(RejectedRecord{path, lineNumber, ex.what(), line});
        }
    }

    result.stats.push_back(stats);
    return result;
}

} // namespace netsage
