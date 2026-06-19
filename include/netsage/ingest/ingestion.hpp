#pragma once

#include "netsage/core/events.hpp"

#include <string>
#include <vector>

namespace netsage {

struct SourceStats {
    std::string sourceFile;
    EventType type{EventType::Unknown};
    int totalRecords{0};
    int validRecords{0};
    int rejectedRecords{0};
    int jsonRejectedRecords{0};
    int normalizationRejectedRecords{0};
};

struct RejectedRecord {
    std::string sourceFile;
    std::size_t lineNumber{0};
    std::string reason;
    std::string raw;
};

struct IngestResult {
    std::vector<RawEvent> events;
    std::vector<RejectedRecord> rejected;
    std::vector<SourceStats> stats;
};

class JsonLineIngestor {
public:
    IngestResult ingestFile(const std::string& path, EventType type) const;
};

} // namespace netsage
