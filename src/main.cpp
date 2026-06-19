#include "netsage/config/rule_catalog.hpp"
#include "netsage/pipeline.hpp"

#include <exception>
#include <iostream>
#include <string>

namespace {

void usage() {
    std::cerr << "Usage: netsage --rules config/rules.json --netflow samples/netflow.jsonl "
                 "--dns samples/dns.jsonl --connections samples/connections.jsonl "
                 "--baselines config/baseline_profiles.json --alerts outputs/alerts.json\n";
}

std::string argValue(int argc, char** argv, const std::string& name) {
    for (int i = 1; i < argc - 1; ++i) {
        if (argv[i] == name) return argv[i + 1];
    }
    return "";
}

bool hasArg(int argc, char** argv, const std::string& name) {
    for (int i = 1; i < argc; ++i) {
        if (argv[i] == name) return true;
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 1 || hasArg(argc, argv, "--help")) {
            usage();
            return argc == 1 ? 1 : 0;
        }

        const auto rules = netsage::RuleCatalog::loadFromFile(argValue(argc, argv, "--rules"));
        netsage::DetectionPipeline pipeline(rules);
        netsage::InputSpec input{
            argValue(argc, argv, "--netflow"),
            argValue(argc, argv, "--dns"),
            argValue(argc, argv, "--connections"),
            argValue(argc, argv, "--baselines"),
            argValue(argc, argv, "--rejected").empty() ? "outputs/rejected_events.json" : argValue(argc, argv, "--rejected"),
            argValue(argc, argv, "--alerts").empty() ? "outputs/alerts.json" : argValue(argc, argv, "--alerts")
        };

        std::cout << pipeline.run(input).dump(2) << '\n';
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "netsage: " << ex.what() << '\n';
        return 2;
    }
}
