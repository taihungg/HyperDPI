#pragma once
#include <cstdint>
#include <string>
#include <vector>

enum class TrafficType {
    HTTP,
    HTTPS
};

struct Pattern {
    unsigned int id;
    std::string raw;
    std::string regex;
    TrafficType type;
};

struct Request {
    uint64_t id;
    TrafficType type;
    std::string payload;
};

struct ScanResult {
    uint64_t request_id;
    TrafficType type;
    std::string payload;
    bool matched;
    std::vector<unsigned int> matched_pattern_ids;
    double duration_ms;
};
