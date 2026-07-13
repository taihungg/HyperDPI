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

struct PacketMetadata {
    uint64_t packet_index;
    double timestamp; // Epoch timestamp (seconds.microseconds)
    std::string src_ip;
    uint16_t src_port;
    std::string dst_ip;
    uint16_t dst_port;
};

struct Request {
    uint64_t id;
    TrafficType type;
    std::string payload;
    bool has_metadata = false;
    PacketMetadata metadata;
};

struct ScanResult {
    uint64_t request_id;
    TrafficType type;
    std::string payload;
    bool matched;
    std::vector<unsigned int> matched_pattern_ids;
    double duration_ms;
    bool has_metadata = false;
    PacketMetadata metadata;
};
