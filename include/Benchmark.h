#pragma once
#include <hs/hs.h>
#include <string>
#include "Common.h"
#include "PatternManager.h"

namespace Benchmark {
    struct Config {
        size_t packet_count = 10000000;   // Tổng số lượt quét (mặc định 1 triệu)
        size_t payload_size = 1500;       // Kích thước gói tin thực tế (1500 bytes)
        size_t scan_threads = 4;          // Số luồng quét kiểm thử
        std::string patterns_path = "patterns.txt";
    };

    // Khởi chạy đo đạc Benchmark hiệu năng bằng cơ chế In-Memory Looping
    void run(hs_database_t* db, const PatternManager& pm, const Config& config);

    // Khởi chạy đo đạc Benchmark hiệu năng bằng cách đọc và giải mã file PCAP
    void runPcap(hs_database_t* db, const PatternManager& pm, const std::string& pcap_path, size_t scan_threads);
}
