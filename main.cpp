#include <iostream>
#include <string>
#include <vector>
#include <chrono>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <iomanip>
#include "Common.h"
#include "CpuUtils.h"
#include "PatternManager.h"
#include "DpiCompiler.h"
#include "DpiScanner.h"
#include "Benchmark.h"
#include "PcapParser.h"

// Biến đồng bộ cho Interactive Mode
std::atomic<int> pending_requests{0};
std::condition_variable interactive_cv;
std::mutex interactive_mutex;

// Helper in ra tiêu đề
void printBanner() {
    std::cout << "=========================================================" << std::endl;
    std::cout << "      HyperDPI - Deep Packet Inspection Engine C++        " << std::endl;
    std::cout << "   Tối ưu hóa đa mẫu (Hyperscan) & Quét song song (RTC)   " << std::endl;
    std::cout << "=========================================================" << std::endl;
}

int main(int argc, char* argv[]) {
    printBanner();

    std::string patterns_path = "patterns.txt";
    std::string pcap_path = "";
    size_t custom_threads = 0;
    bool benchmark_mode = false;
    size_t benchmark_packet_count = 1000000; // Mặc định là 1 triệu gói tin
    size_t benchmark_payload_size = 1500;    // Mặc định kích thước payload 1500 bytes

    // Phân tích tham số dòng lệnh CLI
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--patterns" && i + 1 < argc) {
            patterns_path = argv[++i];
        } else if (arg == "--pcap" && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (arg == "--threads" && i + 1 < argc) {
            custom_threads = std::stoul(argv[++i]);
        } else if (arg == "--size" && i + 1 < argc) {
            benchmark_payload_size = std::stoul(argv[++i]);
        } else if (arg == "--benchmark") {
            benchmark_mode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                // Nhận tham số số lượng gói nếu được truyền sau --benchmark (Ví dụ: --benchmark 100000)
                benchmark_packet_count = std::stoul(argv[++i]);
            }
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Cách sử dụng:\n"
                      << "  " << argv[0] << " [Tùy chọn]\n\n"
                      << "Tùy chọn:\n"
                      << "  --patterns <đường_dẫn>    Đường dẫn tới file chứa pattern (Mặc định: patterns.txt)\n"
                      << "  --pcap <đường_dẫn>        Đường dẫn tới file PCAP cần phân tích\n"
                      << "  --threads <số_luồng>       Số luồng chạy song song (Mặc định: tự động chọn theo P-Cores)\n"
                      << "  --size <kích_thước>        Kích thước gói tin benchmark tính bằng bytes (Mặc định: 1500)\n"
                      << "  --benchmark [số_gói]       Chạy chế độ đánh giá hiệu năng (Mặc định: 1.000.000 gói)\n"
                      << "  -h, --help                 Hiển thị hướng dẫn này\n";
            return 0;
        }
    }

    // 1. Phát hiện CPU Cores và cấu hình số luồng
    size_t p_cores = CpuUtils::getPerformanceCoreCount();
    size_t num_threads = (custom_threads > 0) ? custom_threads : p_cores;
    
    std::cout << "[CPU] Số lõi Hiệu năng cao (P-Cores) phát hiện: " << p_cores << std::endl;
    std::cout << "[System] Cấu hình chạy với: " << num_threads << " luồng." << std::endl;

    // 2. Đọc file luật (Pattern Manager)
    PatternManager pm;
    if (!pm.loadFromFile(patterns_path)) {
        std::cerr << "[System] Thất bại khi nạp file patterns.txt!" << std::endl;
        return 1;
    }
    pm.printPatterns();

    // 3. Biên dịch luật (DPI Compiler)
    DpiCompiler compiler;
    hs_database_t* db = compiler.compile(pm.getPatterns());
    if (!db) {
        std::cerr << "[System] Biên dịch Hyperscan DB thất bại!" << std::endl;
        return 1;
    }

    // 4. Thực thi theo chế độ đã chọn
    if (benchmark_mode) {
        if (!pcap_path.empty()) {
            Benchmark::runPcap(db, pm, pcap_path, num_threads);
        } else {
            Benchmark::Config config;
            config.packet_count = benchmark_packet_count;
            config.payload_size = benchmark_payload_size;
            config.scan_threads = num_threads;
            config.patterns_path = patterns_path;

            Benchmark::run(db, pm, config);
        }
    } else if (!pcap_path.empty()) {
        std::cout << "\n=========================================================" << std::endl;
        std::cout << "             CHẾ ĐỘ PHÂN TÍCH FILE PCAP (PCAP MODE)       " << std::endl;
        std::cout << "  File PCAP: " << pcap_path << std::endl;
        std::cout << "=========================================================" << std::endl;

        DpiScanner scanner(db, pm, num_threads);
        
        std::vector<ScanResult> matched_results;
        std::mutex matched_mtx;
        std::atomic<int64_t> processed_requests{0};

        scanner.setResultCallback([&](ScanResult res) {
            if (res.matched) {
                std::lock_guard<std::mutex> lock(matched_mtx);
                matched_results.push_back(res);
            }
            processed_requests++;
        });

        scanner.start();

        auto pcap_start_time = std::chrono::high_resolution_clock::now();
        
        int64_t total_requests = PcapParser::parseAndSubmit(pcap_path, scanner);
        
        if (total_requests < 0) {
            std::cerr << "[System] Phân tích file PCAP thất bại!" << std::endl;
            scanner.stop();
            return 1;
        }

        // Chờ tất cả request đã submit được xử lý xong
        while (processed_requests < total_requests) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }

        auto pcap_end_time = std::chrono::high_resolution_clock::now();
        std::chrono::duration<double, std::milli> pcap_duration = pcap_end_time - pcap_start_time;

        scanner.stop();

        // Sắp xếp kết quả theo chỉ số gói tin (packet_index) để báo cáo có thứ tự tăng dần
        std::sort(matched_results.begin(), matched_results.end(), [](const ScanResult& a, const ScanResult& b) {
            return a.metadata.packet_index < b.metadata.packet_index;
        });

        // In báo cáo chi tiết
        std::cout << "\n=========================================================" << std::endl;
        std::cout << "             BÁO CÁO PHÁT HIỆN ĐỘC HẠI TỪ FILE PCAP       " << std::endl;
        std::cout << "=========================================================" << std::endl;
        
        if (matched_results.empty()) {
            std::cout << "  [OK] Không phát hiện lưu lượng độc hại trong file PCAP." << std::endl;
        } else {
            std::cout << "  PHÁT HIỆN " << matched_results.size() << " CẢNH BÁO MẠNG ĐỘC HẠI:\n" << std::endl;
            for (const auto& res : matched_results) {
                std::string src_ip_str = res.metadata.src_ip;
                std::string dst_ip_str = res.metadata.dst_ip;
                if (src_ip_str.find(':') != std::string::npos) {
                    src_ip_str = "[" + src_ip_str + "]";
                }
                if (dst_ip_str.find(':') != std::string::npos) {
                    dst_ip_str = "[" + dst_ip_str + "]";
                }
                std::cout << "[Gói #" << res.metadata.packet_index << "] [" 
                          << std::fixed << std::setprecision(6) << res.metadata.timestamp << " s] "
                          << src_ip_str << ":" << res.metadata.src_port << " -> "
                          << dst_ip_str << ":" << res.metadata.dst_port << std::endl;
                std::cout << "  - Giao thức:  " << (res.type == TrafficType::HTTP ? "HTTP" : "HTTPS") << std::endl;
                std::cout << "  - Payload:    \"" << res.payload << "\"" << std::endl;
                std::cout << "  - Mẫu khớp:   ";
                for (size_t i = 0; i < res.matched_pattern_ids.size(); ++i) {
                    unsigned int id = res.matched_pattern_ids[i];
                    std::cout << "ID " << id << " (" << pm.getPatterns()[id - 1].raw << ")";
                    if (i + 1 < res.matched_pattern_ids.size()) std::cout << ", ";
                }
                std::cout << "\n--------------------------------------------------------" << std::endl;
            }
        }

        const auto& stats = scanner.getStats();
        std::cout << "\n=========================================================" << std::endl;
        std::cout << "THỐNG KÊ HIỆU NĂNG PHÂN TÍCH PCAP:" << std::endl;
        std::cout << "  - Tổng số gói tin DPI (HTTP/HTTPS): " << stats.total_scanned << std::endl;
        std::cout << "  - Tổng số gói tin độc hại:        " << stats.total_matches << std::endl;
        std::cout << "  - Tổng thời gian quét thuần:        " << (static_cast<double>(stats.total_duration_us.load()) / 1000.0) << " ms" << std::endl;
        std::cout << "  - Tổng thời gian chạy thực tế (E2E):" << pcap_duration.count() << " ms" << std::endl;
        if (pcap_duration.count() > 0) {
            double pps = (static_cast<double>(stats.total_scanned) / pcap_duration.count()) * 1000.0;
            std::cout << "  - Tốc độ xử lý trung bình:        " << static_cast<uint64_t>(pps) << " gói/giây" << std::endl;
        }
        std::cout << "=========================================================\n" << std::endl;
    } else {
        std::cout << "\n=========================================================" << std::endl;
        std::cout << "             CHẾ ĐỘ TƯƠNG TÁC DÒNG LỆNH (CLI LOOP)        " << std::endl;
        std::cout << "  Cú pháp nhập: <HTTP|HTTPS> <Payload_cần_quét>           " << std::endl;
        std::cout << "  Gõ 'exit' để dừng và thoát chương trình.                " << std::endl;
        std::cout << "=========================================================" << std::endl;

        DpiScanner scanner(db, pm, num_threads);
        
        // Đăng ký callback in kết quả ra màn hình
        std::mutex stdout_mtx;
        scanner.setResultCallback([&](ScanResult res) {
            std::lock_guard<std::mutex> lock(stdout_mtx);
            std::cout << "\n--------------------------------------------------------" << std::endl;
            std::cout << "[Request #" << res.request_id << "] Loại: " 
                      << (res.type == TrafficType::HTTP ? "HTTP" : "HTTPS") << std::endl;
            std::cout << "  Payload: \"" << res.payload << "\"" << std::endl;
            
            if (res.matched) {
                std::cout << "  Kết quả: MATCH (ĐỘC HẠI!)" << std::endl;
                std::cout << "  Mẫu khớp: ";
                for (size_t i = 0; i < res.matched_pattern_ids.size(); ++i) {
                    unsigned int id = res.matched_pattern_ids[i];
                    std::cout << "ID " << id << " (" << pm.getPatterns()[id - 1].raw << ")";
                    if (i + 1 < res.matched_pattern_ids.size()) std::cout << ", ";
                }
                std::cout << std::endl;
            } else {
                std::cout << "  Kết quả: NO MATCH (AN TOÀN)" << std::endl;
            }
            std::cout << "  Thời gian xử lý: " << std::fixed << std::setprecision(4) << res.duration_ms << " ms" << std::endl;
            std::cout << "--------------------------------------------------------" << std::endl;
            
            // Báo hiệu cho Main Thread rằng gói tin đã xử lý xong
            if (--pending_requests == 0) {
                interactive_cv.notify_one();
            }
        });

        scanner.start();
        
        std::string input;
        uint64_t req_id = 1;
        
        while (true) {
            std::cout << "\nHyperDPI> " << std::flush;
            if (!std::getline(std::cin, input)) {
                break;
            }
            
            if (input == "exit") {
                break;
            }
            
            if (input.empty()) {
                continue;
            }
            
            // Tìm khoảng trắng đầu tiên phân tách TrafficType và Payload
            size_t space_idx = input.find(' ');
            if (space_idx == std::string::npos) {
                std::cout << "[Error] Sai định dạng. Cú pháp chuẩn: <HTTP|HTTPS> <Payload>" << std::endl;
                continue;
            }
            
            std::string type_str = input.substr(0, space_idx);
            std::string payload = input.substr(space_idx + 1);
            
            TrafficType type;
            if (type_str == "HTTP") {
                type = TrafficType::HTTP;
            } else if (type_str == "HTTPS") {
                type = TrafficType::HTTPS;
            } else {
                std::cout << "[Error] Loại traffic không hợp lệ (Chỉ nhận HTTP hoặc HTTPS)" << std::endl;
                continue;
            }

            Request req{req_id++, type, payload};
            
            // Đồng bộ in ra để tránh chồng lấp prompt
            pending_requests++;
            scanner.submitRequest(std::move(req));
            
            // Chờ cho Worker xử lý xong rồi in kết quả ra, tránh tranh chấp màn hình
            std::unique_lock<std::mutex> lock(interactive_mutex);
            interactive_cv.wait(lock, [] { return pending_requests == 0; });
        }
        
        scanner.stop();
    }

    return 0;
}