#include "Benchmark.h"
#include "PcapParser.h"
#include "DpiScanner.h"
#include <pcap.h>
#include <iostream>
#include <thread>
#include <chrono>
#include <vector>
#include <atomic>
#include <iomanip>
#include <algorithm>

namespace Benchmark {

// Cấu trúc lưu ngữ cảnh quét cho hàm callback của Hyperscan
struct ThreadScanContext {
    TrafficType request_type;
    const PatternManager& pm;
    bool matched = false;
    std::vector<unsigned int> matched_pattern_ids;
};

// Callback xử lý sự kiện trùng khớp
static int hs_benchmark_match_handler(unsigned int id, unsigned long long from,
                                      unsigned long long to, unsigned int flags, void *context) {
    ThreadScanContext* ctx = static_cast<ThreadScanContext*>(context);
    // Traffic Filter: Lọc theo loại traffic
    if (ctx->pm.getPatternType(id) == ctx->request_type) {
        ctx->matched = true;
        if (std::find(ctx->matched_pattern_ids.begin(), ctx->matched_pattern_ids.end(), id) == ctx->matched_pattern_ids.end()) {
            ctx->matched_pattern_ids.push_back(id);
        }
    }
    return 0;
}

// Sinh tập dữ liệu mẫu trong RAM (Pre-allocated)
static std::vector<Request> generatePreAllocatedPackets(size_t count, size_t payload_size) {
    std::vector<Request> data;
    data.reserve(count);
    
    std::vector<std::string> http_templates = {
        "GET /index.html HTTP/1.1\r\nHost: safe-domain.com\r\nUser-Agent: Mozilla\r\n\r\n",
        "GET /malware HTTP/1.1\r\nHost: bad-domain.com\r\nAccept: */*\r\n\r\n", 
        "POST /phishing HTTP/1.1\r\nHost: malicious-site.org\r\nContent-Length: 10\r\n\r\n", 
        "GET /search?q=apple HTTP/1.1\r\nHost: google.com\r\n\r\n",
        "GET /download/patch.exe HTTP/1.1\r\nHost: windowsupdate.com\r\n\r\n"
    };
    
    std::vector<std::string> https_templates = {
        "Client Hello: SNI: spyware.net, ALPN: h2", 
        "Client Hello: SNI: safe-domain.com, ALPN: h2",
        "Client Hello: SNI: abc.adware.org, ALPN: h2", 
        "Client Hello: SNI: crypto-miner.co, ALPN: h2", 
        "Client Hello: SNI: notspyware.net, ALPN: h2", 
        "Client Hello: SNI: spyware.net.com, ALPN: h2", 
        "Client Hello: SNI: safe-adware.org.net, ALPN: h2" 
    };
    
    // Sinh phần thân lành tính
    std::string pattern = "The quick brown fox jumps over the lazy dog. Lorem ipsum dolor sit amet, consectetur adipiscing elit. ";
    std::string benign_body;
    benign_body.reserve(payload_size);
    while (benign_body.size() < payload_size) {
        benign_body += pattern;
    }
    benign_body = benign_body.substr(0, payload_size);
    
    for (size_t i = 0; i < count; ++i) {
        Request req;
        req.id = i + 1;
        if (i % 2 == 0) {
            req.type = TrafficType::HTTP;
            req.payload = http_templates[i % http_templates.size()] + benign_body;
        } else {
            req.type = TrafficType::HTTPS;
            req.payload = https_templates[i % https_templates.size()] + benign_body;
        }
        data.push_back(std::move(req));
    }
    return data;
}

struct TestResult {
    size_t threads;
    double elapsed_seconds;
    uint64_t total_scanned;
    uint64_t total_matches;
    double throughput_gbps;
    double rps;
    double avg_latency_us;
};

// Thực thi đo đạc pure-computation (Không hàng đợi, không ghi đĩa, không malloc động)
static TestResult executeInMemoryBenchmark(
    hs_database_t* db, 
    const PatternManager& pm, 
    const std::vector<Request>& packets, 
    size_t total_packets, 
    size_t scan_threads) 
{
    std::vector<std::thread> workers;
    workers.reserve(scan_threads);
    
    std::atomic<uint64_t> global_scanned{0};
    std::atomic<uint64_t> global_matches{0};
    std::atomic<uint64_t> global_duration_us{0};
    std::atomic<uint64_t> global_bytes_scanned{0};
    
    size_t packets_per_thread = total_packets / scan_threads;
    
    auto start_time = std::chrono::high_resolution_clock::now();
    
    for (size_t t = 0; t < scan_threads; ++t) {
        size_t iterations = (t == scan_threads - 1) 
                             ? (total_packets - (t * packets_per_thread)) 
                             : packets_per_thread;
                             
        workers.emplace_back([&, iterations, t]() {
            // Mỗi luồng tự cấp phát scratch cục bộ
            hs_scratch_t* scratch = nullptr;
            if (hs_alloc_scratch(db, &scratch) != HS_SUCCESS) {
                std::cerr << "Lỗi cấp phát scratch ở luồng " << t << std::endl;
                return;
            }
            
            ThreadScanContext ctx{TrafficType::HTTP, pm, false, {}};
            uint64_t thread_matches = 0;
            uint64_t thread_duration_us = 0;
            uint64_t thread_bytes = 0;
            
            for (size_t i = 0; i < iterations; ++i) {
                // Lấy tuần hoàn gói tin từ tập dữ liệu mẫu đã pre-allocate trong RAM
                const auto& req = packets[i % packets.size()];
                ctx.request_type = req.type;
                ctx.matched = false;
                ctx.matched_pattern_ids.clear();
                
                thread_bytes += req.payload.size();
                
                auto t_start = std::chrono::high_resolution_clock::now();
                hs_scan(
                    db, 
                    req.payload.data(), 
                    static_cast<unsigned int>(req.payload.size()), 
                    0, 
                    scratch, 
                    hs_benchmark_match_handler, 
                    &ctx
                );
                auto t_end = std::chrono::high_resolution_clock::now();
                
                auto duration = std::chrono::duration_cast<std::chrono::microseconds>(t_end - t_start);
                thread_duration_us += duration.count();
                
                if (ctx.matched) {
                    thread_matches++;
                }
            }
            
            global_scanned += iterations;
            global_matches += thread_matches;
            global_duration_us += thread_duration_us;
            global_bytes_scanned += thread_bytes;
            
            hs_free_scratch(scratch);
        });
    }
    
    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }
    
    auto end_time = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double> total_elapsed = end_time - start_time;
    
    TestResult res;
    res.threads = scan_threads;
    res.elapsed_seconds = total_elapsed.count();
    res.total_scanned = global_scanned.load();
    res.total_matches = global_matches.load();
    
    // Băng thông (Gbps) = bits / giây / 1 tỷ
    double total_bits = static_cast<double>(global_bytes_scanned.load()) * 8.0;
    res.throughput_gbps = total_bits / (res.elapsed_seconds * 1e9);
    
    // RPS = Số gói / giây
    res.rps = static_cast<double>(res.total_scanned) / res.elapsed_seconds;
    
    // Latency trung bình = tổng thời gian quét / tổng gói
    res.avg_latency_us = static_cast<double>(global_duration_us.load()) / res.total_scanned;
    
    return res;
}

void run(hs_database_t* db, const PatternManager& pm, const Config& config) {
    std::cout << "\n=========================================================" << std::endl;
    std::cout << "             BENCHMARK HIỆU NĂNG (IN-MEMORY LOOPING)      " << std::endl;
    std::cout << "   * Tổng số lượt quét:     " << config.packet_count << std::endl;
    std::cout << "   * Kích thước payload:    " << config.payload_size << " bytes" << std::endl;
    std::cout << "   * Cơ chế kiểm thử:       Quét tuần hoàn tập mẫu trong RAM" << std::endl;
    std::cout << "   * Phân bổ RAM:           Không phát sinh allocations lúc chạy" << std::endl;
    std::cout << "=========================================================" << std::endl;

    // Sinh trước 10,000 gói tin mẫu trong RAM
    const size_t PRE_ALLOCATED_COUNT = 10000;
    std::cout << "-> Đang sinh trước " << PRE_ALLOCATED_COUNT << " gói tin mẫu trong RAM..." << std::flush;
    auto sample_packets = generatePreAllocatedPackets(PRE_ALLOCATED_COUNT, config.payload_size);
    std::cout << " Xong. (RAM chiếm dụng: ~15 MB)" << std::endl;

    // Chạy đo đạc
    std::cout << "\n[Bài đo 1/2] Đang chạy Đơn luồng (1 luồng quét)..." << std::endl;
    TestResult r1 = executeInMemoryBenchmark(db, pm, sample_packets, config.packet_count, 1);
    std::cout << "   -> Hoàn thành trong " << std::fixed << std::setprecision(3) << r1.elapsed_seconds << " giây." << std::endl;

    TestResult r2;
    bool run_multi = config.scan_threads > 1;
    if (run_multi) {
        std::cout << "\n[Bài đo 2/2] Đang chạy Đa luồng (" << config.scan_threads << " luồng quét)..." << std::endl;
        r2 = executeInMemoryBenchmark(db, pm, sample_packets, config.packet_count, config.scan_threads);
        std::cout << "   -> Hoàn thành trong " << std::fixed << std::setprecision(3) << r2.elapsed_seconds << " giây." << std::endl;
    }

    // BÁO CÁO KẾT QUẢ ĐO ĐẠC CHI TIẾT
    std::cout << "\n=========================================================" << std::endl;
    std::cout << "             BÁO CÁO KẾT QUẢ BENCHMARK CHI TIẾT          " << std::endl;
    std::cout << "=========================================================" << std::endl;
    
    std::cout << std::left 
              << std::setw(25) << "Chỉ số đo đạc" 
              << std::setw(20) << "Đơn luồng (1 Th)" 
              << std::setw(20) << (run_multi ? "Đa luồng (" + std::to_string(config.scan_threads) + " Th)" : "N/A") 
              << "Tỉ lệ tăng tốc" 
              << std::endl;
    std::cout << std::string(75, '-') << std::endl;

    // 1. Latency (Độ trễ trung bình)
    std::cout << std::left 
              << std::setw(25) << "Latency trung bình" 
              << std::setw(20) << (std::to_string(r1.avg_latency_us).substr(0, 5) + " us")
              << std::setw(20) << (run_multi ? (std::to_string(r2.avg_latency_us).substr(0, 5) + " us") : "N/A")
              << "N/A (Latency)"
              << std::endl;

    // 2. Throughput (Gbps)
    std::string speedup_tp = run_multi ? std::to_string(r2.throughput_gbps / r1.throughput_gbps).substr(0, 4) + "x" : "N/A";
    std::cout << std::left 
              << std::setw(25) << "Throughput (Gbps)" 
              << std::setw(20) << (std::to_string(r1.throughput_gbps).substr(0, 5) + " Gbps")
              << std::setw(20) << (run_multi ? (std::to_string(r2.throughput_gbps).substr(0, 5) + " Gbps") : "N/A")
              << (run_multi ? "\033[1;32m" + speedup_tp + "\033[0m" : "N/A")
              << std::endl;

    // 3. Requests Per Second (RPS)
    std::string speedup_rps = run_multi ? std::to_string(r2.rps / r1.rps).substr(0, 4) + "x" : "N/A";
    std::cout << std::left 
              << std::setw(25) << "Requests Per Second" 
              << std::setw(20) << static_cast<uint64_t>(r1.rps)
              << std::setw(20) << (run_multi ? std::to_string(static_cast<uint64_t>(r2.rps)) : "N/A")
              << (run_multi ? "\033[1;32m" + speedup_rps + "\033[0m" : "N/A")
              << std::endl;

    std::cout << std::string(75, '-') << std::endl;
    std::cout << "Tổng số gói quét:     " << r1.total_scanned << " gói tin." << std::endl;
    std::cout << "Phát hiện độc hại:    " << r1.total_matches << " gói tin." << std::endl;
    std::cout << "=========================================================\n" << std::endl;
}


static TestResult executePcapBenchmark(
    hs_database_t* db, 
    const PatternManager& pm, 
    const std::string& pcap_path, 
    size_t scan_threads) 
{
    DpiScanner scanner(db, pm, scan_threads);
    std::atomic<int64_t> processed_requests{0};

    scanner.setResultCallback([&](ScanResult res) {
        processed_requests++;
    });

    scanner.start();

    auto start_time = std::chrono::high_resolution_clock::now();

    int64_t total_requests = PcapParser::parseAndSubmit(pcap_path, scanner);

    if (total_requests < 0) {
        scanner.stop();
        return TestResult{scan_threads, 0.0, 0, 0, 0.0, 0.0, 0.0};
    }

    // Chờ toàn bộ các requests được hoàn thành quét
    while (processed_requests < total_requests) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    auto end_time = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double> total_elapsed = end_time - start_time;

    scanner.stop();

    const auto& stats = scanner.getStats();

    TestResult res;
    res.threads = scan_threads;
    res.elapsed_seconds = total_elapsed.count();
    res.total_scanned = stats.total_scanned.load();
    res.total_matches = stats.total_matches.load();

    double total_bits = static_cast<double>(stats.total_bytes_scanned.load()) * 8.0;
    res.throughput_gbps = (res.elapsed_seconds > 0) ? (total_bits / (res.elapsed_seconds * 1e9)) : 0.0;
    res.rps = (res.elapsed_seconds > 0) ? (static_cast<double>(res.total_scanned) / res.elapsed_seconds) : 0.0;
    res.avg_latency_us = (res.total_scanned > 0) ? (static_cast<double>(stats.total_duration_us.load()) / res.total_scanned) : 0.0;

    return res;
}

void runPcap(hs_database_t* db, const PatternManager& pm, const std::string& pcap_path, size_t scan_threads) {
    std::cout << "\n=========================================================" << std::endl;
    std::cout << "             BENCHMARK HIỆU NĂNG PHÂN TÍCH PCAP           " << std::endl;
    std::cout << "   * File PCAP:             " << pcap_path << std::endl;
    std::cout << "   * Số luồng tối đa:       " << scan_threads << std::endl;
    std::cout << "=========================================================" << std::endl;

    std::cout << "\n[Bài đo 1/2] Đang chạy Đơn luồng (1 luồng quét)..." << std::endl;
    TestResult r1 = executePcapBenchmark(db, pm, pcap_path, 1);
    std::cout << "   -> Hoàn thành trong " << std::fixed << std::setprecision(3) << r1.elapsed_seconds << " giây." << std::endl;

    TestResult r2;
    bool run_multi = scan_threads > 1;
    if (run_multi) {
        std::cout << "\n[Bài đo 2/2] Đang chạy Đa luồng (" << scan_threads << " luồng quét)..." << std::endl;
        r2 = executePcapBenchmark(db, pm, pcap_path, scan_threads);
        std::cout << "   -> Hoàn thành trong " << std::fixed << std::setprecision(3) << r2.elapsed_seconds << " giây." << std::endl;
    }

    // BÁO CÁO KẾT QUẢ ĐO ĐẠC CHI TIẾT
    std::cout << "\n=========================================================" << std::endl;
    std::cout << "             BÁO CÁO KẾT QUẢ BENCHMARK PCAP CHI TIẾT     " << std::endl;
    std::cout << "=========================================================" << std::endl;
    
    std::cout << std::left 
              << std::setw(25) << "Chỉ số đo đạc" 
              << std::setw(20) << "Đơn luồng (1 Th)" 
              << std::setw(20) << (run_multi ? "Đa luồng (" + std::to_string(scan_threads) + " Th)" : "N/A") 
              << "Tỉ lệ tăng tốc" 
              << std::endl;
    std::cout << std::string(75, '-') << std::endl;

    // 1. Latency (Độ trễ trung bình)
    std::cout << std::left 
              << std::setw(25) << "Latency trung bình" 
              << std::setw(20) << (std::to_string(r1.avg_latency_us).substr(0, 5) + " us")
              << std::setw(20) << (run_multi ? (std::to_string(r2.avg_latency_us).substr(0, 5) + " us") : "N/A")
              << "N/A (Latency)"
              << std::endl;

    // 2. Throughput
    auto formatThroughput = [](double gbps) {
        if (gbps < 0.1) {
            return std::to_string(gbps * 1000.0).substr(0, 5) + " Mbps";
        }
        return std::to_string(gbps).substr(0, 5) + " Gbps";
    };

    std::string speedup_tp = (run_multi && r1.throughput_gbps > 0) ? std::to_string(r2.throughput_gbps / r1.throughput_gbps).substr(0, 4) + "x" : "N/A";
    std::cout << std::left 
              << std::setw(25) << "Throughput" 
              << std::setw(20) << formatThroughput(r1.throughput_gbps)
              << std::setw(20) << (run_multi ? formatThroughput(r2.throughput_gbps) : "N/A")
              << (run_multi ? "\033[1;32m" + speedup_tp + "\033[0m" : "N/A")
              << std::endl;

    // 3. Requests Per Second (RPS)
    std::string speedup_rps = (run_multi && r1.rps > 0) ? std::to_string(r2.rps / r1.rps).substr(0, 4) + "x" : "N/A";
    std::cout << std::left 
              << std::setw(25) << "Requests Per Second" 
              << std::setw(20) << static_cast<uint64_t>(r1.rps)
              << std::setw(20) << (run_multi ? std::to_string(static_cast<uint64_t>(r2.rps)) : "N/A")
              << (run_multi ? "\033[1;32m" + speedup_rps + "\033[0m" : "N/A")
              << std::endl;

    std::cout << std::string(75, '-') << std::endl;
    std::cout << "Tổng số gói đã quét (DPI): " << r1.total_scanned << " gói tin." << std::endl;
    std::cout << "Phát hiện độc hại:        " << r1.total_matches << " gói tin." << std::endl;
    std::cout << "=========================================================\n" << std::endl;
}

} // namespace Benchmark
