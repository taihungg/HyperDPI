#include "DpiScanner.h"
#include <algorithm>
#include <iostream>
#include <chrono>

struct ScanContext {
    TrafficType request_type;
    const PatternManager& pm;
    bool matched = false;
    std::vector<unsigned int> matched_pattern_ids;
};

// C-style Callback nhận sự kiện khớp mẫu từ Hyperscan
static int hs_match_handler(unsigned int id, unsigned long long from,
                            unsigned long long to, unsigned int flags, void *context) {
    ScanContext* ctx = static_cast<ScanContext*>(context);
    // Bộ lọc Traffic Filter: Chỉ chấp nhận match nếu loại traffic của request khớp với loại của mẫu
    if (ctx->pm.getPatternType(id) == ctx->request_type) {
        ctx->matched = true;
        // Tránh trùng lặp ID mẫu trong cùng một lượt quét
        if (std::find(ctx->matched_pattern_ids.begin(), ctx->matched_pattern_ids.end(), id) == ctx->matched_pattern_ids.end()) {
            ctx->matched_pattern_ids.push_back(id);
        }
    }
    return 0; // Trả về 0 để Hyperscan tiếp tục tìm kiếm thêm các match khác
}

DpiScanner::DpiScanner(hs_database_t* db, const PatternManager& pm, size_t num_threads)
    : db_(db), pattern_manager_(pm), num_threads_(num_threads) {
    resetStats();
}

DpiScanner::~DpiScanner() {
    stop();
}

void DpiScanner::start() {
    if (running_) return;
    running_ = true;
    
    std::cout << "[DpiScanner] Khởi chạy Thread Pool với " << num_threads_ 
              << " luồng công nhân (Run-to-Completion)..." << std::endl;
              
    workers_.reserve(num_threads_);
    for (size_t i = 0; i < num_threads_; ++i) {
        workers_.emplace_back(&DpiScanner::workerLoop, this, i);
    }
}

void DpiScanner::stop() {
    if (!running_) return;
    running_ = false;
    
    // Đóng hàng đợi để giải phóng các luồng đang đợi pop
    queue_.shutdown();
    
    // Chờ tất cả các luồng worker kết thúc
    for (auto& worker : workers_) {
        if (worker.joinable()) {
            worker.join();
        }
    }
    workers_.clear();
    std::cout << "[DpiScanner] Đã dừng toàn bộ luồng công nhân." << std::endl;
}

void DpiScanner::submitRequest(Request req) {
    queue_.push(std::move(req));
}

void DpiScanner::setResultCallback(std::function<void(ScanResult)> cb) {
    std::lock_guard<std::mutex> lock(callback_mutex_);
    result_callback_ = cb;
}

void DpiScanner::resetStats() {
    stats_.total_scanned = 0;
    stats_.total_matches = 0;
    stats_.total_duration_us = 0;
    stats_.total_bytes_scanned = 0;
}

void DpiScanner::workerLoop(size_t thread_id) {
    // Mỗi luồng worker sẽ nhân bản/cấp phát một vùng scratch riêng biệt từ DB dùng chung
    hs_scratch_t* scratch = nullptr;
    hs_error_t err = hs_alloc_scratch(db_, &scratch);
    if (err != HS_SUCCESS) {
        std::cerr << "[DpiScanner] Luồng #" << thread_id 
                  << " không thể cấp phát bộ đệm scratch của Hyperscan!" << std::endl;
        return;
    }

    Request req;
    // Vòng lặp bốc việc liên tục (Run-to-Completion)
    while (queue_.pop(req)) {
        auto start_time = std::chrono::high_resolution_clock::now();
        
        ScanContext ctx{req.type, pattern_manager_, false, {}};
        
        // Gọi lệnh quét lõi của Hyperscan
        hs_error_t scan_err = hs_scan(
            db_,
            req.payload.data(),
            static_cast<unsigned int>(req.payload.size()),
            0,
            scratch,
            hs_match_handler,
            &ctx
        );
        
        auto end_time = std::chrono::high_resolution_clock::now();
        
        if (scan_err != HS_SUCCESS) {
            std::cerr << "[DpiScanner] Lỗi quét gói tin ở luồng #" << thread_id 
                      << " (mã lỗi Hyperscan: " << scan_err << ")" << std::endl;
            continue;
        }
        
        auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time);
        
        // Cập nhật thống kê hiệu năng
        stats_.total_scanned++;
        if (ctx.matched) {
            stats_.total_matches++;
        }
        stats_.total_duration_us += elapsed.count();
        stats_.total_bytes_scanned += req.payload.size();
        
        // Trả kết quả thông qua callback nếu được đăng ký
        if (result_callback_) {
            ScanResult res{
                req.id,
                req.type,
                req.payload,
                ctx.matched,
                ctx.matched_pattern_ids,
                static_cast<double>(elapsed.count()) / 1000.0, // Chuyển sang ms
                req.has_metadata,
                req.metadata
            };
            
            std::lock_guard<std::mutex> lock(callback_mutex_);
            result_callback_(res);
        }
    }
    
    // Giải phóng bộ đệm scratch trước khi hủy luồng
    hs_free_scratch(scratch);
}
