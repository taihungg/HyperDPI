#pragma once
#include <hs/hs.h>
#include <vector>
#include <thread>
#include <functional>
#include <atomic>
#include <mutex>
#include "Common.h"
#include "ThreadSafeQueue.h"
#include "PatternManager.h"

class DpiScanner {
public:
    DpiScanner(hs_database_t* db, const PatternManager& pm, size_t num_threads);
    ~DpiScanner();
    
    // Khởi động nhóm luồng Worker
    void start();
    
    // Dừng nhóm luồng Worker và đợi các luồng hoàn thành các tác vụ còn lại
    void stop();
    
    // Gửi một yêu cầu quét gói tin vào hàng đợi
    void submitRequest(Request req);
    
    // Đăng ký hàm callback nhận kết quả quét
    void setResultCallback(std::function<void(ScanResult)> cb);

    // Cấu trúc lưu trữ thống kê hiệu năng
    struct Stats {
        std::atomic<uint64_t> total_scanned{0};
        std::atomic<uint64_t> total_matches{0};
        std::atomic<uint64_t> total_duration_us{0}; // Tính bằng microsecond để tránh sai số dấu phẩy động
        std::atomic<uint64_t> total_bytes_scanned{0};
    };

    // Lấy thông tin thống kê hiệu năng hiện tại
    const Stats& getStats() const { return stats_; }
    
    // Reset thông tin thống kê hiệu năng
    void resetStats();

private:
    // Vòng lặp xử lý của từng luồng Worker (Run-to-Completion)
    void workerLoop(size_t thread_id);
    
    hs_database_t* db_;
    const PatternManager& pattern_manager_;
    size_t num_threads_;
    ThreadSafeQueue<Request> queue_;
    std::vector<std::thread> workers_;
    std::function<void(ScanResult)> result_callback_;
    std::atomic<bool> running_{false};
    Stats stats_;
    std::mutex callback_mutex_;
};
