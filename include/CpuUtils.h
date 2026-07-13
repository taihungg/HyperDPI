#pragma once
#include <cstddef>

namespace CpuUtils {
    // Đoán nhận số lượng nhân hiệu năng cao (P-Cores) của CPU.
    // Nếu không đoán nhận được, trả về std::thread::hardware_concurrency().
    size_t getPerformanceCoreCount();
}
