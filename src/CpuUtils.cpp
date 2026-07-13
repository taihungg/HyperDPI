#include "CpuUtils.h"
#include <thread>

#ifdef __APPLE__
#include <sys/types.h>
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <fstream>
#include <string>
#include <iostream>
#endif

size_t CpuUtils::getPerformanceCoreCount() {
    unsigned int hardware_threads = std::thread::hardware_concurrency();
    if (hardware_threads == 0) {
        hardware_threads = 4; // Cấu hình mặc định an toàn
    }

#ifdef __APPLE__
    int64_t perf_cores = 0;
    size_t size = sizeof(perf_cores);
    // Đo số lượng nhân P-Cores trên Apple Silicon Mac
    if (sysctlbyname("hw.perflevel0.physicalcpu", &perf_cores, &size, nullptr, 0) == 0 && perf_cores > 0) {
        return static_cast<size_t>(perf_cores);
    }
    // Fallback sang số nhân vật lý
    int32_t physical_cores = 0;
    size = sizeof(physical_cores);
    if (sysctlbyname("hw.physicalcpu", &physical_cores, &size, nullptr, 0) == 0 && physical_cores > 0) {
        return static_cast<size_t>(physical_cores);
    }
#elif defined(__linux__)
    // Trên Linux, ta có thể đoán nhận các nhân hiệu năng cao hoặc kiểm tra topo
    // Một giải pháp đơn giản nhưng thực tế là đếm số lượng nhân hoạt động,
    // hoặc trên hệ thống Intel Hybrid Cores có thể kiểm tra qua sysfs (/sys/devices/system/cpu).
    // Ở đây ta mặc định sử dụng hardware_threads cho Docker container để tận dụng toàn bộ luồng được gán.
    return static_cast<size_t>(hardware_threads);
#endif

    return static_cast<size_t>(hardware_threads);
}
