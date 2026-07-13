#pragma once
#include <hs/hs.h>
#include <vector>
#include "Common.h"

class DpiCompiler {
public:
    DpiCompiler() = default;
    ~DpiCompiler();
    
    // Biên dịch danh sách patterns thành database nhị phân Hyperscan duy nhất.
    // Nếu lỗi, trả về nullptr và in chi tiết lỗi dòng tương ứng.
    hs_database_t* compile(const std::vector<Pattern>& patterns);

private:
    hs_database_t* database_ = nullptr;
};
