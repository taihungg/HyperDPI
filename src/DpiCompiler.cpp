#include "DpiCompiler.h"
#include <iostream>

DpiCompiler::~DpiCompiler() {
    if (database_) {
        hs_free_database(database_);
        database_ = nullptr;
    }
}

hs_database_t* DpiCompiler::compile(const std::vector<Pattern>& patterns) {
    if (patterns.empty()) {
        std::cerr << "[DpiCompiler] Không có mẫu nào để biên dịch!" << std::endl;
        return nullptr;
    }

    if (database_) {
        hs_free_database(database_);
        database_ = nullptr;
    }

    std::vector<const char*> expressions;
    std::vector<unsigned int> flags;
    std::vector<unsigned int> ids;

    expressions.reserve(patterns.size());
    flags.reserve(patterns.size());
    ids.reserve(patterns.size());

    for (const auto& p : patterns) {
        expressions.push_back(p.regex.c_str());
        // Sử dụng cờ không phân biệt hoa thường (Caseless)
        // và cờ Dotall (dấu chấm khớp với cả ký tự xuống dòng)
        flags.push_back(HS_FLAG_CASELESS | HS_FLAG_DOTALL);
        ids.push_back(p.id);
    }

    hs_compile_error_t* compile_err = nullptr;
    
    std::cout << "[DpiCompiler] Đang biên dịch đồng thời " << patterns.size() 
              << " biểu thức chính quy bằng hs_compile_multi..." << std::endl;

    hs_error_t err = hs_compile_multi(
        expressions.data(),
        flags.data(),
        ids.data(),
        expressions.size(),
        HS_MODE_BLOCK,
        nullptr, // Không sử dụng thông tin platform cụ thể, tự tối ưu hóa theo CPU hiện tại
        &database_,
        &compile_err
    );

    if (err != HS_SUCCESS) {
        std::cerr << "[DpiCompiler] LỖI BIÊN DỊCH HYPERSCAN!" << std::endl;
        if (compile_err) {
            // Kiểm tra xem lỗi xảy ra ở biểu thức cụ thể nào
            int error_index = compile_err->expression;
            if (error_index >= 0 && error_index < static_cast<int>(patterns.size())) {
                const auto& failed_pattern = patterns[error_index];
                std::cerr << ">> Lỗi xảy ra tại dòng mẫu:" << std::endl;
                std::cerr << "   - ID Mẫu: " << failed_pattern.id << std::endl;
                std::cerr << "   - Chuỗi gốc: " << failed_pattern.raw << std::endl;
                std::cerr << "   - Biểu thức biên dịch: " << failed_pattern.regex << std::endl;
                std::cerr << ">> Chi tiết lỗi của Hyperscan: " << compile_err->message << std::endl;
            } else {
                std::cerr << ">> Chi tiết lỗi chung: " << compile_err->message << std::endl;
            }
            hs_free_compile_error(compile_err);
        } else {
            std::cerr << ">> Lỗi không xác định (mã lỗi Hyperscan: " << err << ")." << std::endl;
        }
        return nullptr;
    }

    std::cout << "[DpiCompiler] Biên dịch thành công! Cơ sở dữ liệu nhị phân đã sẵn sàng." << std::endl;
    return database_;
}
