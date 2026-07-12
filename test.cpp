#include <iostream>
#include <chrono>
#include <string>
#include <vector>
#include <regex>
#include <cstring>
#include <hs/hs.h> // Thư viện Hyperscan

// Cấu hình bài test
const int LOOP_COUNT = 2000; // Số lần lặp lại việc quét để đo hiệu năng

// Hàm callback cho Hyperscan (không làm gì cả để tránh tính thời gian I/O xuất màn hình)
static int hs_match_handler(unsigned int id, unsigned long long from,
                            unsigned long long to, unsigned int flags, void *context) {
    return 0; 
}

int main() {
    // -------------------------------------------------------------------------
    // KỊCH BẢN TEST: Tìm các từ khóa về trái cây trong một đoạn văn bản dài
    // -------------------------------------------------------------------------
    std::vector<std::string> patterns = {"apple", "banana", "orange"};
    
    // Tạo một đoạn văn bản mẫu
    std::string base_text = "The quick brown fox jumps over the lazy dog. I like to eat an apple in the morning. "
                            "Sometimes a banana is a good snack, but an orange contains more Vitamin C. "
                            "Do you prefer apple juice or orange juice? ";
    
    // Nhân bản đoạn văn bản lên để chuỗi đủ dài (khoảng vài trăm KB) nhằm đo chính xác tốc độ CPU
    std::string large_text = "";
    for (int i = 0; i < 500; ++i) {
        large_text += base_text;
    }
    
    std::cout << "Kích thước văn bản cần quét mỗi lượt: " << (large_text.size() / 1024.0) << " KB\n";
    std::cout << "Tổng số lượt quét thử nghiệm: " << LOOP_COUNT << " lượt.\n";
    std::cout << "---------------------------------------------------------\n";

    // =========================================================================
    // PHẦN 1: DÙNG STD::REGEX (KHÔNG SỬ DỤNG HYPERSCAN)
    // =========================================================================
    std::cout << "[1/2] Đang chạy với std::regex (Thư viện chuẩn C++)..." << std::endl;
    
    auto start_std = std::chrono::high_resolution_clock::now();
    
    // std::regex không hỗ trợ quét đa mẫu hiệu quả trong 1 lượt, 
    // nên ta phải tạo mảng các đối tượng regex và quét tuần tự từng mẫu một.
    std::vector<std::regex> std_regexes;
    for (const auto& p : patterns) {
        std_regexes.push_back(std::regex(p, std::regex_constants::icase)); // icase = không phân biệt hoa thường
    }

    long long std_match_count = 0;
    for (int l = 0; l < LOOP_COUNT; ++l) {
        // Quét từng biểu thức chính quy một qua văn bản
        for (const auto& re : std_regexes) {
            auto words_begin = std::sregex_iterator(large_text.begin(), large_text.end(), re);
            auto words_end = std::sregex_iterator();
            for (std::sregex_iterator i = words_begin; i != words_end; ++i) {
                std_match_count++;
            }
        }
    }
    
    auto end_std = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double, std::milli> duration_std = end_std - start_std;
    std::cout << "=> Thời gian chạy std::regex: " << duration_std.count() << " ms\n\n";

    // =========================================================================
    // PHẦN 2: SỬ DỤNG HYPERSCAN
    // =========================================================================
    std::cout << "[2/2] Đang chạy với Hyperscan..." << std::endl;
    
    auto start_hs = std::chrono::high_resolution_clock::now();
    
    // Chuyển đổi vector patterns sang mảng kiểu C-style cho Hyperscan nhận diện
    std::vector<const char*> c_patterns;
    std::vector<unsigned int> flags;
    std::vector<unsigned int> ids;
    for (size_t i = 0; i < patterns.size(); ++i) {
        c_patterns.push_back(patterns[i].c_str());
        flags.push_back(HS_FLAG_CASELESS); // Không phân biệt hoa thường
        ids.push_back(i + 1);
    }

    hs_database_t *database = nullptr;
    hs_compile_error_t *compile_err = nullptr;

    // Biên dịch ĐỒNG THỜI tất cả các luật regex vào 1 database duy nhất
    if (hs_compile_multi(c_patterns.data(), flags.data(), ids.data(), patterns.size(),
                        HS_MODE_BLOCK, nullptr, &database, &compile_err) != HS_SUCCESS) {
        std::cerr << "Hyperscan compile error: " << compile_err->message << "\n";
        return -1;
    }

    // Cấp phát vùng nhớ scratch
    hs_scratch_t *scratch = nullptr;
    hs_alloc_scratch(database, &scratch);

    const char* data_ptr = large_text.c_str();
    unsigned int data_len = large_text.size();

    // Thực hiện vòng lặp quét dữ liệu bằng Hyperscan
    for (int l = 0; l < LOOP_COUNT; ++l) {
        hs_scan(database, data_ptr, data_len, 0, scratch, hs_match_handler, nullptr);
    }

    auto end_hs = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double, std::milli> duration_hs = end_hs - start_hs;
    std::cout << "=> Thời gian chạy Hyperscan: " << duration_hs.count() << " ms\n\n";

    // Giải phóng bộ nhớ Hyperscan
    hs_free_scratch(scratch);
    hs_free_database(database);

    // =========================================================================
    // TỔNG KẾT KẾT QUẢ
    // =========================================================================
    std::cout << "---------------------------------------------------------\n";
    std::cout << "KẾT QUẢ SO SÁNH HIỆU NĂNG:\n";
    std::cout << "- std::regex (Thư viện chuẩn): " << duration_std.count() << " ms\n";
    std::cout << "- Hyperscan (Intel):          " << duration_hs.count() << " ms\n";
    std::cout << "=> Hyperscan nhanh hơn khoảng: " << (duration_std.count() / duration_hs.count()) << " lần!\n";

    return 0;
}