#pragma once
#include <string>
#include <vector>
#include "Common.h"

class PatternManager {
public:
    PatternManager() = default;
    
    // Nạp các pattern từ tệp cấu hình.
    // Trả về true nếu thành công.
    bool loadFromFile(const std::string& filepath);
    
    // Lấy danh sách các pattern đã nạp.
    const std::vector<Pattern>& getPatterns() const { return patterns_; }
    
    // Lấy loại traffic của một pattern dựa trên ID (1-indexed).
    // Nếu ID không tồn tại, trả về HTTP mặc định.
    TrafficType getPatternType(unsigned int id) const;
    
    // In danh sách các pattern ra màn hình để debug.
    void printPatterns() const;

private:
    // Helper để loại bỏ khoảng trắng ở hai đầu chuỗi.
    std::string trim(const std::string& str) const;
    
    // Helper để escape các ký tự đặc biệt của regex trong domain.
    std::string escapeDomain(const std::string& domain) const;
    
    std::vector<Pattern> patterns_;
};
