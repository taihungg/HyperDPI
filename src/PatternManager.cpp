#include "PatternManager.h"
#include <fstream>
#include <iostream>
#include <algorithm>

bool PatternManager::loadFromFile(const std::string& filepath) {
    std::ifstream file(filepath);
    if (!file.is_open()) {
        std::cerr << "[PatternManager] Không thể mở tệp cấu hình: " << filepath << std::endl;
        return false;
    }

    patterns_.clear();
    std::string line;
    unsigned int current_id = 1;

    while (std::getline(file, line)) {
        line = trim(line);
        // Bỏ qua dòng trống hoặc dòng bình luận bắt đầu bằng '#'
        if (line.empty() || line[0] == '#') {
            continue;
        }

        Pattern pattern;
        pattern.id = current_id++;
        pattern.raw = line;

        // Phân loại mẫu dựa trên tiền tố
        if (line.rfind("HOST://", 0) == 0) {
            // Loại HTTPS
            pattern.type = TrafficType::HTTPS;
            std::string domain = line.substr(7); // Bỏ tiền tố "HOST://"
            domain = trim(domain);
            
            // Xây dựng regex để chỉ khớp với domain chính xác hoặc subdomain của nó,
            // tránh trùng khớp một phần (ví dụ: notspyware.net)
            std::string escaped_domain = escapeDomain(domain);
            pattern.regex = "(?:^|[^a-zA-Z0-9.-])(?:[a-zA-Z0-9.-]+\\.)?" + escaped_domain + "(?:$|[^a-zA-Z0-9.-])";
        } else if (line.rfind("http://", 0) == 0 || line.rfind("https://", 0) == 0) {
            // Loại HTTP
            pattern.type = TrafficType::HTTP;
            pattern.regex = line; // Giữ nguyên cho URL HTTP
        } else {
            // Mặc định là HTTP nếu không có tiền tố và cảnh báo
            std::cerr << "[PatternManager] Cảnh báo: Mẫu không có tiền tố hợp lệ (http://, https:// hoặc HOST://): " 
                      << line << ". Mặc định gán là HTTP." << std::endl;
            pattern.type = TrafficType::HTTP;
            pattern.regex = line;
        }

        patterns_.push_back(pattern);
    }

    std::cout << "[PatternManager] Đã nạp thành công " << patterns_.size() << " mẫu từ tệp." << std::endl;
    return true;
}

TrafficType PatternManager::getPatternType(unsigned int id) const {
    if (id > 0 && id <= patterns_.size()) {
        return patterns_[id - 1].type;
    }
    return TrafficType::HTTP;
}

void PatternManager::printPatterns() const {
    std::cout << "--- DANH SÁCH MẪU ĐÃ NẠP ---" << std::endl;
    for (const auto& p : patterns_) {
        std::cout << "ID: " << p.id 
                  << " | Loại: " << (p.type == TrafficType::HTTP ? "HTTP" : "HTTPS")
                  << " | Raw: " << p.raw 
                  << " | Regex: " << p.regex << std::endl;
    }
    std::cout << "----------------------------" << std::endl;
}

std::string PatternManager::trim(const std::string& str) const {
    if (str.empty()) return str;
    size_t first = str.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    size_t last = str.find_last_not_of(" \t\r\n");
    return str.substr(first, (last - first + 1));
}

std::string PatternManager::escapeDomain(const std::string& domain) const {
    std::string escaped;
    for (char c : domain) {
        // Escape các ký tự đặc biệt của Regex có thể xuất hiện trong domain/hostname
        if (c == '.' || c == '\\' || c == '+' || c == '*' || c == '?' || 
            c == '^' || c == '$' || c == '[' || c == ']' || c == '(' || 
            c == ')' || c == '{' || c == '}' || c == '|' || c == '-') {
            escaped += '\\';
        }
        escaped += c;
    }
    return escaped;
}
