#pragma once
#include <string>
#include <cstdint>
#include "DpiScanner.h"

class PcapParser {
public:
    // Đọc file PCAP, phân tích các gói tin, trích xuất HTTP URL / HTTPS SNI và gửi vào DpiScanner
    // Trả về số lượng gói tin đã xử lý thành công, hoặc -1 nếu có lỗi xảy ra.
    static int64_t parseAndSubmit(const std::string& filepath, DpiScanner& scanner);

private:
    // Phân tích tầng liên kết dữ liệu (Ethernet)
    static bool parseEthernet(const uint8_t* packet, uint32_t length, uint64_t index, double ts, DpiScanner& scanner);
    
    // Phân tích tầng mạng (IPv4 / IPv6)
    static bool parseIPv4(const uint8_t* packet, uint32_t length, uint64_t index, double ts, DpiScanner& scanner);
    static bool parseIPv6(const uint8_t* packet, uint32_t length, uint64_t index, double ts, DpiScanner& scanner);
    
    // Phân tích tầng vận chuyển (TCP / UDP)
    static bool parseTCP(const uint8_t* packet, uint32_t length, const std::string& src_ip, const std::string& dst_ip, uint64_t index, double ts, DpiScanner& scanner);
    static bool parseUDP(const uint8_t* packet, uint32_t length, const std::string& src_ip, const std::string& dst_ip, uint64_t index, double ts, DpiScanner& scanner);
    
    // Trích xuất thông tin tầng ứng dụng
    static std::string extractHttpUrl(const uint8_t* payload, uint32_t length);
    static std::string extractTlsSni(const uint8_t* payload, uint32_t length);
};
