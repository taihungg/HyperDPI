#include "PcapParser.h"
#include "DpiScanner.h"
#include <iostream>
#include <iomanip>
#include <vector>
#include <string_view>
#include <cstring>
#include <pcap.h>
#include <arpa/inet.h>

int64_t PcapParser::parseAndSubmit(const std::string& filepath, DpiScanner& scanner) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(filepath.c_str(), errbuf);
    if (!handle) {
        std::cerr << "[PcapParser] Không thể mở file PCAP: " << filepath << " (Lỗi: " << errbuf << ")" << std::endl;
        return -1;
    }

    int linktype = pcap_datalink(handle);
    if (linktype != DLT_EN10MB && linktype != DLT_NULL) {
        std::cerr << "[PcapParser] Cảnh báo: Định dạng link-layer không được hỗ trợ đầy đủ (LinkType: " 
                  << linktype << "). Chỉ hỗ trợ Ethernet và Loopback BSD." << std::endl;
    }

    std::cout << "[PcapParser] Bắt đầu đọc file PCAP: " << filepath << " (LinkType: " << linktype << ")" << std::endl;

    struct pcap_pkthdr* header;
    const uint8_t* packet_data;
    int64_t packet_index = 0;
    int64_t submitted_count = 0;

    int res;
    while ((res = pcap_next_ex(handle, &header, &packet_data)) == 1) {
        packet_index++;
        double ts = header->ts.tv_sec + (header->ts.tv_usec / 1000000.0);
        uint32_t caplen = header->caplen;

        if (linktype == DLT_EN10MB) {
            if (parseEthernet(packet_data, caplen, packet_index, ts, scanner)) {
                submitted_count++;
            }
        } else if (linktype == DLT_NULL) {
            // BSD loopback: 4 bytes header (address family)
            if (caplen > 4) {
                uint8_t ip_ver = packet_data[4] >> 4;
                if (ip_ver == 4) {
                    if (parseIPv4(packet_data + 4, caplen - 4, packet_index, ts, scanner)) {
                        submitted_count++;
                    }
                } else if (ip_ver == 6) {
                    if (parseIPv6(packet_data + 4, caplen - 4, packet_index, ts, scanner)) {
                        submitted_count++;
                    }
                }
            }
        } else {
            // Nhận diện tự động nếu không phải linktype chuẩn (Heuristic fallback)
            if (caplen > 14) {
                if (parseEthernet(packet_data, caplen, packet_index, ts, scanner)) {
                    submitted_count++;
                }
            }
        }
    }

    if (res == -1) {
        std::cerr << "[PcapParser] Lỗi khi đọc gói tin: " << pcap_geterr(handle) << std::endl;
    }

    pcap_close(handle);
    std::cout << "[PcapParser] Hoàn thành đọc file PCAP. Tổng số gói tin đã duyệt: " << packet_index 
              << ", Số gói tin đưa vào hàng đợi: " << submitted_count << std::endl;
    return submitted_count;
}

bool PcapParser::parseEthernet(const uint8_t* packet, uint32_t length, uint64_t index, double ts, DpiScanner& scanner) {
    if (length < 14) return false;

    uint16_t ether_type = (packet[12] << 8) | packet[13];
    uint32_t offset = 14;

    // Hỗ trợ VLAN Tagging (802.1Q)
    if (ether_type == 0x8100) {
        if (length < 18) return false;
        ether_type = (packet[16] << 8) | packet[17];
        offset = 18;
    }

    if (ether_type == 0x0800) { // IPv4
        return parseIPv4(packet + offset, length - offset, index, ts, scanner);
    } else if (ether_type == 0x86DD) { // IPv6
        return parseIPv6(packet + offset, length - offset, index, ts, scanner);
    }
    return false;
}

bool PcapParser::parseIPv4(const uint8_t* packet, uint32_t length, uint64_t index, double ts, DpiScanner& scanner) {
    if (length < 20) return false;

    uint8_t version = packet[0] >> 4;
    if (version != 4) return false;

    uint8_t ihl = packet[0] & 0x0F;
    uint32_t ip_header_len = ihl * 4;
    if (length < ip_header_len) return false;

    uint8_t protocol = packet[9];

    char src_ip_str[INET_ADDRSTRLEN];
    char dst_ip_str[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, packet + 12, src_ip_str, INET_ADDRSTRLEN)) return false;
    if (!inet_ntop(AF_INET, packet + 16, dst_ip_str, INET_ADDRSTRLEN)) return false;

    std::string src_ip(src_ip_str);
    std::string dst_ip(dst_ip_str);

    if (protocol == 6) { // TCP
        return parseTCP(packet + ip_header_len, length - ip_header_len, src_ip, dst_ip, index, ts, scanner);
    } else if (protocol == 17) { // UDP
        return parseUDP(packet + ip_header_len, length - ip_header_len, src_ip, dst_ip, index, ts, scanner);
    }
    return false;
}

bool PcapParser::parseIPv6(const uint8_t* packet, uint32_t length, uint64_t index, double ts, DpiScanner& scanner) {
    if (length < 40) return false;

    uint8_t version = packet[0] >> 4;
    if (version != 6) return false;

    uint8_t next_header = packet[6];

    char src_ip_str[INET6_ADDRSTRLEN];
    char dst_ip_str[INET6_ADDRSTRLEN];
    if (!inet_ntop(AF_INET6, packet + 8, src_ip_str, INET6_ADDRSTRLEN)) return false;
    if (!inet_ntop(AF_INET6, packet + 24, dst_ip_str, INET6_ADDRSTRLEN)) return false;

    std::string src_ip(src_ip_str);
    std::string dst_ip(dst_ip_str);

    if (next_header == 6) { // TCP
        return parseTCP(packet + 40, length - 40, src_ip, dst_ip, index, ts, scanner);
    } else if (next_header == 17) { // UDP
        return parseUDP(packet + 40, length - 40, src_ip, dst_ip, index, ts, scanner);
    }
    return false;
}

bool PcapParser::parseTCP(const uint8_t* packet, uint32_t length, const std::string& src_ip, const std::string& dst_ip, uint64_t index, double ts, DpiScanner& scanner) {
    if (length < 20) return false;

    uint16_t src_port = (packet[0] << 8) | packet[1];
    uint16_t dst_port = (packet[2] << 8) | packet[3];

    uint8_t data_offset = packet[12] >> 4;
    uint32_t tcp_header_len = data_offset * 4;
    if (length < tcp_header_len) return false;

    const uint8_t* payload = packet + tcp_header_len;
    uint32_t payload_len = length - tcp_header_len;

    if (payload_len == 0) return false;

    // Phân loại và trích xuất tầng ứng dụng (L7)
    if (dst_port == 80 || src_port == 80 || dst_port == 8080 || src_port == 8080) {
        std::string url = extractHttpUrl(payload, payload_len);
        if (!url.empty()) {
            Request req;
            req.id = index;
            req.type = TrafficType::HTTP;
            req.payload = url;
            req.has_metadata = true;
            req.metadata = PacketMetadata{index, ts, src_ip, src_port, dst_ip, dst_port};
            scanner.submitRequest(std::move(req));
            return true;
        }
    } else if (dst_port == 443 || src_port == 443) {
        std::string sni = extractTlsSni(payload, payload_len);
        if (!sni.empty()) {
            Request req;
            req.id = index;
            req.type = TrafficType::HTTPS;
            req.payload = sni;
            req.has_metadata = true;
            req.metadata = PacketMetadata{index, ts, src_ip, src_port, dst_ip, dst_port};
            scanner.submitRequest(std::move(req));
            return true;
        }
    }
    return false;
}

bool PcapParser::parseUDP(const uint8_t* packet, uint32_t length, const std::string& src_ip, const std::string& dst_ip, uint64_t index, double ts, DpiScanner& scanner) {
    (void)packet; (void)length; (void)src_ip; (void)dst_ip; (void)index; (void)ts; (void)scanner;
    return false;
}

std::string PcapParser::extractHttpUrl(const uint8_t* payload, uint32_t length) {
    std::string_view sv(reinterpret_cast<const char*>(payload), length);

    // Kiểm tra các phương thức HTTP cơ bản
    bool is_http = (sv.compare(0, 4, "GET ") == 0 || 
                    sv.compare(0, 5, "POST ") == 0 || 
                    sv.compare(0, 5, "HEAD ") == 0 || 
                    sv.compare(0, 4, "PUT ") == 0 || 
                    sv.compare(0, 7, "DELETE ") == 0 || 
                    sv.compare(0, 8, "OPTIONS ") == 0 || 
                    sv.compare(0, 6, "PATCH ") == 0);
    if (!is_http) return "";

    size_t first_line_end = sv.find("\r\n");
    if (first_line_end == std::string_view::npos) return "";

    std::string_view req_line = sv.substr(0, first_line_end);
    size_t first_space = req_line.find(' ');
    if (first_space == std::string_view::npos) return "";

    size_t second_space = req_line.find(' ', first_space + 1);
    if (second_space == std::string_view::npos) return "";

    std::string_view path = req_line.substr(first_space + 1, second_space - (first_space + 1));

    // Tìm kiếm header Host: (không phân biệt hoa thường)
    size_t host_pos = std::string_view::npos;
    for (size_t i = first_line_end; i + 7 < sv.size(); ++i) {
        if (sv[i] == '\r' && sv[i+1] == '\n' &&
            (sv[i+2] == 'H' || sv[i+2] == 'h') &&
            (sv[i+3] == 'O' || sv[i+3] == 'o') &&
            (sv[i+4] == 'S' || sv[i+4] == 's') &&
            (sv[i+5] == 'T' || sv[i+5] == 't') &&
            sv[i+6] == ':') {
            host_pos = i + 7;
            break;
        }
    }

    if (host_pos != std::string_view::npos) {
        while (host_pos < sv.size() && (sv[host_pos] == ' ' || sv[host_pos] == '\t')) {
            host_pos++;
        }
        size_t host_end = sv.find("\r\n", host_pos);
        if (host_end != std::string_view::npos) {
            std::string_view host = sv.substr(host_pos, host_end - host_pos);
            std::string url = "http://";
            url.append(host);
            url.append(path);
            return url;
        }
    }

    return "";
}

std::string PcapParser::extractTlsSni(const uint8_t* payload, uint32_t length) {
    // Cần tối thiểu 5 bytes TLS Record Header
    if (length < 5) return "";

    // 0x16: Handshake record
    if (payload[0] != 0x16) return "";

    uint16_t record_len = (payload[3] << 8) | payload[4];
    if (length < static_cast<uint32_t>(5 + record_len)) return "";

    // Cần tối thiểu 4 bytes Handshake Header
    if (record_len < 4) return "";

    // 0x01: Client Hello
    if (payload[5] != 0x01) return "";

    uint32_t handshake_len = (payload[6] << 16) | (payload[7] << 8) | payload[8];
    if (record_len < 4 + handshake_len) return "";

    // Bắt đầu duyệt Client Hello
    // Bỏ qua Client Version (2 bytes) và Random (32 bytes) -> Tổng cộng 34 bytes
    uint32_t pos = 9 + 34;

    // Session ID Length (1 byte)
    if (pos >= 5 + record_len) return "";
    uint8_t session_id_len = payload[pos];
    pos += 1 + session_id_len;

    // Cipher Suites Length (2 bytes)
    if (pos + 1 >= 5 + record_len) return "";
    uint16_t cipher_suites_len = (payload[pos] << 8) | payload[pos+1];
    pos += 2 + cipher_suites_len;

    // Compression Methods Length (1 byte)
    if (pos >= 5 + record_len) return "";
    uint8_t compression_len = payload[pos];
    pos += 1 + compression_len;

    // Extensions Length (2 bytes)
    if (pos + 1 >= 5 + record_len) return "";
    uint16_t extensions_len = (payload[pos] << 8) | payload[pos+1];
    pos += 2;

    uint32_t extensions_end = pos + extensions_len;
    if (extensions_end > 5 + record_len) return "";

    // Duyệt qua từng Extension
    while (pos + 3 < extensions_end) {
        uint16_t ext_type = (payload[pos] << 8) | payload[pos+1];
        uint16_t ext_len = (payload[pos+2] << 8) | payload[pos+3];
        pos += 4;

        if (pos + ext_len > extensions_end) break;

        if (ext_type == 0x0000) { // Server Name Indication (SNI)
            if (ext_len < 2) break;
            uint16_t list_len = (payload[pos] << 8) | payload[pos+1];
            uint32_t list_pos = pos + 2;

            if (list_pos + list_len > pos + ext_len) break;

            while (list_pos + 2 < pos + ext_len) {
                uint8_t name_type = payload[list_pos];
                uint16_t name_len = (payload[list_pos+1] << 8) | payload[list_pos+2];
                list_pos += 3;

                if (list_pos + name_len > pos + ext_len) break;

                if (name_type == 0x00) { // host_name
                    return std::string(reinterpret_cast<const char*>(payload + list_pos), name_len);
                }
                list_pos += name_len;
            }
        }
        pos += ext_len;
    }

    return "";
}
