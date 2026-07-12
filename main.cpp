#include <iostream>
#include <hs/hs.h> // Khai báo thư viện Hyperscan

int main() {
    std::cout << "--- HyperDPI Hệ Thống Kiểm Tra Gói Tin ---" << std::endl;
    std::cout << "Phiên bản Hyperscan hiện tại: " << hs_version() << std::endl;
    return 0;
}