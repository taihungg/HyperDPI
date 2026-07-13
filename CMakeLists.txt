cmake_minimum_required(VERSION 3.10)
project(HyperDPI)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(MAC_BREW_HINTS "/opt/homebrew" "/usr/local")

find_path(HYPERSCAN_INCLUDE_DIR 
    NAMES hs/hs.h
    HINTS ${MAC_BREW_HINTS}
    PATH_SUFFIXES include
)

find_library(HYPERSCAN_LIB 
    NAMES hs
    HINTS ${MAC_BREW_HINTS}
    PATH_SUFFIXES lib
)

find_path(PCAP_INCLUDE_DIR 
    NAMES pcap/pcap.h pcap.h
    HINTS ${MAC_BREW_HINTS}
    PATH_SUFFIXES include
)

find_library(PCAP_LIB 
    NAMES pcap
    HINTS ${MAC_BREW_HINTS}
    PATH_SUFFIXES lib
)

# Thư mục include của dự án
include_directories(include)

# Danh sách file nguồn của HyperDPI
set(SOURCES
    main.cpp
    src/CpuUtils.cpp
    src/PatternManager.cpp
    src/DpiCompiler.cpp
    src/DpiScanner.cpp
    src/Benchmark.cpp
    src/PcapParser.cpp
)

add_executable(hyperdpi ${SOURCES})
add_executable(test_hyperscan test.cpp)

if(HYPERSCAN_LIB AND HYPERSCAN_INCLUDE_DIR AND PCAP_LIB AND PCAP_INCLUDE_DIR)
    message(STATUS "Tìm thấy Hyperscan Include tại: ${HYPERSCAN_INCLUDE_DIR}")
    message(STATUS "Tìm thấy Hyperscan Lib tại:     ${HYPERSCAN_LIB}")
    message(STATUS "Tìm thấy Pcap Include tại:      ${PCAP_INCLUDE_DIR}")
    message(STATUS "Tìm thấy Pcap Lib tại:         ${PCAP_LIB}")
    
    target_include_directories(hyperdpi PRIVATE ${HYPERSCAN_INCLUDE_DIR} ${PCAP_INCLUDE_DIR})
    target_link_libraries(hyperdpi PRIVATE ${HYPERSCAN_LIB} ${PCAP_LIB} pthread)

    target_include_directories(test_hyperscan PRIVATE ${HYPERSCAN_INCLUDE_DIR})
    target_link_libraries(test_hyperscan PRIVATE ${HYPERSCAN_LIB} pthread)
else()
    message(FATAL_ERROR "Không tìm thấy thư viện Hyperscan / Vectorscan / libpcap! Vui lòng cài đặt trước.")
endif()

message(STATUS "Trình biên dịch C++ đang dùng: ${CMAKE_CXX_COMPILER}")