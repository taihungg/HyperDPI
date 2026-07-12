cmake_minimum_required(VERSION 3.10)
project(HyperDPI)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Tìm và liên kết thư viện Hyperscan
find_library(HYPERSCAN_LIB hs)

add_executable(hyperdpi main.cpp)

if(HYPERSCAN_LIB)
    target_link_libraries(hyperdpi ${HYPERSCAN_LIB})
else()
    message(FATAL_ERROR "Không tìm thấy thư viện Hyperscan!")
endif()