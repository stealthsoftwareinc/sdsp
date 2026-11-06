cmake_minimum_required(VERSION 3.16)
project(two_party_xtx_xty LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(xtx_common
    src/common.cpp
    src/io.cpp
    src/net.cpp
    src/protocol.cpp
)

target_include_directories(xtx_common PUBLIC src)

target_compile_options(xtx_common PRIVATE -Wall -Wextra -Wpedantic)

add_executable(party_compute src/party_main.cpp)
target_link_libraries(party_compute PRIVATE xtx_common)

add_executable(dealer_triples src/dealer_main.cpp)
target_link_libraries(dealer_triples PRIVATE xtx_common)

add_executable(make_example src/make_example_main.cpp)
target_link_libraries(make_example PRIVATE xtx_common)
