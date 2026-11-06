cmake_minimum_required(VERSION 3.21)
project(sdsp-mpc LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# emp-sh2pc 1.0+ ships a modern CMake config that transitively
# brings in emp-ot::emp-ot and emp-tool::emp-tool. Local-dev tip:
#   -Demp-tool_DIR=/path/to/emp-tool/build
#   -Demp-ot_DIR=/path/to/emp-ot/build
#   -Demp-sh2pc_DIR=/path/to/emp-sh2pc/build
find_package(emp-sh2pc 1.0 REQUIRED)

# XOR-input hybrid join (GC keys + OT payload): each party reads two binary
# share files (col 0 = id, rest = fixed-point payload) and runs the PSI +
# additive-share pipeline, keeping the payload off the garbling path.
add_executable(step_one step_one.cpp)
target_compile_features(step_one PRIVATE cxx_std_17)
target_link_libraries(step_one PRIVATE emp-sh2pc::emp-sh2pc)
