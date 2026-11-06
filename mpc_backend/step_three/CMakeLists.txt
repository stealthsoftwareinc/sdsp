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

add_executable(step_three step_three.cpp)
target_compile_features(step_three PRIVATE cxx_std_17)
target_link_libraries(step_three PRIVATE emp-sh2pc::emp-sh2pc)
