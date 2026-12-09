cmake_minimum_required(VERSION 3.20)
project(netguard_cpp VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NETGUARD_BUILD_TESTS "Build unit tests" ON)
option(NETGUARD_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_compile_options(-Wall -Wextra -Wpedantic)

if(NETGUARD_ENABLE_ASAN)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)

add_library(netguard_core
    src/packet_parser.cpp
    src/detector_engine.cpp
    src/pcap_reader.cpp
    src/alert_logger.cpp
)

target_include_directories(netguard_core PUBLIC include)
target_link_libraries(netguard_core PUBLIC Threads::Threads)

add_executable(netguard src/main.cpp)
target_link_libraries(netguard PRIVATE netguard_core)

if(NETGUARD_BUILD_TESTS)
    enable_testing()
    add_executable(netguard_tests tests/test_detector.cpp)
    target_link_libraries(netguard_tests PRIVATE netguard_core)
    add_test(NAME DetectorSuite COMMAND netguard_tests)
endif()
