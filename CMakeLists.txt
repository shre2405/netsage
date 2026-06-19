cmake_minimum_required(VERSION 3.16)
project(NetSage VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NETSAGE_BUILD_TESTS "Build NetSage unit tests" ON)

add_library(netsage_core
    src/json.cpp
    src/time.cpp
    src/rule_catalog.cpp
    src/ingestion.cpp
    src/normalizer.cpp
    src/baseline.cpp
    src/detectors.cpp
    src/risk.cpp
    src/alert.cpp
    src/pipeline.cpp
)

target_include_directories(netsage_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_executable(netsage src/main.cpp)
target_link_libraries(netsage PRIVATE netsage_core)

if(NETSAGE_BUILD_TESTS)
    enable_testing()
    add_executable(netsage_tests tests/netsage_tests.cpp)
    target_link_libraries(netsage_tests PRIVATE netsage_core)
    add_test(NAME netsage_tests COMMAND netsage_tests)
endif()
