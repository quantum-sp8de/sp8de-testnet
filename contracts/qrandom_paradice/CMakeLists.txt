cmake_minimum_required(VERSION 3.5)
project(qrandom_paradice VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT COMMAND add_contract)
   find_package(cdt QUIET)
   if(NOT cdt_FOUND)
      find_package(eosio.cdt REQUIRED)
   endif()
endif()

add_contract(qrandom_paradice qrandom_paradice ${CMAKE_CURRENT_SOURCE_DIR}/src/qrandom_paradice.cpp)

target_include_directories(qrandom_paradice.wasm
   PUBLIC
   ${CMAKE_CURRENT_SOURCE_DIR}/include
   ${CMAKE_CURRENT_SOURCE_DIR}/../paradice/include)

set_target_properties(qrandom_paradice.wasm
   PROPERTIES
   RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")

option(SP8DE_BUILD_CONTRACT_TESTS "Build native C++17 qrandom_paradice host test suite" OFF)
if(SP8DE_BUILD_CONTRACT_TESTS)
   add_executable(qrandom_paradice_tests
      ${CMAKE_CURRENT_SOURCE_DIR}/src/qrandom_paradice.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/qrandom_paradice_tests.cpp)
   target_include_directories(qrandom_paradice_tests PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/../test_sdk/include
      ${CMAKE_CURRENT_SOURCE_DIR}/include
      ${CMAKE_CURRENT_SOURCE_DIR}/../paradice/include)
endif()
