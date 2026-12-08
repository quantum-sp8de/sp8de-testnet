cmake_minimum_required(VERSION 3.5)
project(paradice VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT COMMAND add_contract)
   find_package(cdt QUIET)
   if(NOT cdt_FOUND)
      find_package(eosio.cdt REQUIRED)
   endif()
endif()

add_contract(paradice paradice ${CMAKE_CURRENT_SOURCE_DIR}/src/paradice.cpp)

target_include_directories(paradice.wasm
   PUBLIC
   ${CMAKE_CURRENT_SOURCE_DIR}/include
   ${CMAKE_CURRENT_SOURCE_DIR}/../sp8depoker/include)

set_target_properties(paradice.wasm
   PROPERTIES
   RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")

option(SP8DE_BUILD_CONTRACT_TESTS "Build EOSIO boost::unit_test contract suite" OFF)
if(SP8DE_BUILD_CONTRACT_TESTS)
   find_package(eosio REQUIRED)
   add_executable(paradice_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests/paradice_tests.cpp)
   target_include_directories(paradice_tests PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/include
      ${CMAKE_CURRENT_SOURCE_DIR}/../sp8depoker/include)
   target_link_libraries(paradice_tests eosio_testing)
endif()
