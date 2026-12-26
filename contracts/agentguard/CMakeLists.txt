cmake_minimum_required(VERSION 3.5)
project(agentguard VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT COMMAND add_contract)
   find_package(cdt QUIET)
   if(NOT cdt_FOUND)
      find_package(eosio.cdt REQUIRED)
   endif()
endif()

add_contract(agentguard agentguard ${CMAKE_CURRENT_SOURCE_DIR}/src/agentguard.cpp)

target_include_directories(agentguard.wasm
   PUBLIC
   ${CMAKE_CURRENT_SOURCE_DIR}/include
   ${CMAKE_CURRENT_SOURCE_DIR}/../paradice/include)

set_target_properties(agentguard.wasm
   PROPERTIES
   RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
