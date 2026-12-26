cmake_minimum_required(VERSION 3.5)
project(sp8de_htlc VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT COMMAND add_contract)
   find_package(cdt QUIET)
   if(NOT cdt_FOUND)
      find_package(eosio.cdt REQUIRED)
   endif()
endif()

add_contract(sp8de_htlc sp8de_htlc ${CMAKE_CURRENT_SOURCE_DIR}/src/sp8de_htlc.cpp)

target_include_directories(sp8de_htlc.wasm
   PUBLIC
   ${CMAKE_CURRENT_SOURCE_DIR}/include
   ${CMAKE_CURRENT_SOURCE_DIR}/../l1guardian/include)

set_target_properties(sp8de_htlc.wasm
   PROPERTIES
   RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
