cmake_minimum_required(VERSION 3.14)
project(packet-analyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_library(PCAP_LIBRARY pcap REQUIRED)
find_path(PCAP_INCLUDE_DIR pcap/pcap.h REQUIRED)

# Um unico target: para adicionar um analisador novo, basta criar os
# arquivos em src/analyzers/ e re-executar o cmake (GLOB).
file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/*.cpp")

add_executable(packet-analyzer ${SOURCES})
target_include_directories(packet-analyzer PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${PCAP_INCLUDE_DIR})
target_link_libraries(packet-analyzer PRIVATE ${PCAP_LIBRARY})
target_compile_options(packet-analyzer PRIVATE -Wall -Wextra -Wpedantic)
