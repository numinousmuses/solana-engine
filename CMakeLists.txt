cmake_minimum_required(VERSION 3.20)
project(solana_engine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Portable CMakeLists.txt mirroring the GNU Makefile for environments with CMake.
# Note: The primary zero-dependency build driver is the root Makefile.
include_directories(${CMAKE_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/common ${CMAKE_SOURCE_DIR}/engines ${CMAKE_SOURCE_DIR}/benchmarks)

if(CMAKE_BUILD_TYPE STREQUAL "Release" OR NOT CMAKE_BUILD_TYPE)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
    add_compile_options(-O3 -mcpu=native -Wall -Wextra -Wpedantic)
  else()
    add_compile_options(-O3 -march=native -Wall -Wextra -Wpedantic)
  endif()
endif()
