cmake_minimum_required(VERSION 3.28)
project(cyberscan VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

# Finds memory errors (address,undefined) or data races (thread) while the tests run.
set(CYBERSCAN_SANITIZE "" CACHE STRING "Sanitizers to build with: 'address,undefined' or 'thread'")
if(CYBERSCAN_SANITIZE)
  add_compile_options(-fsanitize=${CYBERSCAN_SANITIZE} -fno-omit-frame-pointer)
  add_link_options(-fsanitize=${CYBERSCAN_SANITIZE})
endif()

# For this project's own code only: a library's warnings are not ours to fix.
option(CYBERSCAN_WERROR "Treat compiler warnings as errors" OFF)
function(cyberscan_warnings target)
  target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  set_target_properties(${target} PROPERTIES COMPILE_WARNING_AS_ERROR ${CYBERSCAN_WERROR})
endfunction()

find_package(CURL 7.85 REQUIRED)
find_package(Threads REQUIRED)

# Each library is fixed to one release and checked against its hash before it is used.
include(FetchContent)
set(LEXBOR_BUILD_SHARED OFF CACHE BOOL "" FORCE)
FetchContent_Declare(lexbor
  URL https://github.com/lexbor/lexbor/archive/refs/tags/v3.0.0.tar.gz
  URL_HASH SHA256=eafaa79ef9871f0bbb1978eda8677d184f7ecdcaa203d7cd25b3f86e32c014c2
  EXCLUDE_FROM_ALL SYSTEM)
FetchContent_MakeAvailable(lexbor)

# Everything except main.cpp, so that the tests can use it too.
add_library(cyberscan_core STATIC
  src/curl_client.cpp
  src/forms.cpp
  src/html.cpp
  src/html_detector.cpp
  src/rate_limiter.cpp
  src/report.cpp
  src/scan_engine.cpp
  src/url.cpp)
target_include_directories(cyberscan_core PUBLIC include PRIVATE src)
cyberscan_warnings(cyberscan_core)
target_link_libraries(cyberscan_core PUBLIC Threads::Threads PRIVATE CURL::libcurl lexbor_static)

add_executable(cyberscan src/main.cpp)
cyberscan_warnings(cyberscan)
target_link_libraries(cyberscan PRIVATE cyberscan_core)

include(CTest)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
