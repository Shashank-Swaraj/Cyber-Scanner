FetchContent_Declare(catch2
  URL https://github.com/catchorg/Catch2/archive/refs/tags/v3.16.1.tar.gz
  URL_HASH SHA256=d16bd1b8b2364918bd472cb216394acb93bde6784890df0d91bccfb3f28d777d
  EXCLUDE_FROM_ALL SYSTEM)
FetchContent_MakeAvailable(catch2)
list(APPEND CMAKE_MODULE_PATH ${catch2_SOURCE_DIR}/extras)
include(Catch)

add_executable(unit_tests
  unit/test_detector.cpp
  unit/test_engine.cpp
  unit/test_forms.cpp
  unit/test_queue.cpp
  unit/test_rate_limiter.cpp
  unit/test_report.cpp
  unit/test_url.cpp)
target_include_directories(unit_tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
cyberscan_warnings(unit_tests)
target_link_libraries(unit_tests PRIVATE cyberscan_core Catch2::Catch2WithMain)
catch_discover_tests(unit_tests TEST_PREFIX "unit: " PROPERTIES TIMEOUT 60)

# Runs the finished program against a local web server.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME integration
  COMMAND Python3::Interpreter -B ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_cli.py $<TARGET_FILE:cyberscan>)
set_tests_properties(integration PROPERTIES TIMEOUT 120)
