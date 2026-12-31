cmake_minimum_required(VERSION 3.20)
project(tinyjail VERSION 0.1.0 LANGUAGES C)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

include(cmake/CompilerFlags.cmake)

set(TINYJAIL_SOURCES
    src/core/api.c src/core/error.c src/core/path.c src/core/env.c
    src/core/canary.c src/core/audit.c src/core/workspace.c
)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND TINYJAIL_SOURCES src/platform/tj_linux_ops.c src/platform/tj_linux.c)
elseif(WIN32)
    list(APPEND TINYJAIL_SOURCES src/platform/tj_win32_ops.c src/platform/tj_win32.c)
endif()

add_library(tinyjail STATIC ${TINYJAIL_SOURCES})
target_include_directories(tinyjail
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
)
tj_configure_target(tinyjail)
if(WIN32)
    target_link_libraries(tinyjail PUBLIC advapi32 userenv bcrypt)
endif()

add_executable(tinyjail_cli src/cli_main.c)
set_target_properties(tinyjail_cli PROPERTIES OUTPUT_NAME tinyjail)
target_link_libraries(tinyjail_cli PRIVATE tinyjail)
tj_configure_target(tinyjail_cli)
if(WIN32)
    target_link_libraries(tinyjail_cli PRIVATE shell32)
endif()

enable_testing()

set(TINYJAIL_TEST_EXTRA_SOURCES)
if(TINYJAIL_ENABLE_SANITIZERS AND NOT MSVC)
    list(APPEND TINYJAIL_TEST_EXTRA_SOURCES tests/asan_opts.c)
endif()

foreach(test_name IN ITEMS tinyjail_interface_test tinyjail_core_test tinyjail_canary_test tinyjail_audit_test tinyjail_workspace_test tinyjail_adversarial_test)
    string(REPLACE "tinyjail_" "tests/test_" test_src "${test_name}")
    string(REPLACE "_test" ".c" test_src "${test_src}")
    add_executable(${test_name} ${test_src} ${TINYJAIL_TEST_EXTRA_SOURCES})
    target_link_libraries(${test_name} PRIVATE tinyjail)
    target_include_directories(${test_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    tj_configure_target(${test_name})
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

add_executable(tinyjail_cli_test tests/test_cli.c ${TINYJAIL_TEST_EXTRA_SOURCES})
target_link_libraries(tinyjail_cli_test PRIVATE tinyjail)
target_include_directories(tinyjail_cli_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(tinyjail_cli_test PRIVATE TINYJAIL_CLI_PATH="$<TARGET_FILE:tinyjail_cli>")
tj_configure_target(tinyjail_cli_test)
add_test(NAME tinyjail_cli_test COMMAND tinyjail_cli_test)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(tinyjail_linux_test tests/test_linux.c ${TINYJAIL_TEST_EXTRA_SOURCES})
    target_link_libraries(tinyjail_linux_test PRIVATE tinyjail)
    target_include_directories(tinyjail_linux_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    tj_configure_target(tinyjail_linux_test)
    add_test(NAME tinyjail_linux_test COMMAND tinyjail_linux_test)
elseif(WIN32)
    add_executable(tinyjail_win32_test tests/test_win32.c ${TINYJAIL_TEST_EXTRA_SOURCES})
    target_link_libraries(tinyjail_win32_test PRIVATE tinyjail ws2_32)
    target_include_directories(tinyjail_win32_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    tj_configure_target(tinyjail_win32_test)
    add_test(NAME tinyjail_win32_test COMMAND tinyjail_win32_test)
endif()
