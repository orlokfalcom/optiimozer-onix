cmake_minimum_required(VERSION 3.12)
project(optimizer_universal C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(OPT_BARE_C99 "Build strictly with ISO C99 standard library headers only" OFF)

set(OPT_CORE_SOURCES
    src/opt_util.c
    src/opt_platform.c
    src/opt_diag.c
    src/opt_modules.c
    src/opt_fleet.c
    src/opt_tui.c
    src/opt_server.c
)

add_executable(optimizer-uni ${OPT_CORE_SOURCES} src/opt_main.c)
add_executable(opt_tests ${OPT_CORE_SOURCES} tests/opt_tests.c)

foreach(tgt optimizer-uni opt_tests)
    if(OPT_BARE_C99)
        target_compile_definitions(${tgt} PRIVATE OPT_BARE_C99=1)
    elseif(WIN32)
        target_link_libraries(${tgt} PRIVATE ws2_32 advapi32 psapi user32)
    else()
        find_package(Threads REQUIRED)
        target_link_libraries(${tgt} PRIVATE Threads::Threads)
    endif()

    if(MSVC)
        target_compile_options(${tgt} PRIVATE /O2 /W3)
    else()
        target_compile_options(${tgt} PRIVATE -O2 -Wall -Wextra)
    endif()
endforeach()

enable_testing()
add_test(NAME opt_unit_tests COMMAND opt_tests)
add_test(NAME opt_info COMMAND optimizer-uni info --json)
add_test(NAME opt_caps COMMAND optimizer-uni capabilities --json)
add_test(NAME opt_diag_fast COMMAND optimizer-uni diagnose --fast --parallel=4 --json)
add_test(NAME opt_autofix_dry COMMAND optimizer-uni autofix --dry-run --fast --json)
