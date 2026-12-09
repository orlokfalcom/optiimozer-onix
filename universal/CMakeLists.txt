cmake_minimum_required(VERSION 3.10)
project(optimizer-uni C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(OPT_BARE_C99 "Build in pure zero-OS ISO C99 fallback mode" OFF)

add_executable(optimizer-uni
    src/opt_platform.c
    src/opt_diag.c
    src/opt_modules.c
    src/opt_tui.c
    src/opt_server.c
    src/main.c
)

target_include_directories(optimizer-uni PRIVATE include)

if(OPT_BARE_C99)
    target_compile_definitions(optimizer-uni PRIVATE OPT_BARE_C99=1)
elseif(WIN32)
    target_link_libraries(optimizer-uni PRIVATE ws2_32 advapi32)
else()
    target_compile_definitions(optimizer-uni PRIVATE _POSIX_C_SOURCE=200809L)
    find_package(Threads REQUIRED)
    target_link_libraries(optimizer-uni PRIVATE Threads::Threads)
endif()
