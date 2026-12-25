cmake_minimum_required(VERSION 3.15)
project(GhostProxifier)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
set(CMAKE_CXX_STANDARD 17)
if(MSVC)
    add_compile_options(/utf-8)
endif()

# Unified output directory — all .exe/.dll go directly to bin/
foreach(OUTPUTCONFIG ${CMAKE_CONFIGURATION_TYPES})
    string(TOUPPER ${OUTPUTCONFIG} OUTPUTCONFIG)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${OUTPUTCONFIG} ${CMAKE_SOURCE_DIR}/bin)
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${OUTPUTCONFIG} ${CMAKE_SOURCE_DIR}/bin)
endforeach()

option(BUILD_GUI "Build Ghost Proxifier WebView2 GUI" ON)
option(GHOST_ENABLE_OFFICIAL_IMPORT "Enable importing configuration from official GhostProxifier" OFF)
set(GHOST_APP_VERSION "1.0.0" CACHE STRING "Application semantic version (without v prefix)")
set(GHOST_UPDATE_REPO "deepseek-io/ghost-proxifier" CACHE STRING "GitHub owner/repo for online updates")

add_subdirectory(minhook)
add_subdirectory(core)
# CLI and GUI are x64-only (manage both x64 and x86 injections)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    add_subdirectory(cli)
    if(BUILD_GUI)
        add_subdirectory(gui)
    endif()
endif()

# Install
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    install(TARGETS ghost_core ghost-proxifier ghost_launcher ghost_dns_dump
            RUNTIME DESTINATION .
            LIBRARY DESTINATION .)
else()
    install(TARGETS ghost_core ghost_launcher ghost_dns_dump
            RUNTIME DESTINATION .
            LIBRARY DESTINATION .)
endif()
