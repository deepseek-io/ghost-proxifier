include_directories(${CMAKE_SOURCE_DIR}/minhook/include)

set(CORE_SOURCES
    ghost_core.cpp
    globals.h
    shellcode.cpp
    hooks_socket.cpp
    hooks_dns.cpp
    hooks_process.cpp
    injector.cpp
    proxy.cpp
    dns.cpp
    dns_cache.cpp
    dns_pool.cpp
    config.cpp
    utils.cpp
)

add_library(ghost_core MODULE ${CORE_SOURCES})
add_library(ghost_injector STATIC ghost_injector.cpp)
add_executable(ghost_launcher WIN32 ghost_launcher.cpp)
add_executable(ghost_dns_dump ghost_dns_dump.cpp)

target_link_libraries(ghost_core minhook ws2_32)
target_link_libraries(ghost_injector ws2_32 psapi shell32 advapi32)
target_link_libraries(ghost_launcher shell32 ole32)
target_compile_definitions(ghost_launcher PRIVATE UNICODE _UNICODE)
if(MSVC)
    target_link_options(ghost_launcher PRIVATE "/ENTRY:wWinMainCRTStartup")
endif()
target_link_libraries(ghost_dns_dump ws2_32)

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set_target_properties(ghost_core PROPERTIES OUTPUT_NAME "ghost_core_x64")
    set_target_properties(ghost_launcher PROPERTIES OUTPUT_NAME "ghost_launcher_x64")

    add_executable(ghost_watchdog WIN32 ghost_watchdog.cpp)
    target_compile_definitions(ghost_watchdog PRIVATE UNICODE _UNICODE)
    target_link_libraries(ghost_watchdog advapi32 psapi shell32)
    set_target_properties(ghost_watchdog PROPERTIES OUTPUT_NAME "ghost_watchdog")

    add_executable(ghost_launcher_uwp WIN32 ghost_launcher_uwp.cpp)
    target_compile_definitions(ghost_launcher_uwp PRIVATE UNICODE _UNICODE)
    target_link_libraries(ghost_launcher_uwp ghost_injector advapi32 ole32 propsys shell32 uuid)
    set_target_properties(ghost_launcher_uwp PROPERTIES OUTPUT_NAME "ghost_launcher_uwp")

    add_executable(ghost_updater WIN32 ghost_updater.cpp)
    target_compile_definitions(ghost_updater PRIVATE UNICODE _UNICODE)
    target_link_libraries(ghost_updater advapi32 shell32)
    set_target_properties(ghost_updater PROPERTIES OUTPUT_NAME "ghost_updater")

    if(MSVC)
        target_link_options(ghost_watchdog PRIVATE "/ENTRY:wWinMainCRTStartup")
        target_link_options(ghost_launcher_uwp PRIVATE "/ENTRY:wWinMainCRTStartup")
        target_link_options(ghost_updater PRIVATE "/ENTRY:wWinMainCRTStartup")
    endif()
else()
    set_target_properties(ghost_core PROPERTIES OUTPUT_NAME "ghost_core_x86")
    set_target_properties(ghost_launcher PROPERTIES OUTPUT_NAME "ghost_launcher_x86")
endif()

set_target_properties(ghost_dns_dump PROPERTIES OUTPUT_NAME "ghost_dns_dump")
set(CMAKE_BUILD_TYPE Release)
