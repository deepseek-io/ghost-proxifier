# Fetch official Microsoft.Web.WebView2 NuGet package (headers + static loader)
set(WEBVIEW2_VERSION "1.0.4402.50")
set(WEBVIEW2_NUPKG_URL "https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/${WEBVIEW2_VERSION}/microsoft.web.webview2.${WEBVIEW2_VERSION}.nupkg")
set(WEBVIEW2_NUPKG_SHA256 "CE932A5FC2E49A050839434EEC3D31F8FF0B7CB8E2FFCC79CB541B256F4B1F2B")
set(WEBVIEW2_DIR "${CMAKE_BINARY_DIR}/_deps/webview2")
set(WEBVIEW2_NUPKG "${CMAKE_BINARY_DIR}/_deps/microsoft.web.webview2.${WEBVIEW2_VERSION}.nupkg")

if(NOT EXISTS "${WEBVIEW2_DIR}/build/native/include/WebView2.h")
    file(MAKE_DIRECTORY "${WEBVIEW2_DIR}")
    if(NOT EXISTS "${WEBVIEW2_NUPKG}")
        message(STATUS "Downloading Microsoft.Web.WebView2 ${WEBVIEW2_VERSION}...")
        file(DOWNLOAD
            "${WEBVIEW2_NUPKG_URL}"
            "${WEBVIEW2_NUPKG}"
            EXPECTED_HASH SHA256=${WEBVIEW2_NUPKG_SHA256}
            SHOW_PROGRESS
            STATUS DOWNLOAD_STATUS
        )
        list(GET DOWNLOAD_STATUS 0 STATUS_CODE)
        if(NOT STATUS_CODE EQUAL 0)
            message(FATAL_ERROR "Failed to download WebView2 NuGet package: ${DOWNLOAD_STATUS}")
        endif()
    endif()
    execute_process(
        COMMAND ${CMAKE_COMMAND} -E tar xf "${WEBVIEW2_NUPKG}"
        WORKING_DIRECTORY "${WEBVIEW2_DIR}"
        RESULT_VARIABLE EXTRACT_RESULT
    )
    if(NOT EXTRACT_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to extract WebView2 NuGet package")
    endif()
endif()

set(GUI_SOURCES
    main.cpp
    webview_host.cpp
    webview_host.h
    backend.cpp
    backend.h
    process_manager.cpp
    process_manager.h
    resources.rc
)

add_executable(ghost-proxifier-gui WIN32 ${GUI_SOURCES})

target_compile_definitions(ghost-proxifier-gui PRIVATE
    UNICODE
    _UNICODE
    GHOST_APP_VERSION="${GHOST_APP_VERSION}"
    GHOST_UPDATE_REPO="${GHOST_UPDATE_REPO}"
)
if(GHOST_ENABLE_OFFICIAL_IMPORT)
    target_compile_definitions(ghost-proxifier-gui PRIVATE GHOST_ENABLE_OFFICIAL_IMPORT=1)
endif()

target_include_directories(ghost-proxifier-gui PRIVATE
    "${WEBVIEW2_DIR}/build/native/include"
    "${CMAKE_SOURCE_DIR}/third_party"
    "${CMAKE_SOURCE_DIR}/core"
)

target_link_libraries(ghost-proxifier-gui PRIVATE
    ghost_injector
    "${WEBVIEW2_DIR}/build/native/x64/WebView2LoaderStatic.lib"
    ws2_32
    psapi
    shell32
    shlwapi
    ole32
    oleaut32
    uuid
    comdlg32
    gdi32
    gdiplus
    user32
    dwmapi
    uxtheme
    advapi32
    crypt32
    winhttp
    version
)

set_target_properties(ghost-proxifier-gui PROPERTIES OUTPUT_NAME "ghost-proxifier-gui")

# Copy ui/ assets and default config.json to bin/ after build
add_custom_command(TARGET ghost-proxifier-gui POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_SOURCE_DIR}/ui"
        "$<TARGET_FILE_DIR:ghost-proxifier-gui>/ui"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/config.json"
        "$<TARGET_FILE_DIR:ghost-proxifier-gui>/config.json"
)

install(TARGETS ghost-proxifier-gui RUNTIME DESTINATION .)
install(DIRECTORY "${CMAKE_SOURCE_DIR}/ui" DESTINATION .)
install(FILES "${CMAKE_SOURCE_DIR}/config.json" DESTINATION .)
