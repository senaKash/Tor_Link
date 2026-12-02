cmake_minimum_required(VERSION 3.22)
project(Tor_Link VERSION 0.1 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "Tor Link requires Windows.")
endif()

find_package(Qt6 6.8 REQUIRED COMPONENTS Widgets Network)
qt_standard_project_setup(REQUIRES 6.8)

add_library(tor_controller STATIC
    TorController.cpp TorController.h ConnectionProbe.cpp ConnectionProbe.h WindowsProxy.cpp WindowsProxy.h)
target_compile_features(tor_controller PUBLIC cxx_std_17)
target_link_libraries(tor_controller PUBLIC Qt6::Network PRIVATE wininet)

qt_add_executable(Tor_Link WIN32 main.cpp MainWindow.cpp MainWindow.h MainWindow.ui)
target_link_libraries(Tor_Link PRIVATE Qt6::Widgets tor_controller)

set(TOR_EXPERT_BUNDLE "" CACHE PATH "Extracted, signature-verified Windows Tor Expert Bundle")
if(NOT TOR_EXPERT_BUNDLE AND IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/tor-expert-bundle")
    set(TOR_EXPERT_BUNDLE "${CMAKE_CURRENT_SOURCE_DIR}/tor-expert-bundle")
endif()

if(TOR_EXPERT_BUNDLE)
    foreach(file IN ITEMS tor/tor.exe data/geoip data/geoip6)
        if(NOT EXISTS "${TOR_EXPERT_BUNDLE}/${file}" OR IS_DIRECTORY "${TOR_EXPERT_BUNDLE}/${file}")
            message(FATAL_ERROR "Invalid TOR_EXPERT_BUNDLE: missing file ${file}")
        endif()
    endforeach()

    add_custom_target(tor_runtime ALL
        COMMAND ${CMAKE_COMMAND} -E copy_directory "${TOR_EXPERT_BUNDLE}/tor" "$<TARGET_FILE_DIR:Tor_Link>/tor-runtime/tor"
        COMMAND ${CMAKE_COMMAND} -E copy_directory "${TOR_EXPERT_BUNDLE}/data" "$<TARGET_FILE_DIR:Tor_Link>/tor-runtime/data"
        VERBATIM)
    add_dependencies(Tor_Link tor_runtime)
else()
    message(STATUS "Tor Expert Bundle absent. Supply tor-runtime next to Tor_Link.exe before connecting.")
endif()

if(TARGET Qt6::windeployqt)
    add_custom_command(TARGET Tor_Link POST_BUILD
        COMMAND Qt6::windeployqt --no-translations "$<TARGET_FILE:Tor_Link>"
        VERBATIM)
endif()

install(TARGETS Tor_Link RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
if(TOR_EXPERT_BUNDLE)
    install(DIRECTORY "${TOR_EXPERT_BUNDLE}/tor" "${TOR_EXPERT_BUNDLE}/data"
        DESTINATION "${CMAKE_INSTALL_BINDIR}/tor-runtime")
    if(IS_DIRECTORY "${TOR_EXPERT_BUNDLE}/docs")
        install(DIRECTORY "${TOR_EXPERT_BUNDLE}/docs" DESTINATION "${CMAKE_INSTALL_BINDIR}/tor-runtime")
    endif()
endif()
qt_generate_deploy_app_script(TARGET Tor_Link OUTPUT_SCRIPT deploy_script NO_TRANSLATIONS)
install(SCRIPT "${deploy_script}")

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 REQUIRED COMPONENTS Test)
    qt_add_executable(TorControllerTest tests/TorControllerTest.cpp)
    target_link_libraries(TorControllerTest PRIVATE tor_controller Qt6::Test)
    add_test(NAME TorControllerTest COMMAND TorControllerTest)
    set_tests_properties(TorControllerTest PROPERTIES
        ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:$<TARGET_FILE_DIR:Qt6::Test>")
endif()
