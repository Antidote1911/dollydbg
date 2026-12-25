cmake_minimum_required(VERSION 3.24)
project(DollyDbg VERSION 0.5.25 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

option(DOLLYDBG_BUILD_GUI "Construire l'interface Qt 6" ON)
option(DOLLYDBG_BUILD_PLUGINS "Construire les greffons livrés avec le projet" ON)
option(DOLLYDBG_BUILD_TESTS "Construire les tests et le jeu d'exemple" ON)
option(DOLLYDBG_ENGINE_TESTS_ONLY "Construire uniquement les tests sans Qt ni l'interface graphique" OFF)
option(DOLLYDBG_WINDOWS_STUB "Sous Linux : construire aussi le stub de trainer Windows avec MinGW" ON)

find_package(Threads REQUIRED)

include(cmake/engine.cmake)
include(cmake/trainer.cmake)

if(DOLLYDBG_BUILD_TESTS AND (DOLLYDBG_BUILD_GUI OR DOLLYDBG_ENGINE_TESTS_ONLY) AND NOT WIN32)
    enable_testing()
    add_executable(calculator_test tests/calculator_test.cpp)
    target_link_libraries(calculator_test PRIVATE cmcore)
    add_test(NAME calculator COMMAND calculator_test)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(heap_test tests/heap_test.cpp)
        target_link_libraries(heap_test PRIVATE cmcore)
        add_test(NAME heap COMMAND heap_test)
    endif()
endif()

if(NOT DOLLYDBG_BUILD_GUI AND DOLLYDBG_ENGINE_TESTS_ONLY AND DOLLYDBG_BUILD_TESTS)
    enable_testing()
    add_executable(testgame examples/testgame.cpp)
    if(NOT MSVC)
        target_compile_options(testgame PRIVATE -g)
    endif()
    if(WIN32)
        # Mode furtif : sonde lancée puis attachée. Aussi sous Wine (compilation croisée, DD_STEALTHPROBE32 facultatif).
        add_executable(stealthprobe_win examples/stealthprobe_win.cpp)
        add_executable(win_stealth_test tests/win_stealth_test.cpp)
        target_link_libraries(win_stealth_test PRIVATE cmcore cmdisasm)
        if(MINGW)
            target_link_options(stealthprobe_win PRIVATE -static)
        endif()
        add_test(NAME win_stealth COMMAND win_stealth_test $<TARGET_FILE:stealthprobe_win> ${DD_STEALTHPROBE32})
        set_tests_properties(win_stealth PROPERTIES TIMEOUT 120)
    endif()
    if(NOT WIN32)
        add_executable(core_test tests/core_test.cpp)
        target_link_libraries(core_test PRIVATE cmcore cmdisasm)
        add_executable(stealthprobe examples/stealthprobe.cpp)
        add_executable(timeprobe examples/timeprobe.cpp)
        target_link_libraries(timeprobe PRIVATE Threads::Threads)
        # Jeu d'exemple compressé par UPX, si upx est installé : test de la décompression en mémoire.
        find_program(UPX_EXECUTABLE upx)
        set(TESTGAME_UPX "")
        if(UPX_EXECUTABLE)
            set(TESTGAME_UPX ${CMAKE_BINARY_DIR}/testgame.upx)
            add_custom_command(OUTPUT ${TESTGAME_UPX}
                COMMAND ${CMAKE_COMMAND} -E rm -f ${TESTGAME_UPX}
                COMMAND ${UPX_EXECUTABLE} -q -o ${TESTGAME_UPX} $<TARGET_FILE:testgame>
                DEPENDS testgame VERBATIM)
            add_custom_target(testgame_upx ALL DEPENDS ${TESTGAME_UPX})
        endif()
        add_test(NAME engine COMMAND core_test $<TARGET_FILE:testgame> $<TARGET_FILE:stealthprobe> $<TARGET_FILE:timeprobe> ${TESTGAME_UPX})
        set_tests_properties(engine PROPERTIES TIMEOUT 90)
        add_executable(hex_test tests/hex_test.cpp)
        target_link_libraries(hex_test PRIVATE hexcore)
        add_test(NAME hex COMMAND hex_test)
        # Labo : doubles du programme arrêté (Linux 64 bits).
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
            enable_language(C)
            add_executable(labtarget examples/labtarget.c)
            target_compile_options(labtarget PRIVATE -O1 -fno-sanitize=all)
            target_link_options(labtarget PRIVATE -fno-sanitize=all)
            add_executable(lab_test tests/lab_test.cpp)
            target_link_libraries(lab_test PRIVATE cmcore cmdisasm)
            add_test(NAME lab COMMAND lab_test $<TARGET_FILE:labtarget>)
            set_tests_properties(lab PROPERTIES TIMEOUT 120)
        endif()
    endif()
    return()
endif()
# Stub Windows construit depuis Linux (cmake/trainer.cmake) : ni interface ni tests, donc sans Qt.
if(NOT DOLLYDBG_BUILD_GUI AND NOT DOLLYDBG_BUILD_TESTS)
    return()
endif()

find_package(Qt6 REQUIRED COMPONENTS Widgets Svg Concurrent Network)
qt_standard_project_setup()

# ---------------------------------------------------------------- Qt Advanced Docking System
include(FetchContent)
set(QT_VERSION_MAJOR 6)
set(BUILD_STATIC ON CACHE BOOL "" FORCE)
set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(FETCHCONTENT_UPDATES_DISCONNECTED ON)
# Relancer aussi les correctifs sur les arbres de compilation où ADS est déjà téléchargé.
set(qtads_patch "${CMAKE_CURRENT_SOURCE_DIR}/cmake/patch-qtads.cmake")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${qtads_patch}")
file(SHA256 "${qtads_patch}" qtads_patch_hash)
FetchContent_Declare(qtads
    GIT_REPOSITORY https://github.com/githubuser0xFFFF/Qt-Advanced-Docking-System.git
    GIT_TAG        v5.1.1
    GIT_SHALLOW    TRUE
    SYSTEM
    EXCLUDE_FROM_ALL
    # Correctifs d'ADS (fenêtres flottantes sans parent, etc.) : voir le script
    PATCH_COMMAND ${CMAKE_COMMAND} -DPATCH_VERSION=${qtads_patch_hash} -P "${qtads_patch}"
)
FetchContent_MakeAvailable(qtads)
target_compile_options(qtadvanceddocking-qt6 PRIVATE -w)

# ---------------------------------------------------------------- Lua (console de scripts)
# Lua 5.4 ou 5.5 du système si pkg-config le trouve, sinon les sources officielles (licence MIT),
# compilées en bibliothèque statique (Windows, systèmes sans paquet de développement Lua).
option(DOLLYDBG_BUNDLED_LUA "Compiler Lua depuis ses sources au lieu de celui du système" OFF)
if(NOT DOLLYDBG_BUNDLED_LUA)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(LUA QUIET IMPORTED_TARGET lua>=5.4)
    endif()
endif()
if(TARGET PkgConfig::LUA)
    add_library(dd_lua INTERFACE)
    target_link_libraries(dd_lua INTERFACE PkgConfig::LUA)
    message(STATUS "Lua du système : ${LUA_VERSION}")
else()
    FetchContent_Declare(lua
        URL      https://www.lua.org/ftp/lua-5.4.7.tar.gz
        URL_HASH SHA256=9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30
    )
    FetchContent_MakeAvailable(lua)
    file(GLOB LUA_SOURCES ${lua_SOURCE_DIR}/src/*.c)
    list(FILTER LUA_SOURCES EXCLUDE REGEX "/(lua|luac)\\.c$")
    add_library(dd_lua STATIC ${LUA_SOURCES})
    target_include_directories(dd_lua SYSTEM PUBLIC ${lua_SOURCE_DIR}/src)
    if(UNIX)
        target_compile_definitions(dd_lua PRIVATE LUA_USE_POSIX)
        target_link_libraries(dd_lua PUBLIC m)
    endif()
    set_target_properties(dd_lua PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
    message(STATUS "Lua compilé depuis ses sources (5.4.7)")
endif()

include(cmake/decompiler.cmake)

# ---------------------------------------------------------------- application
qt_add_executable(dollydbg WIN32
    src/main.cpp
    src/app/workspace.cpp src/app/workspace.h src/app/session.cpp
    src/ui/learneddialog.cpp src/ui/learneddialog.h
    src/ui/signalsdialog.cpp src/ui/signalsdialog.h
    src/ui/syscallsdialog.cpp src/ui/syscallsdialog.h
    src/tools/cheattools.cpp src/tools/cheattools.h
    src/ui/theme.cpp src/ui/theme.h
    src/ui/accessibility.cpp src/ui/accessibility.h
    src/ui/mainwindow.cpp src/ui/mainwindow.h src/ui/tabfit.cpp src/ui/tabfit.h src/ui/emptyhint.h
    src/ui/titlebar.cpp src/ui/titlebar.h
    src/ui/updater.cpp src/ui/updater.h
    src/ui/processdialog.cpp src/ui/processdialog.h
    src/ui/toolregistry.cpp src/ui/toolregistry.h
    src/ui/pluginloader.cpp src/ui/pluginloader.h src/plugin/dollydbgplugin.h
    src/views/modulebar.cpp src/views/modulebar.h
    src/views/disasmview.cpp src/views/disasmview.h
    src/views/debuggerpanels.cpp src/views/debuggerpanels.h
    src/views/valuepreview.cpp src/views/valuepreview.h
    src/views/disasmtools.cpp src/views/disasmtools.h
    src/views/patchdialog.cpp src/views/patchdialog.h
    src/views/style.h src/views/icons.h
    src/views/cheattable.cpp src/views/cheattable.h
    src/views/scanresultsmodel.cpp src/views/scanresultsmodel.h
    src/views/pointerscandialog.cpp src/views/pointerscandialog.h
    src/views/stubform.cpp src/views/stubform.h
    src/views/trainerdialog.cpp src/views/trainerdialog.h
    src/views/patcherdialog.cpp src/views/patcherdialog.h
    src/views/patchexportdialog.cpp src/views/patchexportdialog.h
    src/views/scripteditor.cpp src/views/scripteditor.h
    src/views/watchdialog.cpp src/views/watchdialog.h
    src/views/datatools.cpp src/views/datatools.h
    src/tools/builtins.cpp
    src/tools/codetools.cpp src/tools/codetools.h
    src/tools/calltree.cpp
    src/tools/analysistools.cpp src/tools/analysistools.h
    src/tools/classestool.cpp src/tools/classestool.h
    src/tools/programstudytool.cpp
    src/tools/importstool.cpp src/tools/importstool.h
    src/tools/sourcetool.cpp src/tools/sourcetool.h
    src/tools/watchestool.cpp src/tools/watchestool.h
    src/app/watchexpression.cpp src/app/watchexpression.h
    src/tools/historytool.cpp src/tools/historytool.h
    src/tools/graphtool.cpp src/tools/graphtool.h
    src/tools/labtool.cpp src/tools/labtool.h src/tools/labcomparison.cpp
    src/tools/consoletool.cpp src/tools/consoletool.h
    src/app/luaengine.cpp src/app/luaengine.h
    src/app/lualab.cpp src/app/lualab.h
    src/app/crack.cpp src/app/crack.h
    src/app/labquery.cpp src/app/labquery.h
    src/app/assistant.cpp src/app/assistant.h
    src/app/assistantsettings.cpp src/app/assistantsettings.h
    src/app/localmodels.cpp src/app/localmodels.h
    src/app/packer.cpp src/app/packer.h src/app/upx.cpp src/app/upx.h
    src/app/scriptsandbox.cpp src/app/scriptsandbox.h
    src/app/workfolder.cpp src/app/workfolder.h
    src/app/corereport.cpp src/app/corereport.h
    src/app/ghidrajob.cpp src/app/ghidrajob.h
    src/app/mazeroute.cpp src/app/mazeroute.h
    src/app/programstudy.cpp src/app/programstudy.h
    src/app/framelookup.cpp src/app/framelookup.h
    src/app/framevariables.cpp src/app/framevariables.h
    src/app/callarguments.cpp src/app/callarguments.h
    src/app/decompiler.cpp src/app/decompiler.h
    src/decompiler/decompilerprocess.cpp src/decompiler/decompilerprocess.h
    src/decompiler/decompilerclient.cpp src/decompiler/decompilerclient.h
    src/decompiler/decompilerfacts.cpp src/decompiler/decompilerfacts.h
    src/decompiler/quickdecompiler.cpp src/decompiler/quickdecompiler.h
    src/decompiler/sleightable.cpp src/decompiler/sleightable.h src/decompiler/engineio.h
    src/decompiler/fingerprint.cpp src/decompiler/fingerprint.h
    src/decompiler/functionid.cpp src/decompiler/functionid.h
    src/decompiler/functionfinder.cpp src/decompiler/functionfinder.h
    src/decompiler/learnedfunctions.cpp src/decompiler/learnedfunctions.h
    src/decompiler/emulator.cpp src/decompiler/emulator.h src/decompiler/emulation.cpp src/decompiler/emulation.h
    src/tools/decompilertool.cpp src/tools/decompilertool.h
    src/tools/assistanttool.cpp src/tools/assistanttool.h
    src/tools/localmodelsdialog.cpp src/tools/localmodelsdialog.h
    src/tools/debugtools.cpp src/tools/debugtools.h
    src/tools/heaptool.cpp
    src/tools/memorydiff.cpp
    src/tools/processtools.cpp src/tools/processtools.h
    src/hex/hexeditor.cpp src/hex/hexeditor.h
    src/hex/hextools.cpp src/hex/hextools.h
    src/hex/reporttool.cpp
    src/hex/elfexplorer.cpp
    src/hex/templatetool.cpp
)
qt_add_resources(dollydbg ghidra_signature PREFIX /ghidra BASE resources/ghidra FILES
    resources/ghidra/DollyDbgFrameSignature.java resources/ghidra/DollyDbgProgramStudy.java
    resources/ghidra/DollyDbgDecompiler.java)
# Décompilateur : jeux d'instructions et conventions d'appel de Ghidra.
qt_add_resources(dollydbg decompiler_tables PREFIX /decompiler BASE ${GHIDRA_TABLES} FILES ${GHIDRA_TABLES}/x86.sla ${GHIDRA_TABLES}/x86-64.sla)
qt_add_resources(dollydbg decompiler_specs PREFIX /decompiler BASE third_party/ghidra/languages FILES
    third_party/ghidra/languages/x86.pspec third_party/ghidra/languages/x86-64.pspec
    third_party/ghidra/languages/x86gcc.cspec third_party/ghidra/languages/x86win.cspec
    third_party/ghidra/languages/x86-64-gcc.cspec third_party/ghidra/languages/x86-64-win.cspec)
qt_add_resources(dollydbg decompiler_prototypes PREFIX /decompiler BASE resources/decompiler FILES
    resources/decompiler/linux64.txt resources/decompiler/linux32.txt resources/decompiler/windows64.txt resources/decompiler/windows32.txt)
# Fonctions des bibliothèques de Visual Studio (bases « Function ID » de Ghidra, scripts/functionid).
qt_add_resources(dollydbg function_libraries PREFIX /decompiler BASE resources/functionid FILES
    resources/functionid/visualstudio-x64.fid resources/functionid/visualstudio-x86.fid)
# Icône de l'application.
qt_add_resources(dollydbg appicon PREFIX /icons BASE resources/icons FILES resources/icons/dollydbg.svg)
if(WIN32)
    target_sources(dollydbg PRIVATE resources/dollydbg.rc)
endif()
# Icônes du thème (coche, chevrons) lues par la feuille de style.
qt_add_resources(dollydbg style PREFIX /style BASE resources/style FILES
    resources/style/check.svg resources/style/check-disabled.svg resources/style/partial.svg resources/style/chevron-down.svg
    resources/style/chevron-down-hover.svg resources/style/chevron-down-disabled.svg
    resources/style/tab-close.svg resources/style/tab-close-hover.svg)
target_include_directories(dollydbg PRIVATE src/app src/ui src/views src/tools src/plugin src/hex src/decompiler)
target_link_libraries(dollydbg PRIVATE ghidra_decompiler Qt6::Widgets Qt6::Svg Qt6::Concurrent Qt6::Network ads::qtadvanceddocking-qt6 cmcore cmdisasm hexcore dd_lua)
target_compile_definitions(dollydbg PRIVATE DOLLYDBG_VERSION="${PROJECT_VERSION}")
# Solveur : Z3 (licence MIT), facultatif. Sans lui, lab.solve() dit pourquoi il ne peut rien.
find_package(Z3 CONFIG QUIET)
if(NOT Z3_FOUND)
    # Paquets sans fichier CMake (Ubuntu) : la bibliothèque et l'en-tête C++ suffisent.
    find_path(DD_Z3_INCLUDE z3++.h PATH_SUFFIXES z3)
    find_library(DD_Z3_LIBRARY z3)
    if(DD_Z3_INCLUDE AND DD_Z3_LIBRARY)
        add_library(z3::libz3 UNKNOWN IMPORTED)
        set_target_properties(z3::libz3 PROPERTIES IMPORTED_LOCATION "${DD_Z3_LIBRARY}"
                              INTERFACE_INCLUDE_DIRECTORIES "${DD_Z3_INCLUDE}")
        set(Z3_FOUND TRUE)
        set(Z3_VERSION_STRING "(${DD_Z3_LIBRARY})")
    endif()
endif()
if(Z3_FOUND)
    target_link_libraries(dollydbg PRIVATE z3::libz3)
    target_compile_definitions(dollydbg PRIVATE DOLLYDBG_SOLVER)
    message(STATUS "Solveur : Z3 ${Z3_VERSION_STRING}")
else()
    message(STATUS "Solveur : Z3 introuvable, lab.solve() indisponible")
endif()
if(NOT MSVC)
    target_compile_options(dollydbg PRIVATE -Wall -Wextra)
endif()
add_dependencies(dollydbg trainer-stub)
# Greffons : ils appellent directement les fonctions de l'application (symboles exportés).
set_target_properties(dollydbg PROPERTIES ENABLE_EXPORTS ON)
if(MSVC)
    set_target_properties(dollydbg PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
elseif(MINGW)
    target_link_options(dollydbg PRIVATE -Wl,--export-all-symbols)
endif()

# dollydbg_add_plugin(<nom> <sources…>) : greffon construit avec DollyDbg, placé dans build/plugins.
function(dollydbg_add_plugin name)
    add_library(${name} MODULE ${ARGN})
    set_target_properties(${name} PROPERTIES AUTOMOC ON LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/plugins
                          RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/plugins PREFIX "")
    target_include_directories(${name} PRIVATE ${CMAKE_SOURCE_DIR}/src/plugin ${CMAKE_SOURCE_DIR}/src/app
                               ${CMAKE_SOURCE_DIR}/src/ui ${CMAKE_SOURCE_DIR}/src/views ${CMAKE_SOURCE_DIR}/src/tools
                               ${CMAKE_SOURCE_DIR}/src/engine)
    target_link_libraries(${name} PRIVATE Qt6::Widgets)
    if(WIN32)
        target_link_libraries(${name} PRIVATE dollydbg) # bibliothèque d'importation de l'exécutable
    else()
        add_dependencies(dollydbg ${name})
    endif()
    install(TARGETS ${name} LIBRARY DESTINATION lib/dollydbg/plugins RUNTIME DESTINATION bin/plugins)
endfunction()

option(DOLLYDBG_BUILD_EXAMPLE_PLUGINS "Construire les greffons d'exemple (calculatrice)" ON)
if(DOLLYDBG_BUILD_PLUGINS)
    set(plugin_entries
        plugins/checksec/checksec.cpp
        plugins/calltrace/calltrace.cpp
        plugins/gadgets/gadgets.cpp
        plugins/upxunpack/upxunpack.cpp)
    if(DOLLYDBG_BUILD_EXAMPLE_PLUGINS)
        list(APPEND plugin_entries examples/plugins/calculator/calculator.cpp)
    endif()
    # Surveille aussi les retraits et les retours des sources entre deux compilations.
    file(GLOB present_plugins CONFIGURE_DEPENDS ${plugin_entries})
    foreach(entry IN LISTS present_plugins)
        get_filename_component(name "${entry}" NAME_WE)
        dollydbg_add_plugin(dd_${name} "${entry}")
    endforeach()
endif()
if(TARGET cmspeed)
    add_dependencies(dollydbg cmspeed)
endif()
if(TARGET windows-stub)
    add_dependencies(dollydbg windows-stub)
endif()

install(TARGETS dollydbg RUNTIME DESTINATION bin)
install(DIRECTORY docs/ DESTINATION share/doc/dollydbg)
if(UNIX AND NOT APPLE)
    install(DIRECTORY ${CMAKE_BINARY_DIR}/stubs/ DESTINATION lib/dollydbg/stubs USE_SOURCE_PERMISSIONS)
    if(TARGET cmspeed)
        install(TARGETS cmspeed LIBRARY DESTINATION lib/dollydbg)
    endif()
    install(FILES LICENSE DESTINATION share/licenses/dollydbg)
    install(FILES third_party/ghidra/LICENSE third_party/ghidra/NOTICE DESTINATION share/licenses/dollydbg/ghidra)
    # Identifiant AppStream : nom du .desktop et des métadonnées (exigé par appimagetool).
    install(FILES resources/io.github.antidote1911.dollydbg.desktop DESTINATION share/applications)
    install(FILES resources/io.github.antidote1911.dollydbg.metainfo.xml DESTINATION share/metainfo
            RENAME io.github.antidote1911.dollydbg.appdata.xml)
    install(FILES resources/icons/dollydbg.svg DESTINATION share/icons/hicolor/scalable/apps)
else()
    install(DIRECTORY ${CMAKE_BINARY_DIR}/stubs/ DESTINATION bin/stubs USE_SOURCE_PERMISSIONS)
endif()

# ---------------------------------------------------------------- jeu d'exemple et tests
if(DOLLYDBG_BUILD_TESTS)
    add_executable(testgame examples/testgame.cpp)
    # Crackme des tutoriels (docs/tutoriels), et sa version compressée par UPX quand upx est installé.
    add_executable(crackme examples/crackme.cpp)
    if(NOT MSVC)
        target_compile_options(crackme PRIVATE -O2)
    endif()
    find_program(UPX_FOR_CRACKME upx)
    if(UPX_FOR_CRACKME AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/crackme.upx
            COMMAND ${UPX_FOR_CRACKME} -q -f -o ${CMAKE_BINARY_DIR}/crackme.upx $<TARGET_FILE:crackme>
            DEPENDS crackme VERBATIM)
        add_custom_target(crackme_upx ALL DEPENDS ${CMAKE_BINARY_DIR}/crackme.upx)
    endif()
    # Comme les paquets Ubuntu : printf devient __printf_chk(2, …), que l'analyse des chaînes doit reconnaître.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
        target_compile_options(testgame PRIVATE $<$<CONFIG:Release>:-U_FORTIFY_SOURCE> $<$<CONFIG:Release>:-D_FORTIFY_SOURCE=2>)
    endif()
    if(NOT MSVC)
        target_compile_options(testgame PRIVATE -g) # lignes DWARF pour les tests
    endif()
    if(NOT WIN32)
        add_executable(core_test tests/core_test.cpp)
        target_link_libraries(core_test PRIVATE cmcore cmdisasm)
        enable_testing()
        add_executable(maze_route_test tests/maze_route_test.cpp src/app/mazeroute.cpp)
        target_include_directories(maze_route_test PRIVATE src/app)
        target_link_libraries(maze_route_test PRIVATE cmdisasm Qt6::Core)
        add_test(NAME maze_route COMMAND maze_route_test)
        add_executable(workfolder_test tests/workfolder_test.cpp src/app/workfolder.cpp)
        target_include_directories(workfolder_test PRIVATE src/app)
        target_link_libraries(workfolder_test PRIVATE Qt6::Core)
        add_test(NAME assistant_folder COMMAND workfolder_test)
        target_sources(dollydbg PRIVATE tests/ui_appearance.cpp)
        target_compile_definitions(dollydbg PRIVATE DOLLYDBG_UI_TESTS)
        add_test(NAME ui_plugins
                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=none TESTGAME=$<TARGET_FILE:testgame>
                         $<TARGET_FILE:dollydbg> --self-test)
        set_tests_properties(ui_plugins PROPERTIES TIMEOUT 150)
        # Script Lua sans interface : lancement, point d'arrêt, surveillance de données, fin (quit()).
        add_test(NAME lua_headless
                 COMMAND ${CMAKE_COMMAND} -DDOLLYDBG=$<TARGET_FILE:dollydbg> -DTESTGAME=$<TARGET_FILE:testgame>
                         -DSCRIPT=${CMAKE_SOURCE_DIR}/tests/lua_headless.lua -P ${CMAKE_SOURCE_DIR}/tests/lua_headless.cmake)
        set_tests_properties(lua_headless PROPERTIES TIMEOUT 60)
        add_test(NAME lua_api
                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=none TESTGAME=$<TARGET_FILE:testgame>
                         $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --ai-url http://127.0.0.1:9
                         --ai-model modele-du-test --script ${CMAKE_SOURCE_DIR}/tests/lua_api.lua)
        set_tests_properties(lua_api PROPERTIES TIMEOUT 60)
        add_test(NAME autorun_dir
                 COMMAND ${CMAKE_COMMAND} -DDOLLYDBG=$<TARGET_FILE:dollydbg> -DWORK=${CMAKE_BINARY_DIR}
                         -P ${CMAKE_SOURCE_DIR}/tests/autorun_dir.cmake)
        set_tests_properties(autorun_dir PROPERTIES TIMEOUT 60)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|i.86)$")
            if(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
                add_executable(exec_worker tests/assistant/exec_worker.cpp)
                set_target_properties(exec_worker PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
                target_compile_options(exec_worker PRIVATE -fno-pie)
                target_link_options(exec_worker PRIVATE -no-pie)
                set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "DOLLYDBG_TEST_EXEC_WORKER=$<TARGET_FILE:exec_worker>")
                foreach(entry null_read zero_divide prepare_flags call_sequence)
                    add_executable(step_${entry} tests/assistant/step_fixtures.cpp)
                    set_target_properties(step_${entry} PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
                    target_link_options(step_${entry} PRIVATE -nostdlib -static -no-pie "-Wl,-e,${entry}")
                    set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "DOLLYDBG_TEST_${entry}=$<TARGET_FILE:step_${entry}>")
                endforeach()
                add_test(NAME switch_debug_sessions
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen FIRST=$<TARGET_FILE:testgame>
                                 NEXT_PROGRAM=$<TARGET_FILE:step_prepare_flags> $<TARGET_FILE:dollydbg> --headless
                                 --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/switch_sessions.lua)
                set_tests_properties(switch_debug_sessions PROPERTIES TIMEOUT 15)
                add_test(NAME step_breakpoint_conditions
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:step_call_sequence>
                                 $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/step_breakpoint.lua)
                set_tests_properties(step_breakpoint_conditions PROPERTIES TIMEOUT 15)
                # Un objet sans en-têtes système ni édition de liens ne requiert pas de libc 32 bits.
                add_library(offline_elf32 OBJECT tests/assistant/c11_inline.cpp)
                set_target_properties(offline_elf32 PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
                target_compile_options(offline_elf32 PRIVATE -m32 -O2 -ffunction-sections)
                add_test(NAME offline_elf32
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=none
                                 "DOLLYDBG_TEST_ELF_FUNCTION=displayAverage(int, int)"
                                 DOLLYDBG_TEST_ELF_SECTIONS=1
                                 $<TARGET_FILE:dollydbg> --self-test --no-plugins --elf $<TARGET_OBJECTS:offline_elf32>)
                set_tests_properties(offline_elf32 PROPERTIES TIMEOUT 20)
                add_library(offline_elf_pages OBJECT tests/offline_elf_pages.cpp)
                set_target_properties(offline_elf_pages PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
                add_test(NAME offline_elf_pages
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=none
                                 DOLLYDBG_TEST_ELF_FUNCTION=samples DOLLYDBG_TEST_ELF_PAGES=1
                                 $<TARGET_FILE:dollydbg> --self-test --no-plugins --elf $<TARGET_OBJECTS:offline_elf_pages>)
                set_tests_properties(offline_elf_pages PROPERTIES TIMEOUT 20)
            endif()
            if(CMAKE_OBJCOPY)
                add_test(NAME offline_elf_stripped
                         COMMAND ${CMAKE_COMMAND} -DOBJCOPY=${CMAKE_OBJCOPY} -DTESTGAME=$<TARGET_FILE:testgame>
                                 -DDOLLYDBG=$<TARGET_FILE:dollydbg> -P ${CMAKE_SOURCE_DIR}/tests/offline_elf.cmake)
                set_tests_properties(offline_elf_stripped PROPERTIES TIMEOUT 20)
            endif()
            add_executable(core_worker tests/assistant/core_worker.cpp)
            target_link_libraries(core_worker PRIVATE Threads::Threads)
            add_test(NAME stopped_thread_exit
                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:core_worker>
                             $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/stopped_exit.lua)
            set_tests_properties(stopped_thread_exit PROPERTIES TIMEOUT 10)
            # Sans QT_QPA_PLATFORM : celui que --headless pose ne doit pas passer au programme lancé.
            add_test(NAME launch_exit
                     COMMAND ${CMAKE_COMMAND} -E env --unset=QT_QPA_PLATFORM
                             $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/launch_exit.lua)
            set_tests_properties(launch_exit PROPERTIES TIMEOUT 30)
            find_program(GDB_EXECUTABLE gdb)
            find_package(Python3 QUIET COMPONENTS Interpreter)
            if(Python3_Interpreter_FOUND)
                add_test(NAME lua_lifecycle
                         COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/lifecycle.py $<TARGET_FILE:dollydbg>)
                set_tests_properties(lua_lifecycle PROPERTIES TIMEOUT 150)
                add_test(NAME assistant_benchmark
                         COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_SOURCE_DIR}/tests/assistant/benchmark.py $<TARGET_FILE:dollydbg>)
                set_tests_properties(assistant_benchmark PROPERTIES TIMEOUT 65)
                add_test(NAME assistant_folder_session
                         COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/assistant/folder_session.py $<TARGET_FILE:dollydbg>)
                set_tests_properties(assistant_folder_session PROPERTIES TIMEOUT 60)
                add_test(NAME assistant_sudo_profile
                         COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/assistant/sudo_profile.py $<TARGET_FILE:dollydbg>)
                set_tests_properties(assistant_sudo_profile PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
            endif()
            if(GDB_EXECUTABLE AND Python3_Interpreter_FOUND)
                add_test(NAME gdb_core_summary
                         COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/assistant/core_report.py
                                 ${GDB_EXECUTABLE} $<TARGET_FILE:core_worker> $<TARGET_FILE:dollydbg>)
                set_tests_properties(gdb_core_summary PROPERTIES TIMEOUT 40)
            endif()
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET PkgConfig::LIBDW)
            find_program(GHIDRA_HEADLESS analyzeHeadless HINTS "$ENV{GHIDRA_INSTALL_DIR}/support" "/opt/ghidra/support")
            if(GHIDRA_HEADLESS)
                get_filename_component(ghidra_support "${GHIDRA_HEADLESS}" REALPATH)
                get_filename_component(ghidra_support "${ghidra_support}" DIRECTORY)
                get_filename_component(ghidra_root "${ghidra_support}" DIRECTORY)
                # Décompilateur : aussi avec le vrai Ghidra (sinon, avec un remplaçant seulement).
                set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "DOLLYDBG_TEST_GHIDRA=${ghidra_root}")
                set_property(TEST ui_plugins PROPERTY RESOURCE_LOCK ghidra)
                foreach(layout IN ITEMS dwarf stripped)
                    add_executable(signature_${layout} tests/assistant/c12_signature.cpp)
                    target_compile_options(signature_${layout} PRIVATE -O2 -g -fPIE)
                    target_link_options(signature_${layout} PRIVATE -pie)
                    if(layout STREQUAL "stripped")
                        target_link_options(signature_${layout} PRIVATE -s)
                    endif()
                    add_test(NAME ghidra_signature_${layout}
                             COMMAND ${CMAKE_COMMAND} -E env --unset=DOLLYDBG_AI_NOGHIDRA QT_QPA_PLATFORM=offscreen GHIDRA_INSTALL_DIR=${ghidra_root}
                                     STRIPPED=$<STREQUAL:${layout},stripped> TARGET=$<TARGET_FILE:signature_${layout}>
                                     $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/ghidra_signature.lua)
                    set_tests_properties(ghidra_signature_${layout} PROPERTIES TIMEOUT 90 RESOURCE_LOCK ghidra)
                endforeach()
                add_test(NAME ghidra_program
                         COMMAND ${CMAKE_COMMAND} -E env --unset=DOLLYDBG_AI_NOGHIDRA QT_QPA_PLATFORM=offscreen GHIDRA_INSTALL_DIR=${ghidra_root}
                                 TARGET=$<TARGET_FILE:signature_dwarf> SECOND_TARGET=$<TARGET_FILE:signature_stripped>
                                 $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/ghidra_program.lua)
                set_tests_properties(ghidra_program PROPERTIES TIMEOUT 220 RESOURCE_LOCK ghidra)
            endif()
            find_program(LLVM_SYMBOLIZER llvm-symbolizer)
            if(LLVM_SYMBOLIZER)
                foreach(layout IN ITEMS pie exec)
                    add_executable(inline_${layout} tests/assistant/c11_inline.cpp)
                    if(layout STREQUAL "pie")
                        target_compile_options(inline_${layout} PRIVATE -O2 -g -fPIE)
                        target_link_options(inline_${layout} PRIVATE -pie)
                    else()
                        target_compile_options(inline_${layout} PRIVATE -O2 -g -fno-pie)
                        target_link_options(inline_${layout} PRIVATE -no-pie)
                    endif()
                    add_test(NAME source_location_${layout}
                             COMMAND ${CMAKE_COMMAND} -E env --unset=DOLLYDBG_AI_NOSYMBOLIZER
                                     QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:inline_${layout}>
                                     $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/source_lookup.lua)
                    set_tests_properties(source_location_${layout} PROPERTIES TIMEOUT 20)
                endforeach()
            endif()
        endif()
        add_executable(stealthprobe examples/stealthprobe.cpp)
        add_executable(timeprobe examples/timeprobe.cpp)
        target_link_libraries(timeprobe PRIVATE Threads::Threads)
        # Jeu d'exemple compressé par UPX, si upx est installé : test de la décompression en mémoire.
        find_program(UPX_EXECUTABLE upx)
        set(TESTGAME_UPX "")
        if(UPX_EXECUTABLE)
            set(TESTGAME_UPX ${CMAKE_BINARY_DIR}/testgame.upx)
            add_custom_command(OUTPUT ${TESTGAME_UPX}
                COMMAND ${CMAKE_COMMAND} -E rm -f ${TESTGAME_UPX}
                COMMAND ${UPX_EXECUTABLE} -q -o ${TESTGAME_UPX} $<TARGET_FILE:testgame>
                DEPENDS testgame VERBATIM)
            add_custom_target(testgame_upx ALL DEPENDS ${TESTGAME_UPX})
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_test(NAME assistant_jump_table
                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:testgame>
                             $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/jump_table.lua)
            set_tests_properties(assistant_jump_table PROPERTIES TIMEOUT 30)
            add_test(NAME run_until_modes
                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:testgame>
                             $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/run_until.lua)
            set_tests_properties(run_until_modes PROPERTIES TIMEOUT 30)
            add_test(NAME symbol_names
                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:crackme>
                             $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/symbol_names.lua)
            set_tests_properties(symbol_names PROPERTIES TIMEOUT 30)
            # Noms appris d'un programme, retrouvés dans sa copie sans symboles.
            if(CMAKE_STRIP AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
                add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/testgame.stripped
                    COMMAND ${CMAKE_STRIP} -o ${CMAKE_BINARY_DIR}/testgame.stripped $<TARGET_FILE:testgame> DEPENDS testgame VERBATIM)
                add_custom_target(testgame_stripped ALL DEPENDS ${CMAKE_BINARY_DIR}/testgame.stripped)
                add_test(NAME learned_functions
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:testgame> STRIPPED=${CMAKE_BINARY_DIR}/testgame.stripped
                                 DOLLYDBG_LEARNED_DIR=${CMAKE_BINARY_DIR}/learned_test
                                 $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/learned_functions.lua)
                set_tests_properties(learned_functions PROPERTIES TIMEOUT 60)
            endif()
            # Exécution simulée : avec symboles, sans symboles, en 32 bits et pour Windows selon les compilateurs présents.
            if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
                enable_language(C)
                include(CheckCSourceCompiles)
                set(CMAKE_REQUIRED_FLAGS -m32)
                check_c_source_compiles("#include <stdio.h>\nint main(void) { return puts(\"\") < 0; }" DD_C32)
                unset(CMAKE_REQUIRED_FLAGS)
                add_executable(signed_compare tests/signed_compare.c)
                target_compile_options(signed_compare PRIVATE -O2 -g -fno-lto -fno-sanitize=all)
                target_link_options(signed_compare PRIVATE -fno-lto -fno-sanitize=all)
                add_test(NAME signed_compare_values COMMAND signed_compare)
                add_test(NAME signed_compare_decompile
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:signed_compare>
                                 $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/signed_compare.lua)
                set_tests_properties(signed_compare_decompile PROPERTIES TIMEOUT 60)
                set(DD_HIDDEN hidden_texts hidden_texts_stripped)
                if(DD_C32)
                    list(APPEND DD_HIDDEN hidden_texts_32)
                endif()
                foreach(name IN LISTS DD_HIDDEN)
                    add_executable(${name} tests/hidden_texts.c)
                    target_compile_options(${name} PRIVATE -O2 -fno-sanitize=all)
                    target_link_options(${name} PRIVATE -fno-sanitize=all)
                    add_test(NAME ${name}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:${name}>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/hidden_texts.lua)
                    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
                endforeach()
                target_link_options(hidden_texts_stripped PRIVATE -s)
                if(DD_C32)
                    target_compile_options(hidden_texts_32 PRIVATE -m32)
                    target_link_options(hidden_texts_32 PRIVATE -m32)
                endif()
                # Déchiffrement sur place : chaque niveau d'optimisation lui donne une autre forme.
                foreach(form "0" "2" "3" "avx" "32")
                    if(form STREQUAL "32" AND NOT DD_C32)
                        continue()
                    endif()
                    set(options -O2)
                    if(form MATCHES "^[0-3]$")
                        set(options -O${form})
                    elseif(form STREQUAL "avx")
                        set(options -O3 -mavx)
                    endif()
                    add_executable(hidden_inline_${form} tests/hidden_inline.c)
                    target_compile_options(hidden_inline_${form} PRIVATE ${options} -fno-sanitize=all)
                    target_link_options(hidden_inline_${form} PRIVATE -fno-sanitize=all)
                    if(form STREQUAL "32")
                        target_compile_options(hidden_inline_32 PRIVATE -m32)
                        target_link_options(hidden_inline_32 PRIVATE -m32)
                    endif()
                    add_test(NAME hidden_inline_${form}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:hidden_inline_${form}>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/hidden_inline.lua)
                    set_tests_properties(hidden_inline_${form} PROPERTIES TIMEOUT 60)
                endforeach()
                find_program(DD_MINGW x86_64-w64-mingw32-gcc)
                find_program(DD_WINE wine)
                if(DD_MINGW AND DD_WINE)
                    add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/hidden_texts_w64.exe
                        COMMAND ${DD_MINGW} -O2 -s ${CMAKE_SOURCE_DIR}/tests/hidden_texts.c -o ${CMAKE_BINARY_DIR}/hidden_texts_w64.exe
                        DEPENDS tests/hidden_texts.c VERBATIM)
                    add_custom_target(hidden_texts_exe ALL DEPENDS ${CMAKE_BINARY_DIR}/hidden_texts_w64.exe)
                    add_test(NAME hidden_texts_windows
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${CMAKE_BINARY_DIR}/hidden_texts_w64.exe
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/hidden_texts.lua)
                    set_tests_properties(hidden_texts_windows PROPERTIES TIMEOUT 60)
                endif()
                # Pas à pas par ligne de source, sans optimisation.
                include(CheckCSourceCompiles)
                set(CMAKE_REQUIRED_FLAGS -m32)
                check_c_source_compiles("#include <stdio.h>\nint main(void) { return puts(\"a\") < 0; }" DD_C32)
                unset(CMAKE_REQUIRED_FLAGS)
                set(DD_LINESTEP linestep)
                if(DD_C32)
                    list(APPEND DD_LINESTEP linestep_32)
                endif()
                foreach(name IN LISTS DD_LINESTEP)
                    add_executable(${name} tests/linestep.c)
                    target_compile_options(${name} PRIVATE -O0 -g -fno-lto -fno-sanitize=all)
                    target_link_options(${name} PRIVATE -fno-lto -fno-sanitize=all)
                    add_test(NAME ${name}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:${name}> SOURCE=${CMAKE_SOURCE_DIR}/tests/linestep.c
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/linestep.lua)
                    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
                endforeach()
                if(DD_C32)
                    target_compile_options(linestep_32 PRIVATE -m32)
                    target_link_options(linestep_32 PRIVATE -m32)
                endif()
                if(CMAKE_SIZEOF_VOID_P EQUAL 8)
                    add_executable(callertypes tests/callertypes.cpp)
                    target_compile_options(callertypes PRIVATE -O2 -g -fno-lto -fno-sanitize=all)
                    target_link_options(callertypes PRIVATE -fno-lto -fno-sanitize=all)
                    add_test(NAME callertypes
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:callertypes>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/callertypes.lua)
                    set_tests_properties(callertypes PROPERTIES TIMEOUT 45)
                    add_executable(registervars tests/registervars.cpp)
                    target_compile_options(registervars PRIVATE -O2 -g -fno-lto -fno-sanitize=all)
                    target_link_options(registervars PRIVATE -fno-lto -fno-sanitize=all)
                    add_test(NAME registervars
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:registervars>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/registervars.lua)
                    set_tests_properties(registervars PROPERTIES TIMEOUT 45)
                    # Clang laisse parfois un morceau sans emplacement le temps de quelques instructions.
                    find_program(DD_CLANGXX clang++)
                    if(DD_CLANGXX AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
                        set(clang_fixture ${CMAKE_BINARY_DIR}/registervars_clang)
                        add_custom_command(OUTPUT ${clang_fixture}
                            COMMAND ${DD_CLANGXX} -O2 -g ${CMAKE_SOURCE_DIR}/tests/registervars.cpp -o ${clang_fixture}
                            DEPENDS tests/registervars.cpp VERBATIM)
                        add_custom_target(registervars_clang_exe ALL DEPENDS ${clang_fixture})
                        add_test(NAME registervars_clang
                                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=${clang_fixture}
                                         $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/registervars.lua)
                        set_tests_properties(registervars_clang PROPERTIES TIMEOUT 45)
                    endif()
                endif()
                # Accès aux champs (joueur->vie) : DWARF en 64 et 32 bits, PDB plus bas.
                set(DD_MEMBERS members)
                if(DD_C32)
                    list(APPEND DD_MEMBERS members_32)
                endif()
                foreach(name IN LISTS DD_MEMBERS)
                    add_executable(${name} tests/members.cpp)
                    target_compile_options(${name} PRIVATE -O0 -g -fno-lto -fno-sanitize=all)
                    target_link_options(${name} PRIVATE -fno-lto -fno-sanitize=all)
                    add_test(NAME ${name}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:${name}> SOURCE=${CMAKE_SOURCE_DIR}/tests/members.cpp
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/members.lua)
                    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
                endforeach()
                if(DD_C32)
                    target_compile_options(members_32 PRIVATE -m32 -gdwarf-4)
                    target_link_options(members_32 PRIVATE -m32)
                endif()
                # Les deux mêmes programmes compilés par MinGW : DWARF dans un .exe.
                find_program(DD_WINE_RUN wine)
                find_program(DD_DLLTOOL llvm-dlltool)
                find_program(DD_CLANG clang)
                find_program(DD_LLD ld.lld)
                foreach(arch x86_64 i686)
                    find_program(DD_MINGW_GCC_${arch} ${arch}-w64-mingw32-gcc)
                    if(DD_MINGW_GCC_${arch} AND DD_WINE_RUN)
                        set(suffix mingw)
                        if(arch STREQUAL "i686")
                            set(suffix mingw32)
                        endif()
                        set(delphi ${CMAKE_BINARY_DIR}/delphi_${suffix}.exe)
                        add_custom_command(OUTPUT ${delphi}
                            COMMAND ${DD_MINGW_GCC_${arch}} -O0 ${CMAKE_SOURCE_DIR}/tests/delphi_fixture.c -o ${delphi}
                            DEPENDS tests/delphi_fixture.c VERBATIM)
                        add_custom_target(delphi_${suffix}_exe ALL DEPENDS ${delphi})
                        set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "DOLLYDBG_TEST_DELPHI_${suffix}=${delphi}")
                        # Une bibliothèque d'import courte permet à lld de créer une vraie table de liaison différée.
                        if(DD_DLLTOOL AND DD_CLANG AND DD_LLD)
                            set(delay ${CMAKE_BINARY_DIR}/delay_import_${suffix})
                            set(machine i386:x86-64)
                            set(stdcall "")
                            if(arch STREQUAL "i686")
                                set(machine i386)
                                set(stdcall "@8")
                            endif()
                            file(CONFIGURE OUTPUT ${delay}.def CONTENT "LIBRARY version.dll\nEXPORTS\nGetFileVersionInfoSizeA${stdcall}\n")
                            add_custom_command(OUTPUT ${delay}.exe
                                COMMAND ${DD_DLLTOOL} -d ${delay}.def -m ${machine} -k -l ${delay}.lib
                                COMMAND ${DD_CLANG} --target=${arch}-w64-windows-gnu -O0 -fuse-ld=lld -Wl,--delayload=version.dll
                                        ${CMAKE_SOURCE_DIR}/tests/delay_import.c -o ${delay}.exe ${delay}.lib
                                DEPENDS tests/delay_import.c ${delay}.def VERBATIM)
                            add_custom_target(delay_import_${suffix}_exe ALL DEPENDS ${delay}.exe)
                            if(arch STREQUAL "x86_64")
                                set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "DOLLYDBG_TEST_DELAY_IMPORT=${delay}.exe")
                            endif()
                            add_test(NAME delay_import_${suffix}
                                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${delay}.exe
                                             $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/delay_import.lua)
                            set_tests_properties(delay_import_${suffix} PROPERTIES TIMEOUT 60)
                        endif()
                        foreach(program linestep.c members.cpp)
                            get_filename_component(name ${program} NAME_WE)
                            set(exe ${CMAKE_BINARY_DIR}/${name}_${suffix}.exe)
                            set(flags)
                            if(name STREQUAL "members") # son propre point d'entrée
                                set(flags -nostdlib -lkernel32 -Wl,-e,$<IF:$<STREQUAL:${arch},i686>,_mainCRTStartup,mainCRTStartup>)
                            endif()
                            add_custom_command(OUTPUT ${exe}
                                COMMAND ${DD_MINGW_GCC_${arch}} -O0 -g ${CMAKE_SOURCE_DIR}/tests/${program} -o ${exe} ${flags}
                                DEPENDS tests/${program} VERBATIM)
                            add_custom_target(${name}_${suffix}_exe ALL DEPENDS ${exe})
                            add_test(NAME ${name}_${suffix}
                                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${exe} SOURCE=${CMAKE_SOURCE_DIR}/tests/${program}
                                             $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/${name}.lua)
                            set_tests_properties(${name}_${suffix} PROPERTIES TIMEOUT 60)
                            if(name STREQUAL "members" AND Python3_Interpreter_FOUND)
                                find_program(DD_OBJCOPY_${arch} ${arch}-w64-mingw32-objcopy)
                                if(DD_OBJCOPY_${arch})
                                    add_test(NAME debuglink_${suffix}
                                        COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/debuglink.py
                                                $<TARGET_FILE:dollydbg> ${DD_OBJCOPY_${arch}} ${exe})
                                    set_tests_properties(debuglink_${suffix} PROPERTIES TIMEOUT 150)
                                endif()
                            endif()
                        endforeach()
                    endif()
                endforeach()
                # Classes C++ sans symboles : GCC ou Clang en 64 et 32 bits, MinGW.
                include(CheckCXXSourceCompiles)
                set(CMAKE_REQUIRED_FLAGS -m32)
                check_cxx_source_compiles("#include <string>\nint main() { return std::string(\"a\").size() != 1; }" DD_CXX32)
                unset(CMAKE_REQUIRED_FLAGS)
                set(DD_DETAILS class_details)
                if(DD_CXX32)
                    list(APPEND DD_DETAILS class_details_32)
                endif()
                foreach(name IN LISTS DD_DETAILS)
                    add_executable(${name} tests/class_details.cpp)
                    target_compile_options(${name} PRIVATE -O2 -g0 -fno-inline -fno-lto -fno-sanitize=all)
                    target_link_options(${name} PRIVATE -fno-lto -fno-sanitize=all)
                    if(name STREQUAL "class_details_32")
                        target_compile_options(${name} PRIVATE -m32)
                        target_link_options(${name} PRIVATE -m32)
                    endif()
                    add_test(NAME ${name}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:${name}>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/class_details.lua)
                    set_tests_properties(${name} PROPERTIES TIMEOUT 40)
                endforeach()
                set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "DOLLYDBG_TEST_CLASS_DETAILS=$<TARGET_FILE:class_details>")
                set(DD_CLASSES classes_stripped)
                if(DD_CXX32)
                    list(APPEND DD_CLASSES classes_32)
                endif()
                foreach(name IN LISTS DD_CLASSES)
                    add_executable(${name} tests/classes.cpp)
                    target_compile_options(${name} PRIVATE -O2 -fno-devirtualize -fno-devirtualize-speculatively -fno-sanitize=all)
                    target_link_options(${name} PRIVATE -s -fno-sanitize=all)
                    add_test(NAME ${name}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:${name}>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/classes.lua)
                    set_tests_properties(${name} PROPERTIES TIMEOUT 60)
                    string(REPLACE classes_ imports_ imports ${name})
                    add_test(NAME ${imports}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:${name}>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/imports.lua)
                    set_tests_properties(${imports} PROPERTIES TIMEOUT 60)
                endforeach()
                if(DD_CXX32)
                    target_compile_options(classes_32 PRIVATE -m32)
                    target_link_options(classes_32 PRIVATE -m32)
                endif()
                find_program(DD_MINGWXX x86_64-w64-mingw32-g++)
                if(DD_MINGWXX AND DD_WINE)
                    add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/classes_w64.exe
                        COMMAND ${DD_MINGWXX} -O2 -fno-devirtualize -fno-devirtualize-speculatively -s -static ${CMAKE_SOURCE_DIR}/tests/classes.cpp -o ${CMAKE_BINARY_DIR}/classes_w64.exe
                        DEPENDS tests/classes.cpp VERBATIM)
                    add_custom_target(classes_exe ALL DEPENDS ${CMAKE_BINARY_DIR}/classes_w64.exe)
                    add_test(NAME classes_windows
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${CMAKE_BINARY_DIR}/classes_w64.exe
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/classes.lua)
                    add_test(NAME imports_windows
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${CMAKE_BINARY_DIR}/classes_w64.exe
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/imports.lua)
                    set_tests_properties(classes_windows imports_windows PROPERTIES TIMEOUT 60)
                endif()
                # Format de Visual C++ : clang et lld le produisent sans Windows.
                find_program(DD_CLANGXX clang++)
                find_program(DD_LLD_LINK lld-link)
                foreach(target x86_64:x64 i686:x86)
                    string(REPLACE ":" ";" target ${target})
                    list(GET target 0 arch)
                    list(GET target 1 machine)
                    find_library(DD_KERNEL32_${machine} NAMES libkernel32.a PATHS /usr/${arch}-w64-mingw32/lib NO_DEFAULT_PATH)
                    if(DD_CLANGXX AND DD_LLD_LINK AND DD_WINE AND DD_KERNEL32_${machine})
                        set(exe ${CMAKE_BINARY_DIR}/classes_msvc_${machine})
                        add_custom_command(OUTPUT ${exe}.exe
                            COMMAND ${DD_CLANGXX} --target=${arch}-pc-windows-msvc -O1 -fno-exceptions -c ${CMAKE_SOURCE_DIR}/tests/classes_msvc.cpp -o ${exe}.obj
                            COMMAND ${DD_LLD_LINK} /nologo /machine:${machine} /safeseh:no /subsystem:console /entry:start /nodefaultlib /dynamicbase /out:${exe}.exe ${exe}.obj ${DD_KERNEL32_${machine}}
                            DEPENDS tests/classes_msvc.cpp VERBATIM)
                        add_custom_target(classes_msvc_${machine}_exe ALL DEPENDS ${exe}.exe)
                        add_test(NAME classes_msvc_${machine}
                                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${exe}.exe
                                         $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/classes_msvc.lua)
                        if(machine STREQUAL "x64")
                            set(exe ${CMAKE_BINARY_DIR}/callertypes_msvc)
                            add_custom_command(OUTPUT ${exe}.exe ${exe}.pdb
                                COMMAND ${DD_CLANGXX} --target=${arch}-pc-windows-msvc -O2 -g -gcodeview -c ${CMAKE_SOURCE_DIR}/tests/callertypes.cpp -o ${exe}.obj
                                COMMAND ${DD_LLD_LINK} /nologo /debug /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib /out:${exe}.exe ${exe}.obj ${DD_KERNEL32_${machine}}
                                DEPENDS tests/callertypes.cpp VERBATIM)
                            add_custom_target(callertypes_msvc_exe ALL DEPENDS ${exe}.exe ${exe}.pdb)
                            add_test(NAME callertypes_msvc
                                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${exe}.exe
                                             $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/callertypes.lua)
                            set_tests_properties(callertypes_msvc PROPERTIES TIMEOUT 60)
                            set(exe ${CMAKE_BINARY_DIR}/registervars_msvc)
                            add_custom_command(OUTPUT ${exe}.exe ${exe}.pdb
                                COMMAND ${DD_CLANGXX} --target=${arch}-pc-windows-msvc -O2 -g -gcodeview -c ${CMAKE_SOURCE_DIR}/tests/registervars.cpp -o ${exe}.obj
                                COMMAND ${DD_LLD_LINK} /nologo /debug /machine:x64 /subsystem:console /entry:mainCRTStartup /nodefaultlib /out:${exe}.exe ${exe}.obj ${DD_KERNEL32_${machine}}
                                DEPENDS tests/registervars.cpp VERBATIM)
                            add_custom_target(registervars_msvc_exe ALL DEPENDS ${exe}.exe ${exe}.pdb)
                            add_test(NAME registervars_msvc
                                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${exe}.exe
                                             $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/registervars.lua)
                            set_tests_properties(registervars_msvc PROPERTIES TIMEOUT 60)
                        endif()
                        if(machine STREQUAL "x86")
                            set(exe ${CMAKE_BINARY_DIR}/pdb_aligned)
                            add_custom_command(OUTPUT ${exe}.exe ${exe}.pdb
                                COMMAND ${DD_CLANGXX} --target=${arch}-pc-windows-msvc -O0 -g -gcodeview -c ${CMAKE_SOURCE_DIR}/tests/pdb_aligned.cpp -o ${exe}.obj
                                COMMAND ${DD_LLD_LINK} /nologo /debug /machine:x86 /safeseh:no /subsystem:console /entry:mainCRTStartup /nodefaultlib /out:${exe}.exe ${exe}.obj ${DD_KERNEL32_${machine}}
                                DEPENDS tests/pdb_aligned.cpp VERBATIM)
                            add_custom_target(pdb_aligned_exe ALL DEPENDS ${exe}.exe ${exe}.pdb)
                            add_test(NAME pdb_aligned
                                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${exe}.exe SOURCE=${CMAKE_SOURCE_DIR}/tests/pdb_aligned.cpp
                                             $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/pdb_aligned.lua)
                            set_tests_properties(pdb_aligned PROPERTIES TIMEOUT 60)
                        endif()
                        if(Python3_Interpreter_FOUND)
                            set(exe ${CMAKE_BINARY_DIR}/pdb_regrel_${machine})
                            set(src ${CMAKE_SOURCE_DIR}/tests/pdb_regrel.cpp)
                            add_custom_command(OUTPUT ${exe}.exe ${exe}.pdb
                                COMMAND ${DD_CLANGXX} --target=${arch}-pc-windows-msvc -O0 -g -gcodeview -S ${src} -o ${exe}.s
                                COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/pdb_regrel.py ${exe}.s ${exe}.regrel.s ${machine}
                                COMMAND ${DD_CLANGXX} --target=${arch}-pc-windows-msvc -c ${exe}.regrel.s -o ${exe}.obj
                                COMMAND ${DD_LLD_LINK} /nologo /debug /machine:${machine} /safeseh:no /subsystem:console /entry:mainCRTStartup /nodefaultlib /out:${exe}.exe ${exe}.obj ${DD_KERNEL32_${machine}}
                                DEPENDS tests/pdb_regrel.cpp tests/pdb_regrel.py VERBATIM)
                            add_custom_target(pdb_regrel_${machine}_exe ALL DEPENDS ${exe}.exe ${exe}.pdb)
                            add_test(NAME pdb_regrel_${machine}
                                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${exe}.exe SOURCE=${src}
                                             $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/pdb_regrel.lua)
                            set_tests_properties(pdb_regrel_${machine} PROPERTIES TIMEOUT 60)
                        endif()
                        set(exe ${CMAKE_BINARY_DIR}/members_msvc_${machine})
                        add_custom_command(OUTPUT ${exe}.exe
                            COMMAND ${DD_CLANGXX} --target=${arch}-pc-windows-msvc -O0 -g -gcodeview -c ${CMAKE_SOURCE_DIR}/tests/members.cpp -o ${exe}.obj
                            COMMAND ${DD_LLD_LINK} /nologo /debug /machine:${machine} /safeseh:no /subsystem:console /entry:mainCRTStartup /nodefaultlib /out:${exe}.exe ${exe}.obj ${DD_KERNEL32_${machine}}
                            DEPENDS tests/members.cpp VERBATIM)
                        add_custom_target(members_msvc_${machine}_exe ALL DEPENDS ${exe}.exe)
                        add_test(NAME members_msvc_${machine}
                                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen WINEDEBUG=-all TARGET=${exe}.exe SOURCE=${CMAKE_SOURCE_DIR}/tests/members.cpp
                                         $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/members.lua)
                        set_tests_properties(classes_msvc_${machine} members_msvc_${machine} PROPERTIES TIMEOUT 60)
                    endif()
                endforeach()
            endif()
            # Programme Rust sans symboles : fonctions situées d'après les messages de panic.
            find_program(DD_RUSTC rustc)
            if(DD_RUSTC)
                add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/rustsample
                    COMMAND ${DD_RUSTC} --edition 2021 -C opt-level=2 -C strip=symbols src/main.rs -o ${CMAKE_BINARY_DIR}/rustsample
                    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/rust
                    DEPENDS tests/rust/src/main.rs tests/rust/src/board.rs VERBATIM)
                add_custom_target(rust_sample ALL DEPENDS ${CMAKE_BINARY_DIR}/rustsample)
                add_test(NAME rust_functions
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=${CMAKE_BINARY_DIR}/rustsample
                                 $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/rust_functions.lua)
                set_tests_properties(rust_functions PROPERTIES TIMEOUT 60)
            endif()
            # Programmes de Visual C++ déjà présents avec Python (lanceurs de pip et de setuptools), s'il y en a.
            find_program(DD_WINE wine)
            file(GLOB DD_MSVC_EXES /usr/lib/python3*/site-packages/pip/_vendor/distlib/[tw]??.exe
                                   /usr/lib/python3*/site-packages/setuptools/cli-??.exe
                                   $ENV{HOME}/.local/share/uv/python/*/lib/python3*/site-packages/pip/_vendor/distlib/t??.exe
                                   $ENV{HOME}/.local/share/uv/python/*/lib/python3*/site-packages/setuptools/cli-??.exe)
            if(DD_WINE)
                set(tested)
                foreach(exe IN LISTS DD_MSVC_EXES)
                    get_filename_component(name ${exe} NAME_WE)
                    if(NOT name IN_LIST tested)
                        list(APPEND tested ${name})
                        add_test(NAME library_functions_${name}
                                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=${exe} WINEDEBUG=-all
                                         $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/library_functions.lua)
                        set_tests_properties(library_functions_${name} PROPERTIES TIMEOUT 60)
                    endif()
                endforeach()
            endif()
        endif()
        if(TESTGAME_UPX AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_test(NAME assistant_packed
                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=${TESTGAME_UPX} EXPECT=TestGame
                             $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/packed_tools.lua)
            set_tests_properties(assistant_packed PROPERTIES TIMEOUT 30)
        endif()
        if(UPX_FOR_CRACKME AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
            # Code décompressé dans un memfd partagé r-xs : points d'arrêt logiciels, F8, Ctrl+F9, code de sortie.
            add_test(NAME packed_breakpoints
                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=${CMAKE_BINARY_DIR}/crackme.upx
                             $<TARGET_FILE:dollydbg> --headless --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/assistant/packed_breakpoints.lua)
            set_tests_properties(packed_breakpoints PROPERTIES TIMEOUT 30)
        endif()
        add_test(NAME engine COMMAND core_test $<TARGET_FILE:testgame> $<TARGET_FILE:stealthprobe> $<TARGET_FILE:timeprobe> ${TESTGAME_UPX})
        set_tests_properties(engine PROPERTIES TIMEOUT 90)
        add_executable(hex_test tests/hex_test.cpp)
        target_link_libraries(hex_test PRIVATE hexcore)
        add_test(NAME hex COMMAND hex_test)
        # Labo : doubles du programme arrêté (Linux 64 bits).
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
            enable_language(C)
            add_executable(labtarget examples/labtarget.c)
            target_compile_options(labtarget PRIVATE -g -O1 -fno-sanitize=all)
            target_link_options(labtarget PRIVATE -fno-sanitize=all)
            add_executable(lab_test tests/lab_test.cpp)
            target_link_libraries(lab_test PRIVATE cmcore cmdisasm)
            add_test(NAME lab COMMAND lab_test $<TARGET_FILE:labtarget>)
            set_tests_properties(lab PROPERTIES TIMEOUT 120)
            set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "LABTARGET=$<TARGET_FILE:labtarget>")
            # Labo depuis Lua et par les outils de l'assistant, puis pendant une question (faux serveur).
            add_test(NAME lab_lua
                     COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:labtarget>
                             $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/lab.lua)
            set_tests_properties(lab_lua PROPERTIES TIMEOUT 60)
            # Solveur : l'échelle de défis, avec et sans optimisation, et en 32 bits.
            if(Z3_FOUND)
                set(DD_LADDER 0 2)
                if(DD_C32)
                    list(APPEND DD_LADDER 32)
                endif()
                foreach(form IN LISTS DD_LADDER)
                    add_executable(ladder${form} tests/solver/ladder.c)
                    set_target_properties(ladder${form} PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
                    if(form STREQUAL "32")
                        target_compile_options(ladder${form} PRIVATE -O2 -m32 -fno-sanitize=all)
                        target_link_options(ladder${form} PRIVATE -m32 -fno-sanitize=all)
                    else()
                        target_compile_options(ladder${form} PRIVATE -O${form} -fno-sanitize=all)
                        target_link_options(ladder${form} PRIVATE -fno-sanitize=all)
                    endif()
                    add_test(NAME solver${form}
                             COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:ladder${form}>
                                     $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/solver.lua)
                    set_tests_properties(solver${form} PROPERTIES TIMEOUT 300)
                endforeach()
                set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "CRACKTARGET=$<TARGET_FILE:crack_fgets2>")
                # Chef d'orchestre : défis complets (saisie, scanf, argument du programme, getchar), réponse vérifiée. Puis
                # plus durs : numéro de série lu par scanf("%u") et mélangé, deux nombres par sscanf, nombre négatif par
                # atoi, empreinte FNV-1a, machine virtuelle, anti-débogage (ptrace, LD_PRELOAD), fonctions de libc
                # exécutées ou modélisées. Sans réponse attendue : plusieurs conviennent.
                set(DD_CRACKS fgets:0rch3str scanf:sc4nner argv: getchar:abcdez number: hash: vm:VM-r0cks ptrace:n0-d3bug libc:lib-c4ll sscanf: atoi:)
                foreach(crack IN LISTS DD_CRACKS)
                    string(REPLACE ":" ";" parts "${crack}")
                    list(GET parts 0 name)
                    list(LENGTH parts count)
                    set(expect "")
                    if(count GREATER 1)
                        list(GET parts 1 expect)
                    endif()
                    foreach(form IN LISTS DD_LADDER)
                        add_executable(crack_${name}${form} tests/solver/crack_${name}.c)
                        # Optimisé : renforcé comme sous Ubuntu (__printf_chk, dont le texte est le deuxième argument).
                        if(form STREQUAL "32")
                            target_compile_options(crack_${name}${form} PRIVATE -O2 -m32 -w -D_FORTIFY_SOURCE=2 -fno-sanitize=all)
                            target_link_options(crack_${name}${form} PRIVATE -m32 -fno-sanitize=all)
                        elseif(form STREQUAL "2")
                            target_compile_options(crack_${name}${form} PRIVATE -O2 -w -D_FORTIFY_SOURCE=2 -fno-sanitize=all)
                            target_link_options(crack_${name}${form} PRIVATE -fno-sanitize=all)
                        else()
                            target_compile_options(crack_${name}${form} PRIVATE -O${form} -w -fno-sanitize=all)
                            target_link_options(crack_${name}${form} PRIVATE -fno-sanitize=all)
                        endif()
                        set_target_properties(crack_${name}${form} PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
                        add_test(NAME crack_${name}${form}
                                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:crack_${name}${form}>
                                         EXPECT=${expect}
                                         $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/crack.lua)
                        set_tests_properties(crack_${name}${form} PROPERTIES TIMEOUT 300)
                    endforeach()
                endforeach()
                # Défis à fenêtre (Qt) : texte d'un champ, réussite affichée dans un label (QStringLiteral, puis QString::fromUtf8
                # et comparaison d'un bloc, mot de passe chiffré par XOR et comparé par ==, numéro de série hexadécimal derrière
                # trois contrôles anti-débogage : /proc/self/status, ptrace, boucle chronométrée) ; vérifiés en simulation.
                foreach(window window:fenetre-42 window_utf8:Qt-utf8-ok!? window_xor:x0r-K3y-Labo window_serial:6F1BD0A4)
                    string(REPLACE ":" ";" parts "${window}")
                    list(GET parts 0 name)
                    list(GET parts 1 expect)
                    foreach(form 0 2)
                        add_executable(crack_${name}${form} tests/solver/crack_${name}.cpp)
                        target_link_libraries(crack_${name}${form} PRIVATE Qt6::Widgets)
                        target_compile_options(crack_${name}${form} PRIVATE -O${form} -w -fno-sanitize=all)
                        target_link_options(crack_${name}${form} PRIVATE -fno-sanitize=all)
                        if(name STREQUAL "window_serial")
                            # Garder les mêmes dépendances Qt directes sur les distributions qui
                            # activent --as-needed par défaut (Ubuntu) et celles qui ne le font pas.
                            target_link_options(crack_${name}${form} PRIVATE "LINKER:--no-as-needed")
                        endif()
                        set_target_properties(crack_${name}${form} PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
                        add_test(NAME crack_${name}${form}
                                 COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:crack_${name}${form}> EXPECT=${expect}
                                         $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/crack.lua)
                        set_tests_properties(crack_${name}${form} PROPERTIES TIMEOUT 300)
                    endforeach()
                endforeach()
            endif()
            # Textes de Qt et de std::string, avec et sans optimisation : les comparaisons n'y ont pas la même forme.
            foreach(level 0 2)
                add_executable(labtext${level} tests/labtext.cpp)
                target_compile_options(labtext${level} PRIVATE -O${level} -fno-sanitize=all)
                target_link_options(labtext${level} PRIVATE -fno-sanitize=all)
                target_link_libraries(labtext${level} PRIVATE Qt6::Core)
                add_test(NAME lab_text${level}
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:labtext${level}>
                                 $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/lab_text.lua)
                set_tests_properties(lab_text${level} PROPERTIES TIMEOUT 60)
            endforeach()
            set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "LABTEXT=$<TARGET_FILE:labtext0>")
            # Le même en 32 bits, si la libc correspondante est installée, puis pour Windows.
            include(CheckCSourceCompiles)
            set(CMAKE_REQUIRED_FLAGS -m32)
            check_c_source_compiles("#include <stdio.h>\nint main(void) { return puts(\"\"); }" DD_HAS_M32)
            unset(CMAKE_REQUIRED_FLAGS)
            if(DD_HAS_M32)
                add_executable(labtarget32 examples/labtarget.c)
                target_compile_options(labtarget32 PRIVATE -g -m32 -O1 -fno-sanitize=all)
                target_link_options(labtarget32 PRIVATE -m32 -fno-sanitize=all)
                set_property(TEST ui_plugins APPEND PROPERTY ENVIRONMENT "LABTARGET32=$<TARGET_FILE:labtarget32>")
                add_test(NAME lab_lua32
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=$<TARGET_FILE:labtarget32>
                                 $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/lab.lua)
                set_tests_properties(lab_lua32 PROPERTIES TIMEOUT 60)
            endif()
            find_program(DD_WINE wine)
            find_program(DD_MINGW_CC x86_64-w64-mingw32-gcc)
            find_program(DD_MINGW32_CC i686-w64-mingw32-gcc)
            foreach(bits 64 32)
                set(compiler ${DD_MINGW_CC})
                if(bits EQUAL 32)
                    set(compiler ${DD_MINGW32_CC})
                endif()
                if(NOT DD_WINE OR NOT compiler)
                    continue()
                endif()
                set(exe ${CMAKE_BINARY_DIR}/labwin${bits}.exe) # « labtarget32.exe » désignerait la cible labtarget32
                add_custom_command(OUTPUT ${exe} # sans export ni PDB : noms lus dans la table COFF
                    COMMAND ${compiler} -O1 ${CMAKE_SOURCE_DIR}/examples/labtarget.c -o ${exe}
                    DEPENDS examples/labtarget.c VERBATIM)
                add_custom_target(labtarget_exe${bits} ALL DEPENDS ${exe})
                add_test(NAME lab_wine${bits}
                         COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen TARGET=${exe} WINEDEBUG=-all
                                 $<TARGET_FILE:dollydbg> --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/lab.lua)
                set_tests_properties(lab_wine${bits} PROPERTIES TIMEOUT 90)
            endforeach()
            find_package(Python3 QUIET COMPONENTS Interpreter)
            if(Python3_Interpreter_FOUND)
                add_test(NAME assistant_lab_session
                         COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/assistant/lab_session.py
                                 $<TARGET_FILE:dollydbg> $<TARGET_FILE:labtarget>)
                set_tests_properties(assistant_lab_session PROPERTIES TIMEOUT 60)
            endif()
        endif()

        # PDB : testgame.exe compilé par clang + lld (format CodeView), si la cible MinGW est disponible.
        find_program(DD_CLANGXX clang++)
        find_program(DD_LLD ld.lld)
        find_program(DD_WINE wine)
        find_program(DD_MINGW_CXX x86_64-w64-mingw32-g++) # en-têtes et bibliothèques MinGW utilisés par clang
        if(DD_CLANGXX AND DD_LLD AND DD_MINGW_CXX)
            set(PDB_EXE ${CMAKE_BINARY_DIR}/pdbtest/testgame.exe)
            set(PDB_PDB ${CMAKE_BINARY_DIR}/pdbtest/testgame.pdb)
            add_custom_command(OUTPUT ${PDB_EXE} ${PDB_PDB}
                COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/pdbtest
                COMMAND ${DD_CLANGXX} --target=x86_64-w64-windows-gnu -O1 -g -gcodeview -fuse-ld=lld
                        -Wl,--pdb=${PDB_PDB} -static ${CMAKE_SOURCE_DIR}/examples/testgame.cpp -o ${PDB_EXE}
                        -Wl,-Bstatic -lpthread
                DEPENDS examples/testgame.cpp VERBATIM)
            # Version 32 bits (Wine la relance dans un nouveau processus, en WoW64).
            find_program(DD_MINGW32_CXX i686-w64-mingw32-g++)
            set(PDB_EXE32)
            if(DD_MINGW32_CXX)
                set(PDB_EXE32 ${CMAKE_BINARY_DIR}/pdbtest32/testgame.exe)
                add_custom_command(OUTPUT ${PDB_EXE32}
                    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/pdbtest32
                    COMMAND ${DD_CLANGXX} --target=i686-w64-windows-gnu -O1 -g -gcodeview -fuse-ld=lld
                            -Wl,--pdb=${CMAKE_BINARY_DIR}/pdbtest32/testgame.pdb -static
                            ${CMAKE_SOURCE_DIR}/examples/testgame.cpp -o ${PDB_EXE32} -Wl,-Bstatic -lpthread
                    DEPENDS examples/testgame.cpp VERBATIM)
                # Sans optimisation : variables en mémoire, relatives au cadre.
                foreach(bits 64 32)
                    set(dir ${CMAKE_BINARY_DIR}/pdbtest${bits}O0)
                    set(target x86_64-w64-windows-gnu)
                    if(bits EQUAL 32)
                        set(target i686-w64-windows-gnu)
                    endif()
                    add_custom_command(OUTPUT ${dir}/testgame.exe
                        COMMAND ${CMAKE_COMMAND} -E make_directory ${dir}
                        COMMAND ${DD_CLANGXX} --target=${target} -O0 -g -gcodeview -fuse-ld=lld -Wl,--pdb=${dir}/testgame.pdb
                                -static ${CMAKE_SOURCE_DIR}/examples/testgame.cpp -o ${dir}/testgame.exe -Wl,-Bstatic -lpthread
                        DEPENDS examples/testgame.cpp VERBATIM)
                    list(APPEND PDB_EXE32 ${dir}/testgame.exe)
                endforeach()
            endif()
            add_custom_target(testgame_pdb ALL DEPENDS ${PDB_EXE} ${PDB_PDB} ${PDB_EXE32})
            add_executable(pdb_test tests/pdb_test.cpp)
            target_link_libraries(pdb_test PRIVATE cmcore cmdisasm)
            add_dependencies(pdb_test testgame_pdb)
            if(DD_WINE)
                add_test(NAME pdb COMMAND pdb_test ${PDB_EXE} ${PDB_PDB} wine ${PDB_EXE32})
            else()
                add_test(NAME pdb COMMAND pdb_test ${PDB_EXE} ${PDB_PDB})
            endif()
            set_tests_properties(pdb PROPERTIES TIMEOUT 240)
            # Tables de sauts telles que Visual C++ les écrit (64 et 32 bits).
            if(DD_WINE)
                foreach(bits 64 32)
                    set(target x86_64-w64-windows-gnu)
                    set(entry start)
                    if(bits EQUAL 32)
                        if(NOT DD_MINGW32_CXX)
                            continue()
                        endif()
                        set(target i686-w64-windows-gnu)
                        set(entry _start)
                    endif()
                    set(exe ${CMAKE_BINARY_DIR}/msvcswitch${bits}.exe)
                    add_custom_command(OUTPUT ${exe}
                        COMMAND ${DD_CLANGXX} --target=${target} -x assembler ${CMAKE_SOURCE_DIR}/tests/msvc_switch${bits}.s
                                -fuse-ld=lld -nostdlib -Wl,-e,${entry} -o ${exe}
                        DEPENDS tests/msvc_switch${bits}.s VERBATIM)
                    add_custom_target(msvcswitch${bits} ALL DEPENDS ${exe})
                    add_test(NAME msvc_switch${bits}
                             COMMAND ${CMAKE_COMMAND} -E env TARGET=${exe} WINEDEBUG=-all $<TARGET_FILE:dollydbg>
                                     --headless --clean-settings --no-plugins --script ${CMAKE_SOURCE_DIR}/tests/msvc_switch.lua)
                    set_tests_properties(msvc_switch${bits} PROPERTIES TIMEOUT 60)
                endforeach()
            endif()
        endif()
    endif()
endif()
