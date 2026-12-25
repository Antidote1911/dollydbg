# Moteur : processus, débogueur, symboles, désassembleur,
# assembleur, recherche de valeurs et de pointeurs, scripts, speedhack, trainers. Sans Qt.
set(ENGINE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src/engine)

add_library(cmcore STATIC
    ${ENGINE_DIR}/i18n.cpp
    ${ENGINE_DIR}/assembler.cpp
    ${ENGINE_DIR}/symbols.cpp
    ${ENGINE_DIR}/demangle_msvc.cpp
    ${ENGINE_DIR}/types.cpp
    ${ENGINE_DIR}/heap.cpp
    ${ENGINE_DIR}/process.cpp
    ${ENGINE_DIR}/process_linux.cpp
    ${ENGINE_DIR}/process_win.cpp
    ${ENGINE_DIR}/expression.cpp
    ${ENGINE_DIR}/scanner.cpp
    ${ENGINE_DIR}/snapbuf.cpp
    ${ENGINE_DIR}/pointerscan.cpp
    ${ENGINE_DIR}/script.cpp
    ${ENGINE_DIR}/speedhack.cpp
    ${ENGINE_DIR}/trainer.cpp
    ${ENGINE_DIR}/payload.cpp
    ${ENGINE_DIR}/patcher.cpp
    ${ENGINE_DIR}/watcher.cpp
    ${ENGINE_DIR}/pdb.cpp
    ${ENGINE_DIR}/cppclasses.cpp
    ${ENGINE_DIR}/delphi.cpp
    ${ENGINE_DIR}/syscalls.cpp
)
# Lecture des fichiers PDB (raw_pdb, BSD-2, copie non modifiée).
file(GLOB RAW_PDB_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/third_party/raw_pdb/*.cpp)
add_library(raw_pdb STATIC ${RAW_PDB_SOURCES})
target_include_directories(raw_pdb PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/raw_pdb)
set_target_properties(raw_pdb PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(MSVC)
    target_compile_options(raw_pdb PRIVATE /w)
else()
    target_compile_options(raw_pdb PRIVATE -w)
endif()
target_include_directories(cmcore PUBLIC ${ENGINE_DIR})
target_link_libraries(cmcore PUBLIC Threads::Threads PRIVATE raw_pdb)
if(MSVC)
    target_compile_options(cmcore PRIVATE /W4 /utf-8)
    target_compile_definitions(cmcore PUBLIC NOMINMAX _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(cmcore PRIVATE -Wall -Wextra)
endif()

# Éditeur hexadécimal, partie sans interface : sources, recherche, inspecteur, modèles de données.
add_library(hexcore STATIC ${CMAKE_CURRENT_SOURCE_DIR}/src/hex/hexcore.cpp ${CMAKE_CURRENT_SOURCE_DIR}/src/hex/hexpattern.cpp ${CMAKE_CURRENT_SOURCE_DIR}/src/hex/piecetree.cpp
            ${CMAKE_CURRENT_SOURCE_DIR}/src/hex/hexreport.cpp)
target_include_directories(hexcore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/hex)
target_link_libraries(hexcore PUBLIC cmcore)
if(NOT MSVC)
    target_compile_options(hexcore PRIVATE -Wall -Wextra)
else()
    target_compile_options(hexcore PRIVATE /utf-8)
endif()

# Désassembleur et débogueur (Capstone).
if(DOLLYDBG_BUILD_GUI OR DOLLYDBG_BUILD_TESTS)
    add_library(cmdisasm STATIC ${ENGINE_DIR}/disasm.cpp ${ENGINE_DIR}/debugger.cpp ${ENGINE_DIR}/callstack.cpp
                ${ENGINE_DIR}/analysis.cpp ${ENGINE_DIR}/functionstarts.cpp ${ENGINE_DIR}/noreturn.cpp ${ENGINE_DIR}/rustsources.cpp ${ENGINE_DIR}/pdbvars.cpp ${ENGINE_DIR}/lab.cpp ${ENGINE_DIR}/labcompare.cpp ${ENGINE_DIR}/labformula.cpp)
    target_link_libraries(cmdisasm PUBLIC cmcore PRIVATE raw_pdb)
    find_package(capstone CONFIG QUIET)
    if(TARGET capstone::capstone)
        target_link_libraries(cmdisasm PUBLIC capstone::capstone)
    else()
        find_package(PkgConfig REQUIRED)
        pkg_check_modules(CAPSTONE REQUIRED IMPORTED_TARGET capstone)
        target_link_libraries(cmdisasm PUBLIC PkgConfig::CAPSTONE)
    endif()
    target_compile_definitions(cmdisasm PRIVATE CM_HAVE_CAPSTONE)
    # Lignes de code source (DWARF) : libdw d'elfutils, facultative.
    target_sources(cmdisasm PRIVATE ${ENGINE_DIR}/sourcelines.cpp ${ENGINE_DIR}/dwarftypes.cpp ${ENGINE_DIR}/debugfile.cpp)
    if(UNIX AND NOT APPLE AND NOT CMAKE_CROSSCOMPILING)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBDW QUIET IMPORTED_TARGET libdw libelf)
        endif()
        if(TARGET PkgConfig::LIBDW)
            target_link_libraries(cmdisasm PUBLIC PkgConfig::LIBDW)
            target_compile_definitions(cmdisasm PRIVATE DD_HAVE_LIBDW)
            message(STATUS "Lignes DWARF : libdw ${LIBDW_libdw_VERSION}")
        else()
            message(STATUS "Lignes DWARF : libdw absente, désactivées")
        endif()
    endif()
endif()

# Speedhack : bibliothèque chargée dans le jeu (Linux 64 bits).
if(UNIX AND NOT APPLE AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND NOT CMAKE_CROSSCOMPILING)
    add_library(cmspeed SHARED ${CMAKE_CURRENT_SOURCE_DIR}/src/speedhack/speedhack.c)
    set_target_properties(cmspeed PROPERTIES OUTPUT_NAME cmspeed PREFIX lib C_VISIBILITY_PRESET hidden
                          LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    target_compile_options(cmspeed PRIVATE -O2 -Wall -Wextra)
    target_link_libraries(cmspeed PRIVATE ${CMAKE_DL_LIBS})
endif()
